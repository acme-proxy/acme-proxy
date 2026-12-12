//! A listener's own certificate as an ordinary order (`[server.tls.acme]`,
//! `[admin.tls.acme]`).
//!
//! The process serving a listener generates its key and CSR and asks here for a
//! certificate from one of its own endpoints. What it gets is an order like a
//! client's, so everything downstream of `finalize` holds unchanged: the worker
//! signs it through the `signer_issue` job, and the certificate shows up in
//! `order list`, the audit trail, the expiry digest, ARI and revocation.
//!
//! Two things differ from a client's order, and both are on purpose:
//!
//! - **No challenge.** Every authorization is created `valid`. The authority is
//!   the operator's configuration, which names the identifiers. A `relay`
//!   signer still proves control to its upstream with its own challenge
//!   strategy; that is the proof that matters for a publicly trusted
//!   certificate.
//! - **No filter.** The endpoint's filter policy decides what ACME *clients*
//!   may ask for. Most of its rules are about the client's address, and this
//!   order has none, so the policy would fail closed. The operator wrote both
//!   the filter and this section.
//!
//! **The account follows the key.** Its `pubkey` is the SPKI of the listener
//! key being certified. On each renewal the account is rolled to the new key
//! ([`listener_account`]), so one listener keeps one account, and finding the
//! order in flight after a restart takes only the pending key.

use acme_proxy_core::audit::ClientContext;
use acme_proxy_core::error::Problem;
use acme_proxy_core::identifier::Identifier;
use acme_proxy_jobs::jobs::JobQueue;
use acme_proxy_store::account::Account;
use acme_proxy_store::authz::Authorization;
use acme_proxy_store::db::Database;
use acme_proxy_store::nonce::now_secs;
use acme_proxy_store::order::Order;
use acme_proxy_store::status::OrderStatus;
use tracing::info;

use super::issue::signer_issue_spec;
use super::order::{resolve_profile, validated_identifiers};
use crate::endpoint::Endpoint;

/// Why a listener order could not be placed.
#[derive(Debug, thiserror::Error)]
pub enum ListenerOrderError {
    /// The endpoint refused what was asked, as it would refuse a client: a
    /// malformed name, too many names, or a profile it does not offer.
    #[error("{0}")]
    Refused(Problem),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

/// The account a listener's order belongs to, holding `pubkey`.
///
/// Found by `pubkey` first: that is the restart case, with the account already
/// rolled to the pending key. Otherwise the account that holds `previous` (the
/// key of the certificate being replaced) is rolled to `pubkey`, so one
/// listener keeps one account. With neither, a new account is created.
///
/// A deactivated account is never rolled onto a new key: deactivation is
/// final (RFC 8555 §7.3.6), so the listener starts over with a new account
/// instead. One found at `pubkey` itself is returned as it is, for the caller
/// to drop that key.
pub async fn listener_account(
    database: &Database,
    endpoint: &str,
    pubkey: &[u8],
    previous: Option<&[u8]>,
) -> Result<Account, sqlx::Error> {
    let mut account =
        if let Some(account) = Account::find_by_pubkey(endpoint, pubkey, database).await? {
            account
        } else if let Some(previous) = previous
            && let Some(mut account) = Account::find_by_pubkey(endpoint, previous, database).await?
            && !account.is_deactivated()
        {
            account.update_pubkey(pubkey, database).await?;
            account
        } else {
            Account::find_or_create(
                endpoint,
                pubkey,
                Vec::new(),
                &ClientContext::default(),
                database,
            )
            .await?
            .0
        };
    // On every path, so an account registered before the mark existed is
    // marked on the listener's next pass; a no-op once it is set.
    account.mark_listener(database).await?;
    Ok(account)
}

/// Places a listener's order at `endpoint` and queues its issuance, in one
/// transaction: the order, one `valid` authorization per identifier, the claim
/// to `processing`, and the `signer_issue` row.
///
/// The names are checked as `newOrder` checks a client's (normalized,
/// deduplicated, `dns` only, at most `order.max_identifiers`), and the profile
/// is resolved against the signer's offer, so the endpoint's rules on what it
/// issues still apply.
pub async fn submit_listener_order(
    database: &Database,
    jobs: &JobQueue,
    endpoint: &Endpoint,
    account: &Account,
    identifiers: Vec<Identifier>,
    profile: Option<&str>,
    csr_der: &[u8],
) -> Result<Order, ListenerOrderError> {
    let identifiers =
        validated_identifiers(identifiers, endpoint).map_err(ListenerOrderError::Refused)?;
    let profile = resolve_profile(endpoint, profile)
        .await
        .map_err(|error| ListenerOrderError::Refused(error.into()))?;

    let expires = now_secs()
        .saturating_add(i64::try_from(endpoint.order.validity.as_secs()).unwrap_or(i64::MAX));
    let mut order = Order::new(&endpoint.name, account.id, identifiers, expires, None, None);
    order.profile = profile;

    let spec = signer_issue_spec(&order, csr_der, &ClientContext::default(), None);
    let mut tx = database.transaction().await?;
    order.insert(tx.conn()).await?;
    for identifier in &order.identifiers {
        let authz = Authorization::new(order.id, identifier.clone(), order.expires);
        authz.insert(tx.conn()).await?;
        Authorization::set_valid(authz.id, tx.conn()).await?;
    }
    Order::set_ready(order.id, tx.conn()).await?;
    order.status = OrderStatus::Ready;
    order.claim_for_finalize_on(tx.conn()).await?;
    jobs.enqueue_in(&spec, tx.conn()).await?;
    tx.commit().await?;
    jobs.wake();

    info!(
        event = "order_listener_queued",
        outcome = "success",
        order_id = %order.id,
        endpoint = %endpoint.name,
    );
    Ok(order)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::acme::order::tests::{endpoint, endpoint_with};
    use acme_proxy_net::challenge::ChallengeRegistry;
    use acme_proxy_store::status::AuthzStatus;

    fn spki() -> Vec<u8> {
        use rcgen::PublicKeyData;
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .subject_public_key_info()
    }

    fn csr(names: &[&str]) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.serialize_request(&key).unwrap().der().to_vec()
    }

    /// One account across renewals: found by the pending key, else rolled
    /// from the previous key, else created.
    #[tokio::test]
    async fn the_account_follows_the_listener_key() {
        let database = Database::connect_for_test().await.unwrap();
        let (first, second, third) = (spki(), spki(), spki());

        let created = listener_account(&database, "default", &first, None)
            .await
            .unwrap();
        let again = listener_account(&database, "default", &first, Some(&third))
            .await
            .unwrap();
        assert_eq!(again.id, created.id);

        let rolled = listener_account(&database, "default", &second, Some(&first))
            .await
            .unwrap();
        assert_eq!(rolled.id, created.id);
        assert_eq!(rolled.pubkey, second);
        assert!(
            Account::find_by_pubkey("default", &first, &database)
                .await
                .unwrap()
                .is_none()
        );

        // A previous key nobody holds (a self-signed certificate's) creates.
        let fresh = listener_account(&database, "default", &third, Some(&first))
            .await
            .unwrap();
        assert_ne!(fresh.id, created.id);

        // Every path marks the account as the listener's, in the row too.
        for account in [&created, &again, &rolled, &fresh] {
            assert!(account.listener, "{}", account.id);
            let stored = Account::find_by_id("default", &account.id.to_string(), &database)
                .await
                .unwrap()
                .unwrap();
            assert!(stored.listener, "{}", account.id);
        }
    }

    /// An account registered before the mark existed (or by any path that did
    /// not set it) is marked on the listener's next pass; a client's account is
    /// never touched.
    #[tokio::test]
    async fn an_unmarked_listener_account_is_marked_on_the_next_pass() {
        let database = Database::connect_for_test().await.unwrap();
        let key = spki();
        let (unmarked, _) = Account::find_or_create(
            "default",
            &key,
            Vec::new(),
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();
        assert!(!unmarked.listener);
        let client = spki();
        Account::find_or_create(
            "default",
            &client,
            Vec::new(),
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();

        let marked = listener_account(&database, "default", &key, None)
            .await
            .unwrap();
        assert_eq!(marked.id, unmarked.id);
        assert!(marked.listener);
        let untouched = Account::find_by_pubkey("default", &client, &database)
            .await
            .unwrap()
            .unwrap();
        assert!(!untouched.listener, "a client's account is never marked");
    }

    /// The order lands `processing` with valid authorizations and exactly one
    /// queued issuance, the state `finalize` leaves a client's order in.
    #[tokio::test]
    async fn a_listener_order_is_claimed_with_its_issuance() {
        let database = Arc::new(Database::connect_for_test().await.unwrap());
        let endpoint = endpoint(&database, ChallengeRegistry::default());
        let jobs = acme_proxy_jobs::testutil::idle_job_queue(database.clone());
        let account = listener_account(&database, "default", &spki(), None)
            .await
            .unwrap();

        let order = submit_listener_order(
            &database,
            &jobs,
            &endpoint,
            &account,
            vec![Identifier::dns("ACME.example.test.")],
            None,
            &csr(&["acme.example.test"]),
        )
        .await
        .unwrap();

        let stored = Order::find_by_id(&order.id.to_string(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, OrderStatus::Processing);
        assert_eq!(
            stored.identifiers,
            vec![Identifier::dns("acme.example.test")]
        );
        let authzs = Authorization::find_by_order(order.id, &database)
            .await
            .unwrap();
        assert_eq!(authzs.len(), 1);
        assert_eq!(authzs[0].status, AuthzStatus::Valid);
        assert_eq!(
            acme_proxy_store::job::Job::count_live(
                super::super::issue::SIGNER_ISSUE_KIND,
                &database
            )
            .await
            .unwrap(),
            1
        );
    }

    /// A profile the endpoint's signer does not offer is refused as it
    /// would be for a client, and nothing is written.
    #[tokio::test]
    async fn a_profile_the_endpoint_does_not_offer_places_no_order() {
        use acme_proxy_core::config::{ConfigDuration, LocalCaConfig, LocalCaProfileConfig};
        let database = Arc::new(Database::connect_for_test().await.unwrap());
        let offering = LocalCaConfig {
            profiles: [(
                "classic".to_string(),
                LocalCaProfileConfig {
                    description: "90 days".into(),
                    leaf_validity: ConfigDuration::from_days(90),
                },
            )]
            .into(),
            ..LocalCaConfig::default()
        };
        let ca = acme_proxy_signer::local_ca::LocalCa::generate_in_memory_offering(
            &offering,
            database.clone(),
        )
        .unwrap();
        let endpoint = endpoint_with(&database, ChallengeRegistry::default(), Arc::new(ca));
        let jobs = acme_proxy_jobs::testutil::idle_job_queue(database.clone());
        let account = listener_account(&database, "default", &spki(), None)
            .await
            .unwrap();

        let error = submit_listener_order(
            &database,
            &jobs,
            &endpoint,
            &account,
            vec![Identifier::dns("acme.example.test")],
            Some("shortlived"),
            &csr(&["acme.example.test"]),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ListenerOrderError::Refused(_)), "{error}");
        assert!(
            Order::find_by_account(account.id, &database)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The endpoint's rules still bind: an identifier it would refuse a
    /// client is refused here, and nothing is written.
    #[tokio::test]
    async fn a_name_the_endpoint_refuses_places_no_order() {
        let database = Arc::new(Database::connect_for_test().await.unwrap());
        let endpoint = endpoint(&database, ChallengeRegistry::default());
        let jobs = acme_proxy_jobs::testutil::idle_job_queue(database.clone());
        let account = listener_account(&database, "default", &spki(), None)
            .await
            .unwrap();

        let error = submit_listener_order(
            &database,
            &jobs,
            &endpoint,
            &account,
            vec![Identifier::new("ip", "192.0.2.1")],
            None,
            &csr(&["192.0.2.1"]),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ListenerOrderError::Refused(_)), "{error}");
        assert!(
            Order::find_by_account(account.id, &database)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
