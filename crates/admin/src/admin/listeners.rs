//! The listeners' own certificates from an endpoint (`[server.tls.acme]`,
//! `[admin.tls.acme]`), as the overview describes them.
//!
//! **From the database, not from the renewal loop.** The process drawing the
//! panel is often not the one renewing: the `acme` role renews the ACME
//! listener's certificate, the `admin` role the panel's, and either can run
//! elsewhere. What every role shares is the database, where each certificate
//! is an ordinary order of the listener's account (marked `listener`), so the
//! panel reads those orders: the newest one that issued is what is served (or
//! about to be), and a newer one that failed is the last error. A failure the
//! loop never got as far as recording an order for — an unmounted endpoint, a
//! file it could not write — is in the renewing process's log
//! (`tls_cert_renewal_failed`), not here.

use acme_proxy_core::config::Config;
use acme_proxy_protocol::acme::rules::{listener_identifiers, normalize_dns_name};
use acme_proxy_store::account::Account;
use acme_proxy_store::db::Database;
use acme_proxy_store::order::Order;
use acme_proxy_store::status::OrderStatus;

/// One listener whose certificate an endpoint issues.
#[derive(Debug)]
pub struct ListenerCertificate {
    /// `server` or `admin`.
    pub listener: &'static str,
    pub endpoint: String,
    /// The names it is for; empty when [`ListenerCertificate::problem`] says
    /// why there are none.
    pub identifiers: Vec<String>,
    /// A configuration the renewal loop refuses, in its words.
    pub problem: Option<String>,
    /// The newest order that issued a certificate nobody revoked.
    pub current: Option<Order>,
    /// When `current` enters its renewal window, epoch seconds.
    pub renews_at: Option<i64>,
    /// The newest order of any status, when it is newer than `current`.
    pub latest: Option<Order>,
}

/// Every listener whose certificate comes from an endpoint, server first.
///
/// # Errors
///
/// A database read that failed.
pub async fn listener_certificates(
    config: &Config,
    database: &Database,
) -> Result<Vec<ListenerCertificate>, sqlx::Error> {
    let mut listeners = Vec::new();
    for (listener, acme, base_url, served) in [
        (
            "server",
            &config.server.tls.acme,
            &config.server.base_url,
            true,
        ),
        (
            "admin",
            &config.admin.tls.acme,
            &config.admin.base_url,
            config.admin.enabled,
        ),
    ] {
        if !served || !acme.is_enabled() {
            continue;
        }
        let mut entry = ListenerCertificate {
            listener,
            endpoint: acme.endpoint.clone(),
            identifiers: Vec::new(),
            problem: None,
            current: None,
            renews_at: None,
            latest: None,
        };
        match listener_identifiers(&acme.identifiers, base_url) {
            Ok(names) => entry.identifiers = names,
            Err(error) => {
                entry.problem = Some(error.to_string());
                listeners.push(entry);
                continue;
            }
        }

        let mut orders = Vec::new();
        for account in Account::find_listeners(&acme.endpoint, database).await? {
            orders.extend(
                Order::find_by_account(account.id, database)
                    .await?
                    .into_iter()
                    .filter(|order| ordered_for(order, &entry.identifiers)),
            );
        }
        orders.sort_by_key(|order| std::cmp::Reverse((order.created_at, order.id)));

        let current = orders.iter().position(|order| {
            order.status == OrderStatus::Valid
                && order.certificate.is_some()
                && order.revoked_at.is_none()
        });
        if let Some(index) = current {
            let order = orders.remove(index);
            entry.renews_at = order.certificate.as_deref().and_then(renewal_start);
            entry.latest = orders
                .into_iter()
                .next()
                .filter(|latest| latest.created_at >= order.created_at);
            entry.current = Some(order);
        } else {
            entry.latest = orders.into_iter().next();
        }
        listeners.push(entry);
    }
    Ok(listeners)
}

/// Whether `order` asked for exactly `names`, as the renewal loop compares.
fn ordered_for(order: &Order, names: &[String]) -> bool {
    let mut ordered: Vec<String> = order
        .identifiers
        .iter()
        .map(|identifier| normalize_dns_name(&identifier.value))
        .collect();
    ordered.sort();
    ordered.dedup();
    ordered == names
}

/// The start of a stored chain's leaf's renewal window, the one ARI
/// suggests and the renewal loop acts on.
fn renewal_start(chain: &str) -> Option<i64> {
    let der = acme_proxy_core::cert::leaf_der_from_chain(chain).ok()?;
    let (not_before, not_after) = acme_proxy_core::cert::cert_validity(&der).ok()?;
    Some(
        acme_proxy_protocol::handlers::renewal_info::calculate_suggested_window(
            not_before, not_after, false, 0,
        )
        .start,
    )
}

/// The overview's document for one listener.
#[must_use]
pub fn render_listener_certificate_json(entry: &ListenerCertificate) -> serde_json::Value {
    use acme_proxy_core::datetime::rfc3339;
    let mut object = serde_json::Map::new();
    object.insert("listener".into(), entry.listener.into());
    object.insert("endpoint".into(), entry.endpoint.clone().into());
    object.insert("identifiers".into(), entry.identifiers.clone().into());
    if let Some(problem) = &entry.problem {
        object.insert("problem".into(), problem.clone().into());
    }
    if let Some(order) = &entry.current {
        object.insert("orderId".into(), order.id.to_string().into());
        if let Some(serial) = &order.cert_serial {
            object.insert("certSerial".into(), serial.clone().into());
        }
        if let Some(not_after) = order.cert_not_after {
            object.insert("notAfter".into(), rfc3339(not_after).into());
        }
    }
    if let Some(renews_at) = entry.renews_at {
        object.insert("renewsAt".into(), rfc3339(renews_at).into());
    }
    if let Some(latest) = &entry.latest {
        object.insert("latestOrderId".into(), latest.id.to_string().into());
        object.insert("latestStatus".into(), latest.status.as_str().into());
        let detail = latest
            .error
            .as_ref()
            .and_then(|error| error.get("detail"))
            .and_then(serde_json::Value::as_str);
        if latest.status == OrderStatus::Invalid {
            object.insert(
                "lastError".into(),
                detail.unwrap_or("the order failed").to_string().into(),
            );
        }
    }
    serde_json::Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_proxy_store::testutil::{account_seen_from, issued_order};
    use std::sync::Arc;

    fn config() -> Config {
        let mut config = Config::default();
        config.server.tls.acme.endpoint = "le".into();
        config.server.tls.acme.identifiers = vec!["L.example.test.".into()];
        config
    }

    async fn listener_account(database: &Arc<Database>, key: &[u8]) -> Account {
        let mut account = account_seen_from(key, &Default::default(), database).await;
        sqlx::query("UPDATE accounts SET endpoint = 'le' WHERE id = ?")
            .bind(account.id)
            .execute(database.raw_pool())
            .await
            .unwrap();
        account.mark_listener(database).await.unwrap();
        account
    }

    #[tokio::test]
    async fn nothing_when_no_listener_is_managed() {
        let database = Database::connect_in_memory().await.unwrap();
        let mut config = Config::default();
        config.admin.tls.acme.endpoint = "le".into();
        // The panel's section counts only while the panel is on.
        assert!(
            listener_certificates(&config, &database)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The newest issued order of the listener's account, for the configured
    /// names, is what is served; a newer failed one is the last error; another
    /// account's order or one for other names is not the listener's.
    #[tokio::test]
    async fn the_current_certificate_and_the_last_failure() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let account = listener_account(&database, b"listener").await;
        let current = issued_order(&database, "le", account.id, &["l.example.test"], 1).await;
        issued_order(&database, "le", account.id, &["other.example.test"], 1).await;
        let stranger = account_seen_from(b"client", &Default::default(), &database).await;
        issued_order(&database, "le", stranger.id, &["l.example.test"], 1).await;

        let listeners = listener_certificates(&config(), &database).await.unwrap();
        assert_eq!(listeners.len(), 1);
        let entry = &listeners[0];
        assert_eq!(entry.identifiers, vec!["l.example.test"]);
        assert_eq!(entry.current.as_ref().map(|o| o.id), Some(current.id));
        assert!(entry.renews_at.is_some());
        assert!(entry.latest.is_none());
        let json = render_listener_certificate_json(entry);
        assert_eq!(json["listener"], "server");
        assert_eq!(json["orderId"], current.id.to_string());
        assert_eq!(json["certSerial"], current.cert_serial.clone().unwrap());
        assert!(json.get("renewsAt").is_some() && json.get("notAfter").is_some());
        assert!(json.get("lastError").is_none());

        let mut failed = Order::create(
            "le",
            account.id,
            vec![acme_proxy_core::identifier::Identifier::dns(
                "l.example.test",
            )],
            0,
            None,
            None,
            &database,
        )
        .await
        .unwrap();
        failed
            .mark_invalid(
                serde_json::json!({"detail": "the signer refused"}),
                &database,
            )
            .await
            .unwrap();
        let listeners = listener_certificates(&config(), &database).await.unwrap();
        let json = render_listener_certificate_json(&listeners[0]);
        assert_eq!(json["orderId"], current.id.to_string(), "still served");
        assert_eq!(json["latestOrderId"], failed.id.to_string());
        assert_eq!(json["latestStatus"], "invalid");
        assert_eq!(json["lastError"], "the signer refused");
    }

    /// A revoked certificate is no longer current; with nothing else issued,
    /// the panel says so and points at the newest order.
    #[tokio::test]
    async fn a_revoked_certificate_is_not_current() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let account = listener_account(&database, b"listener").await;
        let mut order = issued_order(&database, "le", account.id, &["l.example.test"], 1).await;
        order.revoke(None, &database).await.unwrap();

        let listeners = listener_certificates(&config(), &database).await.unwrap();
        let json = render_listener_certificate_json(&listeners[0]);
        assert!(json.get("orderId").is_none(), "{json}");
        assert_eq!(json["latestOrderId"], order.id.to_string());
        assert_eq!(json["latestStatus"], "valid");
    }

    /// A section the renewal loop refuses is shown with its reason, in the
    /// loop's words.
    #[tokio::test]
    async fn a_section_that_cannot_work_names_its_problem() {
        let database = Database::connect_in_memory().await.unwrap();
        let mut config = Config::default();
        config.admin.enabled = true;
        config.admin.tls.acme.endpoint = "le".into();
        config.admin.base_url = "https://192.0.2.1:3001".into();
        let listeners = listener_certificates(&config, &database).await.unwrap();
        assert_eq!(listeners.len(), 1);
        let json = render_listener_certificate_json(&listeners[0]);
        assert_eq!(json["listener"], "admin");
        assert!(
            json["problem"].as_str().unwrap().contains("IP address"),
            "{json}"
        );
        assert_eq!(json["identifiers"], serde_json::json!([]));
    }
}
