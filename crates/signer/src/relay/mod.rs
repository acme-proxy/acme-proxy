//! A signer backend that relays issuance to a real upstream ACME server.
//!
//! Where [`local_ca`](crate::local_ca) *is* the CA, this backend makes
//! the server a **proxy**: clients keep speaking ordinary ACME to it and keep
//! proving domain control to it, but the certificate itself is obtained from an
//! upstream ACME server — another `acme-proxy`, a private enterprise CA, or a
//! public CA — of which this server becomes a client.
//!
//! ## Two independent proof cycles
//!
//! The local validation flow does not change: that is what justifies the proxy
//! existing at all. What changes is only what happens *after* the local order
//! reaches `ready`. The upstream has its own opinion about domain control, and
//! this server — not the original client — must satisfy it, because the
//! upstream account is this server's. See [`ChallengeStrategy`].
//!
//! ## Asynchronous by necessity
//!
//! An upstream validation cycle can take minutes. Holding the client's
//! `finalize` request open for that long would tie up a connection and a SQLite
//! handle, so [`RelaySigner::issue`] returns [`IssueOutcome::Processing`] and
//! finishes later. RFC 8555 §7.4 has the `processing` order status for exactly
//! this, and the client polls. Whatever finishes it owns the `Order` from then
//! on: it calls `Order::finalize` on success and `Order::mark_invalid` on
//! failure, which is why this backend needs an `Arc<Database>` where `local_ca`
//! needs none.
//!
//! That "later" is a row in the [`acme_proxy_jobs::jobs`] queue, not a `tokio::spawn`.
//! `issue` enqueues a [`flow::RelayJob`] and the process-wide runner claims it —
//! which is what gives a relay an attempt count, a backoff and a lease it did
//! not have when this backend ran its own task and its own startup sweep. The
//! practical difference is that a transient upstream failure now retries instead
//! of invalidating the order, and a crashed process's work is reclaimed by
//! lease expiry rather than only by a restart.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::prelude::*;
use serde_json::json;
use tracing::{debug, info, warn};

use crate::{
    AcmeProfiles, IssueOutcome, OrderRequest, RenewalWindow, RevocationRoute, SignerBackend,
    SignerError, SignerInfo,
};
use acme_proxy_core::config::{ConfigDuration, RelayConfig};
use acme_proxy_core::identifier::Identifier;
use acme_proxy_jobs::jobs::JobQueue;
use acme_proxy_store::db::Database;
use acme_proxy_store::upstream_order::UpstreamOrder;

pub mod account;
pub mod client;
pub mod dns01;
pub mod eab;
pub mod flow;
pub mod http01;
mod propagation;
#[cfg(any(test, feature = "test-util"))]
pub mod testsrv;
pub mod wire;

use client::{AccountKey, AcmeClient, Signer};

use account::provision;
pub use account::{register_upstream_account, stored_kid};
pub use eab::decode_secret;
use flow::{OrderContext, relay_spec};
pub use flow::{RELAY_JOB_KIND, abandon_relayed_order};
use wire::{
    RenewalInfoView, UpstreamOrderView, new_order_error, parse_rfc3339, upstream_to_signer_error,
};

/// How this proxy satisfies the *upstream's* domain-control requirement.
pub enum ChallengeStrategy {
    /// The upstream validates nothing — a private CA that already trusts this
    /// server, or another `acme-proxy` running with `challenge.bypass`. The
    /// relay just follows the upstream order's status as it is.
    Bypass,
    /// The upstream runs a real `dns-01` challenge, which this server answers
    /// by publishing the TXT record itself. See [`dns01`] for why the original
    /// client cannot do it.
    Dns01(Arc<dyn dns01::DnsUpdater>),
    /// The upstream runs a real `http-01` challenge, which this server answers
    /// by serving the key authorization from its own root router. See
    /// [`http01`] for why that is a route rather than a second listener, and
    /// what the operator has to put in front of it.
    Http01(Arc<dyn http01::TokenStore>),
}

/// Timing knobs for the background relay.
#[derive(Debug, Clone, Copy)]
struct PollConfig {
    interval: Duration,
    timeout: Duration,
}

/// The shared guts, behind one `Arc`.
///
/// `SignerBackend::issue` takes `&self`, but the relay job that carries the
/// order the rest of the way runs with no borrow of it — in another process,
/// after a restart, or in the next generation of this one. One `Arc` is what
/// the job's state holds; cloning five fields individually would say the same
/// thing five times.
struct Inner {
    /// Shared with [`Inner::info`], so the read side answers from the directory
    /// this backend already discovered rather than fetching its own.
    client: Arc<AcmeClient>,
    account: AccountKey,
    /// The account URL the upstream assigned, used as the `kid` on every
    /// signed request after registration.
    kid: String,
    database: Arc<Database>,
    strategy: ChallengeStrategy,
    /// How long `dns01` waits between publishing a record and triggering the
    /// challenge; [`propagation::Propagation::None`] under every other strategy.
    /// A field beside the strategy rather than inside `ChallengeStrategy::Dns01`,
    /// so a test swapping the updater keeps whatever wait was configured.
    dns01_propagation: propagation::Propagation,
    /// The absolute record name every `dns01` challenge is published at under
    /// alias mode (see [`dns01`]); `None` publishes at each identifier's own
    /// name, and under every other strategy. Beside the strategy for the same
    /// reason as `dns01_propagation`.
    dns01_alias: Option<String>,
    /// Retractions a dropped `dns01` attempt left running; see
    /// [`flow::PendingRetractions`].
    dns01_retractions: Arc<flow::PendingRetractions>,
    poll: PollConfig,
    /// `signer.relay.leaf_validity`, when set: the lifetime every upstream
    /// order asks for as its `notAfter`. See [`upstream_not_after`].
    leaf_validity: Option<Duration>,
    /// The whole `endpoint name -> dispatcher` map, not merely the endpoints this
    /// backend relays for: a cheap clone either way, and it sidesteps keeping a
    /// second, filtered copy in sync. `settle()` looks up the right one by
    /// `Order.endpoint` once an issuance resolves — the only place this backend
    /// has no `AppState`/`Endpoint` to reach a notifier through at all.
    ///
    /// A [`Notifiers`] handle rather than the map itself, because this backend
    /// outlives a configuration generation: it is carried across a reload while
    /// the dispatchers are rebuilt, so a captured map would keep notifying
    /// through backends the operator has since removed.
    notifiers: acme_proxy_jobs::notify::Notifiers,
    /// Where this backend's settle-time audit rows go, counted into the
    /// process's Prometheus registry. Needed for the same reason `notifiers`
    /// is: an issuance is recorded by the relay job, long after the
    /// `signer_issue` job answered `Processing` and moved on, with no
    /// `Auditor` of its in scope. An offline one — no resolver, since the address
    /// was resolved during the finalize request and parked on
    /// `upstream_orders` — over the registry, which is *not* rebuilt per
    /// generation and so can be held directly.
    audit: Arc<acme_proxy_jobs::auditor::Auditor>,
    /// The read side over the same directory and token store — what
    /// [`SignerBackend::info`] hands out.
    info: Arc<RelayInfo>,
    /// Where an issuance is queued once the upstream order is open.
    ///
    /// The backend holds the *enqueue* side only; the runner that drains it is
    /// process-wide and knows nothing about signers. How many relays poll one
    /// upstream at once is therefore `jobs.max_concurrent` rather than a
    /// constant here — this backend used to cap it itself, and the reasoning
    /// moved with the number: uncapped, a restart after an outage that left a
    /// few thousand orders in flight becomes a few thousand concurrent pollers
    /// against one CA, which is how a recoverable backlog turns into a
    /// rate-limit ban.
    jobs: JobQueue,
}

/// The `relay` signer backend: obtains each certificate from an upstream ACME
/// CA, as an ACME client of it, and settles the local order from a queued job.
pub struct RelaySigner(Arc<Inner>);

/// One relay backend, as the process-wide [`flow::RelayJob`] holds it.
///
/// Opaque on purpose: the handler lives in [`flow`] and reaches `Inner`
/// directly, so nothing outside this module needs a single accessor. It exists
/// only so [`crate::SignerBackend::relay_state`] has a type to name —
/// the `crl_refresher` shape, with a concrete type instead of a trait object
/// because the one consumer is this backend's own handler rather than a third
/// party that must be kept ignorant of what a [`RelaySigner`] is.
pub struct RelayState(Arc<Inner>);

impl RelaySigner {
    /// Queues the job that carries `order_id` the rest of the way, and answers
    /// `Processing`.
    ///
    /// Idempotent: [`relay_spec`] is keyed on the order, so asking twice while
    /// the first row is live is one job. That is what makes a `signer_issue`
    /// retry safe — the upstream order is opened once, and every attempt after
    /// it only makes sure the relay is queued.
    async fn requeue(&self, order_id: &str) -> Result<IssueOutcome, SignerError> {
        let context = OrderContext::read(order_id, &self.0).await;
        self.0
            .jobs
            .enqueue(relay_spec(order_id, &context))
            .await
            .map_err(|error| SignerError::Internal(format!("queueing the relay: {error}")))?;
        Ok(IssueOutcome::Processing)
    }

    /// Builds the backend, provisioning the upstream account if needed.
    ///
    /// Unlike `local_ca`, whose construction is pure disk I/O, this may make a
    /// network call — but only the *first* time, when no `kid` sidecar exists
    /// yet. Every later startup just reads the two local files, so a temporarily
    /// unreachable upstream does not stop the server from booting.
    pub fn from_config(cfg: &RelayConfig, parts: &crate::SignerParts) -> anyhow::Result<Self> {
        let outbound = parts.egress.outbound();
        if cfg.directory_url.is_empty() {
            anyhow::bail!(
                "signer.relay.directory_url is empty: the relay backend has no upstream \
                 to relay to"
            );
        }

        let poll = PollConfig {
            interval: cfg.poll_interval.as_std(),
            timeout: cfg.poll_timeout.as_std(),
        };

        // Before provisioning, which may reach the upstream: a wait that cannot
        // fit the attempt budget is a configuration error, and should say so
        // without a network round trip first.
        let leaf_validity = leaf_validity(cfg)?;
        let dns01_propagation = if cfg.challenge_strategy == "dns01" {
            propagation::Propagation::from_config(&cfg.dns01.propagation, poll.timeout)?
        } else {
            propagation::Propagation::None
        };

        // Construction is synchronous (see `signer::from_config`) but the
        // provisioning below is inherently async, and the one caller that
        // matters — `server::serve_on` — is *already* inside a runtime.
        // Blocking on a nested runtime from there panics ("Cannot start a
        // runtime from within a runtime"), and `block_in_place` is unavailable
        // on a current-thread runtime, so the only construction that works from
        // both an async and a sync caller is a scoped OS thread with a runtime
        // of its own. `thread::scope` joins before returning, which is what
        // keeps this function synchronous, and borrows `cfg` rather than
        // cloning it. The `strategy` match lives inside the spawned closure
        // too, not just the `provision` call: `Rfc2136Updater::from_config` can
        // do a blocking DNS resolution, and that must stay off the caller's
        // tokio worker thread for exactly the same reason the network
        // provisioning below does.
        let (client, account, kid, strategy, dns01_alias) = std::thread::scope(|scope| {
            scope
                .spawn(|| -> anyhow::Result<_> {
                    let (strategy, dns01_alias) = build_challenge_strategy(
                        cfg,
                        &parts.database,
                        parts.egress.outbound(),
                        poll,
                    )?;

                    let (client, account, kid) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(provision(cfg, outbound, poll.timeout))?;
                    Ok((client, account, kid, strategy, dns01_alias))
                })
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("upstream provisioning thread panicked")))
        })?;

        check_forced_profile(cfg, client.directory())?;

        let client = Arc::new(client);
        let info = Arc::new(RelayInfo {
            directory_url: cfg.directory_url.clone(),
            outbound: parts.egress.outbound(),
            timeout: poll.timeout,
            forced_profile: forced_profile(cfg),
            directory: tokio::sync::Mutex::new(DirectoryCache::seeded(client.clone())),
            http01: match &strategy {
                ChallengeStrategy::Http01(tokens) => Some(tokens.clone()),
                ChallengeStrategy::Bypass | ChallengeStrategy::Dns01(_) => None,
            },
        });
        Ok(Self(Arc::new(Inner {
            client,
            info,
            account,
            kid,
            database: parts.database.clone(),
            strategy,
            dns01_propagation,
            dns01_alias,
            dns01_retractions: Arc::default(),
            poll,
            leaf_validity,
            notifiers: parts.notifiers.clone(),
            audit: Arc::new(
                acme_proxy_jobs::auditor::Auditor::offline(parts.database.clone())
                    .with_metrics(parts.metrics.clone()),
            ),
            jobs: parts.jobs.clone(),
        })))
    }
}

/// The upstream challenge strategy `cfg` selects, and the `dns01` alias it
/// publishes under, if any.
///
/// Runs on the provisioning thread with the rest of construction:
/// `Rfc2136Updater::from_config` can resolve a name, which must stay off the
/// caller's runtime.
fn build_challenge_strategy(
    cfg: &RelayConfig,
    database: &Arc<Database>,
    outbound: acme_proxy_net::http_client::Outbound,
    poll: PollConfig,
) -> anyhow::Result<(ChallengeStrategy, Option<String>)> {
    let poll_timeout = poll.timeout;
    let mut dns01_alias = None;
    let strategy = match cfg.challenge_strategy.as_str() {
        "bypass" => ChallengeStrategy::Bypass,
        "dns01" => {
            let settle = dns01::Settle {
                interval: poll.interval,
                timeout: poll.timeout,
            };
            let (updater, alias) = dns01::build(&cfg.dns01, outbound, settle)?;
            dns01_alias = alias;
            ChallengeStrategy::Dns01(updater)
        }
        "http01" => {
            // Nothing to validate: unlike `dns01`, this
            // strategy has no credential and no remote
            // endpoint — the responder is a route on this
            // server's own root router. What it *does* need is
            // out of this process's reach, so say so on every
            // startup rather than at the first failed issuance.
            info!(
                event = "signer_relay_http_01_selected",
                outcome = "advisory",
                path = acme_proxy_net::challenge::http_01::WELL_KNOWN_PREFIX,
                "the upstream will fetch \
                 http://<identifier>:80/.well-known/acme-challenge/<token>; a \
                 reverse proxy must forward or redirect that path to this server \
                 (RFC 8555 §8.3 permits a redirect, so it need not share the name)"
            );
            // In the database, not in this backend: the relay
            // job publishing a token and the route serving it
            // need not be one process, and a backend rebuilt by
            // a reload serves what the outgoing one published.
            // An entry outlives the attempt that published it
            // by a margin at most, that attempt's own budget
            // being the longest any fetch can matter.
            ChallengeStrategy::Http01(Arc::new(http01::DbTokenStore::new(
                database.clone(),
                http01::token_ttl(poll_timeout),
            )))
        }
        other => anyhow::bail!(
            "unknown signer.relay.challenge_strategy: {other} \
             (supported: bypass, dns01, http01)"
        ),
    };
    Ok((strategy, dns01_alias))
}

/// Loads (or creates) the account key, then loads (or registers) the `kid`.
#[async_trait]
impl SignerBackend for RelaySigner {
    /// Opens the upstream order, then queues the rest as a durable job.
    ///
    /// The `newOrder` itself is deliberately **synchronous**: it costs one
    /// round-trip, but it means an upstream refusal (an identifier it will not
    /// issue for, a rate limit, a dead account) reaches the client as an
    /// accurate error on the finalize request itself, instead of the order
    /// quietly going `processing` and then `invalid` moments later.
    #[tracing::instrument(name = "relay_issue", skip_all, fields(order_id = %order_id))]
    async fn issue(
        &self,
        order_id: &str,
        csr_der: &[u8],
        identifiers: &[Identifier],
        request: OrderRequest,
    ) -> Result<IssueOutcome, SignerError> {
        // A client's window is not relayed as such: RFC 8555 §7.4 lets the
        // upstream ignore it, and an upstream that refuses the field (Let's
        // Encrypt) would refuse every order a client sent one with. The
        // profile is relayed: it is one way a client asks the upstream for a
        // lifetime, and `newOrder` already checked it against what the
        // upstream advertises (or forced `signer.relay.profile`). The other
        // way is the operator's: `signer.relay.leaf_validity` puts a
        // `notAfter` on every upstream order, shortened by a client's own.
        let inner = self.0.clone();

        // An order already relayed: the enqueue below is what may have failed
        // last time, and `signer_issue` is retrying. Opening a second upstream
        // order would leak one per retry and then answer `Processing` with
        // nothing queued — which only `RelayJob::recover`, at the next startup,
        // would ever pick up.
        if let Some(existing) = UpstreamOrder::find_by_order_id(order_id, &inner.database)
            .await
            .map_err(|error| {
                SignerError::Internal(format!("reading the upstream order: {error}"))
            })?
        {
            warn!(event = "upstream_relay_already_in_flight", outcome = "advisory", order_id = %order_id, upstream_url = %existing.upstream_order_url);
            return self.requeue(order_id).await;
        }

        let mut payload = json!({
            "identifiers": identifiers.iter().map(|identifier| json!({
                "type": identifier.typ,
                "value": identifier.value,
            })).collect::<Vec<_>>(),
        });
        if let Some(profile) = &request.profile {
            payload["profile"] = json!(profile);
        }
        if let Some(leaf_validity) = inner.leaf_validity {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            payload["notAfter"] = json!(acme_proxy_core::datetime::rfc3339(upstream_not_after(
                now,
                leaf_validity,
                request.not_after
            )));
        }

        let response = inner
            .client
            .post(
                &inner.account,
                &Signer::Kid(&inner.kid),
                &inner.client.directory().new_order.clone(),
                Some(&payload),
            )
            .await
            .map_err(|error| new_order_error(error, request.profile.as_deref()))?;

        let order_url = response.location.clone().ok_or_else(|| {
            SignerError::Internal("upstream newOrder returned no Location header".to_string())
        })?;
        let view: UpstreamOrderView = response.json().map_err(upstream_to_signer_error)?;

        // The primary key refuses a second relay for this order, which is what
        // stops two racing finalize requests opening two upstream orders.
        let created = UpstreamOrder::create(
            order_id,
            &order_url,
            view.finalize.as_deref(),
            csr_der,
            &inner.database,
        )
        .await
        .map_err(|error| SignerError::Internal(format!("recording upstream order: {error}")))?;

        if created.is_none() {
            // Two finalize requests raced and the other wrote first; its job
            // row is the one that matters, and `enqueue` is keyed on the order,
            // so asking again is the same row.
            warn!(event = "upstream_relay_already_in_flight", outcome = "advisory", order_id = %order_id);
            return self.requeue(order_id).await;
        }

        info!(event = "upstream_order_opened", outcome = "success", order_id = %order_id, upstream_url = %order_url);

        // The order's own `expires` bounds how long this may be retried: past
        // it the order is refused on read, so a certificate obtained upstream
        // could never be collected. Its `endpoint` comes back from the same read
        // and names the backend that owns the work, this one handling `issue`
        // but the shared handler having several to choose between. One extra
        // primary-key read on a path that has just made an HTTPS round trip, and
        // worth it because both then survive a restart rather than being
        // recomputed from nothing.
        self.requeue(order_id).await
    }

    /// This backend, as the shared [`flow::RelayJob`] sees it.
    ///
    /// State rather than a handler, for the reason `crl_refresher` is: the
    /// registry refuses two handlers for one `kind`, and two relay endpoints
    /// pointed at different upstreams are two backends.
    fn relay_state(&self) -> Option<RelayState> {
        Some(RelayState(self.0.clone()))
    }

    #[tracing::instrument(name = "relay_revoke", skip_all)]
    async fn revoke(&self, cert_der: &[u8], reason: Option<u32>) -> Result<(), SignerError> {
        let inner = &self.0;
        let revoke_url = inner
            .client
            .directory()
            .revoke_cert
            .clone()
            .ok_or_else(|| {
                SignerError::Internal("upstream directory advertises no revokeCert".to_string())
            })?;

        let mut payload = json!({
            "certificate": BASE64_URL_SAFE_NO_PAD.encode(cert_der),
        });
        if let Some(reason) = reason {
            payload["reason"] = json!(reason);
        }

        match inner
            .client
            .post(
                &inner.account,
                &Signer::Kid(&inner.kid),
                &revoke_url,
                Some(&payload),
            )
            .await
        {
            Ok(_) => Ok(()),
            // `SignerBackend::revoke` is contractually idempotent, so the
            // upstream telling us it is already revoked *is* the desired state.
            Err(error) if error.is_already_revoked() => {
                debug!(event = "upstream_already_revoked", outcome = "success");
                Ok(())
            }
            Err(error) => Err(upstream_to_signer_error(error)),
        }
    }

    fn info(&self) -> Arc<dyn SignerInfo> {
        self.0.info.clone()
    }
}

/// What a request may ask of a relay without its upstream account: the
/// upstream's renewal opinion and the `http-01` tokens published for it.
///
/// Built from configuration by every role. It holds no account key — its one
/// upstream call, `renewalInfo`, is unauthenticated — and discovers the
/// upstream directory lazily, on the first request that needs it, so a process
/// that never serves ARI never dials the upstream at all. See
/// [`DirectoryCache`] for how long an answer, and a failure, are kept.
pub struct RelayInfo {
    directory_url: String,
    outbound: acme_proxy_net::http_client::Outbound,
    timeout: Duration,
    directory: tokio::sync::Mutex<DirectoryCache>,
    http01: Option<Arc<dyn http01::TokenStore>>,
    /// `signer.relay.profile`, when set: the one profile listed and issued.
    forced_profile: Option<String>,
}

/// The upstream's directory as the read side last saw it.
///
/// An answer is kept for [`DIRECTORY_REFRESH`], then fetched again, so a
/// profile the upstream adds or withdraws reaches this endpoint's directory
/// without a restart. If that fetch fails the old answer goes on serving: an
/// upstream that was reachable an hour ago most likely still offers what it
/// did. A failure with nothing to fall back on is remembered for
/// [`DISCOVERY_RETRY`]: while the upstream is down, every client's
/// `GET /directory` would otherwise wait out the discovery (up to
/// [`PROFILE_DISCOVERY_BUDGET`]) and dial the upstream again.
///
/// Behind a `tokio` mutex held across the fetch, so concurrent requests make
/// one fetch, not one each.
#[derive(Default)]
struct DirectoryCache {
    client: Option<(Arc<AcmeClient>, Instant)>,
    failed: Option<Instant>,
    refresh: Option<Duration>,
    retry: Option<Duration>,
}

/// How long the read side trusts a directory it fetched; see [`DirectoryCache`].
const DIRECTORY_REFRESH: Duration = Duration::from_secs(3600);

/// How long a failed discovery is answered from memory; see [`DirectoryCache`].
const DISCOVERY_RETRY: Duration = Duration::from_secs(60);

impl DirectoryCache {
    fn seeded(client: Arc<AcmeClient>) -> Self {
        Self {
            client: Some((client, Instant::now())),
            ..Self::default()
        }
    }

    fn refresh(&self) -> Duration {
        self.refresh.unwrap_or(DIRECTORY_REFRESH)
    }

    fn retry(&self) -> Duration {
        self.retry.unwrap_or(DISCOVERY_RETRY)
    }
}

/// How long a request may wait on the upstream's directory to learn which
/// profiles it advertises. Short, because the request waiting is a client's
/// `GET /directory` or `newOrder`: past this the offer is reported unknown,
/// the directory lists none, and a client's choice is passed through for the
/// upstream to judge. Only a process that holds no relay backend ever waits —
/// the worker's backend discovered the directory at startup.
const PROFILE_DISCOVERY_BUDGET: Duration = Duration::from_secs(5);

/// `signer.relay.leaf_validity`, or `None` when it is zero.
///
/// Bounded like `signer.local_ca.leaf_validity`, and refused at startup
/// rather than by the upstream on every order: below an hour is a mistake
/// (a certificate expired before a client could install it), and the ceiling
/// keeps `now` plus it a representable time.
fn leaf_validity(cfg: &RelayConfig) -> anyhow::Result<Option<Duration>> {
    let leaf_validity = cfg.leaf_validity;
    if leaf_validity == ConfigDuration::ZERO {
        return Ok(None);
    }
    crate::local_ca::check_leaf_validity("signer.relay.leaf_validity", leaf_validity)?;
    Ok(Some(leaf_validity.as_std()))
}

/// The `notAfter` an upstream order asks for, in epoch seconds: `now` plus
/// `leaf_validity`, or the client's own `notAfter` when that is earlier and
/// still ahead. A client can shorten a certificate, never extend it — the rule
/// `local_ca` holds a window to — and one less than the minimum lifetime
/// away (an hour, `local_ca`'s floor) is discarded rather than sent for a
/// certificate that expires before it is installed.
fn upstream_not_after(now: i64, leaf_validity: Duration, requested: Option<i64>) -> i64 {
    // Bounded by `check_leaf_validity`, so neither conversion nor the
    // addition can overflow.
    let cap = now + i64::try_from(leaf_validity.as_secs()).unwrap_or(i64::MAX - now);
    let earliest = now + crate::local_ca::MIN_LEAF_VALIDITY.as_secs_i64();
    requested
        .filter(|wanted| *wanted >= earliest && *wanted < cap)
        .unwrap_or(cap)
}

/// `signer.relay.profile`, or `None` when it is empty.
fn forced_profile(cfg: &RelayConfig) -> Option<String> {
    let profile = cfg.profile.trim();
    (!profile.is_empty()).then(|| profile.to_string())
}

/// Refuses a forced profile the upstream does not advertise, at startup: every
/// upstream order would ask for it, and an upstream that does not offer it
/// would refuse every one (or, predating the draft, ignore the field and
/// issue something else — the silent version of the same mistake).
fn check_forced_profile(cfg: &RelayConfig, directory: &client::Directory) -> anyhow::Result<()> {
    let Some(forced) = forced_profile(cfg) else {
        return Ok(());
    };
    let offered = &directory.meta.profiles;
    anyhow::ensure!(
        offered.contains_key(&forced),
        "signer.relay.profile = \"{forced}\" is not a profile the upstream advertises \
         at {}: {}",
        cfg.directory_url,
        if offered.is_empty() {
            "its directory lists no profiles at all".to_string()
        } else {
            format!(
                "it offers {}",
                offered
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    );
    Ok(())
}

impl RelayInfo {
    /// The read side of the relay `cfg` describes. Contacts nothing.
    ///
    /// The `http-01` store is built over the same table the relay job
    /// publishes into, which is what lets the route in one process answer a
    /// fetch for a token a worker in another published.
    pub fn from_config(cfg: &RelayConfig, parts: &crate::SignerParts) -> anyhow::Result<Self> {
        if cfg.directory_url.is_empty() {
            anyhow::bail!(
                "signer.relay.directory_url is empty: the relay backend has no upstream \
                 to relay to"
            );
        }
        let timeout = cfg.poll_timeout.as_std();
        let http01 = (cfg.challenge_strategy == "http01").then(|| {
            Arc::new(http01::DbTokenStore::new(
                parts.database.clone(),
                http01::token_ttl(timeout),
            )) as Arc<dyn http01::TokenStore>
        });
        Ok(Self {
            directory_url: cfg.directory_url.clone(),
            outbound: parts.egress.outbound(),
            timeout,
            directory: tokio::sync::Mutex::default(),
            http01,
            forced_profile: forced_profile(cfg),
        })
    }

    /// The upstream's directory: remembered, fetched when there is none or it
    /// is due for a refresh, and a recent failure answered from memory. See
    /// [`DirectoryCache`].
    async fn client(&self) -> Result<Arc<AcmeClient>, SignerError> {
        let mut cache = self.directory.lock().await;
        let now = Instant::now();
        if let Some((client, fetched)) = &cache.client
            && now.duration_since(*fetched) < cache.refresh()
        {
            return Ok(client.clone());
        }
        if let Some(failed) = cache.failed
            && now.duration_since(failed) < cache.retry()
        {
            return match &cache.client {
                Some((client, _)) => Ok(client.clone()),
                None => Err(SignerError::Internal(format!(
                    "the upstream directory was unreachable {}s ago; asked again after {}s",
                    now.duration_since(failed).as_secs(),
                    cache.retry().as_secs()
                ))),
            };
        }
        match AcmeClient::discover(&self.directory_url, self.outbound.clone(), self.timeout).await {
            Ok(client) => {
                let client = Arc::new(client);
                cache.client = Some((client.clone(), Instant::now()));
                cache.failed = None;
                Ok(client)
            }
            Err(error) => {
                cache.failed = Some(Instant::now());
                match &cache.client {
                    Some((client, _)) => {
                        warn!(event = "upstream_directory_refresh_failed", outcome = "failure", error = %error);
                        Ok(client.clone())
                    }
                    None => Err(upstream_to_signer_error(error)),
                }
            }
        }
    }

    /// The directory already in memory, if any, without waiting or fetching.
    fn known_client(&self) -> Option<Arc<AcmeClient>> {
        self.directory
            .try_lock()
            .ok()
            .and_then(|cache| cache.client.as_ref().map(|(client, _)| client.clone()))
    }

    /// Shortens the refresh and retry intervals, so a test need not wait them.
    #[cfg(test)]
    pub(crate) async fn set_intervals(&self, refresh: Duration, retry: Duration) {
        let mut cache = self.directory.lock().await;
        cache.refresh = Some(refresh);
        cache.retry = Some(retry);
    }
}

#[async_trait]
impl SignerInfo for RelayInfo {
    /// Asks the upstream when it would like this certificate renewed
    /// (RFC 9773). The upstream is the authority here: it knows its own rate
    /// limits and any planned mass-revocation, which no local computation can.
    ///
    /// `Ok(None)` whenever the upstream has nothing to say — it advertises no
    /// `renewalInfo`, or the certificate has no derivable certID — leaving the
    /// handler on its local estimate rather than failing the client's request.
    #[tracing::instrument(name = "relay_renewal_info", skip_all)]
    async fn renewal_info(&self, cert_der: &[u8]) -> Result<Option<RenewalWindow>, SignerError> {
        let client = self.client().await?;
        let Some(base) = client.directory().renewal_info.clone() else {
            debug!(event = "upstream_has_no_renewal_info", outcome = "success");
            return Ok(None);
        };

        // The certID is derived from the certificate itself, so nothing extra
        // has to be stored per order for this to work.
        let cert_id = match acme_proxy_core::cert::ari_cert_id(cert_der) {
            Ok(cert_id) => cert_id,
            Err(error) => {
                debug!(event = "upstream_renewal_info_cert_id_underivable", outcome = "failure", error = %error);
                return Ok(None);
            }
        };

        let url = format!("{}/{cert_id}", base.trim_end_matches('/'));
        let response = client
            .get_unsigned(&url)
            .await
            .map_err(upstream_to_signer_error)?;
        let info: RenewalInfoView = response.json().map_err(upstream_to_signer_error)?;

        let start = parse_rfc3339(&info.suggested_window.start)?;
        let end = parse_rfc3339(&info.suggested_window.end)?;
        info!(
            event = "upstream_renewal_info_used",
            outcome = "success",
            start,
            end,
            explanation_url = ?info.explanation_url,
        );
        Ok(Some(RenewalWindow {
            start,
            end,
            // Passed straight through: it is the upstream CA's own explanation
            // of its window, and RFC 9773 §4.2 wants the client to show it to
            // an operator. Rewriting or dropping it would lose the one piece of
            // context this proxy cannot reconstruct.
            explanation_url: info.explanation_url,
        }))
    }

    /// The upstream's own profiles, relayed — or the forced one alone.
    ///
    /// A forced profile needs no upstream to report: it is listed and issued
    /// whatever the upstream's directory says, which the worker checked at
    /// startup. Otherwise an upstream that cannot be reached within
    /// [`PROFILE_DISCOVERY_BUDGET`] leaves the offer unknown (`offered:
    /// None`) rather than failing the client's request.
    async fn acme_profiles(&self) -> AcmeProfiles {
        if let Some(forced) = &self.forced_profile {
            return AcmeProfiles {
                offered: self
                    .known_client()
                    .map(|client| client.directory().meta.profiles.clone()),
                default: None,
                forced: Some(forced.clone()),
            };
        }
        let offered = match tokio::time::timeout(PROFILE_DISCOVERY_BUDGET, self.client()).await {
            Ok(Ok(client)) => Some(client.directory().meta.profiles.clone()),
            Ok(Err(error)) => {
                warn!(event = "upstream_profiles_unavailable", outcome = "failure", error = %error);
                None
            }
            Err(_) => {
                // The fetch was dropped mid-flight and recorded nothing: say it
                // failed, or the next request waits the budget out again. Not
                // if another request is fetching right now; it will record its
                // own outcome.
                if let Ok(mut cache) = self.directory.try_lock() {
                    cache.failed = Some(Instant::now());
                }
                warn!(
                    event = "upstream_profiles_unavailable",
                    outcome = "failure",
                    error = "the upstream directory did not answer in time"
                );
                None
            }
        };
        AcmeProfiles {
            offered,
            default: None,
            forced: None,
        }
    }

    /// Hands the responder route the store the `http01` strategy publishes
    /// into. `None` under every other strategy, so an upstream validated by
    /// DNS or not at all never exposes the well-known path.
    fn http01_tokens(&self) -> Option<Arc<dyn crate::Http01TokenStore>> {
        self.http01.clone()
    }

    /// An upstream CA revokes with this server's upstream account key, which
    /// only the process holding the backend has.
    fn revocation_route(&self) -> RevocationRoute {
        RevocationRoute::Delegated
    }
}

#[cfg(test)]
mod tests;
