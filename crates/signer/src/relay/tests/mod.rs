//! The `relay` backend's tests.
//!
//! A directory rather than an inline `mod tests`, which had reached 2027 lines
//! — 82% of the file, and the reason `mod.rs` read as the largest module in the
//! crate when its production half is 457 lines. Nothing moved *out* of the
//! module: these are still `relay`'s own tests, entered through
//! `SignerBackend::issue` and asserting a relay outcome, so they still follow
//! the entry point rather than the assertion. They are just no longer one file.
//!
//! This file holds only what every section needs — the fixtures and the shared
//! stubs. Each submodule is one concern:
//!
//! - [`lifecycle`] — startup, provisioning, `issue`/relay/settle, revoke, recovery
//! - [`eab`] — the upstream credential, both ways of supplying it
//! - [`dns01_strategy`] / [`http01_strategy`] — the two answering strategies
//! - [`multi_endpoint`] — several relay endpoints, and the one handler over them
//! - [`renewal`] — RFC 9773 windows, and the `UpstreamError` mapping
//! - [`profiles`] / [`lifetime`] — what an upstream order asks for: an ACME
//!   profile, a `notAfter`
//!
//! Since the relay became a [`acme_proxy_jobs::jobs`] handler, `issue` **enqueues** rather
//! than spawning, so a test that expects an order to settle must have a runner
//! in the process. [`TestRunner`] is that, and every test driving `issue` to a
//! conclusion starts one — which is also the only structural change the
//! migration forced on this suite.

mod dns01_strategy;
mod eab;
mod http01_strategy;
mod lifecycle;
mod lifetime;
mod multi_endpoint;
mod profiles;
mod renewal;

/// The job configuration the tests run under: everything fast, retries off.
///
/// `max_attempts: 1` is deliberate for the default fixture. Most of these tests
/// assert on the *first* outcome, and a retried failure would make them wait out
/// a backoff before the order reached `invalid` — so retrying is opted into by
/// the two tests that are about it, not out of by the rest.
fn test_jobs_config() -> acme_proxy_core::config::JobsConfig {
    acme_proxy_core::config::JobsConfig {
        poll_interval: acme_proxy_core::config::ConfigDuration::from_millis(5),
        max_attempts: 1,
        retry_base: acme_proxy_core::config::ConfigDuration::from_secs(0),
        retry_max: acme_proxy_core::config::ConfigDuration::from_secs(0),
        lease: acme_proxy_core::config::ConfigDuration::from_secs(5),
        retention: acme_proxy_core::config::ConfigDuration::ZERO,
        ..acme_proxy_core::config::JobsConfig::default()
    }
}

/// The queue a signer under test enqueues into.
///
/// Handed to `from_config` and then, for the tests that need the work actually
/// done, to [`TestRunner::start`] — the *same* instance both times, so an
/// enqueue wakes the runner directly rather than waiting for its next tick.
fn test_queue(database: Arc<Database>) -> acme_proxy_jobs::jobs::JobQueue {
    acme_proxy_jobs::jobs::JobQueue::new(database, &test_jobs_config())
}

/// A queue with a configuration of its own.
///
/// Needed because `max_attempts` is **frozen onto the row at enqueue**, not read
/// by the runner: a test that wants retries has to say so on the queue that
/// writes the row, and handing only the runner a bigger budget changes nothing.
fn test_queue_with(
    database: Arc<Database>,
    config: &acme_proxy_core::config::JobsConfig,
) -> acme_proxy_jobs::jobs::JobQueue {
    acme_proxy_jobs::jobs::JobQueue::new(database, config)
}

/// The runner draining a queue, stopped when the guard drops.
///
/// The `watch` sender is held rather than the receiver so `Drop` signals a
/// *graceful* stop, which is what releases the leases. An abort would leave rows
/// `running` and a later assertion reading a state no production restart
/// produces.
struct TestRunner {
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl TestRunner {
    fn start(queue: acme_proxy_jobs::jobs::JobQueue, signer: &RelaySigner) -> Self {
        Self::start_with(queue, signer, test_jobs_config())
    }

    /// The endpoint every fixture here places its orders under, and therefore
    /// the one the handler has to be told this signer relays for.
    const DEFAULT_ENDPOINTS: &'static [&'static str] = &["default"];

    /// The runner, plus the [`NotifyJob`] that actually delivers what `settle`
    /// queues. Only the notification test needs it: everywhere else the relay's
    /// dispatcher has no backends, so the rows are never written.
    fn start_notifying(
        queue: acme_proxy_jobs::jobs::JobQueue,
        signer: &RelaySigner,
        endpoints: &[&str],
        notifiers: acme_proxy_jobs::notify::Notifiers,
    ) -> Self {
        Self::start_inner(
            queue,
            signer,
            endpoints,
            test_jobs_config(),
            Some(notifiers),
        )
    }

    fn start_with(
        queue: acme_proxy_jobs::jobs::JobQueue,
        signer: &RelaySigner,
        config: acme_proxy_core::config::JobsConfig,
    ) -> Self {
        Self::start_inner(queue, signer, Self::DEFAULT_ENDPOINTS, config, None)
    }

    fn start_inner(
        queue: acme_proxy_jobs::jobs::JobQueue,
        signer: &RelaySigner,
        endpoints: &[&str],
        config: acme_proxy_core::config::JobsConfig,
        notifiers: Option<acme_proxy_jobs::notify::Notifiers>,
    ) -> Self {
        let mut registry = acme_proxy_jobs::jobs::JobRegistry::new();
        registry
            .register(Arc::new(relay_handler(signer, endpoints)))
            .unwrap();
        if let Some(notifiers) = notifiers {
            registry
                .register(Arc::new(acme_proxy_jobs::notify::NotifyJob::new(notifiers)))
                .unwrap();
        }
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        acme_proxy_jobs::jobs::spawn_runner(queue, Arc::new(registry), &config, receiver);
        Self { shutdown }
    }
}

impl Drop for TestRunner {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// The shared resolver `server::endpoint::build_all` supplies at startup.
fn test_resolver() -> Arc<dyn acme_proxy_net::dns::Resolver> {
    Arc::new(acme_proxy_net::dns::HickoryResolver::from_system_uncached().unwrap())
}

/// A readable fixture name as a real order id.
///
/// The relay carries an order id through a job payload as a *string*, and it
/// reaches `Order::find_by_id` and `UpstreamOrder::find_by_order_id` -- both of
/// which parse it and answer "absent" for anything that is not an id. So a
/// fixture spelling `"ord-1"` would never reach the database at all, and the
/// arms that exist for a database failure would go untested while still
/// looking green. Deriving the bytes from the name keeps the name in the test
/// where it explains something, and keeps the id parseable.
pub(super) fn order_id(name: &str) -> String {
    let mut bytes = [0u8; 16];
    let name = name.as_bytes();
    let take = name.len().min(16);
    bytes[..take].copy_from_slice(&name[..take]);
    uuid::Uuid::from_bytes(bytes).to_string()
}

use super::account::kid_path;
use super::client::UpstreamError;
use super::flow::settle;
use super::http01::TokenStore;
use super::*;
use crate::local_ca::LocalCa;
use acme_proxy_core::audit::ClientContext;
use acme_proxy_core::testutil::TempDir;
use acme_proxy_jobs::notify::NotifyDispatcher;
use acme_proxy_jobs::notify::NotifyEvent;
use acme_proxy_store::account::Account;
use acme_proxy_store::nonce::now_secs;
use acme_proxy_store::order::Order;
use acme_proxy_store::status::OrderStatus;
use std::collections::HashMap;
use std::path::PathBuf;
use testsrv::{Script, Upstream};

/// A throwaway directory for the account key/kid files, so no test writes
/// into the repository.
/// The upstream account key path inside a scratch directory.
fn key_path(dir: &TempDir) -> String {
    dir.join("upstream.key").to_string_lossy().into_owned()
}

fn config(upstream: &Upstream, dir: &TempDir) -> RelayConfig {
    RelayConfig {
        directory_url: upstream.directory_url(),
        account_key_path: key_path(dir),
        // Fast polling: the fake upstream answers instantly, so the
        // interval only governs how long a test waits for nothing.
        poll_interval: acme_proxy_core::config::ConfigDuration::from_millis(5),
        poll_timeout: acme_proxy_core::config::ConfigDuration::from_secs(5),
        ..RelayConfig::default()
    }
}

async fn database() -> Arc<Database> {
    Arc::new(Database::connect_in_memory().await.unwrap())
}

fn no_notifiers() -> acme_proxy_jobs::notify::Notifiers {
    HashMap::new().into()
}

/// The dependencies `RelaySigner::from_config` takes, minus the three a test
/// here actually varies: which database, which notifiers and which queue.
///
/// The remaining two are the same at every call site — a registry nothing
/// scrapes, and a resolver reaching loopback by IP literal (which
/// `dns::connect` short-circuits). They used to be spelled out at all
/// forty-eight of them.
fn relay_parts(
    database: Arc<Database>,
    notifiers: acme_proxy_jobs::notify::Notifiers,
    jobs: acme_proxy_jobs::jobs::JobQueue,
) -> crate::SignerParts {
    crate::SignerParts {
        database: database.clone(),
        notifiers,
        metrics: acme_proxy_jobs::testutil::test_metrics(database),
        egress: acme_proxy_net::testutil::egress_with(test_resolver()),
        jobs,
    }
}

/// A `TokenStore` that records what it was asked to publish *and* answers
/// lookups, so one type both drives the real responder route and carries
/// the assertions.
#[derive(Default)]
struct StubTokens {
    published: std::sync::Mutex<Vec<(String, String)>>,
    retracted: std::sync::Mutex<Vec<String>>,
    live: std::sync::Mutex<HashMap<String, String>>,
}

impl StubTokens {
    /// The tokens this store was asked to publish, as `(token, key auth)`.
    ///
    /// Which store saw a publish is how [`multi_endpoint`] tells two relay
    /// backends apart: a row routed to the wrong one leaves this empty.
    fn published(&self) -> Vec<(String, String)> {
        self.published.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl http01::TokenStore for StubTokens {
    async fn publish(
        &self,
        token: &str,
        key_authorization: &str,
    ) -> Result<(), http01::TokenStoreError> {
        self.published
            .lock()
            .unwrap()
            .push((token.to_string(), key_authorization.to_string()));
        self.live
            .lock()
            .unwrap()
            .insert(token.to_string(), key_authorization.to_string());
        Ok(())
    }
    async fn retract(&self, token: &str) {
        self.retracted.lock().unwrap().push(token.to_string());
        self.live.lock().unwrap().remove(token);
    }
    async fn lookup(&self, token: &str) -> Result<Option<String>, http01::TokenStoreError> {
        Ok(self.live.lock().unwrap().get(token).cloned())
    }
}

/// The twin of `with_updater`, for the `http01` strategy.
///
/// Shared by [`http01_strategy`] and [`multi_endpoint`] — hoisted here when the
/// second consumer arrived, this file being where the fixtures every section
/// needs live.
fn with_tokens(signer: RelaySigner, tokens: Arc<StubTokens>) -> RelaySigner {
    let inner = Arc::try_unwrap(signer.0).unwrap_or_else(|_| panic!("sole owner"));
    RelaySigner(Arc::new(Inner {
        strategy: ChallengeStrategy::Http01(tokens),
        ..inner
    }))
}

/// One signer as the process-wide handler holds it: mounted under the endpoints
/// this fixture places its orders on.
///
/// The handler is no longer the backend's own — it dispatches per row from the
/// endpoint the payload names — so every fixture has to say which endpoints the
/// signer under test answers for, exactly as
/// `server::generation::build_generation` does from the live endpoint list.
fn relay_handler(signer: &RelaySigner, endpoints: &[&str]) -> flow::RelayJob {
    // The pool comes off the backend here where
    // `server::generation::build_generation` hands over the process's own:
    // every relay shares it, so the two are the same handle either way.
    flow::RelayJob::new(
        signer.0.database.clone(),
        endpoints
            .iter()
            .map(|endpoint| {
                (
                    (*endpoint).to_string(),
                    signer
                        .relay_state()
                        .expect("a relay backend always has state to hand over"),
                )
            })
            .collect(),
    )
}

/// Records every event it receives, so a test can assert `settle()`
/// dispatched to the right endpoint's dispatcher — and only that one.
struct RecordingNotifyBackend {
    events: std::sync::Mutex<Vec<NotifyEvent>>,
}

impl RecordingNotifyBackend {
    fn new() -> Self {
        Self {
            events: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl acme_proxy_jobs::notify::NotifyBackend for RecordingNotifyBackend {
    fn name(&self) -> &'static str {
        "recording"
    }

    async fn send(&self, event: &NotifyEvent) -> Result<(), acme_proxy_jobs::notify::NotifyError> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

/// Waits for a recorder to receive its first event.
///
/// A notification is two hops now — `settle` queues it, the runner delivers it —
/// so a fixed sleep would be a flake. Bounded, so a genuine regression fails
/// rather than hangs.
async fn await_recorded(recorder: &Arc<RecordingNotifyBackend>) {
    for _ in 0..200 {
        if !recorder.events.lock().unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no notification was delivered within the budget");
}

/// A recorder as a dispatcher slot, wanting every event kind.
fn recording_slot(recorder: Arc<RecordingNotifyBackend>) -> acme_proxy_jobs::notify::BackendSlot {
    let every: Vec<String> = acme_proxy_core::config::ALL_NOTIFY_EVENTS
        .iter()
        .map(|kind| (*kind).to_string())
        .collect();
    acme_proxy_jobs::notify::BackendSlot::new("recording", recorder, &every)
}

/// Persists a `ready` order under `endpoint`, for the endpoint-scoped
/// notification test — [`ready_order`] hardcodes `"default"`.
async fn ready_order_for(endpoint: &str, database: Arc<Database>) -> Order {
    let (account, _) = Account::find_or_create(
        endpoint,
        &acme_proxy_core::random::random_bytes::<16>(),
        Vec::new(),
        &ClientContext::default(),
        &database,
    )
    .await
    .unwrap();
    let mut order = Order::create(
        endpoint,
        account.id,
        vec![Identifier::dns("example.com")],
        now_secs() + 3600,
        None,
        None,
        &database,
    )
    .await
    .unwrap();
    order.mark_ready(&database).await.unwrap();
    order
}

// Every test here runs on a multi-threaded runtime. `from_config` is
// synchronous and blocks on a scoped thread (see its comment), and the
// scripted upstream lives on this same runtime — on the default
// current-thread flavor the block would stop the server being driven and
// every request would time out. In production the upstream is a separate
// process, so this constraint is the harness's, not the backend's.

/// A real `leaf + CA` chain, so the relay's own parsing of what the
/// upstream returned is exercised rather than stubbed.
async fn real_chain() -> String {
    let ca = LocalCa::generate_in_memory(
        "ecdsa-p256",
        90,
        Arc::new(
            acme_proxy_store::db::Database::connect_in_memory()
                .await
                .unwrap(),
        ),
    )
    .unwrap();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    let csr = params.serialize_request(&key_pair).unwrap();
    match ca
        .issue("ord-x", csr.der(), &identifiers(), OrderRequest::default())
        .await
    {
        Ok(IssueOutcome::Issued(chain)) => chain,
        _ => panic!("the in-memory CA must issue"),
    }
}

/// Persists an order in `ready`, the state finalize requires.
async fn ready_order(database: Arc<Database>) -> Order {
    let (account, _) = Account::find_or_create(
        "default",
        &acme_proxy_core::random::random_bytes::<16>(),
        Vec::new(),
        &ClientContext::default(),
        &database,
    )
    .await
    .unwrap();
    let mut order = Order::create(
        "default",
        account.id,
        vec![Identifier::dns("example.com")],
        now_secs() + 3600,
        None,
        None,
        &database,
    )
    .await
    .unwrap();
    order.mark_ready(&database).await.unwrap();
    order
}

/// A CA-signed leaf carrying an Authority Key Identifier — the shape a
/// real upstream issues, and the only kind an ARI certID can be built
/// from. `LocalCa`'s own leaves have no AKI (it never enables the
/// extension), so they cannot stand in here.
fn ca_signed_leaf_with_aki() -> Vec<u8> {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .signed_by(&leaf_key, &issuer)
        .unwrap()
        .der()
        .to_vec()
}

/// A CSR for `example.com`, its name in the SAN only: without the empty
/// subject, rcgen's placeholder `CN=rcgen self signed cert` would go upstream,
/// which the test upstream refuses as a public CA does (#72).
fn csr_der() -> Vec<u8> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serialize_request(&key_pair).unwrap().der().to_vec()
}

/// The error text of a failed construction. `RelaySigner` deliberately
/// does not implement `Debug` — it holds an account private key — so
/// `unwrap_err` is unavailable, the same reason `signer::from_config`'s own
/// test matches instead.
fn startup_error(result: anyhow::Result<RelaySigner>) -> String {
    match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("this configuration must not build"),
    }
}

fn identifiers() -> Vec<Identifier> {
    vec![Identifier::dns("example.com")]
}

/// Waits for the background relay to settle the order, so a test asserts
/// on the finished state rather than racing it.
async fn await_status(database: Arc<Database>, order_id: &str, wanted: OrderStatus) -> Order {
    for _ in 0..200 {
        let order = Order::find_by_id(order_id, &database)
            .await
            .unwrap()
            .unwrap();
        if order.status == wanted {
            return order;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let order = Order::find_by_id(order_id, &database)
        .await
        .unwrap()
        .unwrap();
    panic!("order stayed {}, expected {wanted}", order.status);
}

/// Waits for a relay to be abandoned: the local order `invalid`, then the
/// mapping row carrying the reason. `abandon_relayed_order` writes the two in
/// that order and not in one transaction, so the order alone is not enough —
/// a read of the mapping straight after it can still see `processing`.
async fn await_abandoned(database: Arc<Database>, order_id: &str) -> (Order, UpstreamOrder) {
    let order = await_status(database.clone(), order_id, OrderStatus::Invalid).await;
    for _ in 0..200 {
        let mapping = UpstreamOrder::find_by_order_id(order_id, &database)
            .await
            .unwrap()
            .unwrap();
        if mapping.status == "invalid" {
            return (order, mapping);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mapping = UpstreamOrder::find_by_order_id(order_id, &database)
        .await
        .unwrap()
        .unwrap();
    panic!(
        "order is invalid but its mapping stayed {}, expected invalid",
        mapping.status
    );
}
