//! The background half of the backend: driving one upstream order to a
//! certificate, and settling the local order once it resolves.
//!
//! Everything here runs *after* `issue` has already answered the client with
//! `processing` (RFC 8555 §7.4), in a job that owns the local `Order` from then
//! on. That is why these functions take the backend's `Inner` — with its
//! database handle and notifier — rather than reaching through an `AppState`:
//! there is no request in scope any more, and nothing here can report a failure
//! by returning it to anyone.
//!
//! ## Why this is safe to run again
//!
//! [`RelayJob`] is a [`acme_proxy_jobs::jobs::JobHandler`], so the runner may call it
//! repeatedly for one order: after a transient failure, and after a process
//! died mid-flight. Nothing here checkpoints its own progress, and it does not
//! need to — every step re-reads the upstream's own view and skips what is
//! already done ([`poll_until`] accepts a `pending`/`ready`/`valid` order and the
//! authorization loops `continue` past anything not `pending`). RFC 8555 lets an
//! order be re-read at any time, which is what makes "start from the top" and
//! "carry on" the same code.
//!
//! ## Retryable versus permanent
//!
//! [`RelayFailure`] is the distinction the old code could not make: it returned
//! `Result<String, String>`, so a TCP reset mid-poll invalidated the order as
//! surely as a CA refusing the name. The rule is *whose* answer it is — a
//! network, a proxy or an overloaded CA has not decided anything, so ask again;
//! a CA that stated a reason has, so believe it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::prelude::*;
use serde_json::{Value, json};
use tracing::{error, info, warn};

use crate::issuance::IssuanceError;
use acme_proxy_core::error::Problem;
use acme_proxy_jobs::jobs::JobHandler;
use acme_proxy_jobs::jobs::JobOutcome;
use acme_proxy_jobs::jobs::JobQueue;
use acme_proxy_jobs::jobs::JobSpec;
use acme_proxy_store::db::Database;
use acme_proxy_store::job::Job;
use acme_proxy_store::order::Order;
use acme_proxy_store::upstream_order::UpstreamOrder;

use super::client::{Signer, UpstreamError};
use super::wire::{UpstreamAuthzView, UpstreamChallengeView, UpstreamOrderView};
use super::{ChallengeStrategy, Inner, RelayState, dns01, http01};

/// The `jobs.kind` one relayed issuance is queued under.
pub const RELAY_JOB_KIND: &str = "signer_relay_issue";

/// Why one attempt at a relay did not produce a certificate.
///
/// The two variants map onto [`JobOutcome::Retry`] and [`JobOutcome::Failed`],
/// and choosing between them is the whole of this type's job. Getting it wrong
/// in one direction wastes the retry budget and delays the client's real answer;
/// in the other it throws away the retry, which is what the queue exists for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.reason())]
pub(super) enum RelayFailure {
    /// Nobody decided anything: the network, a proxy, a 5xx, a rate limit, a
    /// timeout. Ask again after the backoff.
    Retryable(String),
    /// The upstream stated a reason, or the answer can never parse. Asking again
    /// says the same thing.
    Permanent(String),
}

impl RelayFailure {
    fn reason(&self) -> &str {
        match self {
            RelayFailure::Retryable(reason) | RelayFailure::Permanent(reason) => reason,
        }
    }
}

/// Classifies an upstream failure.
///
/// Two of these are worth stating, because both are easy to get backwards:
///
/// - **`Protocol` is retryable.** It means "that was not the JSON I expected",
///   and the commonest way to see it is a CDN or load balancer returning an HTML
///   502 in front of a CA that is briefly down — transient, however
///   permanent-looking the parse failure is.
/// - **`Jws` is permanent.** The local account key produced a signature the
///   upstream rejected; nothing about waiting fixes a wrong key.
pub(super) fn classify(error: &UpstreamError) -> RelayFailure {
    let reason = error.to_string();
    match error {
        // The network, or something standing in it.
        UpstreamError::Transport(_) | UpstreamError::Url(_) => RelayFailure::Retryable(reason),
        // Not the JSON expected: most often an error page from something in
        // front of the CA.
        UpstreamError::Protocol(_) => RelayFailure::Retryable(reason),
        // The CA is busy or broken rather than refusing: 5xx, and 429, which is
        // a rate limit explicitly asking to be asked again later.
        UpstreamError::Problem { status, .. } if *status >= 500 || *status == 429 => {
            RelayFailure::Retryable(reason)
        }
        // The CA stated a reason. Believe it.
        UpstreamError::Problem { .. } => RelayFailure::Permanent(reason),
        // A local key problem; time does not fix it.
        UpstreamError::Jws(_) => RelayFailure::Permanent(reason),
    }
}

/// Every relayed issuance in the process, as one durable job handler.
///
/// **One handler over every relay endpoint, not one per backend**, and the
/// distinction is the whole reason this type has a map in it.
/// [`acme_proxy_jobs::jobs::JobRegistry::register`] refuses a second handler for one
/// `kind`, while [`crate::build_backends`] deliberately does *not*
/// collapse two endpoints whose `[signer.relay]` sections differ — a Let's
/// Encrypt endpoint beside a commercial CA is two backends. Returning a handler
/// from each would therefore make that supported configuration a startup error,
/// which is exactly what `SignerBackend::relay_state` handing over *state*
/// avoids, the way `crl_refresher` already does for two local CAs.
///
/// Which backend answers for a row is decided per row, from the endpoint the
/// payload names — the `notify_deliver` idiom. Everything else is still re-read
/// from the database each attempt, because a value captured on the first
/// attempt would be stale on the fourth.
pub struct RelayJob {
    /// Endpoint name to the backend relaying for it. Built from the *current*
    /// generation's endpoint list rather than from anything a backend
    /// remembers: a backend whose configuration did not move is reused verbatim
    /// across a reload, so an endpoint newly mounted onto it would be missing
    /// from any list the backend itself kept.
    targets: BTreeMap<String, Arc<Inner>>,
    /// The distinct backends, each with the endpoints it serves — what
    /// [`RelayJob::recover`] fans out over. Grouped once here rather than per
    /// sweep, since `recover` runs once per process and the grouping is by
    /// `Arc` identity.
    upstreams: Vec<(Arc<Inner>, Vec<String>)>,
    /// The longest per-attempt budget among `targets`, used only for a row that
    /// names no endpoint (see [`RelayJob::target_for`]). Longer than one backend
    /// asked for is the safe direction: an attempt that would have been cut
    /// short runs to its own conclusion instead. `None` only with no targets at
    /// all, which falls back to `jobs.lease` like any other handler.
    longest_lease: Option<Duration>,
    /// The pool, which every backend shares, taken as an argument rather than
    /// from a target so the legacy-row fallback can read an order before it has
    /// an `Inner` — and so no target is a degenerate case rather than a panic.
    database: Arc<Database>,
}

impl RelayJob {
    /// One handler over every relay endpoint mounted in this generation.
    ///
    /// Registered by `server::generation::build_generation` only when `targets`
    /// is non-empty, the way `CrlSweepJob` is registered only when some backend
    /// keeps a ledger: a deployment with no relay endpoint has nothing to claim.
    /// An empty set is nonetheless a working handler that claims nothing,
    /// rather than a panic — that caller's guard is about not registering a
    /// kind nothing will ever queue, not about safety here.
    #[must_use]
    pub fn new(database: Arc<Database>, targets: Vec<(String, RelayState)>) -> Self {
        let mut upstreams: Vec<(Arc<Inner>, Vec<String>)> = Vec::new();
        for (endpoint, state) in &targets {
            match upstreams
                .iter_mut()
                .find(|(inner, _)| Arc::ptr_eq(inner, &state.0))
            {
                Some((_, served)) => served.push(endpoint.clone()),
                None => upstreams.push((state.0.clone(), vec![endpoint.clone()])),
            }
        }

        let longest_lease = targets.iter().map(|(_, state)| state.0.poll.timeout).max();

        Self {
            targets: targets
                .into_iter()
                .map(|(endpoint, state)| (endpoint, state.0))
                .collect(),
            upstreams,
            longest_lease,
            database,
        }
    }

    /// The backend this row belongs to, from the endpoint its payload names.
    ///
    /// `None` covers two different situations the callers tell apart: a payload
    /// with no `endpoint` at all — a row queued by a build before this field
    /// existed, still in flight across the upgrade — and an endpoint that is no
    /// longer mounted. [`RelayJob::resolve`] resolves the first from the order
    /// row and refuses the second; this synchronous form exists for
    /// [`JobHandler::lease`], which has no database and no `await`.
    fn target_for(&self, job: &Job) -> Option<&Arc<Inner>> {
        let endpoint = job.payload.get("endpoint").and_then(Value::as_str)?;
        self.targets.get(endpoint)
    }

    /// The backend this row belongs to, reading the order when the payload does
    /// not say.
    async fn resolve(&self, job: &Job, order_id: &str) -> Resolved<'_> {
        if let Some(endpoint) = job.payload.get("endpoint").and_then(Value::as_str) {
            return match self.targets.get(endpoint) {
                Some(inner) => Resolved::Backend(inner),
                None => Resolved::Unmounted(endpoint.to_string()),
            };
        }

        // No endpoint on the payload: a row queued before it was written. The
        // order itself still says which endpoint it was placed against, and
        // that is what the payload would have carried.
        match Order::find_by_id(order_id, &self.database).await {
            Ok(Some(order)) => match self.targets.get(&order.endpoint) {
                Some(inner) => Resolved::Backend(inner),
                None => Resolved::Unmounted(order.endpoint),
            },
            Ok(None) => Resolved::Gone,
            Err(error) => Resolved::Unreadable(error.to_string()),
        }
    }
}

/// What [`RelayJob::resolve`] found. Four answers rather than an `Option`
/// because each settles the job differently.
enum Resolved<'a> {
    /// The backend that relays for this row.
    Backend(&'a Arc<Inner>),
    /// The endpoint is named but not mounted here.
    Unmounted(String),
    /// The local order the row names has been deleted.
    Gone,
    /// The order could not be read at all.
    Unreadable(String),
}

#[async_trait]
impl JobHandler for RelayJob {
    fn kind(&self) -> &'static str {
        RELAY_JOB_KIND
    }

    /// The per-attempt budget is the **owning endpoint's**
    /// `signer.relay.poll_timeout`, which is what the hand-rolled
    /// `tokio::time::timeout` around this used to be — so an attempt is bounded
    /// exactly as before, and the queue adds retries on top rather than changing
    /// how long one try may take.
    ///
    /// Per endpoint rather than one number for the handler because
    /// [`poll_until`] has no deadline of its own: this is the only thing
    /// bounding it, so a shared maximum would let an endpoint configured for a
    /// minute poll for five. A row naming no endpoint falls back to the longest
    /// configured budget, this being synchronous and having no order to read.
    fn lease(&self, job: &Job) -> Option<Duration> {
        self.target_for(job)
            .map(|inner| inner.poll.timeout)
            .or(self.longest_lease)
    }

    async fn run(&self, job: &Job) -> JobOutcome {
        let Some(order_id) = job.payload.get("order_id").and_then(Value::as_str) else {
            return JobOutcome::Failed("the job payload names no order".to_string());
        };

        let inner = match self.resolve(job, order_id).await {
            Resolved::Backend(inner) => inner,
            // **`Retry`, not `Failed`.** An endpoint can be absent for the length
            // of one reload, and `Failed` calls `abandon`, which tells the
            // client its order is `invalid` — a terminal answer to a
            // configuration window. The attempt budget and the job's own
            // deadline still retire it if the endpoint really is gone.
            Resolved::Unmounted(endpoint) => {
                return JobOutcome::Retry(format!(
                    "no relay backend is mounted for endpoint `{endpoint}`"
                ));
            }
            Resolved::Gone => {
                return JobOutcome::Failed(format!("local order {order_id} no longer exists"));
            }
            Resolved::Unreadable(error) => {
                return JobOutcome::Retry(format!("reading the local order failed: {error}"));
            }
        };

        // Re-read every attempt: `mark_valid` may have run since the last one,
        // and a value captured at enqueue would be stale.
        let mapping = match UpstreamOrder::find_by_order_id(order_id, &inner.database).await {
            Ok(Some(mapping)) => mapping,
            Ok(None) => {
                return JobOutcome::Failed(format!(
                    "no upstream order is recorded for local order {order_id}"
                ));
            }
            Err(error) => {
                return JobOutcome::Retry(format!("reading the upstream order failed: {error}"));
            }
        };

        match relay(
            inner,
            order_id,
            &mapping.csr_der,
            &mapping.upstream_order_url,
        )
        .await
        {
            Ok(chain) => settle(inner, order_id, chain, job.created_at).await,
            Err(RelayFailure::Retryable(reason)) => JobOutcome::Retry(reason),
            Err(RelayFailure::Permanent(reason)) => JobOutcome::Failed(reason),
        }
    }

    /// Records a relay that will not be tried again, on both the local order
    /// (client-visible) and the mapping row (operator-visible).
    ///
    /// Called once, by the runner, when the job is retired for good — never
    /// between retries. That is the whole client-facing gain of the queue: an
    /// order stays `processing` through a transient upstream failure instead of
    /// going terminally `invalid` on the first blip.
    async fn abandon(&self, job: &Job, reason: &str) {
        let Some(order_id) = job.payload.get("order_id").and_then(Value::as_str) else {
            return;
        };

        // Resolved again rather than carried from `run`: `abandon` is also
        // called for a job that exhausted its attempts or passed its deadline
        // without this process ever running one.
        let Resolved::Backend(inner) = self.resolve(job, order_id).await else {
            warn!(event = "upstream_relay_backend_unresolved", outcome = "failure", order_id = %order_id, reason = %reason);
            return;
        };

        warn!(event = "upstream_relay_failed", outcome = "failure", order_id = %order_id, reason = %reason);

        let mut order = match Order::find_by_id(order_id, &inner.database).await {
            Ok(Some(order)) => order,
            Ok(None) => {
                warn!(event = "upstream_relay_order_vanished", outcome = "failure", order_id = %order_id);
                return;
            }
            Err(error) => {
                error!(event = "upstream_relay_order_lookup_failed", outcome = "failure", order_id = %order_id, error = %error);
                return;
            }
        };

        let (actor, client) = relay_actor_and_client(&order, &inner.database).await;
        if let Err(error) = abandon_relayed_order(
            &mut order,
            reason,
            actor,
            client,
            &inner.audit,
            &inner.database,
        )
        .await
        {
            error!(event = "upstream_relay_mark_invalid_failed", outcome = "failure", order_id = %order_id, error = %error);
        }
    }

    /// Re-queues relays a previous process left in flight.
    ///
    /// What `SignerBackend::resume` used to spawn, as an enqueue. Two things
    /// follow from that change: the identity index makes it safe to run again
    /// (a row already queued is simply not queued twice), and a job that fails
    /// after recovery now retries like any other instead of needing yet another
    /// restart.
    ///
    /// This is why the CSR is stored — an upstream order still at `ready` needs
    /// that exact CSR to finalize, and it is long gone from memory.
    /// Fans out over every relay backend, since this handler serves them all
    /// and `runner::recover_new_kinds` calls it once per kind per process.
    ///
    /// Each backend is asked only for the orders of the endpoints **this
    /// generation** says it serves — which is why the endpoint list lives on
    /// this map rather than on the backend. A backend reused across a reload
    /// remembers the endpoint set it was built for, so an endpoint mounted onto an
    /// unchanged `[signer]` section would have had its in-flight orders left on
    /// the floor until a restart.
    async fn recover(&self, queue: &JobQueue) {
        for (inner, endpoints) in &self.upstreams {
            let pending = match UpstreamOrder::list_processing(endpoints, &inner.database).await {
                Ok(pending) => pending,
                Err(error) => {
                    // Best-effort by contract: log and let the server start.
                    error!(event = "upstream_resume_lookup_failed", outcome = "failure", error = %error);
                    continue;
                }
            };

            if pending.is_empty() {
                continue;
            }
            info!(
                event = "upstream_relay_resume_started",
                outcome = "progress",
                count = pending.len()
            );
            if pending.len() >= acme_proxy_store::upstream_order::MAX_PROCESSING_BATCH {
                warn!(
                    event = "upstream_relay_batch_capped",
                    outcome = "advisory",
                    count = pending.len(),
                    "more orders are still processing than one recovery pass picks up; the \
                     rest are taken by a later restart",
                );
            }

            for row in pending {
                let context = OrderContext::read(row.order_id.to_string().as_str(), inner).await;
                queue
                    .enqueue_or_log(relay_spec(row.order_id.to_string().as_str(), &context))
                    .await;
            }
        }
    }
}

/// The job one relayed issuance is queued as.
///
/// The payload is the order's *identity* and nothing else: every other field the
/// relay needs is on the `upstream_orders` row, and re-reading it each attempt
/// is what keeps a retry from working off a stale snapshot. The endpoint is part
/// of that identity — an order is placed against one endpoint and stays there —
/// and it is what tells [`RelayJob`] which upstream this row belongs to, the
/// same way a `notify_deliver` row names the endpoint it is delivering for.
pub(super) fn relay_spec(order_id: &str, context: &OrderContext) -> JobSpec {
    let mut payload = json!({ "order_id": order_id });
    if let Some(endpoint) = &context.endpoint {
        payload["endpoint"] = json!(endpoint);
    }
    JobSpec::now(RELAY_JOB_KIND, order_id)
        .with_payload(payload)
        .with_deadline(context.deadline)
}

/// What the queue needs from the local order a relay was asked for: how long it
/// may be retried, and which endpoint it was placed against.
///
/// Both come from one read, on a path that has just made an HTTPS round trip.
/// A lookup failure yields neither, which is deliberate on both counts: no
/// deadline is a worse bound than the right one but a better one than refusing
/// to queue the work at all, and a payload naming no endpoint still resolves —
/// [`RelayJob::resolve`] reads the order itself, which is the same fallback a
/// row queued before this field existed takes.
#[derive(Default)]
pub(super) struct OrderContext {
    /// `orders.expires`. Past that point the order is refused on read, so a
    /// certificate obtained upstream could never be collected by the client
    /// that asked for it: retrying beyond it is not merely wasteful, it cannot
    /// produce the outcome.
    pub(super) deadline: Option<i64>,
    /// `orders.endpoint`, which names the relay backend that owns this work.
    pub(super) endpoint: Option<String>,
}

impl OrderContext {
    pub(super) async fn read(order_id: &str, inner: &Inner) -> Self {
        match Order::find_by_id(order_id, &inner.database).await {
            Ok(Some(order)) => Self {
                deadline: Some(order.expires),
                endpoint: Some(order.endpoint),
            },
            Ok(None) => Self::default(),
            Err(error) => {
                warn!(event = "upstream_relay_order_context_lookup_failed", outcome = "failure", order_id = %order_id, error = %error);
                Self::default()
            }
        }
    }
}

/// Drives one upstream order to a certificate. Returns the PEM chain, or why it
/// could not be obtained and whether asking again might help.
async fn relay(
    inner: &Inner,
    order_id: &str,
    csr_der: &[u8],
    order_url: &str,
) -> Result<String, RelayFailure> {
    // Only a `pending` order has authorizations left to answer; one the
    // upstream already moved on (a retry after a lost lease) goes straight to
    // the finalize below.
    let view = poll_until(inner, order_url, &["pending", "ready", "valid"]).await?;
    if view.status == "pending" {
        let authzs = &view.authorizations;
        match &inner.strategy {
            ChallengeStrategy::Dns01(updater) => {
                answer_dns01(inner, updater.clone(), authzs).await?;
            }
            ChallengeStrategy::Http01(tokens) => {
                answer_http01(inner, tokens.clone(), authzs).await?;
            }
            ChallengeStrategy::Bypass => answer_bypass(inner, authzs).await?,
        }
    }

    // Wait for the upstream to decide the order is ready to finalize. With a
    // non-validating upstream this is immediate; the loop exists because even
    // then the transition is not promised to be synchronous.
    let view = poll_until(inner, order_url, &["ready", "valid"]).await?;

    let view = if view.status == "ready" {
        let finalize = view.finalize.clone().ok_or_else(|| {
            RelayFailure::Permanent(
                "upstream order is ready but advertises no finalize URL".to_string(),
            )
        })?;
        // The client's CSR is relayed byte-for-byte: the upstream must see
        // exactly what the real end client asked for, keys and all.
        let payload = json!({
            "csr": BASE64_URL_SAFE_NO_PAD.encode(csr_der),
        });
        inner
            .client
            .post(
                &inner.account,
                &Signer::Kid(&inner.kid),
                &finalize,
                Some(&payload),
            )
            .await
            .map_err(|error| classify(&error))?;
        poll_until(inner, order_url, &["valid"]).await?
    } else {
        view
    };

    let certificate_url = view.certificate.ok_or_else(|| {
        RelayFailure::Permanent(
            "upstream order is valid but carries no certificate URL".to_string(),
        )
    })?;

    let response = inner
        .client
        .get(&inner.account, &inner.kid, &certificate_url)
        .await
        .map_err(|error| classify(&error))?;

    let chain = response.text().map_err(|error| classify(&error))?;

    if let Err(error) =
        UpstreamOrder::mark_valid(order_id, Some(&certificate_url), &inner.database).await
    {
        warn!(event = "upstream_order_mark_valid_failed", outcome = "failure", error = %error);
    }

    Ok(chain)
}

/// **This proxy's** account thumbprint at the upstream — never the end client's.
///
/// The two are different accounts on different servers: the client proved
/// control to this server with its own key, and this server proves it again
/// upstream with the key in `signer.relay.account_key_path`. Both challenge
/// strategies need it, and both had this block written out.
///
/// Permanent rather than retryable: a local account key that cannot produce a
/// thumbprint is a key problem, not a moment's bad luck, and asking again in
/// thirty seconds changes nothing.
fn upstream_thumbprint(inner: &Inner) -> Result<String, RelayFailure> {
    acme_proxy_core::jws::signature::jwk_thumbprint(inner.account.spki_der()).map_err(|error| {
        RelayFailure::Permanent(format!(
            "cannot derive the upstream account thumbprint: {error}"
        ))
    })
}

/// Satisfies every pending `dns-01` authorization the upstream posed.
///
/// The key authorization is built from **this proxy's** thumbprint at the
/// upstream, never the end client's: they are different accounts on different
/// servers, and only the upstream's own view of who is asking makes the digest
/// come out right. Getting this wrong is the single most likely way for the
/// dns-01 strategy to fail against a real CA, which is why the thumbprint is
/// taken from `inner.account` and computed by the crate's existing
/// `jwk_thumbprint` rather than rebuilt here.
///
/// ## Publish everything, wait once, then trigger
///
/// Every record is published, every change is awaited and the propagation
/// wait runs **once**, before the first trigger — certbot's order. Answering
/// one authorization at a time instead would wait once per name, and with an
/// API provider (a Route 53 change takes up to a minute to apply, Linode
/// propagates in minutes) an order for a handful of names would outrun
/// `poll_timeout`, the job's lease, every time.
///
/// Records sharing a name (a wildcard and its base, every name under alias
/// mode) coexist, since every provider publishes by value. Whatever happens,
/// every record this attempt tried to publish is retracted — through
/// [`PublishedRecords`], so the job runner's per-attempt timeout, which drops
/// this future mid-wait, retracts them too.
async fn answer_dns01(
    inner: &Inner,
    updater: Arc<dyn dns01::DnsUpdater>,
    authorizations: &[String],
) -> Result<(), RelayFailure> {
    let thumbprint = upstream_thumbprint(inner)?;

    // Read and compute everything first: a malformed authorization is found
    // before anything is written.
    let mut pending = Vec::new();
    for authz_url in authorizations {
        let authz = read_authz(inner, authz_url).await?;
        // Already proved (a re-run after a restart, or a reused authorization).
        if authz.status != "pending" {
            continue;
        }
        pending.push(dns01_record(inner, &thumbprint, authz_url, &authz)?);
    }

    // A retraction an earlier attempt's drop handed to the runtime may still
    // be running, for the very values about to be published again (an
    // authorization never triggered is still `pending`, with the same token).
    // Landing after this attempt's publish, it would delete the record the
    // upstream is about to look for. So it finishes first.
    inner.dns01_retractions.settled().await;
    let mut published = PublishedRecords::new(updater.clone(), inner.dns01_retractions.clone());
    let mut outcome = Ok(());
    for record in &pending {
        // Owed a retraction *before* the write: a publish that answered an
        // error may still have landed (a timeout after the API created the
        // record, OVH's refresh failing after its POST), and retracting a
        // value that is not there is not an error.
        published.add(record);
        // Retryable: a nameserver that refused an update, or was unreachable,
        // is the commonest transient failure on this path.
        if let Err(error) = updater.upsert_txt(&record.fqdn, &record.value).await {
            outcome = Err(RelayFailure::Retryable(format!(
                "publishing {} failed: {error}",
                record.shown
            )));
            break;
        }
    }

    if outcome.is_ok() {
        outcome = settle_and_trigger(inner, updater.as_ref(), &pending).await;
    }

    // Cleanup is best-effort and happens whether or not validation passed: a
    // challenge record has no reason to outlive the attempt.
    published.retract().await;
    outcome
}

/// The records an attempt has published, retracted when it is done with them.
///
/// [`answer_dns01`] retracts explicitly once the upstream has decided. `Drop`
/// covers the path an explicit call cannot, as [`http01::PublishedToken`] does
/// for http-01: the job runner's per-attempt timeout **drops the future
/// mid-wait**, and the next attempt skips an authorization that is no longer
/// `pending`, so nothing else would ever retract the record. A drop cannot
/// await, so it hands the retraction to the runtime, and registers it in
/// [`PendingRetractions`] for the next attempt to wait out.
pub(super) struct PublishedRecords {
    updater: Arc<dyn dns01::DnsUpdater>,
    retractions: Arc<PendingRetractions>,
    /// `(name, value, identifier)` of every record owed a retraction.
    records: Vec<(String, String, String)>,
}

impl PublishedRecords {
    pub(super) fn new(
        updater: Arc<dyn dns01::DnsUpdater>,
        retractions: Arc<PendingRetractions>,
    ) -> Self {
        Self {
            updater,
            retractions,
            records: Vec::new(),
        }
    }

    /// [`PublishedRecords::add`] without a [`Dns01Record`], for a test.
    #[cfg(test)]
    pub(super) fn add_record(&mut self, name: &str, value: &str, identifier: &str) {
        self.records
            .push((name.to_string(), value.to_string(), identifier.to_string()));
    }

    fn add(&mut self, record: &Dns01Record) {
        self.records.push((
            record.fqdn.clone(),
            record.value.clone(),
            record.identifier.clone(),
        ));
    }

    /// Retracts every record now, and waits for it.
    async fn retract(mut self) {
        let records = std::mem::take(&mut self.records);
        retract_records(self.updater.as_ref(), records).await;
    }
}

impl Drop for PublishedRecords {
    fn drop(&mut self) {
        if self.records.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let updater = self.updater.clone();
            let records = std::mem::take(&mut self.records);
            self.retractions.push(
                runtime.spawn(async move { retract_records(updater.as_ref(), records).await }),
            );
        }
    }
}

/// The retractions dropped attempts handed to the runtime, one set per relay
/// backend, so the next attempt can wait for them before it publishes.
///
/// Values are the same from one attempt to the next (the token and the
/// account do not change), and every provider deletes by value: a retraction
/// still running when the next attempt publishes could remove the fresh
/// record (Route 53's read-modify-write takes seconds). Within one process
/// this closes it. Another worker picking up the job is behind the job's
/// retry backoff, which is longer than a retraction's few provider calls.
#[derive(Default)]
pub(super) struct PendingRetractions(std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>);

impl PendingRetractions {
    fn push(&self, retraction: tokio::task::JoinHandle<()>) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(retraction);
    }

    /// Waits for every retraction registered so far.
    pub(super) async fn settled(&self) {
        let retractions = std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for retraction in retractions {
            // A retraction that panicked has nothing left to wait for.
            let _ = retraction.await;
        }
    }
}

async fn retract_records(updater: &dyn dns01::DnsUpdater, records: Vec<(String, String, String)>) {
    for (name, value, identifier) in records {
        if let Err(error) = updater.delete_txt(&name, &value).await {
            warn!(event = "signer_relay_dns_01_cleanup_failed", outcome = "failure", provider = updater.provider(), name = %name, identifier = %identifier, error = %error);
        }
    }
}

/// Waits for every published record to be served, then triggers each
/// challenge in turn, stopping at the first that fails: once one authorization
/// is `invalid` the upstream order is, and triggering the rest would only
/// spend the CA's failed-validation budget.
async fn settle_and_trigger(
    inner: &Inner,
    updater: &dyn dns01::DnsUpdater,
    published: &[Dns01Record],
) -> Result<(), RelayFailure> {
    for record in published {
        updater
            .await_applied(&record.fqdn, &record.value)
            .await
            .map_err(|error| {
                RelayFailure::Retryable(format!(
                    "waiting for {} to be applied failed: {error}",
                    record.shown
                ))
            })?;
    }
    // Before the trigger, never after: once the upstream looks and finds
    // nothing, the authorization is `invalid` for good (see
    // `trigger_and_await`), which no retry of this job can undo. Once, for
    // every record: they were all published before it started.
    if let Some(first) = published.first() {
        inner
            .dns01_propagation
            .wait(updater.provider(), &first.fqdn)
            .await;
    }
    for record in published {
        trigger_and_await(inner, &record.challenge_url, &record.authz_url).await?;
    }
    Ok(())
}

/// One upstream `dns-01` authorization, worked out: where its record goes,
/// what it holds, and the challenge that asks the upstream to look.
struct Dns01Record {
    authz_url: String,
    challenge_url: String,
    identifier: String,
    /// Absolute, with its trailing dot.
    fqdn: String,
    /// The name as an operator should read it in an error: the alias, and what
    /// it stands in for.
    shown: String,
    value: String,
}

fn dns01_record(
    inner: &Inner,
    thumbprint: &str,
    authz_url: &str,
    authz: &UpstreamAuthzView,
) -> Result<Dns01Record, RelayFailure> {
    let challenge = authz
        .challenges
        .iter()
        .find(|challenge| challenge.typ == acme_proxy_net::challenge::DNS_01)
        .ok_or_else(|| {
            // Deliberately not falling back to http-01/tls-alpn-01: this
            // server has no way to answer those on the client's behalf, and
            // silently trying would fail later and more confusingly.
            // Permanent: the CA's offer will not change on the next attempt.
            RelayFailure::Permanent(format!(
                "upstream authorization for {} offers no dns-01 challenge",
                authz.identifier.value
            ))
        })?;
    let token = require_token(challenge, &authz.identifier.value)?;

    // Name and digest come from the inbound validator's own helpers, so the
    // two directions cannot disagree about the convention.
    let identifier = authz.identifier.value.clone();
    let key_authorization = format!("{token}.{thumbprint}");
    let value = acme_proxy_net::challenge::dns_01::expected_value(&key_authorization);

    // Under alias mode the name is already absolute; otherwise it is made so.
    let (fqdn, shown) = match &inner.dns01_alias {
        Some(alias) => (alias.clone(), format!("{alias} (alias for {identifier})")),
        None => {
            let fqdn = format!(
                "{}.",
                acme_proxy_net::challenge::dns_01::record_name(&identifier)
            );
            (fqdn.clone(), fqdn)
        }
    };
    Ok(Dns01Record {
        authz_url: authz_url.to_string(),
        challenge_url: challenge.url.clone(),
        identifier,
        fqdn,
        shown,
        value,
    })
}

/// Satisfies every pending `http-01` authorization the upstream posed, by
/// publishing the key authorization into the store the root router's
/// `/.well-known/acme-challenge/{token}` route serves from.
///
/// Three differences from [`answer_dns01`] are worth stating, because each is a
/// place the two challenge types are easy to conflate:
///
/// - What is served is the key authorization **verbatim** (RFC 8555 §8.3), not
///   its SHA-256 digest (§8.4). Publishing the digest here would fail against
///   every real CA and read like a network problem.
/// - A wildcard is refused outright: §8.3 fetches from the identifier itself,
///   and nothing answers on the name `*.example.com`.
/// - Retraction is backed by a `Drop` guard as well as an explicit call, because
///   here it *can* be — see [`http01::PublishedToken`] for the cancellation hole
///   that closes; the dns-01 side has [`PublishedRecords`] for the same.
///
/// The thumbprint is **this proxy's** at the upstream, for the reason
/// [`answer_dns01`] sets out at length: they are different accounts on
/// different servers.
async fn answer_http01(
    inner: &Inner,
    tokens: Arc<dyn http01::TokenStore>,
    authorizations: &[String],
) -> Result<(), RelayFailure> {
    let thumbprint = upstream_thumbprint(inner)?;

    for authz_url in authorizations {
        let authz = read_authz(inner, authz_url).await?;

        // Already proved (a re-run after a restart, or a reused authorization).
        if authz.status != "pending" {
            continue;
        }

        // Checked on the value's leading `*.` because `UpstreamIdentifier`
        // carries no `type`, and checked *before* looking for a challenge so
        // the error names the real problem rather than "offers no http-01" —
        // a CA correctly offers dns-01 alone for a wildcard. Permanent: this is
        // a configuration mismatch, and no number of attempts resolves it.
        if authz.identifier.value.starts_with("*.") {
            return Err(RelayFailure::Permanent(format!(
                "upstream authorization for {} is a wildcard, which http-01 cannot validate: use \
                 signer.relay.challenge_strategy = \"dns01\" for wildcard names",
                authz.identifier.value
            )));
        }

        let challenge = authz
            .challenges
            .iter()
            .find(|challenge| challenge.typ == acme_proxy_net::challenge::HTTP_01)
            .ok_or_else(|| {
                // Deliberately not falling back to another type, for the same
                // reason `answer_dns01` does not: silently trying one this
                // server cannot answer fails later and more confusingly.
                RelayFailure::Permanent(format!(
                    "upstream authorization for {} offers no http-01 challenge",
                    authz.identifier.value
                ))
            })?;

        let token = require_token(challenge, &authz.identifier.value)?;

        // §8.3 serves the key authorization itself — no digest, unlike dns-01.
        let key_authorization = format!("{token}.{thumbprint}");

        // A store that cannot be written has decided nothing about this
        // order, so the attempt is retried rather than failed.
        let published = http01::PublishedToken::publish(tokens.clone(), token, &key_authorization)
            .await
            .map_err(|error| RelayFailure::Retryable(error.to_string()))?;

        // Returns only once the upstream's authorization is terminal, so every
        // validation fetch — including a multi-perspective CA's several — has
        // already happened by the time the token is retracted. Retracted
        // before the `?`, so a rejected challenge retracts too; the guard's
        // `Drop` covers the one case this cannot — the job runner's per-attempt
        // timeout dropping this future mid-poll.
        let triggered = trigger_and_await(inner, &challenge.url, authz_url).await;
        published.retract().await;
        triggered?;
    }
    Ok(())
}

/// Triggers any available challenge when the strategy is Bypass.
async fn answer_bypass(inner: &Inner, authorizations: &[String]) -> Result<(), RelayFailure> {
    for authz_url in authorizations {
        let authz = read_authz(inner, authz_url).await?;

        // Already proved
        if authz.status != "pending" {
            continue;
        }

        // Prefer one of the token-based types: an upstream that bypasses
        // validation will accept whichever challenge is triggered, but a type
        // this server could never satisfy is the wrong one to pick when a
        // familiar one is sitting beside it. Falls back to the first challenge
        // so an upstream offering only unfamiliar types still gets triggered.
        let challenge = authz
            .challenges
            .iter()
            .find(|challenge| challenge.token.is_some())
            .or_else(|| authz.challenges.first())
            .ok_or_else(|| {
                RelayFailure::Permanent(format!(
                    "upstream authorization for {} offers no challenges to bypass",
                    authz.identifier.value
                ))
            })?;

        trigger_and_await(inner, &challenge.url, authz_url).await?;
    }
    Ok(())
}

/// The token a token-based challenge type must carry.
///
/// Permanent rather than retryable: a CA that offered `dns-01` or `http-01`
/// without a token is contradicting itself, and no number of attempts changes
/// what it says. Distinct from the challenge simply being absent from the
/// offer, which is what the `offers no …` refusals above report.
fn require_token<'a>(
    challenge: &'a UpstreamChallengeView,
    identifier: &str,
) -> Result<&'a str, RelayFailure> {
    challenge.token.as_deref().ok_or_else(|| {
        RelayFailure::Permanent(format!(
            "upstream {} challenge for {identifier} carries no token",
            challenge.typ
        ))
    })
}

/// Reads one upstream authorization.
///
/// One function rather than the same four lines in each `answer_*`, so the
/// classification of a failed read is decided once: a transport failure and an
/// unparsable body are both the upstream being unreachable in some way, never a
/// statement about this order.
async fn read_authz(inner: &Inner, authz_url: &str) -> Result<UpstreamAuthzView, RelayFailure> {
    let response = inner
        .client
        .get(&inner.account, &inner.kid, authz_url)
        .await
        .map_err(|error| classify(&error))?;
    response.json().map_err(|error| classify(&error))
}

/// POSTs the challenge to tell the upstream to validate, then waits for its
/// authorization to settle.
async fn trigger_and_await(
    inner: &Inner,
    challenge_url: &str,
    authz_url: &str,
) -> Result<(), RelayFailure> {
    inner
        .client
        .post(
            &inner.account,
            &Signer::Kid(&inner.kid),
            challenge_url,
            Some(&json!({})),
        )
        .await
        .map_err(|error| match classify(&error) {
            RelayFailure::Retryable(reason) => RelayFailure::Retryable(format!(
                "triggering the upstream challenge failed: {reason}"
            )),
            RelayFailure::Permanent(reason) => RelayFailure::Permanent(format!(
                "triggering the upstream challenge failed: {reason}"
            )),
        })?;

    let deadline = tokio::time::Instant::now() + inner.poll.timeout;
    loop {
        let authz = read_authz(inner, authz_url).await?;

        match authz.status.as_str() {
            "valid" => return Ok(()),
            "invalid" => {
                // The CA looked and said no. Permanent: the client's own record
                // or reachability is what would have to change, not the moment.
                return Err(RelayFailure::Permanent(format!(
                    "upstream rejected the challenge for {}",
                    authz.identifier.value
                )));
            }
            _ if tokio::time::Instant::now() >= deadline => {
                // Retryable, and the single biggest behavioural gain of the
                // queue: a slow CA used to invalidate the order outright.
                return Err(RelayFailure::Retryable(format!(
                    "upstream authorization for {} did not settle in time",
                    authz.identifier.value
                )));
            }
            _ => tokio::time::sleep(inner.poll.interval).await,
        }
    }
}

/// Polls the upstream order until it reaches one of `wanted`, or fails.
async fn poll_until(
    inner: &Inner,
    order_url: &str,
    wanted: &[&str],
) -> Result<UpstreamOrderView, RelayFailure> {
    loop {
        let response = inner
            .client
            .get(&inner.account, &inner.kid, order_url)
            .await
            .map_err(|error| classify(&error))?;
        let view: UpstreamOrderView = response.json().map_err(|error| classify(&error))?;

        if wanted.contains(&view.status.as_str()) {
            return Ok(view);
        }
        if view.status == "invalid" {
            let detail = view
                .error
                .as_ref()
                .and_then(|error| error.get("detail"))
                .and_then(Value::as_str)
                .unwrap_or("no detail given")
                .to_string();
            // The CA's own verdict on this order. Permanent.
            return Err(RelayFailure::Permanent(format!(
                "upstream order became invalid: {detail}"
            )));
        }

        // `pending` or `processing`: honour the upstream's own pacing hint
        // when it gave one, else fall back to the configured interval.
        let wait = response
            .retry_after
            .map(Duration::from_secs)
            .unwrap_or(inner.poll.interval);
        tokio::time::sleep(wait).await;
    }
}

/// Writes a successful relay back onto the local order — the whole reason this
/// backend holds an `Arc<Database>`.
///
/// `requested_at` is the relay job's `created_at`: it was enqueued when
/// `signer_issue` answered `Processing`, moments after the finalize, and it
/// times the issuance histogram.
///
/// Returns the job's own outcome, so the two ways this can still fail after the
/// upstream has issued are distinguished rather than merged: a chain that will
/// never parse is permanent, while a database that would not take the write is a
/// retry. The second one matters — before the queue it was a log line and a
/// dropped certificate, leaving the client polling an order that would never
/// move.
pub(super) async fn settle(
    inner: &Inner,
    order_id: &str,
    chain: String,
    requested_at: i64,
) -> JobOutcome {
    let mut order = match Order::find_by_id(order_id, &inner.database).await {
        Ok(Some(order)) => order,
        Ok(None) => {
            warn!(event = "upstream_relay_order_vanished", outcome = "failure", order_id = %order_id);
            return JobOutcome::Failed("the local order no longer exists".to_string());
        }
        Err(error) => {
            error!(event = "upstream_relay_order_lookup_failed", outcome = "failure", order_id = %order_id, error = %error);
            return JobOutcome::Retry(format!("reading the local order failed: {error}"));
        }
    };

    let serial = match crate::issuance::record_issuance(&mut order, chain, &inner.database).await {
        Ok(serial) => serial,
        Err(IssuanceError::Chain(error)) => {
            return JobOutcome::Failed(format!("upstream chain unparsable: {error}"));
        }
        Err(IssuanceError::Leaf(error)) => {
            return JobOutcome::Failed(format!("upstream leaf unparsable: {error}"));
        }
        Err(IssuanceError::Persist(error)) => {
            error!(event = "upstream_relay_finalize_failed", outcome = "failure", order_id = %order_id, error = %error);
            // Retryable: the certificate exists upstream and the whole relay is
            // re-entrant, so the next attempt collects it again and writes it.
            return JobOutcome::Retry(format!("recording the certificate failed: {error}"));
        }
    };
    info!(event = "upstream_relay_succeeded", outcome = "success", order_id = %order_id, cert_serial = %serial);

    // The audit row for this issuance, written here and nowhere else:
    // the `signer_issue` job answered `Processing` without signing anything, so
    // this is the moment a certificate came into existence. The client context
    // is the one the finalize request parked on the mapping row — the relay has no request of
    // its own, and a row saying "issued, from nowhere, by nobody" is the shape
    // this trail exists to avoid.
    //
    // The backends that sign in the job (`local_ca`, `custom`) notify from
    // `signer_issue`. This backend's completion happens here instead, long
    // after that job settled — so it looks up the right endpoint's dispatcher by
    // `Order.endpoint` rather than being handed one directly. `client_ip` is
    // `None`: no request is in scope on this path at all.
    let (actor, client) = relay_actor_and_client(&order, &inner.database).await;
    let dispatcher = inner.notifiers.get(&order.endpoint);
    crate::issuance::announce_issuance(
        &order,
        &serial,
        requested_at,
        actor,
        client,
        None,
        &inner.audit,
        dispatcher.as_deref(),
    )
    .await;

    JobOutcome::Done
}

/// Who a settle-time relay audit row names, and from where: the account that
/// asked plus the finalize request's own address (off the mapping row), or
/// `system` with no address when there is no mapping. Shared by [`settle`]
/// and [`RelayJob::abandon`].
async fn relay_actor_and_client(
    order: &Order,
    database: &Database,
) -> (
    acme_proxy_core::audit::Actor,
    acme_proxy_core::audit::ClientContext,
) {
    let mapping = UpstreamOrder::find_by_order_id(&order.id.to_string(), database)
        .await
        .unwrap_or_else(|error| {
            warn!(event = "upstream_order_client_context_lookup_failed", outcome = "failure", order_id = %order.id, error = %error);
            None
        });
    match &mapping {
        Some(mapping) => (
            acme_proxy_core::audit::Actor::acme(order.account_id.to_string()),
            mapping.client(),
        ),
        None => (
            acme_proxy_core::audit::Actor::system(),
            acme_proxy_core::audit::ClientContext::default(),
        ),
    }
}

/// Marks a relayed order permanently failed on both the local order
/// (client-visible generic problem document) and the mapping row
/// (operator-visible `reason`), and writes one audit row.
///
/// Shared by [`RelayJob::abandon`] — the runner retiring a job for good — and
/// the operator-cancel path in `admin::ops::cancel_job`. The two differ
/// only in *who* the audit row names: the runner attributes it to the account
/// that asked (with the finalize request's own address, via
/// [`relay_actor_and_client`]); an operator cancel attributes it to the
/// operator.
///
/// Non-transactional by design — three `&Database` calls, each also syncing an
/// in-memory struct, matching the sequence this was lifted from. A crash
/// between them leaves recovery able to sort it out: a cancelled job frees its
/// `(kind, dedup_key)` identity, so `recover` re-enqueues a fresh one and
/// issuance completes normally, where the runner's own `abandon` has no such
/// safety net.
pub async fn abandon_relayed_order(
    order: &mut Order,
    reason: &str,
    actor: acme_proxy_core::audit::Actor,
    client: acme_proxy_core::audit::ClientContext,
    audit: &acme_proxy_jobs::auditor::Auditor,
    database: &Database,
) -> Result<(), sqlx::Error> {
    // The client sees a generic problem document; the real reason is
    // operator-only, on the mapping row and in the audit detail.
    crate::issuance::record_issue_failure(
        order,
        &Problem::server_internal("Upstream certificate issuance failed"),
        reason,
        actor,
        client,
        audit,
        database,
    )
    .await?;
    UpstreamOrder::mark_invalid(&order.id.to_string(), reason, database).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `abandon_relayed_order` produces the same row shape whether the runner
    /// or an operator calls it — only the actor differs. Driven here with an
    /// admin actor, the operator-cancel path — which also counts the row into
    /// the registry of the `Auditor` it writes through.
    #[tokio::test]
    async fn abandon_relayed_order_marks_both_rows_and_writes_one_row() {
        use acme_proxy_core::identifier::Identifier;
        use acme_proxy_store::account::Account;
        use acme_proxy_store::audit::AuditEntry;
        use acme_proxy_store::audit::AuditQuery;
        use acme_proxy_store::db::Database;

        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let metrics = acme_proxy_jobs::testutil::test_metrics(database.clone());
        let audit = acme_proxy_jobs::auditor::Auditor::offline(database.clone())
            .with_metrics(metrics.clone());
        let (account, _) = Account::find_or_create(
            "default",
            &acme_proxy_core::random::random_bytes::<16>(),
            Vec::new(),
            &acme_proxy_core::audit::ClientContext::default(),
            &database,
        )
        .await
        .unwrap();
        let mut order = Order::create(
            "default",
            account.id,
            vec![Identifier::dns("a.example.com")],
            acme_proxy_store::nonce::now_secs() + 3600,
            None,
            None,
            &database,
        )
        .await
        .unwrap();
        UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/o/1",
            None,
            b"csr",
            &database,
        )
        .await
        .unwrap();

        abandon_relayed_order(
            &mut order,
            "cancelled by operator",
            acme_proxy_core::audit::Actor::admin("root"),
            acme_proxy_core::audit::ClientContext {
                ip: Some("203.0.113.9".to_string()),
                ..acme_proxy_core::audit::ClientContext::default()
            },
            &audit,
            &database,
        )
        .await
        .unwrap();

        // Local order: invalid, generic problem document (not the raw reason).
        let reloaded = Order::find_by_id(order.id.to_string().as_str(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.status.as_str(), "invalid");
        assert!(
            reloaded
                .error
                .as_ref()
                .unwrap()
                .to_string()
                .contains("Upstream certificate issuance failed")
        );
        assert!(
            !reloaded
                .error
                .as_ref()
                .unwrap()
                .to_string()
                .contains("cancelled by operator")
        );

        // Mapping row: invalid, with the operator-visible reason.
        let mapping = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapping.status, "invalid");
        assert_eq!(mapping.error.as_deref(), Some("cancelled by operator"));

        // Exactly one audit row, naming the operator.
        let (rows, _) = AuditEntry::search(
            &AuditQuery {
                limit: 50,
                ..AuditQuery::default()
            },
            &database,
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event, "certificate_issue_failed");
        assert_eq!(rows[0].actor_kind, "admin");
        assert_eq!(rows[0].actor_id.as_deref(), Some("root"));
        assert_eq!(rows[0].client_ip.as_deref(), Some("203.0.113.9"));

        assert!(
            metrics.render().contains(
                "acme_proxy_certificate_issue_failures_total{role=\"acme,admin,worker\",endpoint=\"default\",reason=\"serverInternal\"} 1"
            ),
            "{}",
            metrics.render()
        );
    }

    /// The classification table, one row per way the upstream can fail.
    ///
    /// Table-driven because the two mistakes it guards against are symmetric and
    /// both silent: a permanent failure classed retryable burns the whole budget
    /// before the client hears the real answer, and a transient one classed
    /// permanent throws away the retry this queue exists for.
    #[test]
    fn every_upstream_failure_is_classified_by_whose_answer_it_is() {
        let permanent = |error: UpstreamError| match classify(&error) {
            RelayFailure::Permanent(_) => (),
            other => panic!("{error} must be permanent, got {other:?}"),
        };
        let retryable = |error: UpstreamError| match classify(&error) {
            RelayFailure::Retryable(_) => (),
            other => panic!("{error} must be retryable, got {other:?}"),
        };

        // Nobody decided anything.
        retryable(UpstreamError::Transport("connection reset".to_string()));
        retryable(UpstreamError::Url("no host".to_string()));
        // A gateway's HTML error page in front of a CA that is briefly down
        // arrives as exactly this.
        retryable(UpstreamError::Protocol(
            "expected a JSON object".to_string(),
        ));
        retryable(UpstreamError::Problem {
            status: 500,
            typ: "urn:ietf:params:acme:error:serverInternal".to_string(),
            detail: "internal error".to_string(),
        });
        retryable(UpstreamError::Problem {
            status: 503,
            typ: "urn:ietf:params:acme:error:serverInternal".to_string(),
            detail: "try later".to_string(),
        });
        // A rate limit is the CA explicitly asking to be asked again later.
        retryable(UpstreamError::Problem {
            status: 429,
            typ: "urn:ietf:params:acme:error:rateLimited".to_string(),
            detail: "too many certificates".to_string(),
        });

        // The CA stated a reason.
        permanent(UpstreamError::Problem {
            status: 403,
            typ: "urn:ietf:params:acme:error:unauthorized".to_string(),
            detail: "not authorized".to_string(),
        });
        permanent(UpstreamError::Problem {
            status: 400,
            typ: "urn:ietf:params:acme:error:badCSR".to_string(),
            detail: "unacceptable key".to_string(),
        });
        permanent(UpstreamError::Problem {
            status: 400,
            typ: "urn:ietf:params:acme:error:rejectedIdentifier".to_string(),
            detail: "will not issue for that name".to_string(),
        });
        // A local key problem: time does not fix it.
        permanent(UpstreamError::Jws("signing failed".to_string()));
    }

    #[test]
    fn a_classified_failure_keeps_the_upstream_error_text() {
        let error = UpstreamError::Transport("connection reset".to_string());
        let failure = classify(&error);
        assert_eq!(failure.reason(), error.to_string());
        assert_eq!(failure.to_string(), error.to_string());
    }

    #[test]
    fn a_relay_job_spec_carries_the_order_id_as_both_identity_and_payload() {
        let spec = relay_spec(
            "ord-1",
            &OrderContext {
                deadline: Some(1_234),
                endpoint: Some("le".to_string()),
            },
        );
        assert_eq!(spec.kind, RELAY_JOB_KIND);
        // The key, so two finalize requests for one order queue one job.
        assert_eq!(spec.key, "ord-1");
        // The endpoint beside it is what tells the shared handler which upstream
        // this row belongs to.
        assert_eq!(spec.payload, json!({"order_id": "ord-1", "endpoint": "le"}));
        assert_eq!(spec.deadline, Some(1_234));
    }

    /// An order that could not be read names no endpoint, and the payload then
    /// carries no `endpoint` member at all rather than a null one — which is
    /// what `RelayJob::resolve` distinguishes to take the order-row fallback.
    #[test]
    fn a_spec_for_an_unreadable_order_names_neither_endpoint_nor_deadline() {
        let spec = relay_spec("ord-1", &OrderContext::default());
        assert_eq!(spec.payload, json!({"order_id": "ord-1"}));
        assert_eq!(spec.deadline, None);
    }
}
