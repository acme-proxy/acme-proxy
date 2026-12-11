//! A listener's own certificate, obtained and renewed through one of this
//! server's endpoints (`[server.tls.acme]`, `[admin.tls.acme]`).
//!
//! One task per listener, in the process that serves it: the `acme` role for
//! the ACME listener and the `admin` role for the panel. A worker-only process
//! runs none. Each pass reads the certificate on disk and decides, and when a
//! renewal is due:
//!
//! 1. A fresh key is written to `<key_path>.next` (`0600`) **before** anything
//!    is asked of the database. It survives a restart, and it is what finds
//!    the order in flight again: the order's account is keyed by it.
//! 2. The order is placed through `acme_proxy_protocol::acme::listener`, which
//!    queues the same `signer_issue` job `finalize` does. The worker signs it
//!    through the endpoint's signer: `local_ca`, `custom`, or `relay` to a
//!    public CA, with the relay's own challenge strategy.
//! 3. Once the order is `valid`, the chain is written over `cert_path`, the key
//!    renamed over `key_path`, and the supervisor asked to rebuild this
//!    listener's TLS from the files ([`TlsSwap`]). That goes through the
//!    supervisor, so it is serialized with every `SIGHUP` reload.
//!
//! **The key never leaves the host** and never enters the database, per
//! ADR 0008's "files stay files". With several instances, each gets its own
//! certificate, so `cert_path` must not be shared between them.
//!
//! **What "due" means.** The certificate on disk must be one this endpoint
//! issued: an order at the endpoint with its serial, so a self-signed or
//! operator-supplied certificate is replaced. That order must have asked for
//! exactly the configured identifiers (what was ordered, not the leaf's SANs,
//! which a signer may widen), the certificate must be unrevoked, and it must
//! be before the
//! renewal window ARI would suggest for it: the last third of its lifetime,
//! the same `calculate_suggested_window` clients are told.
//!
//! The manager keeps no state that matters across a restart. Everything it
//! decides is re-derived from the two files, `<key_path>.next` and the
//! database. A crash between writing the certificate and renaming the key is
//! finished by the next TLS build (`acme_proxy_net::tls` renames a pending key
//! its certificate certifies before loading the pair, so the restart does not
//! refuse it), and by the next pass, which sees a certificate for the pending
//! key.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use url::{Host, Url};

use acme_proxy_core::config::{Config, EndpointConfig, ListenerAcmeConfig};
use acme_proxy_core::identifier::Identifier;
use acme_proxy_jobs::jobs::JobQueue;
use acme_proxy_net::tls::{self, ServedCertificate};
use acme_proxy_protocol::acme::listener::{listener_account, submit_listener_order};
use acme_proxy_protocol::acme::rules::normalize_dns_name;
use acme_proxy_protocol::endpoint::Endpoint;
use acme_proxy_protocol::handlers::renewal_info::calculate_suggested_window;
use acme_proxy_store::db::Database;
use acme_proxy_store::nonce::now_secs;
use acme_proxy_store::order::Order;
use acme_proxy_store::status::OrderStatus;

/// How soon an order in flight is looked at again. The worker signs a
/// `local_ca` order within a poll of the queue; a relay's takes as long as its
/// upstream does, so this is a pace, not a deadline.
const IN_FLIGHT_POLL: Duration = Duration::from_secs(2);

/// The shortest `check_interval` accepted.
const MIN_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Which listener a certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    Acme,
    Admin,
}

impl Listener {
    /// The `listener` field of every log line, as `acme_proxy_net::tls` spells it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Listener::Acme => "acme",
            Listener::Admin => "admin",
        }
    }

    /// The configuration section, for error messages.
    fn section(self) -> &'static str {
        match self {
            Listener::Acme => "server.tls.acme",
            Listener::Admin => "admin.tls.acme",
        }
    }
}

/// A request to the supervisor: rebuild this listener's TLS from its files.
pub type TlsSwap = mpsc::UnboundedSender<Listener>;

/// What the manager reads from the current generation: the configuration and
/// the endpoints mounted under it. Republished by every successful reload, so
/// a `SIGHUP` retargets a manager without restarting it.
pub struct View {
    pub config: Arc<Config>,
    pub endpoints: Vec<Arc<Endpoint>>,
}

/// One listener's managed certificate, resolved from the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Managed {
    pub listener: Listener,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub endpoint: String,
    /// Normalized, deduplicated, sorted.
    pub names: Vec<String>,
    pub profile: Option<String>,
    pub check_interval: Duration,
}

impl Managed {
    /// Where the key being certified waits for its certificate.
    #[must_use]
    pub fn pending_key_path(&self) -> PathBuf {
        tls::pending_key_path(&self.key_path)
    }
}

/// The managed certificate of `listener` under `config`, or `None` when it is
/// not managed: `acme.endpoint` empty, or (for the panel) the panel off.
///
/// # Errors
///
/// A section that is set but cannot work: TLS off on its listener, or no
/// identifier to ask for (no `identifiers` and a base URL on an IP address,
/// since only `dns` identifiers are issued).
pub fn managed(config: &Config, listener: Listener) -> anyhow::Result<Option<Managed>> {
    let (acme, enabled, cert_path, key_path, base_url): (&ListenerAcmeConfig, bool, _, _, _) =
        match listener {
            Listener::Acme => (
                &config.server.tls.acme,
                config.server.tls.enabled,
                &config.server.tls.cert_path,
                &config.server.tls.key_path,
                &config.server.base_url,
            ),
            Listener::Admin => {
                if !config.admin.enabled {
                    return Ok(None);
                }
                (
                    &config.admin.tls.acme,
                    config.admin.tls.enabled,
                    &config.admin.tls.cert_path,
                    &config.admin.tls.key_path,
                    &config.admin.base_url,
                )
            }
        };
    if !acme.is_enabled() {
        return Ok(None);
    }
    let section = listener.section();
    if !enabled {
        anyhow::bail!(
            "{section}.endpoint is set but TLS is off on this listener: set enabled = true in \
             the section above it, or remove {section}"
        );
    }
    let names: Vec<String> = match acme.identifiers.is_empty() {
        false => acme.identifiers.clone(),
        true => vec![
            base_url_host(base_url)
                .map_err(|error| anyhow::anyhow!("{section}.identifiers is empty and {error}"))?,
        ],
    };
    let mut names: Vec<String> = names.iter().map(|name| normalize_dns_name(name)).collect();
    names.sort();
    names.dedup();
    if let Some(ip) = names
        .iter()
        .find(|name| name.parse::<std::net::IpAddr>().is_ok())
    {
        anyhow::bail!("{section}.identifiers names the IP address {ip}: only DNS names are issued");
    }
    // Also the pace of a retry after a refused order, so a zero would spin on
    // the files and the database and place an order every couple of seconds.
    if acme.check_interval.as_std() < MIN_CHECK_INTERVAL {
        anyhow::bail!(
            "{section}.check_interval is {:?}: it must be at least {}s",
            acme.check_interval,
            MIN_CHECK_INTERVAL.as_secs()
        );
    }
    Ok(Some(Managed {
        listener,
        cert_path: PathBuf::from(cert_path),
        key_path: PathBuf::from(key_path),
        endpoint: acme.endpoint.clone(),
        names,
        profile: (!acme.profile.is_empty()).then(|| acme.profile.clone()),
        check_interval: acme.check_interval.as_std(),
    }))
}

/// The host of a base URL, as a DNS name.
fn base_url_host(base_url: &str) -> anyhow::Result<String> {
    let url = Url::parse(base_url)
        .map_err(|error| anyhow::anyhow!("{base_url} is not a URL: {error}"))?;
    match url.host() {
        Some(Host::Domain(name)) => Ok(name.to_string()),
        Some(_) => {
            anyhow::bail!("the base URL {base_url} names an IP address, which is not issued")
        }
        None => anyhow::bail!("the base URL {base_url} has no host"),
    }
}

/// Refuses a `[*.tls.acme]` section that cannot work, at startup and on every
/// reload, so a typo is an error now rather than a log line an hour later.
///
/// # Errors
///
/// What [`managed`] refuses, an endpoint that is not mounted, and both
/// listeners managing the same file.
pub fn check_config(config: &Config, resolved: &[EndpointConfig]) -> anyhow::Result<()> {
    let mut all = Vec::new();
    for listener in [Listener::Acme, Listener::Admin] {
        if let Some(managed) = managed(config, listener)? {
            if !resolved
                .iter()
                .any(|endpoint| endpoint.name == managed.endpoint)
            {
                anyhow::bail!(
                    "{}.endpoint names `{}`, which is not a mounted endpoint",
                    listener.section(),
                    managed.endpoint
                );
            }
            all.push(managed);
        }
    }
    // Two managers over one file would share one pending key and replace each
    // other's certificate for ever, each seeing the other's names as wrong.
    if let [acme, admin] = all.as_slice() {
        for (what, a, b) in [
            ("cert_path", &acme.cert_path, &admin.cert_path),
            ("key_path", &acme.key_path, &admin.key_path),
        ] {
            if a == b {
                anyhow::bail!(
                    "server.tls.{what} and admin.tls.{what} are both {}, and both listeners \
                     renew it from an endpoint: give each its own file",
                    a.display()
                );
            }
        }
    }
    Ok(())
}

/// Why a certificate is replaced, as the `reason` field says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Missing,
    NotIssuedHere,
    IdentifiersChanged,
    Revoked,
    Due,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Reason::Missing => "missing",
            Reason::NotIssuedHere => "not_issued_by_endpoint",
            Reason::IdentifiersChanged => "identifiers_changed",
            Reason::Revoked => "revoked",
            Reason::Due => "due",
        }
    }
}

/// What to do about the certificate on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nothing until this time, epoch seconds: the start of the renewal window.
    Keep {
        until: i64,
    },
    Renew(Reason),
}

/// The decision, from the certificate on disk and the order (at the managed
/// endpoint) holding its serial. Pure.
#[must_use]
pub fn decide(
    now: i64,
    current: Option<&ServedCertificate>,
    order: Option<&Order>,
    names: &[String],
) -> Decision {
    let Some(current) = current else {
        return Decision::Renew(Reason::Missing);
    };
    let Some(order) = order else {
        return Decision::Renew(Reason::NotIssuedHere);
    };
    // What was asked for, not the leaf's SANs: a `custom` signer or an
    // upstream CA may add a name, and comparing what it returned would order
    // again on every pass, for ever.
    let mut ordered: Vec<String> = order
        .identifiers
        .iter()
        .map(|identifier| normalize_dns_name(&identifier.value))
        .collect();
    ordered.sort();
    ordered.dedup();
    if ordered != names {
        return Decision::Renew(Reason::IdentifiersChanged);
    }
    if order.revoked_at.is_some() {
        return Decision::Renew(Reason::Revoked);
    }
    let window = calculate_suggested_window(current.not_before, current.not_after, false, now);
    if now >= window.start {
        return Decision::Renew(Reason::Due);
    }
    Decision::Keep {
        until: window.start,
    }
}

/// Everything a pass needs besides the configuration.
pub struct Manager {
    listener: Listener,
    database: Arc<Database>,
    jobs: JobQueue,
    swap: TlsSwap,
    /// The failed order already reported, so a failure is one log line per
    /// attempt rather than one per pass.
    reported: Option<uuid::Uuid>,
}

impl Manager {
    #[must_use]
    pub fn new(listener: Listener, database: Arc<Database>, jobs: JobQueue, swap: TlsSwap) -> Self {
        Self {
            listener,
            database,
            jobs,
            swap,
            reported: None,
        }
    }

    /// Runs passes until `shutdown`, re-running at once when a reload
    /// publishes a new [`View`].
    pub async fn run(
        mut self,
        mut view: watch::Receiver<Arc<View>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        loop {
            let current = view.borrow_and_update().clone();
            let wait = match managed(&current.config, self.listener) {
                Ok(Some(managed)) => self.pass(&managed, &current.endpoints).await,
                // Off, or refused (which `check_config` already said at
                // startup): wait for a reload to change it.
                Ok(None) | Err(_) => Duration::MAX,
            };
            tokio::select! {
                () = sleep(wait) => {}
                changed = view.changed() => if changed.is_err() { return },
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }

    /// One look at the certificate: how long until the next.
    pub async fn pass(&mut self, managed: &Managed, endpoints: &[Arc<Endpoint>]) -> Duration {
        match self.try_pass(managed, endpoints).await {
            Ok(wait) => wait,
            Err(error) => {
                warn!(
                    event = "tls_cert_renewal_failed",
                    outcome = "failure",
                    listener = self.listener.label(),
                    endpoint = %managed.endpoint,
                    error = %error,
                );
                managed.check_interval.min(Duration::from_secs(60))
            }
        }
    }

    async fn try_pass(
        &mut self,
        managed: &Managed,
        endpoints: &[Arc<Endpoint>],
    ) -> anyhow::Result<Duration> {
        let Some(endpoint) = endpoints
            .iter()
            .find(|endpoint| endpoint.name == managed.endpoint)
        else {
            anyhow::bail!("the endpoint `{}` is not mounted", managed.endpoint);
        };
        let now = now_secs();
        // A file that does not parse is replaced like a missing one.
        let current = tls::served_certificate(&managed.cert_path).unwrap_or(None);

        let pending_path = managed.pending_key_path();
        let pending = match read_optional(&pending_path)? {
            Some(pem) => pem,
            None => {
                let order = match &current {
                    Some(current) => {
                        Order::find_by_cert_serial(
                            &managed.endpoint,
                            &current.serial,
                            &self.database,
                        )
                        .await?
                    }
                    None => None,
                };
                match decide(now, current.as_ref(), order.as_ref(), &managed.names) {
                    Decision::Keep { until } => {
                        let until = Duration::from_secs(u64::try_from(until - now).unwrap_or(0));
                        return Ok(until.min(managed.check_interval));
                    }
                    Decision::Renew(reason) => {
                        info!(
                            event = "tls_cert_renewal_started",
                            outcome = "progress",
                            listener = self.listener.label(),
                            endpoint = %managed.endpoint,
                            reason = reason.label(),
                        );
                        let pem = tls::generate_listener_key()?;
                        acme_proxy_core::pemfile::write_atomic(
                            &pending_path,
                            pem.as_bytes(),
                            0o600,
                        )?;
                        pem
                    }
                }
            }
        };
        // A pending key that does not parse (a truncated write, a stray file)
        // certifies nothing: it goes, and the next pass starts over.
        let pending_spki = match tls::key_spki(&pending) {
            Ok(spki) => spki,
            Err(error) => {
                std::fs::remove_file(&pending_path)
                    .map_err(|error| anyhow::anyhow!("{}: {error}", pending_path.display()))?;
                anyhow::bail!(
                    "{} is not a key ({error}): removed, a new one is made on the next pass",
                    pending_path.display()
                );
            }
        };

        // The certificate already went in, and the key did not: a pass cut
        // short between the two writes.
        if current
            .as_ref()
            .is_some_and(|current| current.spki == pending_spki)
        {
            self.install_key(managed, &pending_path)?;
            return Ok(Duration::ZERO);
        }

        let account = listener_account(
            &self.database,
            &managed.endpoint,
            &pending_spki,
            current.as_ref().map(|current| current.spki.as_slice()),
        )
        .await?;
        // Deactivated (by an operator, or by whoever holds the key over ACME):
        // final, so the pending key goes and the next pass starts over with a
        // new key, which `listener_account` gives a new account. Waiting would
        // only let the certificate expire.
        if account.is_deactivated() {
            std::fs::remove_file(&pending_path)
                .map_err(|error| anyhow::anyhow!("{}: {error}", pending_path.display()))?;
            warn!(
                event = "tls_cert_renewal_failed",
                outcome = "failure",
                listener = self.listener.label(),
                endpoint = %managed.endpoint,
                error = %format!(
                    "the account {} that renews this listener's certificate is deactivated: \
                     starting over with a new key and a new account",
                    account.id
                ),
            );
            return Ok(Duration::ZERO);
        }

        // The newest by id: UUID v7 is time-ordered to the millisecond, where
        // `created_at` is seconds and two orders a second apart would tie.
        let latest = Order::find_by_account(account.id, &self.database)
            .await?
            .into_iter()
            .max_by_key(|order| order.id);
        if let Some(order) = &latest {
            match order.status {
                // Not one left over from long ago that has since expired or
                // been revoked: that is ordered again, under the same key.
                OrderStatus::Valid
                    if order.cert_pubkey.as_deref() == Some(pending_spki.as_slice())
                        && order.revoked_at.is_none()
                        && order.cert_not_after.is_none_or(|not_after| not_after > now) =>
                {
                    if let Some(chain) = &order.certificate {
                        self.install(managed, &pending_path, chain)?;
                        return Ok(Duration::ZERO);
                    }
                }
                // Its `signer_issue` job is live whatever `expires` says (a
                // relay waits on its upstream), and ends it `valid` or
                // `invalid`, cancelled by an operator included: ordering again
                // now would issue twice.
                OrderStatus::Processing => return Ok(IN_FLIGHT_POLL),
                OrderStatus::Pending | OrderStatus::Ready if order.expires > now => {
                    return Ok(IN_FLIGHT_POLL);
                }
                OrderStatus::Invalid => {
                    let retry_at = order.created_at.saturating_add(
                        i64::try_from(managed.check_interval.as_secs()).unwrap_or(i64::MAX),
                    );
                    if self.reported != Some(order.id) {
                        self.reported = Some(order.id);
                        warn!(
                            event = "tls_cert_renewal_failed",
                            outcome = "failure",
                            listener = self.listener.label(),
                            endpoint = %managed.endpoint,
                            order_id = %order.id,
                            error = %order.error.as_ref().map(ToString::to_string).unwrap_or_default(),
                        );
                    }
                    if now < retry_at {
                        return Ok(Duration::from_secs(
                            u64::try_from(retry_at - now).unwrap_or(0),
                        ));
                    }
                }
                _ => {}
            }
        }

        let (csr, _) = tls::listener_csr(&pending, &managed.names)?;
        let identifiers = managed.names.iter().map(Identifier::dns).collect();
        let order = submit_listener_order(
            &self.database,
            &self.jobs,
            endpoint,
            &account,
            identifiers,
            managed.profile.as_deref(),
            &csr,
        )
        .await?;
        info!(
            event = "tls_cert_order_submitted",
            outcome = "success",
            listener = self.listener.label(),
            endpoint = %managed.endpoint,
            order_id = %order.id,
        );
        Ok(IN_FLIGHT_POLL)
    }

    /// The chain over `cert_path`, then the key over `key_path`.
    fn install(&self, managed: &Managed, pending_path: &Path, chain: &str) -> anyhow::Result<()> {
        acme_proxy_core::pemfile::write_atomic(&managed.cert_path, chain.as_bytes(), 0o644)?;
        self.install_key(managed, pending_path)?;
        let leaf = acme_proxy_core::cert::leaf_der_from_chain(chain)?;
        let served = tls::inspect_leaf(&leaf)?;
        info!(
            event = "tls_cert_renewed",
            outcome = "success",
            listener = self.listener.label(),
            endpoint = %managed.endpoint,
            cert_serial = %served.serial,
            not_after = served.not_after,
        );
        Ok(())
    }

    /// The pending key over `key_path`, and the listener told to reload.
    fn install_key(&self, managed: &Managed, pending_path: &Path) -> anyhow::Result<()> {
        std::fs::rename(pending_path, &managed.key_path)
            .map_err(|error| anyhow::anyhow!("{}: {error}", managed.key_path.display()))?;
        if self.swap.send(self.listener).is_err() {
            error!(
                event = "tls_cert_reload_failed",
                outcome = "failure",
                listener = self.listener.label(),
                error = "the reload supervisor is gone",
            );
        }
        Ok(())
    }
}

/// A file's text, or `None` when it does not exist.
fn read_optional(path: &Path) -> anyhow::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(anyhow::anyhow!("{}: {error}", path.display())),
    }
}

/// `tokio::time::sleep` that treats `Duration::MAX` as for ever.
async fn sleep(wait: Duration) {
    match tokio::time::Instant::now().checked_add(wait) {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use acme_proxy_core::testutil::TempDir;
    use acme_proxy_protocol::endpoint::EndpointParts;
    use acme_proxy_signer::SignerBackend;
    use acme_proxy_signer::local_ca::LocalCa;

    /// The `event` of every record emitted on this thread while installed,
    /// so a test can assert what an operator would see. Installing a
    /// subscriber is also what evaluates a record's fields at all.
    #[derive(Clone, Default)]
    pub(crate) struct Events(Arc<std::sync::Mutex<Vec<String>>>);

    impl Events {
        /// Records until the guard is dropped.
        pub(crate) fn install(&self) -> tracing::subscriber::DefaultGuard {
            use tracing_subscriber::layer::SubscriberExt;
            tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
        }

        pub(crate) fn count(&self, name: &str) -> usize {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|event| *event == name)
                .count()
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Events {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Name(Option<String>);
            impl tracing::field::Visit for Name {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "event" {
                        self.0 = Some(value.to_string());
                    }
                }
                fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            }
            let mut name = Name(None);
            event.record(&mut name);
            if let Some(name) = name.0 {
                self.0.lock().unwrap().push(name);
            }
        }
    }

    // ---- What the configuration asks for ----

    fn config_with(edit: impl FnOnce(&mut Config)) -> Config {
        let mut config = Config::default();
        config.server.base_url = "https://ACME.example.test:8443".to_string();
        config.server.tls.enabled = true;
        config.server.tls.acme.endpoint = "default".to_string();
        edit(&mut config);
        config
    }

    #[test]
    fn nothing_is_managed_by_default() {
        let config = Config::default();
        assert_eq!(managed(&config, Listener::Acme).unwrap(), None);
        assert_eq!(managed(&config, Listener::Admin).unwrap(), None);
    }

    /// With no `identifiers`, the one name a client will ask for: the base
    /// URL's host, normalized, without its port.
    #[test]
    fn the_base_url_host_is_the_default_identifier() {
        let managed = managed(&config_with(|_| {}), Listener::Acme)
            .unwrap()
            .unwrap();
        assert_eq!(managed.names, vec!["acme.example.test"]);
        assert_eq!(managed.endpoint, "default");
        assert_eq!(managed.profile, None);
        assert_eq!(managed.check_interval, Duration::from_secs(3_600));
        assert_eq!(managed.pending_key_path(), PathBuf::from("server.key.next"));
    }

    #[test]
    fn configured_identifiers_are_normalized_and_deduplicated() {
        let config = config_with(|config| {
            config.server.tls.acme.identifiers = vec![
                "b.example.test".into(),
                "A.example.test.".into(),
                "a.example.test".into(),
            ];
            config.server.tls.acme.profile = "shortlived".into();
        });
        let managed = managed(&config, Listener::Acme).unwrap().unwrap();
        assert_eq!(managed.names, vec!["a.example.test", "b.example.test"]);
        assert_eq!(managed.profile.as_deref(), Some("shortlived"));
    }

    #[test]
    fn a_section_that_cannot_work_is_refused_by_name() {
        let tls_off = config_with(|config| config.server.tls.enabled = false);
        let error = managed(&tls_off, Listener::Acme).unwrap_err().to_string();
        assert!(
            error.contains("server.tls.acme") && error.contains("TLS is off"),
            "{error}"
        );

        let on_an_ip = config_with(|config| config.server.base_url = "https://192.0.2.1".into());
        let error = managed(&on_an_ip, Listener::Acme).unwrap_err().to_string();
        assert!(error.contains("IP address"), "{error}");

        let ip_named =
            config_with(|config| config.server.tls.acme.identifiers = vec!["192.0.2.1".into()]);
        let error = managed(&ip_named, Listener::Acme).unwrap_err().to_string();
        assert!(error.contains("192.0.2.1"), "{error}");

        let no_host = config_with(|config| config.server.base_url = "not a url".into());
        assert!(managed(&no_host, Listener::Acme).is_err());

        let hostless = config_with(|config| config.server.base_url = "data:text/plain,x".into());
        let error = managed(&hostless, Listener::Acme).unwrap_err().to_string();
        assert!(error.contains("has no host"), "{error}");
    }

    /// The panel's section counts only while the panel is on.
    #[test]
    fn the_admin_section_follows_the_panel() {
        let mut config = Config::default();
        config.admin.tls.acme.endpoint = "default".into();
        config.admin.tls.enabled = true;
        config.admin.base_url = "https://panel.example.test".into();
        assert_eq!(managed(&config, Listener::Admin).unwrap(), None);

        config.admin.enabled = true;
        let managed = managed(&config, Listener::Admin).unwrap().unwrap();
        assert_eq!(managed.names, vec!["panel.example.test"]);
        assert_eq!(managed.cert_path, PathBuf::from("admin.pem"));
    }

    /// `check_interval` also paces the retry of a refused order, so a zero
    /// would place one every couple of seconds.
    #[test]
    fn a_check_interval_under_a_minute_is_refused() {
        use acme_proxy_core::config::ConfigDuration;
        for spelling in [0, 59_000, 500] {
            let config = config_with(|config| {
                config.server.tls.acme.check_interval = ConfigDuration::from_millis(spelling);
            });
            let error = managed(&config, Listener::Acme).unwrap_err().to_string();
            assert!(
                error.contains("server.tls.acme.check_interval") && error.contains("60s"),
                "{spelling}: {error}"
            );
        }
        let config = config_with(|config| {
            config.server.tls.acme.check_interval = ConfigDuration::from_mins(1);
        });
        assert!(managed(&config, Listener::Acme).unwrap().is_some());
    }

    /// Both listeners renewing one file would replace each other's
    /// certificate for ever.
    #[test]
    fn both_listeners_managing_one_file_is_refused() {
        let mounted = [EndpointConfig {
            name: "default".into(),
            sections: Default::default(),
        }];
        let both = |edit: fn(&mut Config)| {
            config_with(|config| {
                config.admin.enabled = true;
                config.admin.base_url = "https://panel.example.test".into();
                config.admin.tls.enabled = true;
                config.admin.tls.acme.endpoint = "default".into();
                edit(config);
            })
        };
        assert!(check_config(&both(|_| {}), &mounted).is_ok());

        let shared_cert = both(|config| config.admin.tls.cert_path = "server.pem".into());
        let error = check_config(&shared_cert, &mounted)
            .unwrap_err()
            .to_string();
        assert!(error.contains("server.tls.cert_path"), "{error}");

        let shared_key = both(|config| config.admin.tls.key_path = "server.key".into());
        let error = check_config(&shared_key, &mounted).unwrap_err().to_string();
        assert!(error.contains("server.tls.key_path"), "{error}");
    }

    #[test]
    fn an_endpoint_that_is_not_mounted_is_refused() {
        let config = config_with(|config| config.server.tls.acme.endpoint = "elsewhere".into());
        let error = check_config(&config, &[]).unwrap_err().to_string();
        assert!(error.contains("`elsewhere`"), "{error}");
        assert!(check_config(&Config::default(), &[]).is_ok());
    }

    // ---- The decision ----

    fn served(names: &[&str], not_before: i64, not_after: i64) -> ServedCertificate {
        ServedCertificate {
            serial: "01".into(),
            spki: vec![1],
            not_before,
            not_after,
            names: names.iter().map(|name| (*name).to_string()).collect(),
        }
    }

    fn issued_for(names: &[&str]) -> Order {
        let identifiers = names.iter().map(|name| Identifier::dns(*name)).collect();
        Order::new("default", uuid::Uuid::nil(), identifiers, 0, None, None)
    }

    fn issued() -> Order {
        issued_for(&["a.example.test"])
    }

    #[test]
    fn every_reason_to_renew_is_one_decision() {
        let names = vec!["a.example.test".to_string()];
        let fresh = served(&["a.example.test"], 0, 900);
        assert_eq!(
            decide(0, None, None, &names),
            Decision::Renew(Reason::Missing)
        );
        assert_eq!(
            decide(0, Some(&fresh), None, &names),
            Decision::Renew(Reason::NotIssuedHere)
        );
        assert_eq!(
            decide(
                0,
                Some(&fresh),
                Some(&issued_for(&["b.example.test"])),
                &names
            ),
            Decision::Renew(Reason::IdentifiersChanged)
        );
        let mut revoked = issued();
        revoked.revoked_at = Some(1);
        assert_eq!(
            decide(0, Some(&fresh), Some(&revoked), &names),
            Decision::Renew(Reason::Revoked)
        );
        // The window starts two thirds of the way in.
        assert_eq!(
            decide(599, Some(&fresh), Some(&issued()), &names),
            Decision::Keep { until: 600 }
        );
        assert_eq!(
            decide(600, Some(&fresh), Some(&issued()), &names),
            Decision::Renew(Reason::Due)
        );
    }

    /// A signer that adds a name to the leaf (a `custom` script, an upstream
    /// CA adding `www.`) does not make the certificate look wrong: what
    /// counts is what was ordered, or the next pass would order again, and
    /// the one after, for ever.
    #[test]
    fn a_name_the_signer_added_is_not_a_reason_to_renew() {
        let names = vec!["a.example.test".to_string()];
        let widened = served(&["a.example.test", "www.a.example.test"], 0, 900);
        assert_eq!(
            decide(
                0,
                Some(&widened),
                Some(&issued_for(&["A.example.test."])),
                &names
            ),
            Decision::Keep { until: 600 }
        );
    }

    // ---- A pass, against a database and an in-memory CA ----

    struct Fixture {
        _dir: TempDir,
        database: Arc<Database>,
        ca: Arc<LocalCa>,
        endpoints: Vec<Arc<Endpoint>>,
        managed: Managed,
        manager: Manager,
        swaps: mpsc::UnboundedReceiver<Listener>,
        events: Events,
        _recording: tracing::subscriber::DefaultGuard,
    }

    async fn fixture() -> Fixture {
        let dir = TempDir::new("listener-cert");
        let database = Arc::new(Database::connect_for_test().await.unwrap());
        let ca = Arc::new(LocalCa::generate_in_memory("ecdsa-p256", 90, database.clone()).unwrap());
        let jobs = acme_proxy_jobs::testutil::idle_job_queue(database.clone());
        let endpoint = Endpoint::new(
            "default",
            "https://acme.example.test",
            EndpointParts {
                signer_info: ca.info(),
                filter: Arc::new(acme_proxy_policy::filter::FilterPolicy::default()),
                challenges: Arc::new(acme_proxy_net::challenge::ChallengeRegistry::default()),
                order: acme_proxy_core::config::OrderConfig::default(),
                eab: acme_proxy_core::config::EabConfig::default(),
                meta: acme_proxy_core::config::MetaConfig::default(),
                notify: Arc::new(acme_proxy_jobs::notify::NotifyDispatcher::disabled(
                    jobs.clone(),
                )),
            },
        );
        let managed = Managed {
            listener: Listener::Acme,
            cert_path: dir.join("server.pem"),
            key_path: dir.join("server.key"),
            endpoint: "default".into(),
            names: vec!["acme.example.test".into()],
            profile: None,
            check_interval: Duration::from_secs(3_600),
        };
        let (swap, swaps) = mpsc::unbounded_channel();
        let events = Events::default();
        Fixture {
            _recording: events.install(),
            events,
            manager: Manager::new(Listener::Acme, database.clone(), jobs, swap),
            _dir: dir,
            database,
            ca,
            endpoints: vec![Arc::new(endpoint)],
            managed,
            swaps,
        }
    }

    impl Fixture {
        async fn pass(&mut self) -> Duration {
            self.manager.pass(&self.managed, &self.endpoints).await
        }

        /// The order in flight, found the way the manager finds it.
        async fn in_flight(&self) -> Order {
            let pem = std::fs::read_to_string(self.managed.pending_key_path()).unwrap();
            let spki = tls::key_spki(&pem).unwrap();
            let account = acme_proxy_store::account::Account::find_by_pubkey(
                "default",
                &spki,
                &self.database,
            )
            .await
            .unwrap()
            .unwrap();
            Order::find_by_account(account.id, &self.database)
                .await
                .unwrap()
                .into_iter()
                .max_by_key(|order| order.id)
                .unwrap()
        }

        /// What the worker does: sign the order in flight and settle it.
        async fn sign(&self) -> String {
            let mut order = self.in_flight().await;
            let pem = std::fs::read_to_string(self.managed.pending_key_path()).unwrap();
            let (csr, _) = tls::listener_csr(&pem, &self.managed.names).unwrap();
            let outcome = self
                .ca
                .issue(
                    &order.id.to_string(),
                    &csr,
                    &order.identifiers,
                    acme_proxy_signer::OrderRequest::default(),
                )
                .await
                .unwrap();
            let acme_proxy_signer::IssueOutcome::Issued(chain) = outcome else {
                panic!("the local CA signs inline");
            };
            acme_proxy_signer::issuance::record_issuance(&mut order, chain.clone(), &self.database)
                .await
                .unwrap();
            chain
        }
    }

    /// The whole cycle: a missing certificate is ordered, waited for,
    /// installed with its key, and the listener told; then it is kept.
    #[tokio::test]
    async fn a_missing_certificate_is_ordered_installed_and_kept() {
        let mut fx = fixture().await;

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert!(fx.managed.pending_key_path().exists());
        assert_eq!(fx.in_flight().await.status, OrderStatus::Processing);
        // Still in flight: nothing new is ordered.
        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_eq!(
            Order::find_by_account(fx.in_flight().await.account_id, &fx.database)
                .await
                .unwrap()
                .len(),
            1
        );

        let pending = std::fs::read_to_string(fx.managed.pending_key_path()).unwrap();
        fx.sign().await;
        assert_eq!(fx.pass().await, Duration::ZERO);
        assert_eq!(fx.swaps.try_recv().unwrap(), Listener::Acme);
        assert!(!fx.managed.pending_key_path().exists());
        assert_eq!(
            std::fs::read_to_string(&fx.managed.key_path).unwrap(),
            pending
        );
        let served = tls::served_certificate(&fx.managed.cert_path)
            .unwrap()
            .unwrap();
        assert_eq!(served.names, vec!["acme.example.test"]);
        assert_eq!(served.spki, tls::key_spki(&pending).unwrap());

        let wait = fx.pass().await;
        assert!(
            wait > Duration::ZERO && wait <= fx.managed.check_interval,
            "{wait:?}"
        );
        assert!(fx.swaps.try_recv().is_err());
        for name in [
            "tls_cert_renewal_started",
            "order_listener_queued",
            "tls_cert_order_submitted",
            "tls_cert_renewed",
        ] {
            assert_eq!(fx.events.count(name), 1, "{name}");
        }
    }

    /// A renewal keeps the listener's one account, rolled onto the new key.
    #[tokio::test]
    async fn a_renewal_rolls_the_same_account_onto_the_new_key() {
        let mut fx = fixture().await;
        fx.pass().await;
        let first = fx.in_flight().await.account_id;
        fx.sign().await;
        fx.pass().await;

        // Revoked: replaced at once.
        let served = tls::served_certificate(&fx.managed.cert_path)
            .unwrap()
            .unwrap();
        let mut order = Order::find_by_cert_serial("default", &served.serial, &fx.database)
            .await
            .unwrap()
            .unwrap();
        order.revoke(None, &fx.database).await.unwrap();

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_eq!(fx.in_flight().await.account_id, first);
    }

    /// A pass cut short between the two writes: the certificate on disk is
    /// already the pending key's, so only the key is left to move.
    #[tokio::test]
    async fn a_certificate_written_without_its_key_is_finished() {
        let mut fx = fixture().await;
        fx.pass().await;
        let chain = fx.sign().await;
        std::fs::write(&fx.managed.cert_path, chain).unwrap();

        assert_eq!(fx.pass().await, Duration::ZERO);
        assert!(!fx.managed.pending_key_path().exists());
        assert_eq!(fx.swaps.try_recv().unwrap(), Listener::Acme);
    }

    /// With the supervisor gone, the files are still installed and the
    /// missed reload is said.
    #[tokio::test]
    async fn an_install_with_no_supervisor_says_so() {
        let mut fx = fixture().await;
        fx.pass().await;
        fx.sign().await;
        fx.swaps.close();

        assert_eq!(fx.pass().await, Duration::ZERO);
        assert!(!fx.managed.pending_key_path().exists());
        assert_eq!(fx.events.count("tls_cert_reload_failed"), 1);
    }

    /// A refused order is reported once and retried a `check_interval` after
    /// it was placed, with the same pending key.
    #[tokio::test]
    async fn a_refused_order_waits_then_is_placed_again() {
        let mut fx = fixture().await;
        fx.pass().await;
        let mut refused = fx.in_flight().await;
        refused
            .mark_invalid(serde_json::json!({"detail": "no"}), &fx.database)
            .await
            .unwrap();

        let wait = fx.pass().await;
        assert!(wait > Duration::from_secs(3_000), "{wait:?}");
        assert_eq!(fx.in_flight().await.id, refused.id);
        fx.pass().await;
        assert_eq!(fx.events.count("tls_cert_renewal_failed"), 1);

        fx.managed.check_interval = Duration::ZERO;
        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_ne!(fx.in_flight().await.id, refused.id);
    }

    /// A `valid` order for the pending key that was revoked before it was
    /// installed is not installed: it is ordered again, under the same key.
    #[tokio::test]
    async fn a_revoked_order_is_not_installed() {
        let mut fx = fixture().await;
        fx.pass().await;
        fx.sign().await;
        let mut signed = fx.in_flight().await;
        signed.revoke(None, &fx.database).await.unwrap();

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert!(!fx.managed.cert_path.exists());
        assert!(fx.managed.pending_key_path().exists());
        assert_ne!(fx.in_flight().await.id, signed.id);
    }

    /// A `processing` order is waited on past its `expires`: its job is what
    /// ends it, and ordering again meanwhile would issue twice.
    #[tokio::test]
    async fn a_processing_order_is_waited_on_past_its_expiry() {
        let mut fx = fixture().await;
        fx.pass().await;
        let account_id = fx.in_flight().await.account_id;
        let mut late = Order::create(
            "default",
            account_id,
            vec![Identifier::dns("acme.example.test")],
            now_secs() - 60,
            None,
            None,
            &fx.database,
        )
        .await
        .unwrap();
        let mut tx = fx.database.transaction().await.unwrap();
        Order::set_ready(late.id, tx.conn()).await.unwrap();
        late.status = OrderStatus::Ready;
        late.claim_for_finalize_on(tx.conn()).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(fx.in_flight().await.id, late.id);

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_eq!(fx.in_flight().await.id, late.id);
    }

    /// A pending key that does not parse is removed and replaced, rather
    /// than failing every pass until someone deletes it by hand.
    #[tokio::test]
    async fn a_pending_key_that_does_not_parse_is_replaced() {
        let mut fx = fixture().await;
        std::fs::write(fx.managed.pending_key_path(), "truncated\n").unwrap();

        assert_eq!(fx.pass().await, Duration::from_secs(60));
        assert!(!fx.managed.pending_key_path().exists());
        assert_eq!(fx.events.count("tls_cert_renewal_failed"), 1);

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert!(
            tls::key_spki(&std::fs::read_to_string(fx.managed.pending_key_path()).unwrap()).is_ok()
        );
    }

    /// The files themselves failing: a pending key that cannot be read, and
    /// a key that cannot be moved into place. Both are reported and paced, and
    /// the pending key is kept for the next pass.
    #[tokio::test]
    async fn a_pass_whose_files_fail_is_reported_and_paced() {
        let mut fx = fixture().await;
        std::fs::create_dir(fx.managed.pending_key_path()).unwrap();
        assert_eq!(fx.pass().await, Duration::from_secs(60));
        std::fs::remove_dir(fx.managed.pending_key_path()).unwrap();

        fx.pass().await;
        fx.sign().await;
        std::fs::create_dir_all(fx.managed.key_path.join("occupied")).unwrap();
        assert_eq!(fx.pass().await, Duration::from_secs(60));
        assert!(fx.managed.pending_key_path().exists());
        assert_eq!(fx.events.count("tls_cert_renewal_failed"), 2);
    }

    /// An operator-supplied or self-signed certificate is not one the
    /// endpoint issued, so it is replaced.
    #[tokio::test]
    async fn a_certificate_from_elsewhere_is_replaced() {
        let mut fx = fixture().await;
        let mut config = Config::default();
        config.server.tls.enabled = true;
        config.server.base_url = "https://acme.example.test".into();
        config.server.tls.cert_path = fx.managed.cert_path.display().to_string();
        config.server.tls.key_path = fx.managed.key_path.display().to_string();
        tls::from_config(&config.server).unwrap();
        assert!(fx.managed.cert_path.exists());

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert!(fx.managed.pending_key_path().exists());
    }

    /// A failure is paced, not spun on: the endpoint gone.
    #[tokio::test]
    async fn a_pass_that_cannot_proceed_waits() {
        let mut fx = fixture().await;
        fx.endpoints.clear();
        assert_eq!(fx.pass().await, Duration::from_secs(60));
        assert_eq!(fx.events.count("tls_cert_renewal_failed"), 1);
    }

    async fn deactivate(fx: &Fixture, account_id: uuid::Uuid) {
        let mut account = acme_proxy_store::account::Account::find_by_id(
            "default",
            &account_id.to_string(),
            &fx.database,
        )
        .await
        .unwrap()
        .unwrap();
        account.deactivate(&fx.database).await.unwrap();
    }

    /// A deactivated account is final, so waiting on it would only let the
    /// certificate expire: its pending key is dropped and the next pass
    /// orders under a new key and a new account.
    #[tokio::test]
    async fn a_deactivated_account_is_replaced_with_a_new_one() {
        let mut fx = fixture().await;
        fx.pass().await;
        let deactivated = fx.in_flight().await.account_id;
        deactivate(&fx, deactivated).await;

        assert_eq!(fx.pass().await, Duration::ZERO);
        assert!(!fx.managed.pending_key_path().exists());
        assert_eq!(fx.events.count("tls_cert_renewal_failed"), 1);

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_ne!(fx.in_flight().await.account_id, deactivated);
    }

    /// The account holding the served certificate's key, deactivated while
    /// nothing is in flight: a renewal is not rolled onto it.
    #[tokio::test]
    async fn a_renewal_does_not_roll_a_deactivated_account() {
        let mut fx = fixture().await;
        fx.pass().await;
        fx.sign().await;
        fx.pass().await;
        let served = tls::served_certificate(&fx.managed.cert_path)
            .unwrap()
            .unwrap();
        let mut order = Order::find_by_cert_serial("default", &served.serial, &fx.database)
            .await
            .unwrap()
            .unwrap();
        deactivate(&fx, order.account_id).await;
        order.revoke(None, &fx.database).await.unwrap();

        assert_eq!(fx.pass().await, IN_FLIGHT_POLL);
        assert_ne!(fx.in_flight().await.account_id, order.account_id);
    }

    /// `run` stops on shutdown, and sleeps for ever while nothing is managed.
    #[tokio::test]
    async fn the_task_idles_while_unmanaged_and_stops_on_shutdown() {
        let fx = fixture().await;
        let (_view_tx, view) = watch::channel(Arc::new(View {
            config: Arc::new(Config::default()),
            endpoints: fx.endpoints.clone(),
        }));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(fx.manager.run(view, shutdown));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }
}
