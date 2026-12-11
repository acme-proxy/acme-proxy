//! `[database]`, `[server]`, `[admin]`, `[nonce]`, `[logging]`, `[dns]`,
//! `[order]` and `[meta]` — the process-wide sections.
//!
//! Re-exported flat from [`super`], so nothing outside this directory names
//! the submodule.

use serde::Deserialize;

use super::ConfigDuration;

use super::string_list;

/// The resolver every DNS lookup this server makes goes through.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub resolver: Option<String>,
}
/// Database connection and configuration settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub url: String,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "sqlite://sqlite.db".to_string(),
        }
    }
}
/// Server network and binding configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind_address: String,
    pub base_url: String,
    pub tls: TlsConfig,
    /// How many ACME requests may be in flight at once before the server starts
    /// refusing. The value is what it has always been; what changed is that
    /// exceeding it now *sheds* rather than queueing indefinitely.
    pub max_concurrent_requests: usize,
    /// How long a request may wait for a slot before it is refused. Long enough
    /// to absorb a burst, short enough that the queue behind the limit can never
    /// grow deeper than this in time.
    pub admission_wait: ConfigDuration,
    /// A whole-request deadline. Must exceed every hook the server still runs
    /// *inside* a request, or work still in progress is cut off and reported as a
    /// server failure. Challenge validation runs in the job queue, so that is
    /// `signer.custom.timeout` while a custom signer answers `GET /crl` or
    /// renewal information; `server::endpoint::check_request_timeout` refuses to
    /// start if it does not.
    pub request_timeout: ConfigDuration,
    /// Largest request body accepted. An ACME body is a JWS carrying at most a
    /// CSR, i.e. kilobytes; axum's implicit default is 2 MiB.
    pub max_body_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "[::]:3000".to_string(),
            base_url: "http://localhost:3000".to_string(),
            tls: TlsConfig::default(),
            max_concurrent_requests: 100,
            admission_wait: ConfigDuration::from_millis(50),
            request_timeout: ConfigDuration::from_millis(60_000),
            max_body_bytes: 128 * 1024,
        }
    }
}
/// HTTPS termination for the server's own listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: String,
    pub key_path: String,
    pub handshake_timeout: ConfigDuration,
    /// Obtain and renew `cert_path`/`key_path` through one of this server's
    /// own endpoints. Off while `endpoint` is empty.
    pub acme: ListenerAcmeConfig,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_path: "server.pem".to_string(),
            key_path: "server.key".to_string(),
            handshake_timeout: ConfigDuration::from_millis(10_000),
            acme: ListenerAcmeConfig::default(),
        }
    }
}

/// A listener's own certificate, issued by one of this server's endpoints:
/// `[server.tls.acme]` and `[admin.tls.acme]`.
///
/// The process serving the listener generates the key, so the key never leaves
/// the host that serves it and never enters the database; the certificate is an
/// ordinary order at `endpoint`, issued by that endpoint's signer through the
/// worker like any other. See `acme_proxy_server::listener_cert`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ListenerAcmeConfig {
    /// The `[endpoints.<name>]` that issues the certificate. Empty is off.
    pub endpoint: String,
    /// The DNS names the certificate is for. Empty means the host of the
    /// listener's own base URL.
    #[serde(deserialize_with = "string_list")]
    pub identifiers: Vec<String>,
    /// The ACME profile asked of the endpoint's signer. Empty asks for none, so
    /// the signer's default applies.
    pub profile: String,
    /// How often the current certificate is looked at, and the longest wait
    /// between two attempts after a failure.
    pub check_interval: ConfigDuration,
}

impl ListenerAcmeConfig {
    /// Whether the listener's certificate is managed at all.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.endpoint.is_empty()
    }
}

impl Default for ListenerAcmeConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            identifiers: Vec::new(),
            profile: String::new(),
            check_interval: ConfigDuration::from_secs(3_600),
        }
    }
}
/// The web admin interface: a **second listener**, on its own socket, serving
/// no ACME.
///
/// Process-wide, not per-endpoint -- an operator manages every endpoint this
/// process serves, so there is no `[endpoints.<name>].admin` and this is not in
/// `ENDPOINT_SECTIONS`.
///
/// Off by default. A certificate authority should not grow a management
/// surface because somebody upgraded it.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    pub enabled: bool,
    /// Loopback on purpose. This listener has no admission control, filters
    /// nothing until [`AdminConfig::filter`] names a rule, and until
    /// [`AdminTlsConfig::enabled`] is set, has no transport security either. `webadmin::check_config` refuses to start on
    /// a non-loopback bind while TLS is off.
    pub bind_address: String,
    /// The origin the panel is reached at. Load-bearing three times over: the
    /// CSRF origin check compares against it, a generated self-signed
    /// certificate takes its host, and the pages will build absolute URLs from
    /// it -- exactly as `server.base_url` does for the ACME listener.
    pub base_url: String,
    /// Absolute session lifetime. Never extended by activity: past it, the
    /// operator signs in again.
    pub session_ttl: ConfigDuration,
    /// Idle session lifetime, advanced on use (at most once a minute, so a
    /// polling page is not a stream of database writes).
    pub session_idle_timeout: ConfigDuration,
    /// Failed logins allowed from one address per window, then `429` with a
    /// `Retry-After`. The password hash is deliberately expensive, so this is
    /// an availability control as much as a credential one.
    pub login_max_attempts: u32,
    pub login_window: ConfigDuration,
    /// Require a second factor of every operator.
    ///
    /// What this changes is the operator who has **none**: with it on, their
    /// next sign-in lands on the enrolment page and their session stays
    /// `pending_mfa` until they finish. An operator who already has a factor is
    /// challenged whether this is set or not -- the flag governs enrolment, not
    /// enforcement.
    ///
    /// Deliberately *not* "refuse a password-only login": enrolling needs a
    /// session and a session would then need a factor, so setting this on a
    /// panel with no enrolled operator would brick it, with no way in to fix it.
    ///
    /// Does not retroactively end sessions that predate it. The lever that does
    /// is `acme-proxy admin session revoke --all`.
    pub require_mfa: bool,
    /// Largest admin request body -- a small JSON object or a form.
    pub max_body_bytes: usize,
    /// Ceiling on `?limit=` for the list endpoints.
    pub page_size_max: i64,
    /// Override individual page templates on disk, mirroring
    /// `notify.template_dir`. Empty means the compiled-in defaults.
    pub template_dir: String,
    pub tls: AdminTlsConfig,
    /// Where web-admin operator security events (a sign-in from an unfamiliar
    /// address, a refused second factor, a lockout, a credential change --
    /// ASVS V6.3.5 / V6.3.7) are sent. Same shape as the per-endpoint
    /// `[notify]`, but process-wide and email delivery goes to each operator's
    /// own `contact_email`. Disabled (empty `enabled`) by default, and only
    /// built at all when `admin.enabled`.
    pub notify: super::NotifyConfig,
    /// Who may reach this listener: the `[filter]` policy engine, evaluated at
    /// the connection stage on every request, `/health` included.
    ///
    /// Its own section rather than an inheritance of the global `[filter]`:
    /// that one is the ACME endpoints' base, and a panel that silently took the
    /// ACME policy would be refused or opened by an edit made for another
    /// listener. Empty (no `rules`) filters nothing, as `[filter]` does.
    /// `webadmin::check_config` refuses a rule that cannot decide at the
    /// connection stage, since no identifier is ever asked about here.
    pub filter: super::FilterConfig,
    /// Who may sign in, and who vouches for them: the local password realm,
    /// OpenID Connect providers, LDAP directories. See [`super::AdminAuthConfig`].
    pub auth: super::AdminAuthConfig,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: "127.0.0.1:3001".to_string(),
            base_url: "http://localhost:3001".to_string(),
            session_ttl: ConfigDuration::from_secs(43_200),
            session_idle_timeout: ConfigDuration::from_secs(3_600),
            login_max_attempts: 5,
            login_window: ConfigDuration::from_secs(300),
            require_mfa: false,
            max_body_bytes: 64 * 1024,
            page_size_max: 200,
            template_dir: String::new(),
            tls: AdminTlsConfig::default(),
            notify: super::NotifyConfig::default(),
            filter: super::FilterConfig::default(),
            auth: super::AdminAuthConfig::default(),
        }
    }
}
/// HTTPS termination for the admin listener.
///
/// Same shape and same one-listener-not-two semantics as [`TlsConfig`], with
/// its own certificate paths so the two listeners cannot be made to share one
/// by accident. A separate type rather than a reuse of `TlsConfig` because the
/// defaults differ and `config.toml.example` documents each key against its
/// own default.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AdminTlsConfig {
    pub enabled: bool,
    pub cert_path: String,
    pub key_path: String,
    pub handshake_timeout: ConfigDuration,
    /// See [`TlsConfig::acme`].
    pub acme: ListenerAcmeConfig,
}

impl Default for AdminTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_path: "admin.pem".to_string(),
            key_path: "admin.key".to_string(),
            handshake_timeout: ConfigDuration::from_millis(10_000),
            acme: ListenerAcmeConfig::default(),
        }
    }
}
/// Nonce expiration and validation configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct NonceConfig {
    pub ttl: ConfigDuration,
}

impl Default for NonceConfig {
    fn default() -> Self {
        Self {
            ttl: ConfigDuration::from_secs(300),
        }
    }
}
/// Logging and tracing configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub filter: String,
    pub json_format: bool,
    /// Where records are written: `stdout` or `stderr`. Anything else is a
    /// startup error.
    ///
    /// `stdout` is the default and is load-bearing beyond taste: the end-to-end
    /// suite gates container readiness on `server_startup` appearing there.
    pub target: String,
    /// ANSI colour in the human-readable format. Ignored under `json_format`.
    pub ansi: bool,
    /// Span lifecycle records: `none`, `close` or `full`. `close` is the useful
    /// one — it emits a record per span as it closes, carrying the time spent
    /// busy and idle inside it.
    pub span_events: String,
    /// JSON only: lift a record's own fields to the top level instead of
    /// nesting them under `fields`. What most log pipelines want, but it can
    /// collide with the format's reserved keys, so it is not the default.
    pub flatten_event: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            filter: "acme_proxy=info".to_string(),
            json_format: false,
            target: "stdout".to_string(),
            ansi: true,
            span_events: "none".to_string(),
            flatten_event: false,
        }
    }
}
/// Order object configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OrderConfig {
    pub validity: ConfigDuration,
    /// Most identifiers one `newOrder` may name.
    ///
    /// The only other bound is `server.max_body_bytes` (128 KiB), which at the
    /// ~30 bytes an identifier costs lets a single request ask for some four
    /// thousand names — and each one becomes an authorization plus a challenge
    /// per offered type, all inserted in **one** transaction. SQLite has a
    /// single writer, so that transaction stalls every other write in the
    /// process for as long as it runs, and the response is four thousand
    /// authorization URLs.
    ///
    /// 100 is what Let's Encrypt allows, and is far above what a real client
    /// asks for; the point is a ceiling, not a policy. A refusal is
    /// `malformed`, not `rateLimited` — the order is malformed for this server
    /// whenever it is sent, and §6.6's retry-later reading would be a lie.
    pub max_identifiers: usize,
    /// How long an order is kept after it expires, before the retention sweep
    /// deletes it. `0` keeps everything for ever.
    ///
    /// Nothing pruned `orders` before this, so the table and the
    /// `authorizations` and `challenges` that cascade from it grew for the life
    /// of a deployment — one order plus N authorizations plus N×M challenges
    /// per `newOrder`, on a default configuration where `newAccount` is open to
    /// anyone.
    ///
    /// **A `valid` order is never swept, whatever its age.** Its row is what
    /// `revokeCert` and the CRL find a certificate by serial through, and what
    /// RFC 9773 renewal information is derived from; deleting one would make an
    /// issued certificate unrevokable. Only orders that ended some other way —
    /// `invalid`, or abandoned `pending`/`ready`/`processing` — are eligible,
    /// and only once their own `expires` is `retention` behind, at which
    /// point no client can act on them either.
    ///
    /// Per-endpoint like the rest of `[order]`: the sweep is one handler that
    /// applies each mounted endpoint's own value to that endpoint's rows.
    pub retention: ConfigDuration,
}

impl Default for OrderConfig {
    fn default() -> Self {
        Self {
            validity: ConfigDuration::from_secs(604800),
            max_identifiers: 100,
            retention: ConfigDuration::from_days(30),
        }
    }
}
/// The optional `meta` members of the directory object (RFC 8555 §7.1.1).
///
/// All empty by default, and an empty field is omitted rather than sent blank:
/// §7.1.1 makes every one optional, and advertising `"website": ""` says less
/// than saying nothing.
///
/// `terms_of_service` is the one with teeth. Setting it turns on §7.3.3's
/// agreement requirement — `newAccount` then refuses a request that does not
/// carry `termsOfServiceAgreed: true` — so it is not merely cosmetic, and
/// leaving it unset (the default) keeps today's behaviour exactly.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct MetaConfig {
    /// A URL identifying the current terms of service.
    pub terms_of_service: String,
    /// An HTTP or HTTPS URL locating a website providing more information
    /// about the ACME server.
    pub website: String,
    /// The hostnames this CA recognizes in CAA records (RFC 8555 §7.1.1).
    /// Advertised only; this server does not itself check CAA.
    #[serde(deserialize_with = "string_list")]
    pub caa_identities: Vec<String>,
}
