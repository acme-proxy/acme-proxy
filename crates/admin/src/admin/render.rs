//! The JSON renderings, shared by both front ends.
//!
//! One shape per admin resource, and **the boundary this module exists to
//! hold**: everything here is read by the CLI's `--json` branches *and* by
//! `crates/admin/src/webadmin/`, so a change is a change to a wire format two callers parse.
//! The human-readable renderings are the CLI's alone and live in
//! `cli::render`, which is where colour is woven in — none of it can
//! reach this file, so `--json` output stays byte-identical whatever the
//! terminal is.
//!
//! Each surfaces the admin-only fields the ACME wire format deliberately does
//! not carry (an order's revocation, an account's traceability columns), and
//! each **omits** rather than nulls an absent one, so a template asking
//! `{% if account.createdIp %}` is asking the question it looks like it is
//! asking.

use base64::prelude::*;
use serde_json::Value;
use uuid::Uuid;

use crate::admin::ops::{JobDetail, OrderDetail, UpstreamOrderDetail};
use acme_proxy_core::datetime::rfc3339;
use acme_proxy_store::account::Account;
use acme_proxy_store::account::pubkey_fingerprint;
use acme_proxy_store::admin_session::AdminSession;
use acme_proxy_store::admin_user::AdminUser;
use acme_proxy_store::eab::Eab;
use acme_proxy_store::expiring::ExpiringEntry;
use acme_proxy_store::job::Job;
use acme_proxy_store::order::Order;
use acme_proxy_store::upstream_order::UpstreamOrderRow;

use acme_proxy_core::routes::endpoint_base_url;

/// The envelope every paged listing answers with, on both front ends:
/// `{items, total, limit, offset}`, where `total` is the count the same filters
/// match **unpaged**. One builder, so the CLI's `--json` and `/api` stay member
/// for member the same shape — a script should not have to learn one for the
/// shell and another for the API.
#[must_use]
pub fn render_page_json(items: Vec<Value>, total: i64, limit: i64, offset: i64) -> Value {
    serde_json::json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })
}

/// An operator's second-factor state: never the secret and never a code, only
/// whether one exists and how many recovery codes are left. What `GET
/// /api/mfa` answers, what the account page renders, and the body of `admin
/// user totp status --json`.
#[must_use]
pub fn render_totp_status_json(user: &AdminUser, recovery_codes_remaining: i64) -> Value {
    serde_json::json!({
        "totpEnabled": user.has_totp(),
        "enrolmentPending": user.has_pending_totp(),
        "recoveryCodesRemaining": recovery_codes_remaining,
    })
}

/// JSON representation for account admin display.
///
/// The traceability members are admin-only: [`Account::to_json`] is the RFC 8555
/// object and deliberately carries none of them. Each is **omitted** rather than
/// rendered as `null` when the column is unset, so a template asking `{% if
/// account.createdIp %}` is asking the question it looks like it is asking.
#[must_use]
pub fn render_account_json(account: &Account, base_url: &str) -> Value {
    let mut object = account
        .to_json(&endpoint_base_url(base_url, &account.endpoint))
        .as_object()
        .cloned()
        .unwrap_or_default();
    object.insert("id".to_string(), Value::String(account.id.to_string()));
    object.insert(
        "endpoint".to_string(),
        Value::String(account.endpoint.clone()),
    );
    object.insert(
        "createdAt".to_string(),
        Value::String(rfc3339(account.created_at)),
    );
    object.insert(
        "pubkeyFingerprint".to_string(),
        Value::String(pubkey_fingerprint(&account.pubkey)),
    );
    // Whether acme-proxy itself holds this account, to renew a listener's TLS
    // certificate: always present, so a script can filter on it.
    object.insert("listener".to_string(), Value::Bool(account.listener));
    // The credential the account registered under, which may since have been
    // deleted: a kid, not a promise that `GET /api/eab/{kid}` answers.
    if let Some(kid) = account.eab_kid {
        object.insert("eabKid".to_string(), Value::String(kid.to_string()));
    }
    if let Some(seen) = account.last_seen_at {
        object.insert("lastSeenAt".to_string(), Value::String(rfc3339(seen)));
    }
    for (key, value) in [
        ("createdIp", account.created_ip.as_ref()),
        ("createdPtr", account.created_ptr.as_ref()),
        ("lastSeenIp", account.last_seen_ip.as_ref()),
        ("lastSeenPtr", account.last_seen_ptr.as_ref()),
    ] {
        if let Some(value) = value {
            object.insert(key.to_string(), Value::String(value.clone()));
        }
    }
    Value::Object(object)
}

/// JSON representation for order admin display.
#[must_use]
pub fn render_order_json(order: &Order, base_url: &str, authz_ids: &[Uuid]) -> Value {
    let mut object = order
        .to_json(&endpoint_base_url(base_url, &order.endpoint), authz_ids)
        .as_object()
        .cloned()
        .unwrap_or_default();
    object.insert("id".to_string(), Value::String(order.id.to_string()));
    object.insert(
        "endpoint".to_string(),
        Value::String(order.endpoint.clone()),
    );
    // Admin-only, like `id` and `endpoint`: the ACME order object deliberately
    // never names its account, but an operator looking at an order almost
    // always wants to get to the account behind it, and without this neither
    // front end can offer that link.
    object.insert(
        "accountId".to_string(),
        Value::String(order.account_id.to_string()),
    );
    object.insert(
        "createdAt".to_string(),
        Value::String(rfc3339(order.created_at)),
    );
    // The leaf's serial, admin-only for `accountId`'s reason and absent from
    // every rendering until now — while `audit list --cert-serial` and
    // `GET /api/audit?certSerial=` both filter on it, so an operator could
    // search the trail by a value nothing would tell them. Omitted rather than
    // nulled: an unissued order has no serial, which is a different statement
    // from an empty one. `render_expiring_json` below deliberately keeps its
    // `unwrap_or_default()` — that shape is the digest's own, member for
    // member, and is not this one.
    if let Some(serial) = order.cert_serial.as_ref() {
        object.insert("certSerial".to_string(), Value::String(serial.clone()));
    }
    // The leaf's own expiry, and admin-only for `accountId`'s reason: RFC 8555
    // gives the order object no member for it, and the `notAfter` already in
    // there from `to_json` is the *requested* §7.4 window, which is a different
    // question with a confusingly similar name. Omitted rather than nulled,
    // like every other member here — a row issued before the column existed has
    // nothing to say yet, and the negative sentinel means the chain would not
    // parse, which is not a date to render.
    if let Some(not_after) = order.cert_not_after.filter(|value| *value >= 0) {
        object.insert(
            "certNotAfter".to_string(),
            Value::String(rfc3339(not_after)),
        );
    }
    if let Some(revoked_at) = order.revoked_at {
        object.insert("revokedAt".to_string(), Value::String(rfc3339(revoked_at)));
        if let Some(reason) = order.revocation_reason {
            object.insert("revocationReason".to_string(), Value::from(reason));
        }
    }
    Value::Object(object)
}

/// `order show --json` JSON output.
#[must_use]
pub fn render_order_detail_json(detail: &OrderDetail, base_url: &str) -> Value {
    let authz_ids: Vec<Uuid> = detail.authorizations.iter().map(|(a, _)| a.id).collect();
    let endpoint_base = endpoint_base_url(base_url, &detail.order.endpoint);
    let authorizations: Vec<Value> = detail
        .authorizations
        .iter()
        .map(|(a, c)| a.to_json(&endpoint_base, c))
        .collect();
    let mut order = render_order_json(&detail.order, base_url, &authz_ids);
    // The issued chain itself, admin-only and **detail-only**.
    //
    // `certificate` beside it is the ACME *URL*, reachable only by signed
    // POST-as-GET — a browser following it gets nothing, so on its own it is a
    // dead string on the order card. The PEM is the thing an operator actually
    // wants, and it is already in the row.
    //
    // Deliberately not in `render_order_json`, which also renders every row of
    // every listing: a page of fifty orders would carry fifty chains for a
    // field no list can show.
    if let (Some(object), Some(pem)) = (order.as_object_mut(), detail.order.certificate.as_ref()) {
        object.insert("certificatePem".to_string(), Value::String(pem.clone()));
    }

    let mut root = serde_json::Map::new();
    root.insert("order".to_string(), order);
    root.insert("authorizations".to_string(), Value::Array(authorizations));
    Value::Object(root)
}

/// One background job, for `acme-proxy jobs list/show` and `GET /api/jobs`.
///
/// `payload` is echoed verbatim — it is the subject's identity (an order id, an
/// endpoint name), never a secret, which the migration guarantees so an operator
/// can read the table with `sqlite3`. Every optional member is **omitted** when
/// absent, never nulled; `lastError` is text a far end wrote, so a web surface
/// must escape it (the `.html` templates do).
#[must_use]
pub fn render_job_json(job: &Job) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("id".to_string(), Value::String(job.id.to_string()));
    object.insert("kind".to_string(), Value::String(job.kind.clone()));
    object.insert("dedupKey".to_string(), Value::String(job.dedup_key.clone()));
    object.insert("payload".to_string(), job.payload.clone());
    object.insert("status".to_string(), Value::String(job.status.clone()));
    object.insert("runAt".to_string(), Value::String(rfc3339(job.run_at)));
    object.insert("attempts".to_string(), Value::from(job.attempts));
    object.insert("maxAttempts".to_string(), Value::from(job.max_attempts));
    if let Some(deadline) = job.deadline {
        object.insert("deadline".to_string(), Value::String(rfc3339(deadline)));
    }
    if let Some(lease_until) = job.lease_until {
        object.insert(
            "leaseUntil".to_string(),
            Value::String(rfc3339(lease_until)),
        );
    }
    if let Some(owner) = job.lease_owner.as_ref() {
        object.insert("leaseOwner".to_string(), Value::String(owner.clone()));
    }
    if let Some(error) = job.last_error.as_ref() {
        object.insert("lastError".to_string(), Value::String(error.clone()));
    }
    object.insert(
        "createdAt".to_string(),
        Value::String(rfc3339(job.created_at)),
    );
    object.insert(
        "updatedAt".to_string(),
        Value::String(rfc3339(job.updated_at)),
    );
    Value::Object(object)
}

/// One relay `upstream_orders` row joined to its local order, for
/// `acme-proxy upstream order list/show` and `GET /api/upstream-orders`.
///
/// **Never carries `csrDer`** — `UpstreamOrderRow` has no such field by
/// design. `error` and `userAgent` are untrusted (the upstream CA and the
/// finalize client wrote them); every optional member is omitted when absent.
#[must_use]
pub fn render_upstream_order_json(row: &UpstreamOrderRow) -> Value {
    let mut object = serde_json::Map::new();
    object.insert(
        "orderId".to_string(),
        Value::String(row.order_id.to_string()),
    );
    object.insert("endpoint".to_string(), Value::String(row.endpoint.clone()));
    object.insert(
        "accountId".to_string(),
        Value::String(row.account_id.to_string()),
    );
    object.insert("status".to_string(), Value::String(row.status.clone()));
    object.insert(
        "localStatus".to_string(),
        Value::String(row.local_status.as_str().to_string()),
    );
    object.insert(
        "localExpires".to_string(),
        Value::String(rfc3339(row.local_expires)),
    );
    object.insert(
        "identifiers".to_string(),
        serde_json::to_value(&row.identifiers).unwrap_or(Value::Null),
    );
    object.insert(
        "upstreamOrderUrl".to_string(),
        Value::String(row.upstream_order_url.clone()),
    );
    if let Some(url) = row.upstream_finalize_url.as_ref() {
        object.insert(
            "upstreamFinalizeUrl".to_string(),
            Value::String(url.clone()),
        );
    }
    if let Some(url) = row.upstream_certificate_url.as_ref() {
        object.insert(
            "upstreamCertificateUrl".to_string(),
            Value::String(url.clone()),
        );
    }
    if let Some(error) = row.error.as_ref() {
        object.insert("error".to_string(), Value::String(error.clone()));
    }
    if let Some(ip) = row.client_ip.as_ref() {
        object.insert("clientIp".to_string(), Value::String(ip.clone()));
    }
    if let Some(ptr) = row.client_ptr.as_ref() {
        object.insert("clientPtr".to_string(), Value::String(ptr.clone()));
    }
    if let Some(ua) = row.user_agent.as_ref() {
        object.insert("userAgent".to_string(), Value::String(ua.clone()));
    }
    if let Some(request_id) = row.request_id.as_ref() {
        object.insert("requestId".to_string(), Value::String(request_id.clone()));
    }
    object.insert(
        "createdAt".to_string(),
        Value::String(rfc3339(row.created_at)),
    );
    object.insert(
        "updatedAt".to_string(),
        Value::String(rfc3339(row.updated_at)),
    );
    Value::Object(object)
}

/// `jobs show --json` / `GET /api/jobs/{id}` — the job plus, for a relay
/// issuance, the `upstream_orders` row it drives.
#[must_use]
pub fn render_job_detail_json(detail: &JobDetail) -> Value {
    let mut object = render_job_json(&detail.job)
        .as_object()
        .cloned()
        .unwrap_or_default();
    if let Some(upstream) = detail.upstream_order.as_ref() {
        object.insert(
            "upstreamOrder".to_string(),
            render_upstream_order_json(upstream),
        );
    }
    Value::Object(object)
}

/// `upstream order show --json` / `GET /api/upstream-orders/{id}` — the row
/// plus the most recent relay job for it, live or terminal.
#[must_use]
pub fn render_upstream_order_detail_json(detail: &UpstreamOrderDetail) -> Value {
    let mut object = render_upstream_order_json(&detail.upstream_order)
        .as_object()
        .cloned()
        .unwrap_or_default();
    if let Some(job) = detail.job.as_ref() {
        object.insert("job".to_string(), render_job_json(job));
    }
    Value::Object(object)
}

/// One row of the expiry list: `GET /api/expiring`, `/ui/expiring` and
/// `order list --expiring-in --json`.
///
/// A shape of its own rather than [`render_order_json`] plus two members, for
/// two reasons. That renderer takes `authz_ids`, which no expiry view shows and
/// which would be a query per row to supply; and this shape is deliberately the
/// digest's own (`acme_proxy_jobs::notify::ExpiringCertificate`), so the mail, the page,
/// the API and the terminal all describe an expiring certificate the same way.
///
/// `supersededBy` is **omitted** when nothing has replaced this certificate,
/// like every other absent member here — and an operator scanning the list is
/// looking for exactly the rows where it is absent, so `null` would be a value
/// where the question is presence.
#[must_use]
pub fn render_expiring_json(entry: &ExpiringEntry) -> Value {
    let order = &entry.order;
    let mut object = serde_json::Map::new();
    object.insert("orderId".to_string(), Value::String(order.id.to_string()));
    object.insert(
        "endpoint".to_string(),
        Value::String(order.endpoint.clone()),
    );
    object.insert(
        "accountId".to_string(),
        Value::String(order.account_id.to_string()),
    );
    object.insert(
        "certSerial".to_string(),
        Value::String(order.cert_serial.clone().unwrap_or_default()),
    );
    object.insert(
        "identifiers".to_string(),
        Value::Array(
            order
                .identifiers
                .iter()
                .map(|identifier| Value::String(identifier.value.clone()))
                .collect(),
        ),
    );
    object.insert(
        "notAfter".to_string(),
        Value::String(rfc3339(order.cert_not_after.unwrap_or_default())),
    );
    object.insert(
        "daysRemaining".to_string(),
        Value::from(entry.days_remaining),
    );
    object.insert(
        "secondsRemaining".to_string(),
        Value::from(entry.seconds_remaining),
    );
    // `12d`, `5h`, `40m`: a short-lived certificate is "0 days" all its life.
    object.insert(
        "remaining".to_string(),
        Value::String(acme_proxy_store::expiring::short_duration(
            entry.seconds_remaining,
        )),
    );
    object.insert(
        "urgency".to_string(),
        Value::String(entry.urgency().as_str().to_string()),
    );
    if let Some(lifetime) = entry.lifetime_seconds {
        object.insert("lifetimeSeconds".to_string(), Value::from(lifetime));
    }
    if let Some(superseded) = &entry.superseded_by {
        object.insert(
            "supersededBy".to_string(),
            serde_json::json!({
                "orderId": superseded.order_id,
                "certSerial": superseded.cert_serial,
                "notAfter": rfc3339(superseded.not_after),
                "via": superseded.via,
            }),
        );
    }
    Value::Object(object)
}

/// `eab list --json` / `eab show --json`.
#[must_use]
pub fn render_eab_json(eab: &Eab) -> Value {
    eab.to_json()
}

/// `eab create` JSON output (includes secret).
#[must_use]
pub fn render_eab_created_json(eab: &Eab) -> Value {
    let mut object = eab.to_json().as_object().cloned().unwrap_or_default();
    object.insert(
        "hmacKey".to_string(),
        Value::String(BASE64_URL_SAFE_NO_PAD.encode(&eab.secret)),
    );
    Value::Object(object)
}

/// `admin user list --json`.
///
/// A straight pass-through: unlike an account or an order, an operator has no
/// ACME wire form to augment -- [`AdminUser::to_json`] is already the only
/// representation, and it is the one that omits the password hash.
#[must_use]
pub fn render_admin_user_json(user: &AdminUser) -> Value {
    user.to_json()
}

/// `admin user show --json`: the listing shape plus the two members that cost a
/// query.
///
/// [`render_order_detail_json`]'s arrangement, and for its reason.
/// `enrolmentPending` distinguishes the state a listing cannot show --
/// "enrolment started, never confirmed" behaves exactly like "no factor" at the
/// login prompt, so an operator who believes they enrolled has no other way to
/// find out -- and `recoveryCodesRemaining` is a `COUNT` on a second table,
/// which a page of fifty operators should not pay fifty times.
#[must_use]
pub fn render_admin_user_detail_json(user: &AdminUser, recovery_codes_remaining: i64) -> Value {
    let mut object = render_admin_user_json(user)
        .as_object()
        .cloned()
        .unwrap_or_default();
    object.insert(
        "enrolmentPending".to_string(),
        Value::Bool(user.has_pending_totp()),
    );
    object.insert(
        "recoveryCodesRemaining".to_string(),
        Value::from(recovery_codes_remaining),
    );
    Value::Object(object)
}

/// `admin session list --json`.
#[must_use]
pub fn render_admin_session_json(session: &AdminSession) -> Value {
    session.to_json()
}

/// A session listing plus one member no CLI rendering needed: whether this row
/// *is* the caller's own live session.
///
/// [`render_admin_user_detail_json`]'s arrangement -- the listing shape, cloned
/// and extended, never the reverse. `current_token_hash` is the caller's own
/// session (never a session being looked *at*, which never has this member's
/// answer be true of itself in a useful way), so the web panel's own sessions
/// card can badge or relabel the row that revoking would sign the viewer out
/// of, without teaching [`AdminSession`] anything about who is asking.
#[must_use]
pub fn render_admin_session_detail_json(session: &AdminSession, current_token_hash: &str) -> Value {
    let mut object = render_admin_session_json(session)
        .as_object()
        .cloned()
        .unwrap_or_default();
    object.insert(
        "current".to_string(),
        Value::Bool(session.token_hash == current_token_hash),
    );
    Value::Object(object)
}

/// `nonce count --json` and `GET /api/nonces`.
///
/// A count and nothing else: a nonce is a bearer credential until it is
/// consumed, so listing values would put live ones on a screen. The count is
/// the useful part -- it should sit near the request rate times the TTL, and a
/// number far above that says the reaper is not running, which is why the TTL
/// travels beside it rather than leaving the reader to go and look it up.
#[must_use]
pub fn render_nonce_stats_json(count: i64, ttl_seconds: u64) -> Value {
    serde_json::json!({
        "count": count,
        "ttlSeconds": ttl_seconds,
    })
}

/// One ACME endpoint, as every surface describes it.
///
/// The two front ends reach this from opposite directions, and the difference
/// is real rather than an implementation detail. `GET /api/endpoints` and
/// `/ui/endpoints` build it from a **mounted** [`acme_proxy_protocol::endpoint::Endpoint`], so
/// they describe what this process is actually serving; `acme-proxy endpoint
/// list` builds it from the configuration, because the alternative is
/// `server::endpoint::build_all`, which constructs signer backends -- generating a CA
/// key and contacting a relay upstream for a read-only listing. That is `filter
/// show`'s split exactly: the panel serves the live thing, the terminal
/// rebuilds one, and between an edit and its `SIGHUP` the two legitimately
/// disagree.
pub struct EndpointSummary {
    pub name: String,
    pub base_url: String,
    pub challenge_bypass: bool,
    pub eab_enabled: bool,
    /// What signs for it, from its configuration.
    pub signer: SignerSummary,
    /// The listeners whose own certificate this endpoint issues
    /// (`[server.tls.acme]`, `[admin.tls.acme]`): `"server"`, `"admin"`.
    pub listeners: Vec<&'static str>,
}

/// What an endpoint's signer is, as an operator reads it off a listing.
///
/// **From the configuration, for both front ends.** A mounted endpoint carries
/// only its signer's read side, and a relay's offered profiles come from its
/// upstream's directory: a listing that asked would contact the upstream (and
/// wait on it when it is down) to draw a table. So this is what is
/// *configured* -- a relay's profiles are "relayed" unless one is forced.
///
/// **Never a credential.** No key path, no token, no TSIG secret, no EAB
/// key: a provider and a zone say where records go, and an upstream's URL is
/// shown without any `user:password@` it was written with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerSummary {
    /// `local_ca`, `relay` or `custom`.
    pub backend: String,
    /// The leaf lifetime set on the backend, as written (`"30d"`). For a
    /// relay, only when it asks the upstream for one.
    pub leaf_validity: Option<String>,
    /// A local CA's profiles: `(name, description, leaf_validity)`.
    pub profiles: Vec<(String, String, String)>,
    /// A local CA's default profile.
    pub default_profile: Option<String>,
    /// The one profile a relay forces.
    pub forced_profile: Option<String>,
    /// A relay's upstream directory.
    pub upstream: Option<String>,
    /// A relay's challenge strategy: `bypass`, `http01` or `dns01`.
    pub challenge_strategy: Option<String>,
    /// A relay `dns01` strategy's provider.
    pub dns_provider: Option<String>,
    /// The zone a relay `dns01` strategy writes: the alias zone when one is
    /// set, else `rfc2136.zone`.
    pub dns_zone: Option<String>,
}

impl SignerSummary {
    /// The summary of `signer`.
    #[must_use]
    pub fn from_config(signer: &acme_proxy_core::config::SignerConfig) -> Self {
        let set = |value: &str| (!value.trim().is_empty()).then(|| value.trim().to_string());
        let mut summary = Self {
            backend: signer.backend.clone(),
            ..Self::default()
        };
        match signer.backend.as_str() {
            "local_ca" => {
                let ca = &signer.local_ca;
                summary.leaf_validity = Some(ca.leaf_validity.to_string());
                summary.profiles = ca
                    .profiles
                    .iter()
                    .map(|(name, profile)| {
                        (
                            name.clone(),
                            profile.description.clone(),
                            profile.leaf_validity.to_string(),
                        )
                    })
                    .collect();
                summary.default_profile = set(&ca.default_profile);
            }
            "relay" => {
                let relay = &signer.relay;
                summary.leaf_validity =
                    (!relay.leaf_validity.is_zero()).then(|| relay.leaf_validity.to_string());
                summary.forced_profile = set(&relay.profile);
                summary.upstream = set(&without_userinfo(&relay.directory_url));
                summary.challenge_strategy = set(&relay.challenge_strategy);
                if relay.challenge_strategy == "dns01" {
                    let dns01 = &relay.dns01;
                    summary.dns_provider = set(&dns01.provider);
                    summary.dns_zone = set(&dns01.challenge_alias).or_else(|| {
                        (dns01.provider == "rfc2136")
                            .then(|| set(&dns01.rfc2136.zone))
                            .flatten()
                    });
                }
            }
            _ => {}
        }
        summary
    }
}

/// `url` without a `user:password@` in its authority.
fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// The listeners of `config` whose certificate `endpoint` issues.
fn listeners_of(config: &acme_proxy_core::config::Config, endpoint: &str) -> Vec<&'static str> {
    [
        ("server", &config.server.tls.acme.endpoint),
        ("admin", &config.admin.tls.acme.endpoint),
    ]
    .into_iter()
    .filter(|(_, issuer)| issuer.as_str() == endpoint)
    .map(|(listener, _)| listener)
    .collect()
}

impl EndpointSummary {
    /// An endpoint this process is serving. The signer half comes from
    /// `config`, the generation it was built from; see [`SignerSummary`].
    /// Resolving it runs `Config::resolve_endpoints`, which is pure and
    /// in-memory.
    #[must_use]
    pub fn mounted(
        endpoint: &acme_proxy_protocol::endpoint::Endpoint,
        config: &acme_proxy_core::config::Config,
    ) -> Self {
        let signer = config
            .resolve_endpoints()
            .ok()
            .and_then(|resolved| {
                resolved
                    .into_iter()
                    .find(|configured| configured.name == endpoint.name)
            })
            .map_or_else(
                // Not in the resolved set: an endpoint mounted by hand (a
                // test harness). The global `[signer]` is what every endpoint
                // overlays, so it is the nearest true answer.
                || SignerSummary::from_config(&config.signer),
                |configured| SignerSummary::from_config(&configured.sections.signer),
            );
        Self {
            name: endpoint.name.clone(),
            base_url: endpoint.base_url.clone(),
            challenge_bypass: endpoint.challenges.is_bypassed(),
            eab_enabled: endpoint.eab.enabled,
            signer,
            listeners: listeners_of(config, &endpoint.name),
        }
    }

    /// An endpoint this configuration would mount.
    ///
    /// `Config::resolve_endpoints` has already dropped anything `enabled = false`
    /// on the caller's behalf, so this needs no filter of its own -- the list it
    /// is mapped over is already the mounted set, minus the fact of being
    /// mounted.
    #[must_use]
    pub fn configured(
        config: &acme_proxy_core::config::Config,
        endpoint: &acme_proxy_core::config::EndpointConfig,
    ) -> Self {
        Self {
            name: endpoint.name.clone(),
            base_url: endpoint_base_url(&config.server.base_url, &endpoint.name),
            challenge_bypass: endpoint.sections.challenge.bypass,
            eab_enabled: endpoint.sections.eab.enabled,
            signer: SignerSummary::from_config(&endpoint.sections.signer),
            listeners: listeners_of(config, &endpoint.name),
        }
    }

    /// Where a client fetches this endpoint's directory (RFC 8555 §7.1.1).
    #[must_use]
    pub fn directory_url(&self) -> String {
        format!("{}{}", self.base_url, acme_proxy_core::routes::DIRECTORY)
    }
}

/// `endpoint list --json`, `GET /api/endpoints` and `/ui/endpoints`.
///
/// `signer` carries only the members its backend has: absent, not `null`, as
/// everywhere in this API.
#[must_use]
pub fn render_endpoint_json(endpoint: &EndpointSummary) -> Value {
    let summary = &endpoint.signer;
    let mut signer = serde_json::Map::new();
    signer.insert(
        "backend".to_string(),
        Value::String(summary.backend.clone()),
    );
    let mut optional = |key: &str, value: &Option<String>| {
        if let Some(value) = value {
            signer.insert(key.to_string(), Value::String(value.clone()));
        }
    };
    optional("leafValidity", &summary.leaf_validity);
    optional("defaultProfile", &summary.default_profile);
    optional("forcedProfile", &summary.forced_profile);
    optional("upstream", &summary.upstream);
    optional("challengeStrategy", &summary.challenge_strategy);
    optional("dnsProvider", &summary.dns_provider);
    optional("dnsZone", &summary.dns_zone);
    if !summary.profiles.is_empty() {
        let profiles = summary
            .profiles
            .iter()
            .map(|(name, description, validity)| {
                serde_json::json!({
                    "name": name,
                    "description": description,
                    "leafValidity": validity,
                })
            })
            .collect();
        signer.insert("profiles".to_string(), Value::Array(profiles));
    }
    serde_json::json!({
        "name": endpoint.name,
        "baseUrl": endpoint.base_url,
        "directory": endpoint.directory_url(),
        "challengeBypass": endpoint.challenge_bypass,
        "eabEnabled": endpoint.eab_enabled,
        "signer": Value::Object(signer),
        "listeners": endpoint.listeners,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::admin::ops::load_order_detail;
    use acme_proxy_core::audit::ClientContext;
    use acme_proxy_core::identifier::Identifier;
    use acme_proxy_store::authz::Authorization;
    use acme_proxy_store::authz::Challenge;
    use acme_proxy_store::db::Database;
    use acme_proxy_store::status::OrderStatus;
    use acme_proxy_store::testutil::account_id;
    use acme_proxy_store::testutil::account_seen_from;
    use acme_proxy_store::testutil::admin_session_fixture;
    use acme_proxy_store::testutil::admin_user_fixture;
    use acme_proxy_store::testutil::client_context;
    use acme_proxy_store::testutil::job_fixture;
    use acme_proxy_store::testutil::order_fixture;
    use acme_proxy_store::testutil::upstream_order_row_fixture;

    use acme_proxy_core::config::{Config, ConfigDuration, LocalCaProfileConfig, SignerConfig};

    /// A local CA: its lifetime, its profiles in name order, its default.
    #[test]
    fn a_local_ca_summary_lists_its_profiles() {
        let mut signer = SignerConfig::default();
        signer.local_ca.leaf_validity = ConfigDuration::parse("30d").unwrap();
        for (name, validity) in [("shortlived", "6h"), ("classic", "30d")] {
            signer.local_ca.profiles.insert(
                name.to_string(),
                LocalCaProfileConfig {
                    description: format!("{name} certificates"),
                    leaf_validity: ConfigDuration::parse(validity).unwrap(),
                },
            );
        }
        signer.local_ca.default_profile = "classic".to_string();

        let json = render_endpoint_json(&EndpointSummary {
            name: "le".to_string(),
            base_url: "https://ca.example/endpoint/le".to_string(),
            challenge_bypass: false,
            eab_enabled: false,
            signer: SignerSummary::from_config(&signer),
            listeners: vec!["server"],
        });
        let signer = &json["signer"];
        assert_eq!(signer["backend"], "local_ca");
        assert_eq!(signer["leafValidity"], "30d");
        assert_eq!(signer["defaultProfile"], "classic");
        assert_eq!(signer["profiles"][0]["name"], "classic");
        assert_eq!(signer["profiles"][1]["name"], "shortlived");
        assert_eq!(signer["profiles"][1]["leafValidity"], "6h");
        assert_eq!(
            signer["profiles"][1]["description"],
            "shortlived certificates"
        );
        assert!(signer.get("upstream").is_none(), "a local CA has none");
        assert_eq!(json["listeners"], serde_json::json!(["server"]));
    }

    /// A relay says where it relays, how it proves control and where its
    /// records go, and nothing it authenticates with: every credential the
    /// configuration holds is set here, and none reaches the document.
    #[test]
    fn a_relay_summary_carries_no_credential() {
        let mut signer = SignerConfig {
            backend: "relay".to_string(),
            ..SignerConfig::default()
        };
        let relay = &mut signer.relay;
        relay.directory_url = "https://robot:hunter2@acme.example/directory".to_string();
        relay.challenge_strategy = "dns01".to_string();
        relay.profile = "shortlived".to_string();
        relay.leaf_validity = ConfigDuration::parse("7d").unwrap();
        relay.account_key_path = "/secret/account.key".to_string();
        relay.eab.kid = "kid-canary".to_string();
        relay.eab.hmac_key = "hmac-canary".to_string();
        relay.dns01.provider = "rfc2136".to_string();
        relay.dns01.rfc2136.zone = "acme.example.".to_string();
        relay.dns01.rfc2136.tsig_key_name = "tsig-name-canary.".to_string();
        relay.dns01.rfc2136.tsig_key_secret = "tsig-secret-canary".to_string();
        relay.dns01.rfc2136.tsig_key_secret_file = "/secret/tsig".to_string();
        relay.dns01.cloudflare.api_token = "cloudflare-canary".to_string();

        let summary = SignerSummary::from_config(&signer);
        let json = render_endpoint_json(&EndpointSummary {
            name: "le".to_string(),
            base_url: "https://ca.example/endpoint/le".to_string(),
            challenge_bypass: false,
            eab_enabled: false,
            signer: summary,
            listeners: vec![],
        });
        let signer = &json["signer"];
        assert_eq!(signer["backend"], "relay");
        assert_eq!(signer["upstream"], "https://acme.example/directory");
        assert_eq!(signer["challengeStrategy"], "dns01");
        assert_eq!(signer["forcedProfile"], "shortlived");
        assert_eq!(signer["leafValidity"], "7d");
        assert_eq!(signer["dnsProvider"], "rfc2136");
        assert_eq!(signer["dnsZone"], "acme.example.");

        let text = json.to_string();
        for secret in [
            "hunter2",
            "robot",
            "/secret/",
            "kid-canary",
            "hmac-canary",
            "tsig-name-canary",
            "tsig-secret-canary",
            "cloudflare-canary",
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
    }

    /// The alias zone is the one written to, so it wins over the provider's.
    /// A relay asking for no lifetime shows none; a non-dns01 one no provider.
    #[test]
    fn a_relay_summary_names_the_alias_zone_and_omits_what_is_unset() {
        let mut signer = SignerConfig {
            backend: "relay".to_string(),
            ..SignerConfig::default()
        };
        signer.relay.challenge_strategy = "dns01".to_string();
        signer.relay.dns01.challenge_alias = "alias.example.".to_string();
        signer.relay.dns01.rfc2136.zone = "lab.".to_string();
        let summary = SignerSummary::from_config(&signer);
        assert_eq!(summary.dns_zone.as_deref(), Some("alias.example."));
        assert_eq!(summary.leaf_validity, None);
        assert_eq!(summary.forced_profile, None);

        signer.relay.challenge_strategy = "http01".to_string();
        let summary = SignerSummary::from_config(&signer);
        assert_eq!(summary.dns_provider, None);
        assert_eq!(summary.dns_zone, None);

        signer.backend = "custom".to_string();
        assert_eq!(
            SignerSummary::from_config(&signer),
            SignerSummary {
                backend: "custom".to_string(),
                ..SignerSummary::default()
            }
        );
    }

    #[test]
    fn userinfo_is_dropped_from_the_authority_only() {
        assert_eq!(
            without_userinfo("https://u:p@host.example/dir"),
            "https://host.example/dir"
        );
        assert_eq!(
            without_userinfo("https://host.example/a@b"),
            "https://host.example/a@b"
        );
        assert_eq!(without_userinfo("not a url"), "not a url");
    }

    /// Each listener whose certificate the endpoint issues, and only those.
    #[test]
    fn listeners_are_the_ones_naming_the_endpoint() {
        let mut config = Config::default();
        config.server.tls.acme.endpoint = "le".to_string();
        config.admin.tls.acme.endpoint = "le".to_string();
        assert_eq!(listeners_of(&config, "le"), ["server", "admin"]);
        config.admin.tls.acme.endpoint = "internal".to_string();
        assert_eq!(listeners_of(&config, "le"), ["server"]);
        assert_eq!(listeners_of(&config, "internal"), ["admin"]);
        assert!(listeners_of(&config, "other").is_empty());
    }

    #[tokio::test]
    async fn render_account_json_includes_id_and_base_fields() {
        let db = Arc::new(Database::connect_in_memory().await.unwrap());
        let account = account_seen_from(
            &[1u8, 2, 3],
            &client_context(Some("203.0.113.7"), Some("host.example.com")),
            &db,
        )
        .await;

        let json = render_account_json(&account, "http://localhost:3000");
        assert_eq!(json["id"], account.id.to_string());
        assert_eq!(json["status"], "valid");
        assert!(
            json["orders"]
                .as_str()
                .unwrap()
                .contains(&account.id.to_string())
        );
        assert!(json["pubkeyFingerprint"].is_string());
        assert_eq!(json["createdIp"], "203.0.113.7");
        assert_eq!(json["createdPtr"], "host.example.com");
        assert_eq!(json["lastSeenIp"], "203.0.113.7");
        assert_eq!(json["lastSeenPtr"], "host.example.com");
        assert!(json["lastSeenAt"].as_str().unwrap().contains('T'));
        assert_eq!(
            json["listener"], false,
            "always present, false for a client's"
        );
    }

    /// Absent, not `null`: a template asking `{% if account.createdIp %}` must
    /// be asking the question it looks like it is asking.
    #[tokio::test]
    async fn render_account_json_omits_the_traceability_members_it_has_no_value_for() {
        let db = Arc::new(Database::connect_in_memory().await.unwrap());
        let account = account_seen_from(&[1u8, 2, 3], &ClientContext::default(), &db).await;

        let json = render_account_json(&account, "http://localhost:3000");
        let object = json.as_object().unwrap();
        for key in ["createdIp", "createdPtr", "lastSeenIp", "lastSeenPtr"] {
            assert!(!object.contains_key(key), "{key} in {json}");
        }
    }

    #[test]
    fn render_order_json_includes_id_and_authorizations() {
        let account = acme_proxy_store::id::mint();
        let authz = acme_proxy_store::id::mint();
        let order = order_fixture(account, OrderStatus::Pending);
        let json = render_order_json(&order, "http://localhost:3000", &[authz]);
        assert_eq!(json["id"], order.id.to_string());
        // Admin output is rendered against the *endpoint's* base URL, not the
        // server's: that is the URL the client was handed.
        assert_eq!(json["endpoint"], "default");
        // Admin-only, and absent from the ACME order object: without it
        // neither front end could link an order back to its account.
        assert_eq!(json["accountId"], account.to_string());
        assert_eq!(
            json["authorizations"],
            serde_json::json!([format!(
                "http://localhost:3000/endpoint/default/authz/{authz}"
            )])
        );
    }

    #[tokio::test]
    async fn render_order_detail_json_nests_authorizations_and_challenges() {
        let db = Arc::new(Database::connect_in_memory().await.unwrap());
        let acct = account_id(&db).await;
        let order = Order::create(
            "default",
            acct,
            vec![Identifier::dns("example.com")],
            acme_proxy_store::nonce::now_secs() + 3600,
            None,
            None,
            &db,
        )
        .await
        .unwrap();
        let authz = Authorization::create(
            order.id,
            Identifier::dns("example.com"),
            acme_proxy_store::nonce::now_secs() + 3600,
            &db,
        )
        .await
        .unwrap();
        Challenge::create(authz.id, "http-01", &db).await.unwrap();

        let detail = load_order_detail(order.id.to_string().as_str(), db)
            .await
            .unwrap()
            .unwrap();
        let json = render_order_detail_json(&detail, "http://localhost:3000");
        assert_eq!(json["order"]["id"], order.id.to_string());
        assert_eq!(json["authorizations"].as_array().unwrap().len(), 1);
        assert_eq!(
            json["authorizations"][0]["challenges"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn render_eab_created_json_includes_the_hmac_key_and_line_json_does_not() {
        let db = Arc::new(Database::connect_in_memory().await.unwrap());
        let eab = Eab::create(None, None, &db).await.unwrap();

        let created = render_eab_created_json(&eab);
        assert!(created["hmacKey"].is_string());

        let listed = render_eab_json(&eab);
        assert!(listed.get("hmacKey").is_none());
    }

    #[test]
    fn render_order_json_revoked_includes_reason_and_time() {
        let mut order = order_fixture(acme_proxy_store::id::mint(), OrderStatus::Valid);
        order.revoked_at = Some(1700000000);
        order.revocation_reason = Some(1);
        let json = render_order_json(&order, "http://localhost:3000", &[]);
        assert_eq!(json["revokedAt"].as_str().unwrap().len(), 20);
        assert_eq!(json["revocationReason"], 1);
    }

    #[test]
    fn render_order_json_carries_the_cert_serial_and_omits_it_when_unissued() {
        // The complaint this member answers: `audit list --cert-serial` and
        // `GET /api/audit?certSerial=` both filter on this value, and until now
        // no order rendering would tell an operator what it was.
        let mut order = order_fixture(acme_proxy_store::id::mint(), OrderStatus::Valid);
        order.cert_serial = Some("03a7f1c9".to_string());
        let json = render_order_json(&order, "http://localhost:3000", &[]);
        assert_eq!(json["certSerial"], "03a7f1c9");

        // Omitted, not nulled: an order that never issued has no serial, which
        // is a different statement from an empty one.
        let unissued = order_fixture(acme_proxy_store::id::mint(), OrderStatus::Pending);
        let json = render_order_json(&unissued, "http://localhost:3000", &[]);
        assert!(json.get("certSerial").is_none());
    }

    #[test]
    fn render_admin_user_json_omits_every_secret() {
        let mut user = admin_user_fixture();
        user.totp_secret = Some(vec![9, 9, 9]);
        let json = render_admin_user_json(&user);
        let rendered = json.to_string();
        assert!(!rendered.contains("pbkdf2"));
        assert!(!rendered.contains("totpSecret"));
        assert_eq!(json["username"], "alice");
        assert_eq!(json["totpEnabled"], true);
    }

    #[test]
    fn render_admin_session_json_omits_the_hash_and_the_csrf_token() {
        let json = render_admin_session_json(&admin_session_fixture());
        let rendered = json.to_string();
        assert!(!rendered.contains("0123456789abcdef0123456789abcdef"));
        assert!(!rendered.contains("the-csrf-token"));
        assert_eq!(json["id"], "01234567");
        assert_eq!(json["state"], "active");
    }

    #[test]
    fn render_admin_session_detail_json_marks_only_the_matching_hash() {
        let session = admin_session_fixture();
        let mine = render_admin_session_detail_json(&session, &session.token_hash);
        assert_eq!(mine["current"], true);
        // Everything the listing shape carries is still there.
        assert_eq!(mine["id"], "01234567");

        let someone_elses = render_admin_session_detail_json(&session, "a-different-hash");
        assert_eq!(someone_elses["current"], false);
    }

    // --- the job queue surface -------------------------------------------

    #[test]
    fn render_job_json_carries_the_payload_and_omits_absent_optionals() {
        let mut job = job_fixture();
        job.deadline = None;
        job.lease_until = None;
        job.lease_owner = None;
        job.last_error = None;

        let json = render_job_json(&job);
        assert_eq!(json["kind"], "signer_relay_issue");
        assert_eq!(json["dedupKey"], "order-1");
        assert_eq!(json["payload"]["order_id"], "order-1");
        assert_eq!(json["attempts"], 3);
        assert_eq!(json["maxAttempts"], 5);
        let object = json.as_object().unwrap();
        for absent in ["deadline", "leaseUntil", "leaseOwner", "lastError"] {
            assert!(!object.contains_key(absent), "{absent} should be omitted");
        }
    }

    #[test]
    fn render_upstream_order_json_never_carries_the_csr_and_omits_absent_optionals() {
        let mut row = upstream_order_row_fixture();
        row.upstream_finalize_url = None;
        row.upstream_certificate_url = None;
        row.error = None;
        row.user_agent = None;

        let json = render_upstream_order_json(&row);
        let rendered = json.to_string();
        assert!(!rendered.contains("csr"), "no csrDer, ever: {rendered}");
        assert!(!rendered.contains("csrDer"));
        assert_eq!(json["orderId"], row.order_id.to_string());
        assert_eq!(json["localStatus"], "processing");
        assert_eq!(json["identifiers"][0]["value"], "a.example.com");
        let object = json.as_object().unwrap();
        for absent in [
            "upstreamFinalizeUrl",
            "upstreamCertificateUrl",
            "error",
            "userAgent",
        ] {
            assert!(!object.contains_key(absent), "{absent} should be omitted");
        }
    }

    #[test]
    fn render_job_detail_json_attaches_the_upstream_cross_link() {
        let detail = JobDetail {
            job: job_fixture(),
            upstream_order: Some(upstream_order_row_fixture()),
        };
        let json = render_job_detail_json(&detail);
        assert_eq!(json["kind"], "signer_relay_issue");
        assert_eq!(json["upstreamOrder"]["status"], "invalid");

        let bare = JobDetail {
            job: job_fixture(),
            upstream_order: None,
        };
        assert!(
            !render_job_detail_json(&bare)
                .as_object()
                .unwrap()
                .contains_key("upstreamOrder")
        );
    }

    #[test]
    fn render_upstream_order_detail_json_attaches_the_job() {
        let detail = UpstreamOrderDetail {
            upstream_order: upstream_order_row_fixture(),
            job: Some(job_fixture()),
        };
        let json = render_upstream_order_detail_json(&detail);
        assert_eq!(json["status"], "invalid");
        assert_eq!(json["job"]["kind"], "signer_relay_issue");
        assert!(!json.to_string().contains("csrDer"));
    }
}
