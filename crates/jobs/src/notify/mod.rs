//! Operator notifications for ACME lifecycle events.
//!
//! The shape mirrors `filter`/`signer`: a
//! trait, an error type, and a [`from_config`] selector building the
//! configured set at startup. Three backends exist today —
//! [`email`], [`webhook`] (any HTTP endpoint, with the URL, method, headers
//! and body all configured, which is what makes a chat provider configuration
//! rather than code), and [`custom`] (an external script, for a channel that
//! is not an HTTP request at all).
//!
//! ## Fire-and-forget, always — and now durable
//!
//! A notification can never affect the ACME response that triggered it.
//! [`NotifyDispatcher::dispatch`] returns `()` and cannot be `?`'d: it writes
//! the delivery to the [durable queue](crate::jobs) and returns. That is a
//! deliberate API shape, not a convention callers must remember — there is no
//! method on this type whose result a handler *could* propagate.
//!
//! What changed is what happens *after* it returns. Delivery used to be a bare
//! `tokio::spawn`, so a refused SMTP connection or a 503 from a webhook was
//! logged once and the notification was gone, and a restart lost everything in
//! flight — the operator never heard that a certificate had been issued, and
//! nothing recorded that they hadn't. Now each delivery is a `notify_deliver`
//! job row: a transport failure is retried under `jobs.max_attempts` and the
//! shared backoff, and a row outlives the process that queued it.
//!
//! Two consequences worth not rediscovering:
//!
//! - **One job per (occurrence × backend)**, never one per event. A retry must
//!   not re-send to a backend that already succeeded, or one flaky webhook
//!   produces a duplicate email on every attempt.
//! - **[`NotifyError`] carries whether it is worth retrying.** A template that
//!   does not render and a 400 from a webhook will fail identically for ever,
//!   so they are permanent and refused on the first attempt; a connection
//!   refused, a timeout and a 503 have decided nothing, so they are retried.
//!   That is [`crate::jobs`]'s `Retry`/`Failed` split, applied at the source.
//!
//! ## Per-backend event filtering
//!
//! Unlike [`FilterConfig::rules`](acme_proxy_core::config::FilterConfig), where every
//! filter must agree, notify backends are independent broadcast side-channels
//! — an operator plausibly wants email only for issuance/revocation and a chat
//! webhook for everything including failures. Each backend's own `events`
//! list (defaulting to every kind) decides what reaches it, and the list
//! lives on its [`BackendSlot`] so the check happens once, in
//! [`NotifyDispatcher::dispatch`], rather than in each backend's own delivery
//! code. Filtering *there* rather than in a wrapper around `send` is what stops
//! a job being queued for a delivery that would immediately do nothing.
//!
//! ## Addressed to an account, and only by email
//!
//! Every event goes to the addresses its backend was configured with, save
//! two families. The web-admin security events name one operator, and go to
//! that operator's own `contact_email` when one is on file. The per-account
//! expiry digest ([`NotifyEvent::AccountCertificatesExpiring`]) names one ACME
//! account, and goes to the `mailto:` addresses in its `contact` —
//! [`NotifyEvent::recipients`] is the one place that says which.
//!
//! The account digest differs twice over, and both differences are refusals
//! to fall back. It **never** falls back to `notify.email.to`: a list that
//! came out empty is a message for nobody, where the fallback would mail the
//! customer's digest to the operator, who already has the per-endpoint one.
//! And it reaches **only the `email` backend** ([`BackendSlot`]'s
//! `delivers_to_contacts`): a webhook or a script has no addressee, so it
//! could only repeat the customer's mail into the operator's own channel, one
//! post per account per pass — and every backend's `events` defaults to all
//! of them.
//!
//! ## Per-endpoint, like every other subsystem
//!
//! [`build_registry`] builds one [`NotifyDispatcher`] per resolved endpoint
//! (not deduplicated by configuration identity like signer backends are —
//! dispatchers are stateless side-channels, so two endpoints with identical
//! `[notify]` sections simply get two independent instances). The
//! asynchronous `relay` signer backend, whose completion happens outside
//! any HTTP handler, is handed the whole `endpoint name -> dispatcher` map so
//! it can notify the right endpoint once an order settles — see
//! `signer::relay::flow::settle`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use tracing::info;

use crate::jobs::{JobQueue, JobSpec};
use acme_proxy_core::config::ALL_NOTIFY_EVENTS;
use acme_proxy_core::config::EndpointConfig;
use acme_proxy_core::config::NotifyConfig;
use acme_proxy_store::expiring::SupersededBy;

pub mod custom;
pub mod email;
pub mod expiry;
pub mod job;
pub mod webhook;

pub use job::{NOTIFY_JOB_KIND, NotifyJob};

/// The key the process-wide web-admin security dispatcher is registered under
/// in a [`DispatcherMap`].
///
/// Not an endpoint: `[admin]` is process-wide and the web admin has no
/// `Endpoint`. The underscores make it un-collidable with a real endpoint name
/// (`^[a-z0-9-]+$`, `acme_proxy_core::routes::ENDPOINT_PREFIX`), so [`NotifyJob`] routes a
/// `notify_deliver` row naming it to this dispatcher with no special case, and
/// a reload republishes it in the same map as every endpoint's.
pub const ADMIN_DISPATCHER_KEY: &str = "__admin__";

/// A pluggable notification channel.
#[async_trait]
pub trait NotifyBackend: Send + Sync {
    /// The configuration name this backend runs under, used in logs.
    fn name(&self) -> &'static str;

    /// Delivers `event`. Failure is always non-fatal to the *caller* — see the
    /// module docs — but it is no longer thrown away: [`NotifyJob`] retries it
    /// unless the [`NotifyError`] says the attempt could never have worked.
    async fn send(&self, event: &NotifyEvent) -> Result<(), NotifyError>;
}

/// Why a notify backend failed to deliver, and whether asking again could help.
///
/// The `retryable` half is what [`NotifyJob`] turns into
/// [`JobOutcome::Retry`](crate::jobs::JobOutcome::Retry) or
/// [`JobOutcome::Failed`](crate::jobs::JobOutcome::Failed), so the distinction
/// has to be drawn where the failure happens rather than guessed from a string
/// afterwards. The default — [`NotifyError::new`] — is *retryable*, because
/// most of these are transport; a backend that knows better says so with
/// [`NotifyError::permanent`].
#[derive(Debug, thiserror::Error)]
#[error("{detail}")]
pub struct NotifyError {
    detail: String,
    retryable: bool,
}

impl NotifyError {
    /// A failure that may not recur: a refused connection, a timeout, a 503.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            retryable: true,
        }
    }

    /// A failure that will repeat identically however many times it is tried:
    /// a template that does not render, a URL that does not parse, a webhook
    /// that answers 400.
    pub fn permanent(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            retryable: false,
        }
    }

    /// Whether another attempt could plausibly succeed.
    #[must_use]
    pub fn retryable(&self) -> bool {
        self.retryable
    }
}

/// Context common to every event: the endpoint it happened on and the client
/// address, when a request was in scope.
///
/// `client_ip` is `None` on the one firing site with no request in scope at
/// all — the `relay` signer backend's asynchronous completion, which
/// runs in a background task long after any handler returned. Templates must
/// treat it as optional.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EndpointMountedData {
    pub endpoint: String,
}

/// Payload of [`NotifyEvent::AccountCreated`]: a client registered a new
/// account at this endpoint.
///
/// `contact` is what the client supplied, which may legitimately be empty —
/// RFC 8555 does not require one.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountCreatedData {
    pub endpoint: String,
    pub account_id: String,
    pub contact: Vec<String>,
    pub client_ip: Option<String>,
}

/// Payload of [`NotifyEvent::AccountDeactivated`]: an account was deactivated,
/// either by the client (§7.3.6) or by `acme-proxy account deactivate`.
///
/// Deactivation is permanent, so this event has no counterpart.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountDeactivatedData {
    pub endpoint: String,
    pub account_id: String,
    pub client_ip: Option<String>,
}

/// Payload of [`NotifyEvent::CertificateIssued`]: a certificate was signed.
///
/// `cert_serial` is the hex serial, the same value `POST /revokeCert` and the
/// audit trail identify a certificate by. `identifiers` are the names the
/// certificate covers. `profile` is the ACME profile the order was issued
/// under, and `not_after` the leaf's expiry (RFC 3339): with short-lived
/// profiles, what a recipient most needs to know is how long it lasts.
///
/// Both default when absent, so a notification queued before they existed
/// still delivers.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CertificateIssuedData {
    pub endpoint: String,
    pub order_id: String,
    pub account_id: String,
    pub cert_serial: String,
    pub identifiers: Vec<String>,
    pub client_ip: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
}

/// Payload of [`NotifyEvent::CertificateRevoked`]: a certificate was withdrawn.
///
/// `reason` is the RFC 5280 §5.3.1 code the caller supplied, and is `None` when
/// none was given — which is not the same as `Some(0)`. It reaches a `custom`
/// script only in the JSON on stdin, since it has no environment variable.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CertificateRevokedData {
    pub endpoint: String,
    pub order_id: String,
    pub account_id: String,
    pub cert_serial: String,
    pub reason: Option<u32>,
    pub client_ip: Option<String>,
}

/// Payload of [`NotifyEvent::ChallengeFailed`]: a validation attempt did not
/// succeed.
///
/// This fires on the failure of one *challenge*, which is not necessarily the
/// failure of the order: a client may have another enabled type left to try.
/// `error` is the human-readable detail, the same text the challenge object's
/// `error` member carries back to the client.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ChallengeFailedData {
    pub endpoint: String,
    pub order_id: String,
    pub account_id: String,
    pub authz_id: String,
    pub challenge_id: String,
    pub challenge_type: String,
    pub identifier: String,
    pub error: String,
    pub client_ip: Option<String>,
}

/// One certificate in a [`NotifyEvent::CertificatesExpiring`] digest.
///
/// `days_remaining` is derived here rather than left to a template: it is what
/// the message is actually about, every backend wants it, and computing it in
/// Jinja from two epoch seconds is arithmetic no template should carry.
///
/// `superseded_by` is the member that makes the digest readable — an operator
/// scans for the entries where it is absent. It is `None` both when nothing
/// has replaced this certificate and when this server cannot be *sure*
/// something has: the annotation is deliberately conservative, since a wrong
/// "already renewed" is an operator ignoring a certificate that really is
/// about to lapse, where a missing one is only noise.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExpiringCertificate {
    pub order_id: String,
    pub account_id: String,
    pub cert_serial: String,
    pub identifiers: Vec<String>,
    /// The leaf's own notAfter, epoch seconds.
    pub not_after: i64,
    /// Whole days from the sweep to `not_after`, floored, never negative.
    pub days_remaining: i64,
    pub superseded_by: Option<SupersededBy>,
}

/// Payload of [`NotifyEvent::CertificatesExpiring`]: the periodic digest of
/// what is about to lapse on one endpoint.
///
/// The one event carrying a **list**, and the only one with no request, no
/// account and no single certificate behind it — it is generated by
/// [`crate::notify::expiry`], on a schedule, about however many certificates
/// happen to qualify.
///
/// `total` is the number that matched, which `certificates` may be shorter
/// than: `notify.expiry.max_entries` bounds the list, so a template renders
/// "and `total - certificates|length` more". The count is honest even when the
/// list is truncated, which is the whole reason it is a separate member.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CertificatesExpiringData {
    pub endpoint: String,
    /// When the sweep ran, epoch seconds — the point `days_remaining` counts
    /// from, so a message read days later is still self-describing.
    pub generated_at: i64,
    /// The window this digest covers, `notify.expiry.lead`.
    pub lead_days: u64,
    /// How many certificates matched, before `max_entries` truncated the list.
    pub total: i64,
    pub certificates: Vec<ExpiringCertificate>,
}

/// Payload of [`NotifyEvent::AccountCertificatesExpiring`]: one account's cut
/// of the expiry digest, addressed to that account's own `contact`.
///
/// The same members as [`CertificatesExpiringData`], plus who it is about and
/// who it goes to. `certificates` and `total` are this account's alone, so the
/// message never names another account's certificates.
///
/// `recipients` are bare addresses — `mailto:` already stripped, the
/// operator's `notify.expiry.contact_domains` already applied — and never
/// empty when built by [`crate::notify::expiry`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AccountCertificatesExpiringData {
    pub endpoint: String,
    pub account_id: String,
    pub recipients: Vec<String>,
    /// When the sweep ran, epoch seconds.
    pub generated_at: i64,
    /// The window this digest covers, `notify.expiry.lead`.
    pub lead_days: u64,
    /// How many of this account's certificates matched, before
    /// `max_entries` truncated the list.
    pub total: i64,
    pub certificates: Vec<ExpiringCertificate>,
}

/// Which of the three notifiable web-admin sign-in situations
/// [`NotifyEvent::AdminSignIn`] carries — most of the "what counts as
/// suspicious" decision, kept deliberately small (ASVS V6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminSignInOutcome {
    /// A login completed from an address not among the operator's recent known
    /// login addresses. A login from a known address, or before any address is
    /// on file at all, is silent — there is no baseline to be unusual against.
    SucceededFromNewAddress,
    /// A correct password, then a refused second factor ("partially successful
    /// authentication"). Always sent.
    SecondFactorRefused,
    /// The per-session second-factor attempt cap was hit and the
    /// half-authenticated session destroyed ("several unsuccessful attempts").
    /// Always sent.
    LockedOut,
}

/// Payload of [`NotifyEvent::AdminSignIn`]: something happened at the web
/// admin's sign-in that the operator it happened to should hear about.
///
/// One of the email-bound events whose recipient comes out of the data
/// (`recipient` = the operator's `admin_users.contact_email`) rather than the
/// backend configuration — see [`NotifyEvent::recipients`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminSignInData {
    /// Always [`ADMIN_DISPATCHER_KEY`]. Carried as a field like every other
    /// `*Data` struct so `NotifyEvent::endpoint` stays a uniform `&data.endpoint`
    /// and the queued payload's `"endpoint"` member is present the usual way.
    pub endpoint: String,
    pub username: String,
    /// The operator's contact address, `None` when none is on file.
    pub recipient: Option<String>,
    pub outcome: AdminSignInOutcome,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    /// When it happened, epoch seconds.
    pub at: i64,
}

/// Which authentication detail changed, for [`NotifyEvent::AdminCredentialChanged`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminCredentialChange {
    Password,
    SecondFactorEnabled,
    SecondFactorDisabled,
    RecoveryCodesRegenerated,
    /// The address these notifications go to was set, replaced or cleared.
    ///
    /// The one change delivered to the address it *replaced* rather than the
    /// current one ([`AdminCredentialChangeData::previous_recipient`]): whoever
    /// changed it — say from a stolen session — controls the new address, and
    /// it is the old one whose owner needs to hear that the alarms were
    /// redirected. A first-ever address replaced nothing and so tells nobody.
    ContactAddress,
}

/// Payload of [`NotifyEvent::AdminCredentialChanged`]: a web-admin operator's
/// password, second factor or notification address was changed (ASVS V6.3.7).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminCredentialChangeData {
    /// Always [`ADMIN_DISPATCHER_KEY`] — see [`AdminSignInData::endpoint`].
    pub endpoint: String,
    pub username: String,
    /// The operator's contact address *after* the change.
    pub recipient: Option<String>,
    /// The address a [`AdminCredentialChange::ContactAddress`] change replaced,
    /// which is where that one change is delivered. `None` for every other
    /// change. `default`, so a job queued before the member existed still
    /// parses, and omitted from the payload when absent, so the `custom`
    /// backend's stdin is unchanged for the changes that never carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_recipient: Option<String>,
    pub change: AdminCredentialChange,
    /// `false` when another operator made the change (an admin resetting this
    /// operator's second factor), `true` when the operator changed their own.
    pub by_self: bool,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub at: i64,
}

impl AdminCredentialChangeData {
    /// The payload for a `change` to `user`, stamped now. One constructor for
    /// both front ends — the panel and the host CLI — so the two cannot drift
    /// on who the recipient is.
    #[must_use]
    pub fn new(
        user: &acme_proxy_store::admin_user::AdminUser,
        change: AdminCredentialChange,
        by_self: bool,
        client_ip: Option<String>,
        user_agent: Option<String>,
        previous_recipient: Option<String>,
    ) -> Self {
        Self {
            endpoint: ADMIN_DISPATCHER_KEY.to_string(),
            username: user.username.clone(),
            recipient: user.contact_email.clone(),
            previous_recipient,
            change,
            by_self,
            client_ip,
            user_agent,
            at: acme_proxy_store::nonce::now_secs(),
        }
    }
}

/// One lifecycle event, carrying everything a template or `custom` script
/// needs to describe it.
///
/// **Internally tagged on `hook`**, which is load-bearing twice over. It is the
/// `custom` backend's stdin contract — a script reads `.hook` to tell one event
/// from another — and it is what lets a queued delivery survive a restart, since
/// a `notify_deliver` job payload is this enum and nothing else. The tag and the
/// variant renaming reproduce exactly what [`Self::payload`] used to assemble by
/// hand, so neither the script contract nor a row already in the queue changes
/// shape; `payload_is_tagged_with_its_own_hook` pins that.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "hook", rename_all = "snake_case")]
pub enum NotifyEvent {
    EndpointMounted(EndpointMountedData),
    AccountCreated(AccountCreatedData),
    AccountDeactivated(AccountDeactivatedData),
    CertificateIssued(CertificateIssuedData),
    CertificateRevoked(CertificateRevokedData),
    ChallengeFailed(ChallengeFailedData),
    CertificatesExpiring(CertificatesExpiringData),
    AccountCertificatesExpiring(AccountCertificatesExpiringData),
    AdminSignIn(AdminSignInData),
    AdminCredentialChanged(AdminCredentialChangeData),
}

/// Where an `email` delivery goes — [`NotifyEvent::recipients`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Recipients<'a> {
    /// The backend's own configured `to`.
    Configured,
    /// These addresses and no others. Empty is nobody: there is deliberately
    /// no fallback from here to [`Recipients::Configured`].
    Named(Vec<&'a str>),
}

impl NotifyEvent {
    /// The event kind name — matches [`ALL_NOTIFY_EVENTS`] and the template
    /// file stem used to render it (e.g. `email/certificate_issued.body.j2`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::EndpointMounted(_) => "endpoint_mounted",
            Self::AccountCreated(_) => "account_created",
            Self::AccountDeactivated(_) => "account_deactivated",
            Self::CertificateIssued(_) => "certificate_issued",
            Self::CertificateRevoked(_) => "certificate_revoked",
            Self::ChallengeFailed(_) => "challenge_failed",
            Self::CertificatesExpiring(_) => "certificates_expiring",
            Self::AccountCertificatesExpiring(_) => "account_certificates_expiring",
            Self::AdminSignIn(_) => "admin_sign_in",
            Self::AdminCredentialChanged(_) => "admin_credential_changed",
        }
    }

    /// The endpoint this event happened on.
    pub fn endpoint(&self) -> &str {
        match self {
            Self::EndpointMounted(data) => &data.endpoint,
            Self::AccountCreated(data) => &data.endpoint,
            Self::AccountDeactivated(data) => &data.endpoint,
            Self::CertificateIssued(data) => &data.endpoint,
            Self::CertificateRevoked(data) => &data.endpoint,
            Self::ChallengeFailed(data) => &data.endpoint,
            Self::CertificatesExpiring(data) => &data.endpoint,
            Self::AccountCertificatesExpiring(data) => &data.endpoint,
            Self::AdminSignIn(data) => &data.endpoint,
            Self::AdminCredentialChanged(data) => &data.endpoint,
        }
    }

    /// The template rendering context: this event's own data, serialized.
    pub(crate) fn context(&self) -> minijinja::Value {
        match self {
            Self::EndpointMounted(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::AccountCreated(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::AccountDeactivated(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::CertificateIssued(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::CertificateRevoked(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::ChallengeFailed(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::CertificatesExpiring(data) => {
                minijinja::Value::from(minijinja::value::Serde(data))
            }
            Self::AccountCertificatesExpiring(data) => {
                minijinja::Value::from(minijinja::value::Serde(data))
            }
            Self::AdminSignIn(data) => minijinja::Value::from(minijinja::value::Serde(data)),
            Self::AdminCredentialChanged(data) => {
                minijinja::Value::from(minijinja::value::Serde(data))
            }
        }
    }

    /// This event's own data as a JSON object, tagged with `"hook"` — the
    /// `custom` backend's stdin payload, and the body of a queued
    /// `notify_deliver` job. Not used by the templating backends, which render
    /// from [`Self::context`] instead.
    ///
    /// This is the enum's own `Serialize`: the internal tag *is* the `"hook"`
    /// member that used to be spliced in here after the fact.
    pub(crate) fn payload(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("notify event data always serializes to a JSON object")
    }

    /// This event's client address, when a request was in scope — `None` on
    /// the `relay` async-completion path. Used by the `custom` backend
    /// to fill `ACME_NOTIFY_CLIENT_IP`.
    fn client_ip(&self) -> Option<&str> {
        match self {
            Self::EndpointMounted(_) => None,
            Self::AccountCreated(data) => data.client_ip.as_deref(),
            Self::AccountDeactivated(data) => data.client_ip.as_deref(),
            Self::CertificateIssued(data) => data.client_ip.as_deref(),
            Self::CertificateRevoked(data) => data.client_ip.as_deref(),
            Self::ChallengeFailed(data) => data.client_ip.as_deref(),
            // Generated by a sweep, with no request anywhere in scope.
            Self::CertificatesExpiring(_) | Self::AccountCertificatesExpiring(_) => None,
            Self::AdminSignIn(data) => data.client_ip.as_deref(),
            Self::AdminCredentialChanged(data) => data.client_ip.as_deref(),
        }
    }

    /// Where an `email` delivery of this event goes, when that comes out of
    /// the *data* rather than the backend configuration. Read only by the
    /// `email` backend.
    ///
    /// A web-admin security event goes to its operator's own `contact_email`,
    /// and to the configured `to` when the operator has none on file. The
    /// per-account digest goes to the account's contacts and **never** to
    /// `to` — see the module docs. Everything else goes to `to`.
    pub(crate) fn recipients(&self) -> Recipients<'_> {
        fn operator(address: Option<&String>) -> Recipients<'_> {
            address.map_or(Recipients::Configured, |address| {
                Recipients::Named(vec![address.as_str()])
            })
        }
        match self {
            Self::EndpointMounted(_)
            | Self::AccountCreated(_)
            | Self::AccountDeactivated(_)
            | Self::CertificateIssued(_)
            | Self::CertificateRevoked(_)
            | Self::ChallengeFailed(_)
            | Self::CertificatesExpiring(_) => Recipients::Configured,
            Self::AccountCertificatesExpiring(data) => {
                Recipients::Named(data.recipients.iter().map(String::as_str).collect())
            }
            Self::AdminSignIn(data) => operator(data.recipient.as_ref()),
            // A changed address is reported to the one it replaced — see
            // `AdminCredentialChange::ContactAddress`.
            Self::AdminCredentialChanged(data)
                if data.change == AdminCredentialChange::ContactAddress =>
            {
                operator(data.previous_recipient.as_ref())
            }
            Self::AdminCredentialChanged(data) => operator(data.recipient.as_ref()),
        }
    }

    /// Whether this event is addressed to an ACME account's own `contact`,
    /// which only a backend that can address a message may deliver — see the
    /// module docs.
    #[must_use]
    pub fn is_contact_addressed(&self) -> bool {
        matches!(self, Self::AccountCertificatesExpiring(_))
    }

    /// This event's account id, when it has one. Used by the `custom` backend
    /// to fill `ACME_NOTIFY_ACCOUNT_ID`.
    fn account_id(&self) -> Option<&str> {
        match self {
            Self::EndpointMounted(_) => None,
            Self::AccountCreated(data) => Some(&data.account_id),
            Self::AccountDeactivated(data) => Some(&data.account_id),
            Self::CertificateIssued(data) => Some(&data.account_id),
            Self::CertificateRevoked(data) => Some(&data.account_id),
            Self::ChallengeFailed(data) => Some(&data.account_id),
            // A digest spans however many accounts hold the expiring
            // certificates; the per-entry `account_id` is in the payload.
            Self::CertificatesExpiring(_) => None,
            Self::AccountCertificatesExpiring(data) => Some(&data.account_id),
            // An operator is not an ACME account.
            Self::AdminSignIn(_) | Self::AdminCredentialChanged(_) => None,
        }
    }

    /// This event's order id, when it has one. Used by the `custom` backend
    /// to fill `ACME_NOTIFY_ORDER_ID`.
    fn order_id(&self) -> Option<&str> {
        // Enumerated rather than `_ => None`, like every other accessor here:
        // a wildcard would let a seventh variant carrying an order id compile,
        // ship, and write an empty `ACME_NOTIFY_ORDER_ID` — the exact silent
        // failure the accessor tests exist to make impossible.
        match self {
            Self::EndpointMounted(_) => None,
            Self::AccountCreated(_) => None,
            Self::AccountDeactivated(_) => None,
            Self::CertificateIssued(data) => Some(&data.order_id),
            Self::CertificateRevoked(data) => Some(&data.order_id),
            Self::ChallengeFailed(data) => Some(&data.order_id),
            Self::CertificatesExpiring(_) | Self::AccountCertificatesExpiring(_) => None,
            Self::AdminSignIn(_) | Self::AdminCredentialChanged(_) => None,
        }
    }

    /// This event's certificate serial, when it has one. Used by the `custom`
    /// backend to fill `ACME_NOTIFY_CERT_SERIAL`.
    fn cert_serial(&self) -> Option<&str> {
        match self {
            Self::EndpointMounted(_) => None,
            Self::AccountCreated(_) => None,
            Self::AccountDeactivated(_) => None,
            Self::CertificateIssued(data) => Some(&data.cert_serial),
            Self::CertificateRevoked(data) => Some(&data.cert_serial),
            Self::ChallengeFailed(_) => None,
            Self::CertificatesExpiring(_) | Self::AccountCertificatesExpiring(_) => None,
            Self::AdminSignIn(_) | Self::AdminCredentialChanged(_) => None,
        }
    }

    /// This event's requested identifiers, comma-joined. Used by the `custom`
    /// backend to fill `ACME_NOTIFY_IDENTIFIERS`.
    fn identifiers_joined(&self) -> String {
        match self {
            Self::EndpointMounted(_) => String::new(),
            Self::AccountCreated(_) => String::new(),
            Self::AccountDeactivated(_) => String::new(),
            Self::CertificateIssued(data) => data.identifiers.join(","),
            Self::CertificateRevoked(_) => String::new(),
            Self::ChallengeFailed(_) => String::new(),
            Self::CertificatesExpiring(_) | Self::AccountCertificatesExpiring(_) => String::new(),
            Self::AdminSignIn(_) | Self::AdminCredentialChanged(_) => String::new(),
        }
    }
}

/// One configured backend, under the id a queued job addresses it by.
///
/// The id is **not** [`NotifyBackend::name`]: that is a `&'static str` a backend
/// type answers, so every `custom` entry reports `"custom"` and two of them
/// would be indistinguishable to a job row. It is built from the configuration
/// instead — `email`, `webhook:<entry>`, `custom:<entry>` — which makes it
/// stable across a restart, the property a durable payload needs. The same
/// reasoning gives `filter::custom` its `ACME_FILTER_CHECK_NAME`.
pub struct BackendSlot {
    id: String,
    /// The event kinds this backend's own `events` list admits. Filtering here
    /// rather than inside a wrapper around `send` is what stops a job being
    /// queued for a delivery that would immediately no-op.
    events: HashSet<String>,
    backend: Arc<dyn NotifyBackend>,
    /// Whether this backend may deliver an event addressed to an account's own
    /// `contact` ([`NotifyEvent::is_contact_addressed`]). Only `email` can
    /// address a message, so [`from_config`] sets it there and nowhere else.
    delivers_to_contacts: bool,
}

impl BackendSlot {
    /// The id a job payload names this backend by.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether this backend's `events` list admits `event`.
    #[must_use]
    pub fn wants(&self, event: &NotifyEvent) -> bool {
        (self.delivers_to_contacts || !event.is_contact_addressed())
            && self.events.contains(event.kind())
    }

    /// Builds a slot directly.
    ///
    /// [`from_config`] is how one is normally made — it derives the ids from the
    /// configuration, which is what keeps them stable across a restart. This is
    /// for a caller assembling a dispatcher over a backend of its own, which in
    /// practice means a test.
    #[must_use]
    pub fn new(id: impl Into<String>, backend: Arc<dyn NotifyBackend>, events: &[String]) -> Self {
        Self {
            id: id.into(),
            events: events.iter().cloned().collect(),
            backend,
            delivers_to_contacts: false,
        }
    }

    /// Lets this slot deliver events addressed to an account's own `contact`.
    #[must_use]
    pub fn delivering_to_contacts(mut self) -> Self {
        self.delivers_to_contacts = true;
        self
    }
}

/// The configured notify backends for one endpoint.
///
/// Cheap to clone behind the `Arc` it is always held in (`Endpoint::notify`,
/// and the `endpoint name -> dispatcher` map handed to the `relay` signer
/// backend and to [`NotifyJob`]).
pub struct NotifyDispatcher {
    endpoint: String,
    slots: Vec<BackendSlot>,
    jobs: JobQueue,
}

impl std::fmt::Debug for NotifyDispatcher {
    /// `dyn NotifyBackend` is not `Debug`, so show the slot ids — the only part
    /// worth reading anyway. Mirrors `FilterPolicy`'s own `Debug` impl.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NotifyDispatcher")
            .field("endpoint", &self.endpoint)
            .field(
                "backends",
                &self.slots.iter().map(BackendSlot::id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl NotifyDispatcher {
    /// Builds a dispatcher over already-constructed slots.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, slots: Vec<BackendSlot>, jobs: JobQueue) -> Self {
        Self {
            endpoint: endpoint.into(),
            slots,
            jobs,
        }
    }

    /// A dispatcher with no backends — every `dispatch` is a no-op. The shape an
    /// endpoint with an empty `notify.enabled` gets, and what tests that do not
    /// care about notifications want.
    #[must_use]
    pub fn disabled(jobs: JobQueue) -> Self {
        Self::new("default", Vec::new(), jobs)
    }

    /// The endpoint whose `[notify]` section this dispatcher was built from.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The backend registered under `id`, if it is still configured. `None`
    /// after a configuration change removed a backend a queued job still names.
    #[must_use]
    pub fn slot(&self, id: &str) -> Option<&BackendSlot> {
        self.slots.iter().find(|slot| slot.id == id)
    }

    /// Queues one delivery per backend that wants this event, and returns.
    ///
    /// Not `?`-able and with nothing useful to return: a notification can never
    /// affect the ACME response that triggered it, which is why this goes
    /// through [`JobQueue::enqueue_or_log`] — a database failure here is logged
    /// and swallowed exactly like the delivery failure it stands in for.
    ///
    /// The `delivery_id` is minted per call, so the queue's identity index never
    /// refuses a genuine second occurrence of the same event: two dispatches
    /// mean two notifications, as they always did. It is shared across the
    /// backends of one call purely so an operator can correlate them in a log.
    pub async fn dispatch(&self, event: NotifyEvent) {
        if self.slots.is_empty() {
            return;
        }

        let kind = event.kind();
        let payload = event.payload();
        let delivery_id = uuid::Uuid::now_v7().to_string();
        for slot in &self.slots {
            if !slot.wants(&event) {
                continue;
            }
            let spec = JobSpec::now(NOTIFY_JOB_KIND, format!("{delivery_id}:{}", slot.id))
                .with_payload(serde_json::json!({
                    "endpoint": self.endpoint,
                    "backend": slot.id,
                    "event": payload,
                }));
            if self.jobs.enqueue_or_log(spec).await {
                info!(
                    event = "notify_delivery_queued",
                    outcome = "progress",
                    endpoint = %self.endpoint,
                    backend = %slot.id,
                    kind,
                    delivery_id = %delivery_id,
                );
            }
        }
    }

    /// Runs one delivery, now, against the backend registered under `id`.
    ///
    /// What [`NotifyJob`] calls for each claimed row, and what a test calls when
    /// it wants delivery without a runner in the way. `Ok(None)` means no such
    /// backend is configured any more — a decision for the caller, since a
    /// handler must retire that job rather than retry it for ever.
    pub(crate) async fn deliver(
        &self,
        id: &str,
        event: &NotifyEvent,
    ) -> Option<Result<(), NotifyError>> {
        let slot = self.slot(id)?;
        Some(slot.backend.send(event).await)
    }
}

/// An `events` list naming something outside [`ALL_NOTIFY_EVENTS`] is a
/// startup error, the same treatment `filter.enabled`/`challenge.enabled`
/// give an unknown name — a typo here should stop the server, not silently
/// mean "never fires".
fn validate_events(field: &str, events: &[String]) -> anyhow::Result<()> {
    for event in events {
        anyhow::ensure!(
            ALL_NOTIFY_EVENTS.contains(&event.as_str()),
            "{field}: unknown event `{event}` (expected one of {ALL_NOTIFY_EVENTS:?})"
        );
    }
    Ok(())
}

/// `notify.expiry.contact` with nothing able to deliver it, or a
/// `contact_domains` entry that is not a domain, is a startup error — the
/// first would come up looking configured and mail nobody, and an address in
/// the second would match nothing, so the allowlist would quietly let no
/// contact through.
fn validate_expiry_contact(cfg: &NotifyConfig) -> anyhow::Result<()> {
    if cfg.expiry.contact {
        anyhow::ensure!(
            cfg.enabled.iter().any(|name| name == "email"),
            "notify.expiry.contact is set but `email` is not in notify.enabled; \
             only the email backend can address an account's contact"
        );
    }
    for domain in &cfg.expiry.contact_domains {
        let trimmed = domain.trim();
        anyhow::ensure!(
            !trimmed.is_empty() && !trimmed.contains('@') && !trimmed.contains(char::is_whitespace),
            "notify.expiry.contact_domains: `{domain}` is not a domain"
        );
    }
    Ok(())
}

/// Builds the configured notify dispatcher. Called once per endpoint at
/// startup (via [`build_registry`]), so it may fail fast.
///
/// `jobs` is the enqueue side of the durable queue: every delivery is a row on
/// it, so a dispatcher cannot be built without one.
pub fn from_config(
    endpoint: &str,
    cfg: &NotifyConfig,
    outbound: acme_proxy_net::http_client::Outbound,
    jobs: &JobQueue,
) -> anyhow::Result<Arc<NotifyDispatcher>> {
    refuse_renamed_templates(&cfg.template_dir)?;
    // Built once and shared: both templating backends render from the same
    // `template_dir` override, and `Environment` is cheap to clone (it holds
    // an `Arc`-like handle to its loader internally) but not to construct.
    let env = Arc::new(build_environment(&cfg.template_dir));

    // The process-wide admin dispatcher delivers `admin_sign_in` /
    // `admin_credential_changed`, whose payloads name their own recipient
    // (`NotifyEvent::recipients`), so its `notify.email.to` may legitimately be
    // empty -- an operator with a `contact_email` is still reached. Every
    // per-endpoint dispatcher keeps the "notify.email.to is empty" startup
    // error, since its events carry no recipient.
    let allow_empty_email_to = endpoint == ADMIN_DISPATCHER_KEY;

    validate_expiry_contact(cfg)?;

    let mut slots: Vec<BackendSlot> = Vec::with_capacity(cfg.enabled.len());
    for name in &cfg.enabled {
        let built: Vec<BackendSlot> = match name.as_str() {
            "email" => {
                validate_events("notify.email.events", &cfg.email.events)?;
                vec![
                    BackendSlot::new(
                        "email",
                        Arc::new(email::EmailNotifier::from_config(
                            &cfg.email,
                            env.clone(),
                            allow_empty_email_to,
                        )?),
                        &cfg.email.events,
                    )
                    .delivering_to_contacts(),
                ]
            }
            "webhook" => build_webhook_slots(cfg, &env, outbound.clone())?,
            "custom" => build_custom_slots(cfg)?,
            // Refused by name, the `signer.backend = "acme_proxy"` -> `relay`
            // treatment: the `mattermost` backend was one provider's payload
            // shape frozen into a copy of the webhook transport, and every
            // other part of it now lives in `webhook`. An unmigrated
            // configuration stops the server rather than coming up looking
            // configured and notifying nobody.
            "mattermost" => anyhow::bail!(
                "notify.enabled: `mattermost` was replaced by `webhook`. Use \
                 notify.enabled = [\"webhook\"] with a [notify.webhook.<name>] entry \
                 whose `url` is the incoming webhook URL; the default `body` is \
                 already the payload Mattermost accepts. `channel` and `username` \
                 move into that `body`"
            ),
            other => anyhow::bail!("unknown notify backend: {other}"),
        };
        slots.extend(built);
    }

    if slots.is_empty() {
        info!(
            event = "notify_disabled",
            outcome = "success",
            "no notification backends configured"
        );
    } else {
        info!(event = "notify_enabled", outcome = "success", backends = ?cfg.enabled);
    }

    Ok(Arc::new(NotifyDispatcher::new(
        endpoint,
        slots,
        jobs.clone(),
    )))
}

/// One slot per `notify.custom` entry, addressed `custom:<entry>`.
///
/// The entry name is what makes two custom backends tell-apart-able: every
/// [`custom::CustomScriptNotifier`] answers `"custom"` to
/// [`NotifyBackend::name`], so a job payload naming that alone could not say
/// which script it meant. `resolve_named_entries` has already refused a name
/// that is not a valid environment-variable segment, so the id is safe to build
/// from it.
fn build_custom_slots(cfg: &NotifyConfig) -> anyhow::Result<Vec<BackendSlot>> {
    acme_proxy_core::config::resolve_named_entries(
        "notify.custom",
        "notify.custom_enabled",
        "custom",
        &cfg.custom,
        &cfg.custom_enabled,
    )?
    .into_iter()
    .map(|(name, script)| -> anyhow::Result<BackendSlot> {
        validate_events(&format!("notify.custom.{name}.events"), &script.events)?;
        let backend = custom::CustomScriptNotifier::from_config(script)?;
        Ok(BackendSlot::new(
            format!("custom:{name}"),
            Arc::new(backend),
            &script.events,
        ))
    })
    .collect()
}

/// One slot per selected `notify.webhook` entry, addressed `webhook:<entry>`.
///
/// Same shape and same reasoning as [`build_custom_slots`] — every
/// [`webhook::WebhookNotifier`] answers `"webhook"` to
/// [`NotifyBackend::name`], so the entry name is what tells two of them apart
/// in a durable job payload. The environment is passed by reference rather than
/// cloned in: each notifier compiles its own `body` into a clone of it, so a
/// template that does not parse is a startup error.
fn build_webhook_slots(
    cfg: &NotifyConfig,
    env: &minijinja::Environment<'static>,
    outbound: acme_proxy_net::http_client::Outbound,
) -> anyhow::Result<Vec<BackendSlot>> {
    acme_proxy_core::config::resolve_named_entries(
        "notify.webhook",
        "notify.webhook_enabled",
        "webhook",
        &cfg.webhook,
        &cfg.webhook_enabled,
    )?
    .into_iter()
    .map(|(name, entry)| -> anyhow::Result<BackendSlot> {
        validate_events(&format!("notify.webhook.{name}.events"), &entry.events)?;
        let backend = webhook::WebhookNotifier::from_config(name, entry, env, outbound.clone())?;
        Ok(BackendSlot::new(
            format!("webhook:{name}"),
            Arc::new(backend),
            &entry.events,
        ))
    })
    .collect()
}

/// One generation's `endpoint name -> dispatcher` map.
///
/// Named because it appears in four signatures and clippy is right that the
/// spelled-out form is unreadable in all of them.
pub type DispatcherMap = HashMap<String, Arc<NotifyDispatcher>>;

/// The writing half of a [`Notifiers`] handle.
pub type NotifiersSender = tokio::sync::watch::Sender<Arc<DispatcherMap>>;

/// The `endpoint name -> dispatcher` map, as a handle that survives a
/// configuration reload.
///
/// The map itself is rebuilt whole on every generation, but two of its readers
/// outlive a generation: a signer backend captures it at construction (and
/// signer backends are carried across reloads rather than rebuilt), and
/// [`NotifyJob`] captures it at registration. Handing those two a plain `Arc`
/// pinned them to generation zero, which is worse than stale — a request served
/// by a *new* router writes a `notify_deliver` row naming a slot id from the
/// *new* configuration, and a `NotifyJob` still holding the old map would never
/// find it. An unknown backend id is retried within the row's `max_attempts`,
/// so a stale map would burn that budget and then lose the notification.
///
/// [`tokio::sync::watch::Receiver::borrow`] takes `&self` and does not mark the
/// value seen, so this stays `Clone + Send + Sync` and [`get`](Self::get) is
/// callable from any task. A generation is published with a single synchronous
/// [`tokio::sync::watch::Sender::send_replace`], so no reader can observe a
/// half-built map.
#[derive(Clone)]
pub struct Notifiers(tokio::sync::watch::Receiver<Arc<DispatcherMap>>);

impl Notifiers {
    /// The dispatcher for `endpoint` in the current generation, if it is mounted.
    #[must_use]
    pub fn get(&self, endpoint: &str) -> Option<Arc<NotifyDispatcher>> {
        // The `Ref` guard dies at the semicolon, so nothing holds the lock
        // across an await — which is the whole reason this returns an owned
        // `Arc` rather than lending one out.
        self.0.borrow().get(endpoint).cloned()
    }
}

/// A fixed map, for every caller that has no reload to serve — the tests, and
/// any construction that predates the first generation being published.
///
/// Dropping the sender leaves `borrow` working for ever (only `changed()` ever
/// errors on a closed channel), so this is a genuine constant, not a channel
/// that will go quiet. It is also what lets every existing call site pass an
/// `Arc<HashMap<..>>` unchanged.
impl From<Arc<DispatcherMap>> for Notifiers {
    fn from(map: Arc<DispatcherMap>) -> Self {
        Self(tokio::sync::watch::channel(map).1)
    }
}

impl From<DispatcherMap> for Notifiers {
    fn from(map: DispatcherMap) -> Self {
        Arc::new(map).into()
    }
}

/// One cell the reload path replaces, and every reader sees the new map at the
/// next `get`.
#[must_use]
pub fn notifiers_channel(initial: DispatcherMap) -> (NotifiersSender, Notifiers) {
    let (sender, receiver) = tokio::sync::watch::channel(Arc::new(initial));
    (sender, Notifiers(receiver))
}

/// Builds one [`NotifyDispatcher`] per resolved endpoint, keyed by endpoint
/// name — the map the `relay` signer backend needs to notify the right
/// endpoint from its background completion task, where there is no
/// `AppState`/`Endpoint` to reach through.
pub fn build_registry(
    endpoints: &[EndpointConfig],
    outbound: acme_proxy_net::http_client::Outbound,
    jobs: &JobQueue,
) -> anyhow::Result<HashMap<String, Arc<NotifyDispatcher>>> {
    let mut registry = HashMap::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let dispatcher = from_config(
            &endpoint.name,
            &endpoint.sections.notify,
            outbound.clone(),
            jobs,
        )
        .map_err(|error| anyhow::anyhow!("endpoint `{}`: {error}", endpoint.name))?;
        registry.insert(endpoint.name.clone(), dispatcher);
    }
    Ok(registry)
}

/// One embedded template: the name it is known by *is* the path it lives at.
///
/// Each entry used to spell the filename twice — once as the key and once
/// inside `include_str!` — across 21 entries here and 35 in
/// `webadmin::pages::templates`. Two spellings of one name is a mismatch
/// waiting to happen, and the failure would be a template that renders as
/// missing at delivery time rather than at build time.
macro_rules! embed {
    ($name:literal) => {
        ($name, include_str!(concat!("templates/", $name)))
    };
}

/// Every default template, embedded so the server needs no external
/// `templates/` directory to run. Keyed the same way [`build_environment`]'s
/// loader looks them up: `"<backend>/<event>.<subject|body>.j2"` for email,
/// `"<backend>/<event>.j2"` for the webhook message.
static EMBEDDED_TEMPLATES: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    HashMap::from([
        embed!("email/endpoint_mounted.subject.j2"),
        embed!("email/endpoint_mounted.body.j2"),
        embed!("email/account_created.subject.j2"),
        embed!("email/account_created.body.j2"),
        embed!("email/account_deactivated.subject.j2"),
        embed!("email/account_deactivated.body.j2"),
        embed!("email/certificate_issued.subject.j2"),
        embed!("email/certificate_issued.body.j2"),
        embed!("email/certificate_revoked.subject.j2"),
        embed!("email/certificate_revoked.body.j2"),
        embed!("email/challenge_failed.subject.j2"),
        embed!("email/challenge_failed.body.j2"),
        embed!("email/certificates_expiring.subject.j2"),
        embed!("email/certificates_expiring.body.j2"),
        embed!("email/account_certificates_expiring.subject.j2"),
        embed!("email/account_certificates_expiring.body.j2"),
        embed!("email/admin_sign_in.subject.j2"),
        embed!("email/admin_sign_in.body.j2"),
        embed!("email/admin_credential_changed.subject.j2"),
        embed!("email/admin_credential_changed.body.j2"),
        embed!("webhook/endpoint_mounted.j2"),
        embed!("webhook/account_created.j2"),
        embed!("webhook/account_deactivated.j2"),
        embed!("webhook/certificate_issued.j2"),
        embed!("webhook/certificate_revoked.j2"),
        embed!("webhook/challenge_failed.j2"),
        embed!("webhook/certificates_expiring.j2"),
        embed!("webhook/admin_sign_in.j2"),
        embed!("webhook/admin_credential_changed.j2"),
    ])
});

/// Builds a template environment: `template_dir` (if set) is checked for each
/// named template before falling back to the compiled-in default, so an
/// operator can override a single message and leave every other one at its
/// default.
pub(crate) fn build_environment(template_dir: &str) -> minijinja::Environment<'static> {
    acme_proxy_core::templating::loader_env(template_dir, &EMBEDDED_TEMPLATES)
}

/// The override files named after the `profile_mounted` hook, renamed
/// `endpoint_mounted` in 0.8, each with the name it must now carry.
const RENAMED_TEMPLATES: &[(&str, &str)] = &[
    (
        "email/profile_mounted.subject.j2",
        "email/endpoint_mounted.subject.j2",
    ),
    (
        "email/profile_mounted.body.j2",
        "email/endpoint_mounted.body.j2",
    ),
    ("webhook/profile_mounted.j2", "webhook/endpoint_mounted.j2"),
];

/// Refuses a `template_dir` still written for the names 0.8 retired, at
/// startup rather than at delivery.
///
/// Both mistakes would otherwise fail silently: a `profile_mounted` file is
/// never looked up (the embedded `endpoint_mounted` default is sent in its
/// place), and `{{ profile }}` renders as an empty string, since minijinja
/// treats an unknown variable as undefined rather than as an error. The
/// variable is now `endpoint`; no notify event carries a `profile`.
fn refuse_renamed_templates(template_dir: &str) -> anyhow::Result<()> {
    if template_dir.is_empty() {
        return Ok(());
    }
    let dir = std::path::Path::new(template_dir);
    for (old, new) in RENAMED_TEMPLATES {
        anyhow::ensure!(
            !dir.join(old).exists(),
            "notify.template_dir: `{old}` was renamed `{new}` with the `profile_mounted` \
             hook; rename the file, or it is never used"
        );
    }
    let env = build_environment(template_dir);
    let mut names: Vec<&str> = EMBEDDED_TEMPLATES.keys().copied().collect();
    names.sort_unstable();
    for name in names {
        if !dir.join(name).is_file() {
            continue;
        }
        let template = env.get_template(name).map_err(|error| {
            anyhow::anyhow!("notify.template_dir: `{name}` does not compile: {error}")
        })?;
        anyhow::ensure!(
            !template.undeclared_variables(false).contains("profile"),
            "notify.template_dir: `{name}` uses `profile`, which was renamed `endpoint` \
             in every notification and would render empty"
        );
    }
    Ok(())
}

/// The names of every embedded notify template.
///
/// Exists for `webadmin::pages::templates`'s naming guard, which asserts that
/// every name here ends `.j2` — minijinja reads auto-escaping off the
/// extension, so an `.html` in this table would HTML-escape every message body
/// the server sends.
#[must_use]
pub fn template_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = EMBEDDED_TEMPLATES.keys().copied().collect();
    names.sort_unstable();
    names
}

/// Renders one named template against `event`'s own data.
///
/// Both failures are **permanent**: a template that is absent or does not
/// compile will be just as absent on the fifth attempt, so retrying only delays
/// the log line that tells the operator to fix it.
pub(crate) fn render(
    env: &minijinja::Environment<'static>,
    template_name: &str,
    event: &NotifyEvent,
) -> Result<String, NotifyError> {
    let template = env.get_template(template_name).map_err(|error| {
        NotifyError::permanent(format!("template `{template_name}` not found: {error}"))
    })?;
    template.render(event.context()).map_err(|error| {
        NotifyError::permanent(format!("template `{template_name}` failed: {error}"))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use acme_proxy_core::config::CustomNotifyConfig;
    use acme_proxy_store::db::Database;
    use acme_proxy_store::job::Job;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// The shared resolver `server::endpoint::build_all` supplies at startup.
    fn test_resolver() -> Arc<dyn acme_proxy_net::dns::Resolver> {
        Arc::new(acme_proxy_net::dns::HickoryResolver::from_system_uncached().unwrap())
    }

    /// A queue over an in-memory database, for the assertions that read back
    /// the rows `dispatch` wrote.
    pub(crate) async fn test_queue() -> JobQueue {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        JobQueue::new(database, &acme_proxy_core::config::JobsConfig::default())
    }

    /// How a backend failed, when it is configured to.
    #[derive(Default, Clone, Copy)]
    enum Failure {
        #[default]
        None,
        Retryable,
        Permanent,
    }

    /// A backend recording every event it received, for asserting dispatch
    /// behavior without a real SMTP/HTTP/script target.
    #[derive(Default)]
    pub(crate) struct RecordingNotifyBackend {
        pub(crate) events: Mutex<Vec<NotifyEvent>>,
        fail: Failure,
    }

    impl RecordingNotifyBackend {
        /// Fails the way a refused connection does: worth another attempt.
        pub(crate) fn failing() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail: Failure::Retryable,
            }
        }

        /// Fails the way a missing template does: another attempt is pointless.
        pub(crate) fn failing_permanently() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                fail: Failure::Permanent,
            }
        }
    }

    #[async_trait]
    impl NotifyBackend for RecordingNotifyBackend {
        fn name(&self) -> &'static str {
            "recording"
        }

        async fn send(&self, event: &NotifyEvent) -> Result<(), NotifyError> {
            self.events.lock().unwrap().push(event.clone());
            match self.fail {
                Failure::None => Ok(()),
                Failure::Retryable => Err(NotifyError::new("recording backend configured to fail")),
                Failure::Permanent => Err(NotifyError::permanent(
                    "recording backend configured to fail permanently",
                )),
            }
        }
    }

    fn endpoint_mounted(endpoint: &str) -> NotifyEvent {
        NotifyEvent::EndpointMounted(EndpointMountedData {
            endpoint: endpoint.to_string(),
        })
    }

    /// One of every variant, all on the same endpoint — the input to the
    /// accessor sweep below, which is what the `custom` backend's environment
    /// and both templating backends' contexts are built from.
    fn every_event() -> Vec<NotifyEvent> {
        vec![
            endpoint_mounted("p"),
            NotifyEvent::AccountCreated(AccountCreatedData {
                endpoint: "p".to_string(),
                account_id: "acct-1".to_string(),
                contact: vec!["mailto:a@example.com".to_string()],
                client_ip: Some("203.0.113.5".to_string()),
            }),
            NotifyEvent::AccountDeactivated(AccountDeactivatedData {
                endpoint: "p".to_string(),
                account_id: "acct-1".to_string(),
                client_ip: Some("203.0.113.5".to_string()),
            }),
            NotifyEvent::CertificateIssued(CertificateIssuedData {
                endpoint: "p".to_string(),
                order_id: "ord-1".to_string(),
                account_id: "acct-1".to_string(),
                cert_serial: "0a0b".to_string(),
                identifiers: vec!["a.example.com".to_string(), "b.example.com".to_string()],
                client_ip: Some("203.0.113.5".to_string()),
                profile: None,
                not_after: None,
            }),
            NotifyEvent::CertificateRevoked(CertificateRevokedData {
                endpoint: "p".to_string(),
                order_id: "ord-1".to_string(),
                account_id: "acct-1".to_string(),
                cert_serial: "0a0b".to_string(),
                reason: Some(1),
                client_ip: None,
            }),
            NotifyEvent::ChallengeFailed(ChallengeFailedData {
                endpoint: "p".to_string(),
                order_id: "ord-1".to_string(),
                account_id: "acct-1".to_string(),
                authz_id: "authz-1".to_string(),
                challenge_id: "chall-1".to_string(),
                challenge_type: "http-01".to_string(),
                identifier: "a.example.com".to_string(),
                error: "connection refused".to_string(),
                client_ip: Some("203.0.113.5".to_string()),
            }),
            NotifyEvent::CertificatesExpiring(CertificatesExpiringData {
                endpoint: "p".to_string(),
                generated_at: 1_700_000_000,
                lead_days: 14,
                total: 3,
                certificates: vec![ExpiringCertificate {
                    order_id: "ord-1".to_string(),
                    account_id: "acct-1".to_string(),
                    cert_serial: "0a0b".to_string(),
                    identifiers: vec!["a.example.com".to_string()],
                    not_after: 1_700_600_000,
                    days_remaining: 6,
                    superseded_by: None,
                }],
            }),
            account_digest(&["alice@example.com", "ops@example.com"]),
            NotifyEvent::AdminSignIn(AdminSignInData {
                endpoint: "p".to_string(),
                username: "alice".to_string(),
                recipient: Some("alice@example.com".to_string()),
                outcome: AdminSignInOutcome::SucceededFromNewAddress,
                client_ip: Some("203.0.113.5".to_string()),
                user_agent: Some("curl/8".to_string()),
                at: 1_700_000_000,
            }),
            NotifyEvent::AdminCredentialChanged(AdminCredentialChangeData {
                endpoint: "p".to_string(),
                username: "alice".to_string(),
                recipient: Some("alice@example.com".to_string()),
                previous_recipient: None,
                change: AdminCredentialChange::Password,
                by_self: true,
                client_ip: Some("203.0.113.5".to_string()),
                user_agent: Some("curl/8".to_string()),
                at: 1_700_000_000,
            }),
        ]
    }

    /// A per-account expiry digest on endpoint `p`, addressed to `recipients`.
    fn account_digest(recipients: &[&str]) -> NotifyEvent {
        NotifyEvent::AccountCertificatesExpiring(AccountCertificatesExpiringData {
            endpoint: "p".to_string(),
            account_id: "acct-1".to_string(),
            recipients: recipients.iter().map(|r| (*r).to_string()).collect(),
            generated_at: 1_700_000_000,
            lead_days: 14,
            total: 1,
            certificates: vec![ExpiringCertificate {
                order_id: "ord-1".to_string(),
                account_id: "acct-1".to_string(),
                cert_serial: "0a0b".to_string(),
                identifiers: vec!["a.example.com".to_string()],
                not_after: 1_700_600_000,
                days_remaining: 6,
                superseded_by: None,
            }],
        })
    }

    /// A changed address is reported to the address it replaced, since whoever
    /// made the change controls the new one; every other change still goes to
    /// the operator's current address. And the member stays out of the payload
    /// for the changes that never carry it.
    #[test]
    fn a_contact_change_is_delivered_to_the_address_it_replaced() {
        let data = |change, previous: Option<&str>| {
            NotifyEvent::AdminCredentialChanged(AdminCredentialChangeData {
                endpoint: "p".to_string(),
                username: "alice".to_string(),
                recipient: Some("new@example.com".to_string()),
                previous_recipient: previous.map(str::to_string),
                change,
                by_self: true,
                client_ip: None,
                user_agent: None,
                at: 1_700_000_000,
            })
        };

        let replaced = data(
            AdminCredentialChange::ContactAddress,
            Some("old@example.com"),
        );
        assert_eq!(
            replaced.recipients(),
            Recipients::Named(vec!["old@example.com"])
        );
        assert_eq!(replaced.payload()["previous_recipient"], "old@example.com");

        // A first-ever address replaced nothing, so nobody is told.
        let first = data(AdminCredentialChange::ContactAddress, None);
        assert_eq!(first.recipients(), Recipients::Configured);

        let password = data(AdminCredentialChange::Password, None);
        assert_eq!(
            password.recipients(),
            Recipients::Named(vec!["new@example.com"])
        );
        assert!(password.payload().get("previous_recipient").is_none());

        // A job queued before the member existed still parses.
        let old: NotifyEvent = serde_json::from_value(serde_json::json!({
            "hook": "admin_credential_changed",
            "endpoint": "p",
            "username": "alice",
            "recipient": "alice@example.com",
            "change": "password",
            "by_self": true,
            "client_ip": null,
            "user_agent": null,
            "at": 1
        }))
        .unwrap();
        assert_eq!(
            old.recipients(),
            Recipients::Named(vec!["alice@example.com"])
        );
    }

    /// Every variant answers every accessor. These are wide `match`es over an
    /// enum that grows, so a new variant added to only some of them would
    /// otherwise surface as a silently empty template field.
    #[test]
    fn every_event_answers_every_accessor() {
        let events = every_event();
        assert_eq!(
            events.len(),
            ALL_NOTIFY_EVENTS.len(),
            "every declared event kind needs a sample here"
        );

        for event in &events {
            assert_eq!(event.endpoint(), "p");
            assert!(
                ALL_NOTIFY_EVENTS.contains(&event.kind()),
                "{}",
                event.kind()
            );

            // The rendering context and the `custom` backend's stdin payload
            // are built from the same data by two different routes.
            assert!(!event.context().is_undefined());
            let payload = event.payload();
            assert_eq!(
                payload.get("hook").and_then(|v| v.as_str()),
                Some(event.kind()),
                "the payload must name its own hook"
            );
            assert_eq!(payload.get("endpoint").and_then(|v| v.as_str()), Some("p"));
        }

        // The events fall into three shapes, and the ranged assertions below
        // rest on the order in `every_event()`:
        //   [0]      endpoint_mounted     — no subject at all (startup, no request)
        //   [1..=5]  the per-ACME-subject events (account/order/certificate)
        //   [6]      certificates_expiring — a list digest, no scalar subject
        //   [7]      account_certificates_expiring — one account's digest,
        //            addressed to its contacts and to nobody else
        //   [8..]    the web-admin security events — an operator, not an
        //            ACME subject: no account/order/cert, but a real client_ip
        //            and a recipient.
        let admin_events_start = ALL_NOTIFY_EVENTS.len() - 2;

        let subjectless = [&events[0], &events[6]];
        for event in subjectless {
            assert_eq!(event.client_ip(), None, "{}", event.kind());
            assert_eq!(event.account_id(), None, "{}", event.kind());
            assert_eq!(event.order_id(), None, "{}", event.kind());
            assert_eq!(event.cert_serial(), None, "{}", event.kind());
            assert_eq!(event.identifiers_joined(), "", "{}", event.kind());
            assert_eq!(
                event.recipients(),
                Recipients::Configured,
                "{}",
                event.kind()
            );
        }

        let per_subject = &events[1..=5];
        for event in per_subject {
            assert_eq!(event.account_id(), Some("acct-1"));
            assert_eq!(
                event.recipients(),
                Recipients::Configured,
                "{}",
                event.kind()
            );
        }
        // Every accessor of every per-subject event, so a variant answering
        // the wrong field fails here rather than as an empty variable in a
        // `custom` hook. A revocation reached through the admin CLI has no
        // client address; order and serial exist once there is a certificate
        // to name; only issuance carries the names the certificate is for.
        let ip = Some("203.0.113.5");
        /// `client_ip`, `order_id`, `cert_serial`, `identifiers_joined`.
        type Expected<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, &'a str);
        let expected: [Expected; 5] = [
            (ip, None, None, ""),
            (ip, None, None, ""),
            (
                ip,
                Some("ord-1"),
                Some("0a0b"),
                "a.example.com,b.example.com",
            ),
            (None, Some("ord-1"), Some("0a0b"), ""),
            (ip, Some("ord-1"), None, ""),
        ];
        for (event, (client_ip, order_id, cert_serial, identifiers)) in
            per_subject.iter().zip(expected)
        {
            assert_eq!(event.client_ip(), client_ip, "{}", event.kind());
            assert_eq!(event.order_id(), order_id, "{}", event.kind());
            assert_eq!(event.cert_serial(), cert_serial, "{}", event.kind());
            assert_eq!(event.identifiers_joined(), identifiers, "{}", event.kind());
        }

        // The web-admin security events: no ACME subject, but a client address
        // and their own recipient (the operator's contact address).
        for event in &events[admin_events_start..] {
            assert_eq!(event.account_id(), None, "{}", event.kind());
            assert_eq!(event.order_id(), None, "{}", event.kind());
            assert_eq!(event.cert_serial(), None, "{}", event.kind());
            assert_eq!(event.identifiers_joined(), "", "{}", event.kind());
            assert_eq!(event.client_ip(), Some("203.0.113.5"), "{}", event.kind());
            assert_eq!(
                event.recipients(),
                Recipients::Named(vec!["alice@example.com"]),
                "{}",
                event.kind()
            );
            assert!(!event.is_contact_addressed(), "{}", event.kind());
        }

        // The account digest: one account, no single order or certificate, and
        // addressed to the account's contacts — the only event that is.
        let account = &events[7];
        assert_eq!(account.account_id(), Some("acct-1"));
        assert_eq!(account.client_ip(), None);
        assert_eq!(account.order_id(), None);
        assert_eq!(account.cert_serial(), None);
        assert_eq!(account.identifiers_joined(), "");
        assert_eq!(
            account.recipients(),
            Recipients::Named(vec!["alice@example.com", "ops@example.com"])
        );
        assert!(account.is_contact_addressed());
        assert_eq!(
            events
                .iter()
                .filter(|event| event.is_contact_addressed())
                .count(),
            1
        );
        assert_eq!(account.payload()["certificates"][0]["order_id"], "ord-1");

        // The digest is the one variant whose subject is a *list*, and the
        // accessors above can only say it has none of the scalars. This is
        // what it does carry, and it reaches a `custom` script through the
        // stdin payload rather than through an environment variable.
        let digest = events[6].payload();
        assert_eq!(digest["total"], 3);
        assert_eq!(digest["certificates"][0]["order_id"], "ord-1");
        assert_eq!(digest["certificates"][0]["days_remaining"], 6);
    }

    /// `dyn NotifyBackend` is not `Debug`, so the dispatcher renders the slot
    /// ids instead — the part a startup log is read for, and now also the part a
    /// queued job addresses.
    #[tokio::test]
    async fn the_dispatcher_debug_names_its_backends() {
        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::new(
            "le",
            vec![BackendSlot::new(
                "recording",
                Arc::new(RecordingNotifyBackend::default()),
                &every_kind(),
            )],
            queue.clone(),
        );
        let rendered = format!("{dispatcher:?}");
        assert!(rendered.contains("NotifyDispatcher"), "{rendered}");
        assert!(rendered.contains("recording"), "{rendered}");
        assert!(rendered.contains("le"), "{rendered}");

        assert!(format!("{:?}", NotifyDispatcher::disabled(queue)).contains("[]"));
    }

    /// The reload property: a reader that took its handle before the swap sees
    /// the map that came *after* it.
    ///
    /// This is what a signer backend and [`NotifyJob`] rely on — both are built
    /// once and outlive a configuration generation, so a captured `Arc` would
    /// pin them to whatever was configured when the process started.
    #[tokio::test]
    async fn a_handle_taken_before_a_swap_reads_the_map_after_it() {
        let queue = test_queue().await;
        let (sender, notifiers) = notifiers_channel(HashMap::new());
        assert!(notifiers.get("le").is_none());

        let mut next = HashMap::new();
        next.insert(
            "le".to_string(),
            Arc::new(NotifyDispatcher::disabled(queue.clone())),
        );
        sender.send_replace(Arc::new(next));

        assert!(notifiers.get("le").is_some());
        // An endpoint the new generation does not mount is absent, not stale.
        assert!(notifiers.get("staging").is_none());

        // And a swap back is seen too: this is a cell, not a latch.
        sender.send_replace(Arc::new(HashMap::new()));
        assert!(notifiers.get("le").is_none());
    }

    /// A fixed map keeps answering after its sender is gone.
    ///
    /// The `From` impl drops the sender on the spot, which is what lets every
    /// caller with no reload to serve — the tests, and anything built before the
    /// first generation is published — pass a plain map. If a closed channel
    /// made `borrow` fail, that conversion would be a trap rather than a
    /// convenience.
    #[tokio::test]
    async fn a_fixed_map_survives_its_sender_being_dropped() {
        let queue = test_queue().await;
        let mut map = HashMap::new();
        map.insert(
            "le".to_string(),
            Arc::new(NotifyDispatcher::disabled(queue)),
        );

        let notifiers: Notifiers = map.into();
        assert!(notifiers.get("le").is_some());
        // Cloned handles are the same cell, and equally durable.
        assert!(notifiers.clone().get("le").is_some());
    }

    /// Every event kind, as a backend's own `events` list would spell them.
    fn every_kind() -> Vec<String> {
        ALL_NOTIFY_EVENTS.iter().map(|k| (*k).to_string()).collect()
    }

    /// A dispatcher over one recording backend, plus the queue its rows land in.
    async fn recording_dispatcher(
        events: &[String],
    ) -> (Arc<NotifyDispatcher>, Arc<RecordingNotifyBackend>, JobQueue) {
        let queue = test_queue().await;
        let recorder = Arc::new(RecordingNotifyBackend::default());
        let dispatcher = Arc::new(NotifyDispatcher::new(
            "le",
            vec![BackendSlot::new("recording", recorder.clone(), events)],
            queue.clone(),
        ));
        (dispatcher, recorder, queue)
    }

    /// The property the whole change turns on: `dispatch` delivers nothing
    /// itself, it writes a row. Nothing has reached the backend when it returns.
    #[tokio::test]
    async fn dispatch_queues_a_row_rather_than_delivering() {
        let (dispatcher, recorder, queue) = recording_dispatcher(&every_kind()).await;

        dispatcher.dispatch(endpoint_mounted("le")).await;

        assert!(
            recorder.events.lock().unwrap().is_empty(),
            "dispatch must not deliver inline"
        );
        let queued = Job::count_live(NOTIFY_JOB_KIND, queue.database())
            .await
            .unwrap();
        assert_eq!(queued, 1, "one backend, one row");
    }

    /// The `events` list is applied at *enqueue*, so a backend that does not
    /// want an event costs no row at all — not a row that runs and no-ops.
    #[tokio::test]
    async fn a_backend_that_does_not_want_the_event_gets_no_row() {
        let (dispatcher, _recorder, queue) =
            recording_dispatcher(&["certificate_issued".to_string()]).await;

        dispatcher.dispatch(endpoint_mounted("le")).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            0
        );
    }

    /// One row **per backend**, so a retry against a failing one never re-sends
    /// through a healthy one that already delivered.
    #[tokio::test]
    async fn one_dispatch_queues_one_row_per_wanting_backend() {
        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::new(
            "le",
            vec![
                BackendSlot::new(
                    "email",
                    Arc::new(RecordingNotifyBackend::default()),
                    &every_kind(),
                ),
                BackendSlot::new(
                    "custom:webhook",
                    Arc::new(RecordingNotifyBackend::default()),
                    &every_kind(),
                ),
                BackendSlot::new(
                    "custom:pager",
                    Arc::new(RecordingNotifyBackend::default()),
                    &["certificate_revoked".to_string()],
                ),
            ],
            queue.clone(),
        );

        dispatcher.dispatch(endpoint_mounted("le")).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            2,
            "the third backend does not want this kind"
        );
    }

    /// Two dispatches of the same event are two notifications, as they always
    /// were: the per-call `delivery_id` keeps the identity index from mistaking
    /// the second for a duplicate of the first.
    #[tokio::test]
    async fn the_same_event_dispatched_twice_queues_twice() {
        let (dispatcher, _recorder, queue) = recording_dispatcher(&every_kind()).await;

        dispatcher.dispatch(endpoint_mounted("le")).await;
        dispatcher.dispatch(endpoint_mounted("le")).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            2
        );
    }

    /// A dispatcher with nothing configured writes nothing at all — the queue is
    /// not a place to park work no backend will ever ask for.
    #[tokio::test]
    async fn a_disabled_dispatcher_queues_nothing() {
        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::disabled(queue.clone());

        dispatcher.dispatch(endpoint_mounted("le")).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            0
        );
    }

    /// A database that cannot take the row must not become a failed ACME
    /// request: `dispatch` returns `()` and there is nowhere to put the error.
    #[tokio::test]
    async fn a_database_failure_is_swallowed_by_dispatch() {
        let (dispatcher, _recorder, queue) = recording_dispatcher(&every_kind()).await;
        queue.database().close().await;

        dispatcher.dispatch(endpoint_mounted("le")).await;
    }

    /// `deliver` is the seam the job handler runs through, and the answer for an
    /// id nobody has is `None` rather than an error — the handler has to tell
    /// "this backend refused" from "this backend is gone".
    #[tokio::test]
    async fn deliver_reaches_one_backend_and_reports_an_unknown_id() {
        let (dispatcher, recorder, _queue) = recording_dispatcher(&every_kind()).await;

        let outcome = dispatcher
            .deliver("recording", &endpoint_mounted("le"))
            .await;
        assert!(matches!(outcome, Some(Ok(()))));
        assert_eq!(recorder.events.lock().unwrap().len(), 1);

        assert!(
            dispatcher
                .deliver("carrier-pigeon", &endpoint_mounted("le"))
                .await
                .is_none()
        );
        assert_eq!(
            recorder.events.lock().unwrap().len(),
            1,
            "an unknown id must reach no backend at all"
        );
    }

    /// The selector's own arms: each name reaches its constructor and lands in
    /// the dispatcher. Neither backend touches the network at build time —
    /// `lettre` only assembles a transport and `webhook` only parses a URL and
    /// compiles a template — so this is a pure configuration test.
    #[tokio::test]
    async fn each_backend_name_builds_its_own_backend() {
        let cfg = NotifyConfig {
            enabled: vec!["email".to_string(), "webhook".to_string()],
            email: acme_proxy_core::config::EmailNotifyConfig {
                smtp_host: "smtp.example.com".to_string(),
                from: "acme@example.com".to_string(),
                to: vec!["ops@example.com".to_string()],
                // Every `smtp_security` value builds a different transport.
                smtp_security: "none".to_string(),
                smtp_username: "user".to_string(),
                smtp_password: "pass".to_string(),
                ..acme_proxy_core::config::EmailNotifyConfig::default()
            },
            webhook_enabled: vec!["chat".to_string()],
            webhook: BTreeMap::from([("chat".to_string(), webhook_entry())]),
            ..NotifyConfig::default()
        };

        let dispatcher = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .expect("both backends must build");
        let rendered = format!("{dispatcher:?}");
        assert!(rendered.contains("email"), "{rendered}");
        assert!(rendered.contains("webhook:chat"), "{rendered}");
    }

    fn webhook_entry() -> acme_proxy_core::config::WebhookNotifyConfig {
        acme_proxy_core::config::WebhookNotifyConfig {
            url: "https://chat.example.com/hooks/abc".to_string(),
            ..acme_proxy_core::config::WebhookNotifyConfig::default()
        }
    }

    /// Two webhook entries are two slots with distinct ids — the `custom`
    /// property this backend inherits and needs for the same reason: every
    /// entry answers `"webhook"` to `NotifyBackend::name`, so a job row naming
    /// that alone could not say which endpoint it meant, and a retry would
    /// re-send through the one that already succeeded.
    #[tokio::test]
    async fn two_webhook_entries_get_distinct_slot_ids() {
        let cfg = NotifyConfig {
            enabled: vec!["webhook".to_string()],
            webhook_enabled: vec!["slack".to_string(), "teams".to_string()],
            webhook: BTreeMap::from([
                ("slack".to_string(), webhook_entry()),
                ("teams".to_string(), webhook_entry()),
            ]),
            ..NotifyConfig::default()
        };

        let dispatcher = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .expect("both entries must build");

        assert!(dispatcher.slot("webhook:slack").is_some());
        assert!(dispatcher.slot("webhook:teams").is_some());
        assert!(dispatcher.slot("webhook").is_none());
    }

    /// The `mattermost` backend is gone and is refused **by name**, so an
    /// unmigrated configuration stops the server rather than coming up looking
    /// configured and notifying nobody.
    #[tokio::test]
    async fn the_removed_mattermost_backend_is_refused_by_name() {
        let cfg = NotifyConfig {
            enabled: vec!["mattermost".to_string()],
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("mattermost"), "{error}");
        assert!(error.contains("webhook"), "{error}");
    }

    /// The two other `smtp_security` values, which each pick a different
    /// `lettre` builder, plus the one that is not a value at all.
    #[tokio::test]
    async fn every_smtp_security_mode_is_recognised() {
        for mode in ["starttls", "tls", "none"] {
            let cfg = email_config(mode);
            from_config(
                "le",
                &cfg,
                acme_proxy_net::testutil::outbound_with(test_resolver()),
                &test_queue().await,
            )
            .unwrap_or_else(|error| panic!("`{mode}` must build: {error}"));
        }

        let error = from_config(
            "le",
            &email_config("carrier-pigeon"),
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("smtp_security"), "{error}");
    }

    fn email_config(smtp_security: &str) -> NotifyConfig {
        NotifyConfig {
            enabled: vec!["email".to_string()],
            email: acme_proxy_core::config::EmailNotifyConfig {
                smtp_host: "smtp.example.com".to_string(),
                from: "acme@example.com".to_string(),
                to: vec!["ops@example.com".to_string()],
                smtp_security: smtp_security.to_string(),
                ..acme_proxy_core::config::EmailNotifyConfig::default()
            },
            ..NotifyConfig::default()
        }
    }

    /// An event name nobody recognises is caught per backend, before the
    /// backend itself is built — otherwise a typo would silently mean "never
    /// notify" for that channel.
    #[tokio::test]
    async fn an_unknown_event_name_is_caught_on_each_backend() {
        let mut email = email_config("none");
        email.email.events = vec!["certificate_exploded".to_string()];
        let error = from_config(
            "le",
            &email,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("notify.email.events"), "{error}");

        let webhook = NotifyConfig {
            enabled: vec!["webhook".to_string()],
            webhook_enabled: vec!["chat".to_string()],
            webhook: BTreeMap::from([(
                "chat".to_string(),
                acme_proxy_core::config::WebhookNotifyConfig {
                    events: vec!["certificate_exploded".to_string()],
                    ..webhook_entry()
                },
            )]),
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &webhook,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("notify.webhook.chat.events"), "{error}");
    }

    /// `notify.custom_enabled` names entries in `notify.custom`; a name with no
    /// entry behind it is a startup error rather than a silently missing hook.
    #[tokio::test]
    async fn a_custom_name_with_no_entry_is_a_startup_error() {
        let cfg = NotifyConfig {
            enabled: vec!["custom".to_string()],
            custom_enabled: vec!["webhook".to_string()],
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("notify.custom_enabled names `webhook`"),
            "{error}"
        );
    }

    /// A `notify.custom` key that is not a valid environment-variable segment
    /// could name a different entry through `ACME_PROXY_…` than in the file.
    #[tokio::test]
    async fn an_invalid_custom_key_name_is_a_startup_error() {
        let mut custom = std::collections::BTreeMap::new();
        custom.insert("Web Hook".to_string(), CustomNotifyConfig::default());
        let cfg = NotifyConfig {
            enabled: vec!["custom".to_string()],
            custom_enabled: vec!["Web Hook".to_string()],
            custom,
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("invalid name"), "{error}");
    }

    #[tokio::test]
    async fn unknown_backend_name_is_a_startup_error() {
        let cfg = NotifyConfig {
            enabled: vec!["carrier-pigeon".to_string()],
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("unknown notify backend"), "{error}");
    }

    #[tokio::test]
    async fn custom_enabled_empty_is_a_startup_error() {
        let cfg = NotifyConfig {
            enabled: vec!["custom".to_string()],
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("notify.custom_enabled is empty"), "{error}");
    }

    /// The account digest reaches the slot that can address a message and no
    /// other — even one whose `events` lists it, which every backend's default
    /// does. The webhook and the script get no row at all.
    #[tokio::test]
    async fn an_account_digest_is_queued_for_email_alone() {
        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::new(
            "le",
            vec![
                BackendSlot::new(
                    "email",
                    Arc::new(RecordingNotifyBackend::default()),
                    &every_kind(),
                )
                .delivering_to_contacts(),
                BackendSlot::new(
                    "webhook:chat",
                    Arc::new(RecordingNotifyBackend::default()),
                    &every_kind(),
                ),
                BackendSlot::new(
                    "custom:pager",
                    Arc::new(RecordingNotifyBackend::default()),
                    &every_kind(),
                ),
            ],
            queue.clone(),
        );
        let event = account_digest(&["alice@example.com"]);
        assert!(dispatcher.slot("email").unwrap().wants(&event));
        assert!(!dispatcher.slot("webhook:chat").unwrap().wants(&event));
        assert!(!dispatcher.slot("custom:pager").unwrap().wants(&event));

        dispatcher.dispatch(event).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            1,
            "one row, for email"
        );
        let now = acme_proxy_store::nonce::now_secs();
        let row = Job::claim_next("t", &[NOTIFY_JOB_KIND], now + 60, now, queue.database())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.payload["backend"], "email");
    }

    /// `from_config` is what marks the email slot, and only it.
    #[tokio::test]
    async fn only_the_configured_email_slot_delivers_to_contacts() {
        let cfg = NotifyConfig {
            enabled: vec!["email".to_string(), "webhook".to_string()],
            email: acme_proxy_core::config::EmailNotifyConfig {
                smtp_host: "localhost".to_string(),
                from: "acme-proxy@example.com".to_string(),
                to: vec!["ops@example.com".to_string()],
                ..acme_proxy_core::config::EmailNotifyConfig::default()
            },
            webhook_enabled: vec!["chat".to_string()],
            webhook: BTreeMap::from([("chat".to_string(), webhook_entry())]),
            ..NotifyConfig::default()
        };
        let dispatcher = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap();
        let event = account_digest(&["alice@example.com"]);
        assert!(dispatcher.slot("email").unwrap().wants(&event));
        assert!(!dispatcher.slot("webhook:chat").unwrap().wants(&event));
    }

    /// `notify.expiry.contact` with no `email` backend would come up looking
    /// configured and mail nobody, and an address in `contact_domains` would
    /// match no domain at all. Both stop the server.
    #[tokio::test]
    async fn an_undeliverable_expiry_contact_setting_is_a_startup_error() {
        let build = |cfg: NotifyConfig| async move {
            from_config(
                "le",
                &cfg,
                acme_proxy_net::testutil::outbound_with(test_resolver()),
                &test_queue().await,
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
        };
        let expiry = |domains: &[&str]| acme_proxy_core::config::ExpiryNotifyConfig {
            lead: acme_proxy_core::config::ConfigDuration::from_days(14),
            contact: true,
            contact_domains: domains.iter().map(|d| (*d).to_string()).collect(),
            ..acme_proxy_core::config::ExpiryNotifyConfig::default()
        };

        let error = build(NotifyConfig {
            expiry: expiry(&[]),
            ..NotifyConfig::default()
        })
        .await
        .unwrap_err();
        assert!(
            error.contains("`email` is not in notify.enabled"),
            "{error}"
        );

        let with_email = |domains: &[&str]| NotifyConfig {
            enabled: vec!["email".to_string()],
            email: acme_proxy_core::config::EmailNotifyConfig {
                smtp_host: "localhost".to_string(),
                from: "acme-proxy@example.com".to_string(),
                to: vec!["ops@example.com".to_string()],
                ..acme_proxy_core::config::EmailNotifyConfig::default()
            },
            expiry: expiry(domains),
            ..NotifyConfig::default()
        };
        for bad in ["ops@example.com", " ", "exa mple.com"] {
            let error = build(with_email(&[bad])).await.unwrap_err();
            assert!(error.contains("is not a domain"), "{bad}: {error}");
        }
        build(with_email(&["example.com"])).await.unwrap();
        build(with_email(&[])).await.unwrap();
    }

    #[tokio::test]
    async fn an_unknown_event_name_is_a_startup_error() {
        let cfg = NotifyConfig {
            enabled: vec!["email".to_string()],
            email: acme_proxy_core::config::EmailNotifyConfig {
                smtp_host: "localhost".to_string(),
                events: vec!["orders_shipped".to_string()],
                ..acme_proxy_core::config::EmailNotifyConfig::default()
            },
            ..NotifyConfig::default()
        };
        let error = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("unknown event"), "{error}");
    }

    /// The `events` list decides membership of the *queue*, not of the delivery:
    /// a backend outside the list never gets a row, so `wants` is asserted on
    /// both sides rather than on what arrived at a backend afterwards.
    #[tokio::test]
    async fn a_backend_only_accepts_events_it_is_configured_for() {
        let wide = BackendSlot::new(
            "wide",
            Arc::new(RecordingNotifyBackend::default()),
            &every_kind(),
        );
        let narrow = BackendSlot::new(
            "narrow",
            Arc::new(RecordingNotifyBackend::default()),
            &["certificate_issued".to_string()],
        );

        assert!(wide.wants(&endpoint_mounted("default")));
        assert!(!narrow.wants(&endpoint_mounted("default")));

        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::new("le", vec![wide, narrow], queue.clone());
        dispatcher.dispatch(endpoint_mounted("default")).await;

        assert_eq!(
            Job::count_live(NOTIFY_JOB_KIND, queue.database())
                .await
                .unwrap(),
            1,
            "only the wide backend is queued for"
        );
    }

    /// One backend's failure is another's business, and the queue is what keeps
    /// them apart now: two rows, settled independently, so the healthy one is
    /// `done` while the failing one is still being retried.
    #[tokio::test]
    async fn a_failing_backend_does_not_stop_another_from_receiving_the_event() {
        let failing = Arc::new(RecordingNotifyBackend::failing());
        let healthy = Arc::new(RecordingNotifyBackend::default());
        let queue = test_queue().await;
        let dispatcher = NotifyDispatcher::new(
            "le",
            vec![
                BackendSlot::new("failing", failing.clone(), &every_kind()),
                BackendSlot::new("healthy", healthy.clone(), &every_kind()),
            ],
            queue,
        );

        assert!(matches!(
            dispatcher
                .deliver("failing", &endpoint_mounted("default"))
                .await,
            Some(Err(_))
        ));
        assert!(matches!(
            dispatcher
                .deliver("healthy", &endpoint_mounted("default"))
                .await,
            Some(Ok(()))
        ));

        assert_eq!(failing.events.lock().unwrap().len(), 1);
        assert_eq!(healthy.events.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn build_registry_builds_one_dispatcher_per_endpoint() {
        let endpoints = vec![
            EndpointConfig {
                name: "a".to_string(),
                sections: acme_proxy_core::config::EndpointSections::default(),
            },
            EndpointConfig {
                name: "b".to_string(),
                sections: acme_proxy_core::config::EndpointSections::default(),
            },
        ];
        let registry = build_registry(
            &endpoints,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .unwrap();
        assert_eq!(registry.len(), 2);
        assert_eq!(registry["a"].endpoint(), "a");
        assert_eq!(registry["b"].endpoint(), "b");
    }

    /// Two `custom` entries are two backends, and a job row has to be able to
    /// say which one it means. `NotifyBackend::name` answers `"custom"` for
    /// both, so the slot id is built from the configuration key instead.
    #[tokio::test]
    async fn two_custom_entries_get_distinct_slot_ids() {
        let dir = acme_proxy_core::testutil::TempDir::new("notify-slot");
        let script =
            acme_proxy_core::testutil::write_script(&dir, "notify.sh", "#!/bin/sh\nexit 0\n");
        let entry = || CustomNotifyConfig {
            script_path: script.display().to_string(),
            ..CustomNotifyConfig::default()
        };
        let mut custom = std::collections::BTreeMap::new();
        custom.insert("webhook".to_string(), entry());
        custom.insert("pager".to_string(), entry());

        let cfg = NotifyConfig {
            enabled: vec!["custom".to_string()],
            custom_enabled: vec!["webhook".to_string(), "pager".to_string()],
            custom,
            ..NotifyConfig::default()
        };

        let dispatcher = from_config(
            "le",
            &cfg,
            acme_proxy_net::testutil::outbound_with(test_resolver()),
            &test_queue().await,
        )
        .expect("both custom entries must build");

        assert!(dispatcher.slot("custom:webhook").is_some());
        assert!(dispatcher.slot("custom:pager").is_some());
        assert!(dispatcher.slot("custom").is_none());
    }

    /// The durable payload has to survive a restart, so every variant must come
    /// back out of JSON as the variant that went in. A wide `match` over an enum
    /// that grows is exactly where a new variant gets forgotten.
    #[test]
    fn every_event_round_trips_through_its_payload() {
        for event in every_event() {
            let encoded = event.payload();
            let decoded: NotifyEvent = serde_json::from_value(encoded.clone())
                .unwrap_or_else(|error| panic!("{} must decode: {error}", event.kind()));
            assert_eq!(decoded.kind(), event.kind());
            assert_eq!(decoded.endpoint(), event.endpoint());
            assert_eq!(decoded.payload(), encoded, "re-encoding must be stable");
        }
    }

    /// The `custom` backend's stdin contract: the tag is a `"hook"` member
    /// carrying the event kind, sitting flat beside the event's own fields. That
    /// used to be spliced in by hand and is now serde's internal tag — a script
    /// in the field must not be able to tell the difference.
    #[test]
    fn payload_is_tagged_with_its_own_hook() {
        let event = NotifyEvent::CertificateIssued(CertificateIssuedData {
            endpoint: "le".to_string(),
            order_id: "ord-1".to_string(),
            account_id: "acct-1".to_string(),
            cert_serial: "0a0b".to_string(),
            identifiers: vec!["a.example.com".to_string()],
            client_ip: Some("203.0.113.5".to_string()),
            profile: Some("shortlived".to_string()),
            not_after: None,
        });

        assert_eq!(
            event.payload(),
            serde_json::json!({
                "hook": "certificate_issued",
                "endpoint": "le",
                "order_id": "ord-1",
                "account_id": "acct-1",
                "cert_serial": "0a0b",
                "identifiers": ["a.example.com"],
                "client_ip": "203.0.113.5",
                "profile": "shortlived",
                "not_after": null,
            })
        );
    }

    #[test]
    fn template_dir_override_wins_over_the_embedded_default() {
        let dir = acme_proxy_core::testutil::TempDir::new("notify");
        std::fs::create_dir_all(dir.join("email")).unwrap();
        std::fs::write(
            dir.join("email/endpoint_mounted.subject.j2"),
            "override: {{ endpoint }}",
        )
        .unwrap();

        let env = build_environment(dir.path().to_str().unwrap());
        let rendered = render(
            &env,
            "email/endpoint_mounted.subject.j2",
            &endpoint_mounted("default"),
        )
        .unwrap();
        assert_eq!(rendered, "override: default");

        // A template not present in `template_dir` still falls back to the
        // compiled-in default rather than failing outright.
        let rendered = render(
            &env,
            "email/endpoint_mounted.body.j2",
            &endpoint_mounted("default"),
        )
        .unwrap();
        assert!(rendered.contains("default"));
    }

    /// An override still written for 0.7's names is refused at startup: a
    /// `profile_mounted` file would never be read, and `{{ profile }}` would
    /// render empty. A broken override is refused too, rather than failing
    /// every delivery; an override using `endpoint` passes.
    #[test]
    fn a_template_dir_written_for_retired_names_is_refused() {
        let cases = [
            (
                "webhook/profile_mounted.j2",
                "x",
                "`webhook/endpoint_mounted.j2`",
            ),
            (
                "email/certificate_issued.body.j2",
                "Issued on {{ profile }}",
                "uses `profile`",
            ),
            (
                "email/account_created.body.j2",
                "{{ unclosed",
                "does not compile",
            ),
        ];
        for (file, body, expected) in cases {
            let dir = acme_proxy_core::testutil::TempDir::new("notify-renamed");
            std::fs::create_dir_all(dir.join("email")).unwrap();
            std::fs::create_dir_all(dir.join("webhook")).unwrap();
            std::fs::write(dir.join(file), body).unwrap();
            let error = refuse_renamed_templates(dir.path().to_str().unwrap())
                .expect_err("the template dir must be refused")
                .to_string();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains(file), "{error}");
        }

        let dir = acme_proxy_core::testutil::TempDir::new("notify-renamed-ok");
        std::fs::create_dir_all(dir.join("email")).unwrap();
        std::fs::write(
            dir.join("email/certificate_issued.body.j2"),
            "{% set profile = endpoint %}Issued on {{ profile }}",
        )
        .unwrap();
        refuse_renamed_templates(dir.path().to_str().unwrap()).expect("endpoint is fine");
        refuse_renamed_templates("").expect("no template_dir, nothing to check");
    }

    /// A notify template renders client-supplied text as written, through the
    /// environment the dispatcher builds: HTML-escaping it would corrupt every
    /// email body and webhook payload. The page side of this pair is
    /// `webadmin::pages::templates`' `auto_escaping_is_on_for_pages_and_off_for_notify`.
    #[test]
    fn a_notify_override_is_not_html_escaped() {
        let dir = acme_proxy_core::testutil::TempDir::new("notify-escape");
        std::fs::create_dir_all(dir.join("email")).unwrap();
        std::fs::write(dir.join("email/endpoint_mounted.body.j2"), "{{ endpoint }}").unwrap();
        let env = build_environment(dir.path().to_str().unwrap());
        let rendered = render(
            &env,
            "email/endpoint_mounted.body.j2",
            &endpoint_mounted("<script>alert(1)</script>"),
        )
        .unwrap();
        assert_eq!(rendered, "<script>alert(1)</script>");
    }

    /// A template that is not there will not be there next time either, so the
    /// failure must not spend a retry budget getting to the same answer.
    #[test]
    fn a_template_failure_is_permanent() {
        let env = build_environment("");

        let missing = render(&env, "email/no_such_event.body.j2", &endpoint_mounted("le"))
            .expect_err("there is no such template");
        assert!(!missing.retryable(), "{missing}");

        let dir = acme_proxy_core::testutil::TempDir::new("notify-broken");
        std::fs::create_dir_all(dir.join("email")).unwrap();
        std::fs::write(dir.join("email/endpoint_mounted.body.j2"), "{{ unclosed").unwrap();
        let env = build_environment(dir.path().to_str().unwrap());
        let broken = render(
            &env,
            "email/endpoint_mounted.body.j2",
            &endpoint_mounted("le"),
        )
        .expect_err("the template does not compile");
        assert!(!broken.retryable(), "{broken}");
    }

    #[test]
    fn embedded_defaults_render_with_no_template_dir() {
        let env = build_environment("");
        let event = NotifyEvent::CertificateIssued(CertificateIssuedData {
            endpoint: "le".to_string(),
            order_id: "ord-1".to_string(),
            account_id: "acc-1".to_string(),
            cert_serial: "AA:BB".to_string(),
            identifiers: vec!["example.com".to_string()],
            client_ip: Some("203.0.113.1".to_string()),
            profile: None,
            not_after: None,
        });

        let subject = render(&env, "email/certificate_issued.subject.j2", &event).unwrap();
        assert!(subject.contains("le"), "{subject}");

        let body = render(&env, "email/certificate_issued.body.j2", &event).unwrap();
        assert!(body.contains("example.com"), "{body}");
        assert!(body.contains("203.0.113.1"), "{body}");
    }

    /// The digest's three templates, which are the first to loop over a list
    /// and the only ones a missing file would break *permanently* — `render`
    /// treats an absent template as a permanent failure, so an event with no
    /// template is a notification that can never be delivered rather than one
    /// that is retried.
    ///
    /// The two entries are the point: one already replaced and one not, so the
    /// annotation is asserted in both directions. A digest that renders every
    /// row the same way would be useless in exactly the way this feature
    /// exists to avoid.
    #[test]
    fn the_digest_templates_render_both_kinds_of_entry() {
        let env = build_environment("");
        let event = NotifyEvent::CertificatesExpiring(CertificatesExpiringData {
            endpoint: "le".to_string(),
            generated_at: 1_700_000_000,
            lead_days: 14,
            total: 7,
            certificates: vec![
                ExpiringCertificate {
                    order_id: "ord-1".to_string(),
                    account_id: "acc-1".to_string(),
                    cert_serial: "0a0b".to_string(),
                    identifiers: vec!["renew-me.example.com".to_string()],
                    not_after: 1_700_600_000,
                    days_remaining: 6,
                    superseded_by: None,
                },
                ExpiringCertificate {
                    order_id: "ord-2".to_string(),
                    account_id: "acc-1".to_string(),
                    cert_serial: "0c0d".to_string(),
                    identifiers: vec!["already-done.example.com".to_string()],
                    not_after: 1_700_600_000,
                    days_remaining: 6,
                    superseded_by: Some(SupersededBy {
                        order_id: "ord-3".to_string(),
                        cert_serial: "0e0f".to_string(),
                        not_after: 1_800_000_000,
                        via: "replaces".to_string(),
                    }),
                },
            ],
        });

        let subject = render(&env, "email/certificates_expiring.subject.j2", &event).unwrap();
        assert!(subject.contains('7'), "the count, not the page: {subject}");
        assert!(subject.contains("le"), "{subject}");

        let body = render(&env, "email/certificates_expiring.body.j2", &event).unwrap();
        assert!(body.contains("renew-me.example.com"), "{body}");
        assert!(body.contains("already-done.example.com"), "{body}");
        assert!(body.contains("ord-3"), "the successor is named: {body}");
        assert!(
            body.contains("and 5 more"),
            "a truncated digest says how many it did not name: {body}"
        );

        let hook = render(&env, "webhook/certificates_expiring.j2", &event).unwrap();
        assert!(
            !hook.contains('\n'),
            "a webhook message is one line, since an entry's `body` wraps it: {hook}"
        );
        assert!(hook.contains("already replaced"), "{hook}");
    }
}
