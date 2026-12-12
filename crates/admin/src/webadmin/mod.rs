//! The web admin interface: a second HTTP listener, serving no ACME.
//!
//! ## Where this sits
//!
//! `src/cli/` and `crates/admin/src/webadmin/` are the two **front ends**; `crates/admin/src/admin/` is
//! the operation layer both dispatch to and neither owns. A handler here is a
//! few lines over an `admin::ops` call and an `admin::render_*_json`, the same
//! way a `src/cli/` command body is a few lines over the same call and a
//! `render_*_line`.
//!
//! ## Why a second listener
//!
//! The ACME listener is public, unauthenticated and often internet-facing.
//! This one defaults to loopback, requires a session on every route but login,
//! carries no admission control, and runs its own address policy,
//! `[admin.filter]` (see [`filter`]), rather than the ACME endpoints' one. Keeping them on one socket would have meant one
//! set of defaults for two very different threat models.

pub mod error;
pub mod filter;
pub mod handlers;
pub mod pages;
pub mod session;

pub use error::AdminError;
pub use pages::PageError;
pub use session::LoginLimiter;

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::bail;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::{info, warn};

use acme_proxy_core::config::Config;
use acme_proxy_protocol::endpoint::Endpoint;
use acme_proxy_protocol::middlewares;
use acme_proxy_store::db::Database;

/// Shared state for every admin route.
///
/// Not [`acme_proxy_protocol::router::AppState`]: that one holds exactly one `Endpoint`, and
/// this listener is cross-endpoint by nature — an operator lists accounts from
/// every endpoint at once, and revoking an order needs *that order's own*
/// endpoint's revocation route, which may name a different CA from the one the
/// request arrived through.
#[derive(Clone)]
pub struct AdminState {
    pub database: Arc<Database>,
    pub config: Arc<Config>,
    /// Keyed by endpoint name — the lookup `orders.endpoint` needs.
    pub endpoints: Arc<HashMap<String, Arc<Endpoint>>>,
    /// Failed sign-ins per client address, counted in the database so every
    /// admin process shares one budget.
    pub logins: Arc<LoginLimiter>,
    /// Starts of an OpenID Connect sign-in, per address, under the same limits
    /// as [`AdminState::logins`] but a bucket of their own: every start writes
    /// an `admin_oidc_logins` row, so each one counts until a completed
    /// sign-in clears the address. Kept apart so a start never spends the
    /// budget its own callback needs.
    pub oidc_starts: Arc<LoginLimiter>,
    /// The `/ui` templates, embedded defaults overlaid by
    /// `admin.template_dir`. Built once: the loader reads a file per template
    /// on first use, and rebuilding it per request would mean a disk read per
    /// page.
    pub templates: Arc<minijinja::Environment<'static>>,
    /// The same process-wide auditor the ACME listener holds. Shared rather
    /// than a second instance: an operator revoking through the panel writes
    /// into the one trail, and the reverse-lookup cache is worth sharing.
    pub audit: Arc<acme_proxy_jobs::auditor::Auditor>,
    /// The `endpoint name -> dispatcher` map, as a reload-stable handle — the
    /// same type `NotifyJob` and the signer backends hold. Used only to reach
    /// the process-wide security dispatcher under
    /// [`acme_proxy_jobs::notify::ADMIN_DISPATCHER_KEY`] via [`AdminState::notify_security`].
    pub notifiers: acme_proxy_jobs::notify::Notifiers,
    /// The durable queue: a revocation for a backend only the `worker` role
    /// holds is queued here, and a local CA's CRL regeneration after one.
    pub jobs: acme_proxy_jobs::jobs::JobQueue,
    /// The sign-in realms `[admin.auth]` configures: whether the local one is
    /// open, and the OpenID Connect and LDAP providers. Per generation, so a
    /// reload rebuilds them (and drops their discovery and key caches).
    pub providers: Arc<crate::identity::Providers>,
}

impl AdminState {
    /// Builds the state from what `serve_on` already has in hand.
    ///
    /// Takes a **slice**, not the `Vec`: `build_app` consumes that vec, so the
    /// admin side has to be built first, and expressing it in the signature is
    /// what stops the ordering being rediscovered as a borrow error.
    #[must_use]
    pub fn new(
        database: Arc<Database>,
        config: Arc<Config>,
        endpoints: &[Arc<Endpoint>],
        audit: Arc<acme_proxy_jobs::auditor::Auditor>,
        notifiers: acme_proxy_jobs::notify::Notifiers,
        jobs: acme_proxy_jobs::jobs::JobQueue,
        providers: Arc<crate::identity::Providers>,
    ) -> Self {
        let by_name = endpoints
            .iter()
            .map(|endpoint| (endpoint.name.clone(), endpoint.clone()))
            .collect();
        let max_attempts = config.admin.login_max_attempts;
        let window = config.admin.login_window.as_secs();
        let logins = LoginLimiter::new(database.clone(), max_attempts, window);
        let oidc_starts = LoginLimiter::scoped(
            session::OIDC_START_SCOPE,
            database.clone(),
            max_attempts,
            window,
        );
        let templates = pages::templates::build_environment(&config.admin.template_dir);
        Self {
            database,
            config,
            endpoints: Arc::new(by_name),
            logins: Arc::new(logins),
            oidc_starts: Arc::new(oidc_starts),
            templates: Arc::new(templates),
            audit,
            notifiers,
            jobs,
            providers,
        }
    }

    /// Writes one administrative audit row (`crates/jobs/src/auditor/admin.rs`), attributed to
    /// the signed-in operator and the address the shared
    /// [`Auditor`](acme_proxy_jobs::auditor::Auditor) resolves
    /// from `request_context`. Call it **after** the operation has landed; a
    /// failed write is swallowed, exactly as on the certificate paths, so it
    /// cannot fail the request.
    pub(crate) async fn record_admin_action(
        &self,
        request_context: &acme_proxy_core::audit::RequestContext,
        username: &str,
        build: impl FnOnce(
            acme_proxy_core::audit::Actor,
            acme_proxy_core::audit::ClientContext,
        ) -> acme_proxy_core::audit::AuditRecord,
    ) {
        let actor = acme_proxy_core::audit::Actor::admin(username);
        let client = self.audit.client(request_context).await;
        self.audit.record(build(actor, client)).await;
    }

    /// [`AdminState::record_admin_action`] for an action that writes several
    /// rows, resolving the client address once for all of them.
    pub(crate) async fn record_admin_actions(
        &self,
        request_context: &acme_proxy_core::audit::RequestContext,
        username: &str,
        build: impl FnOnce(
            acme_proxy_core::audit::Actor,
            acme_proxy_core::audit::ClientContext,
        ) -> Vec<acme_proxy_core::audit::AuditRecord>,
    ) {
        let actor = acme_proxy_core::audit::Actor::admin(username);
        let client = self.audit.client(request_context).await;
        for record in build(actor, client) {
            self.audit.record(record).await;
        }
    }

    /// Queues one web-admin security notification through the process-wide
    /// dispatcher, if one is configured. A no-op otherwise, and — like every
    /// [`NotifyDispatcher::dispatch`](acme_proxy_jobs::notify::NotifyDispatcher::dispatch)
    /// — it cannot fail the request that triggered it.
    pub(crate) async fn notify_security(&self, event: acme_proxy_jobs::notify::NotifyEvent) {
        if let Some(dispatcher) = self
            .notifiers
            .get(acme_proxy_jobs::notify::ADMIN_DISPATCHER_KEY)
        {
            dispatcher.dispatch(event).await;
        }
    }

    /// Queues an `admin_credential_changed` notification for the operator whose
    /// authentication details changed (ASVS V6.3.7). `by_self` is `false` when
    /// another operator made the change (an admin resetting a colleague's
    /// second factor). Call it only after the change has actually landed.
    ///
    /// `previous_recipient` is the address a `ContactAddress` change replaced,
    /// and `None` for every other change.
    pub(crate) async fn notify_credential_change(
        &self,
        user: &acme_proxy_store::admin_user::AdminUser,
        change: acme_proxy_jobs::notify::AdminCredentialChange,
        by_self: bool,
        client: Option<std::net::IpAddr>,
        user_agent: Option<String>,
        previous_recipient: Option<String>,
    ) {
        self.notify_security(
            acme_proxy_jobs::notify::NotifyEvent::AdminCredentialChanged(
                acme_proxy_jobs::notify::AdminCredentialChangeData::new(
                    user,
                    change,
                    by_self,
                    client.map(|ip| ip.to_string()),
                    user_agent,
                    previous_recipient,
                ),
            ),
        )
        .await;
    }

    /// Records a credential change **both ways at once**: the audit row and the
    /// notification to the operator it happened to.
    ///
    /// The two are one event with two audiences — the trail says what the CA
    /// did, the message tells the person it was done to — and writing them as
    /// two adjacent calls meant one could be forgotten. One was: the `/ui`
    /// enrolment path notified and left no row, where its `/api` twin wrote
    /// both, which is exactly the drift `finish_enrolment` was extracted to
    /// prevent. Taking a single [`AdminCredentialChange`] and deriving the
    /// event from it makes that unrepresentable.
    ///
    /// `by_self` is `false` when another operator made the change; `actor` is
    /// whoever made it, which is not always `user`. The notification names the
    /// `User-Agent` `request_context` carries.
    ///
    /// A contact-address change is not one of these: it goes through
    /// [`crate::admin::changes::change_contact`], which the CLI shares and
    /// which knows the address the change replaced.
    pub(crate) async fn record_credential_change(
        &self,
        request_context: &acme_proxy_core::audit::RequestContext,
        actor: &str,
        user: &acme_proxy_store::admin_user::AdminUser,
        change: CredentialChange,
        by_self: bool,
        client: Option<std::net::IpAddr>,
    ) {
        let trail = WebTrail {
            state: self,
            request_context,
            actor,
            client,
            by_self,
        };
        crate::admin::changes::record_credential_change(user, change, by_self, &trail).await;
    }
}

pub(crate) use crate::admin::changes::CredentialChange;

/// The web admin's [`OperatorTrail`](crate::admin::changes::OperatorTrail):
/// rows attributed to the signed-in operator through the process's auditor,
/// and messages through its admin dispatcher, naming the request's address
/// and browser.
pub(crate) struct WebTrail<'a> {
    pub(crate) state: &'a AdminState,
    pub(crate) request_context: &'a acme_proxy_core::audit::RequestContext,
    /// The signed-in operator making the change.
    pub(crate) actor: &'a str,
    pub(crate) client: Option<std::net::IpAddr>,
    /// Whether the operator changed is the one making the change — what the
    /// message tells them.
    pub(crate) by_self: bool,
}

impl crate::admin::trail::ActionTrail for WebTrail<'_> {
    async fn record_all(
        &self,
        build: impl FnOnce(
            acme_proxy_core::audit::Actor,
            acme_proxy_core::audit::ClientContext,
        ) -> Vec<acme_proxy_core::audit::AuditRecord>
        + Send,
    ) {
        self.state
            .record_admin_actions(self.request_context, self.actor, build)
            .await;
    }
}

impl crate::admin::changes::OperatorTrail for WebTrail<'_> {
    async fn notify(
        &self,
        user: &acme_proxy_store::admin_user::AdminUser,
        change: acme_proxy_jobs::notify::AdminCredentialChange,
        previous_recipient: Option<String>,
    ) {
        self.state
            .notify_credential_change(
                user,
                change,
                self.by_self,
                self.client,
                self.request_context.user_agent.clone(),
                previous_recipient,
            )
            .await;
    }
}

/// The [`OperatorTrail`](crate::admin::changes::OperatorTrail) of a sign-in
/// through an external provider: the operator it created or re-roled is
/// recorded as the **provider's** doing (`actor_kind = system`, `actor_id =
/// oidc:<name>`), since nobody signed in made the change -- the provider's
/// groups did.
pub(crate) struct ProviderTrail<'a> {
    pub(crate) state: &'a AdminState,
    pub(crate) request_context: &'a acme_proxy_core::audit::RequestContext,
    /// `oidc:<name>` or `ldap:<name>`.
    pub(crate) provider: &'a str,
}

impl crate::admin::trail::ActionTrail for ProviderTrail<'_> {
    async fn record_all(
        &self,
        build: impl FnOnce(
            acme_proxy_core::audit::Actor,
            acme_proxy_core::audit::ClientContext,
        ) -> Vec<acme_proxy_core::audit::AuditRecord>
        + Send,
    ) {
        let actor = acme_proxy_core::audit::Actor {
            kind: acme_proxy_core::audit::ActorKind::System,
            id: Some(self.provider.to_string()),
        };
        let client = self.state.audit.client(self.request_context).await;
        for record in build(actor, client) {
            self.state.audit.record(record).await;
        }
    }
}

impl crate::admin::changes::OperatorTrail for ProviderTrail<'_> {
    async fn notify(
        &self,
        user: &acme_proxy_store::admin_user::AdminUser,
        change: acme_proxy_jobs::notify::AdminCredentialChange,
        previous_recipient: Option<String>,
    ) {
        self.state
            .notify_credential_change(
                user,
                change,
                false,
                self.request_context.ip,
                self.request_context.user_agent.clone(),
                previous_recipient,
            )
            .await;
    }
}

/// The `User-Agent` header as an owned string, capped at
/// [`USER_AGENT_MAX`](acme_proxy_core::audit::USER_AGENT_MAX), for the sign-in
/// notification. Every other credential change reads it from the request's
/// `RequestContext`, which caps it the same way.
pub(crate) fn user_agent_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            // Capped exactly as `audit::RequestContext` caps it, and for the
            // same reason plus one: the value is attacker-controlled, and here
            // it is written by an *unauthenticated* caller (the login route)
            // into a durable `notify_deliver` payload and rendered into an
            // email body. Uncapped, the sender decides how large those get.
            value
                .chars()
                .take(acme_proxy_core::audit::USER_AGENT_MAX)
                .collect::<String>()
        })
        .filter(|value| !value.is_empty())
}

/// Builds the whole admin service: `/health`, then the JSON API under `/api`.
///
/// Takes `endpoints` as a **slice** so it can be called before `build_app`
/// consumes the `Vec` in `server::generation::build_generation` — the ordering
/// is a real constraint and the signature is where it is stated.
///
/// ## What this router deliberately does *not* have
///
/// - **No admission control.** `Admission` exists because the ACME surface is
///   public and unauthenticated. This one defaults to loopback and needs a
///   session on every route but login; the real availability concern is
///   credential brute force, which admission control would not touch and the
///   login limiter does.
/// - **No endpoint filter.** The endpoints' `[filter]` is an ACME concern, and
///   inheriting it would let an edit made for the ACME listener open or shut
///   this one. The listener's own policy is `[admin.filter]` ([`filter`]),
///   beside the bind address, TLS and the session.
///
/// # Panics
///
/// On an `admin.filter` that [`check_config`] would have refused, or an
/// `[admin.auth]` whose providers cannot be built. The server builds both
/// itself and calls [`build_admin_app_from_parts`]; this is the convenience
/// form tests and fixtures use.
pub fn build_admin_app(
    database: Arc<Database>,
    config: Arc<Config>,
    endpoints: &[Arc<Endpoint>],
    audit: Arc<acme_proxy_jobs::auditor::Auditor>,
    notifiers: acme_proxy_jobs::notify::Notifiers,
    jobs: acme_proxy_jobs::jobs::JobQueue,
) -> Router {
    let policy = filter::build(&config).expect("admin.filter must be valid");
    let egress = acme_proxy_net::egress::Egress::from_config(&config)
        .expect("[dns] and [proxy] must be valid");
    let providers = Arc::new(
        crate::identity::Providers::from_config(&config, &egress.outbound())
            .expect("admin.auth must be valid"),
    );
    build_admin_app_from_parts(
        database, config, endpoints, audit, notifiers, jobs, policy, providers,
    )
}

/// [`build_admin_app`], over a filter policy and providers the caller has
/// already built — the server's form, which refuses a bad `[admin]` as an
/// error rather than a panic.
#[allow(clippy::too_many_arguments)]
pub fn build_admin_app_from_parts(
    database: Arc<Database>,
    config: Arc<Config>,
    endpoints: &[Arc<Endpoint>],
    audit: Arc<acme_proxy_jobs::auditor::Auditor>,
    notifiers: acme_proxy_jobs::notify::Notifiers,
    jobs: acme_proxy_jobs::jobs::JobQueue,
    policy: Arc<acme_proxy_policy::filter::FilterPolicy>,
    providers: Arc<crate::identity::Providers>,
) -> Router {
    let state = AdminState::new(
        database,
        config.clone(),
        endpoints,
        audit,
        notifiers,
        jobs,
        providers,
    );

    let api = Router::new()
        .route(
            "/session",
            post(handlers::post_session)
                .get(handlers::get_session)
                .delete(handlers::delete_session),
        )
        // The second half of signing in: reachable only with a `pending_mfa`
        // cookie, which every other route here refuses.
        .route(
            "/session/mfa",
            get(handlers::get_session_mfa).post(handlers::post_session_mfa),
        )
        // The operator's own second factor. Not a server resource like the ones
        // below — it is about whoever is holding this cookie, which is why
        // there is no id in any of these paths.
        .route("/mfa", get(handlers::get_mfa))
        .route(
            "/mfa/totp",
            post(handlers::begin_totp).delete(handlers::disable_totp),
        )
        .route("/mfa/totp/confirm", post(handlers::confirm_totp))
        .route(
            "/mfa/recovery-codes",
            post(handlers::regenerate_recovery_codes),
        )
        .route("/account/password", post(handlers::change_password))
        .route("/account/contact", post(handlers::change_contact))
        .route("/account/sessions", get(handlers::list_own_sessions))
        .route(
            "/account/sessions/{id}/revoke",
            post(handlers::revoke_own_session),
        )
        // The operators surface: every operator this process has, and acting
        // on one *other* than the caller — see `handlers::operators`. Every
        // mutating route here sits behind `verify_current_password`, unlike the
        // `/account/*` routes just above.
        .route("/operators", get(handlers::list_operators))
        .route("/operators/{username}", get(handlers::get_operator))
        .route(
            "/operators/{username}/sessions",
            get(handlers::list_operator_sessions),
        )
        .route(
            "/operators/{username}/disable",
            post(handlers::disable_operator),
        )
        .route(
            "/operators/{username}/enable",
            post(handlers::enable_operator),
        )
        .route(
            "/operators/{username}/totp/reset",
            post(handlers::reset_operator_totp),
        )
        .route(
            "/operators/{username}/contact",
            post(handlers::set_operator_contact),
        )
        .route(
            "/operators/{username}/role",
            post(handlers::set_operator_role),
        )
        .route(
            "/operators/{username}/sessions/{id}/revoke",
            post(handlers::revoke_operator_session),
        )
        .route("/accounts", get(handlers::list_accounts))
        .route(
            "/accounts/{id}",
            get(handlers::get_account)
                .patch(handlers::patch_account)
                .delete(handlers::delete_account),
        )
        .route("/accounts/{id}/orders", get(handlers::list_account_orders))
        .route(
            "/accounts/{id}/deactivate",
            post(handlers::deactivate_account),
        )
        .route("/orders", get(handlers::list_orders))
        .route(
            "/orders/{id}",
            get(handlers::get_order).delete(handlers::delete_order),
        )
        .route("/orders/{id}/revoke", post(handlers::revoke_order))
        .route("/eab", get(handlers::list_eab).post(handlers::create_eab))
        .route(
            "/eab/{kid}",
            get(handlers::get_eab).delete(handlers::delete_eab),
        )
        .route("/eab/{kid}/revoke", post(handlers::revoke_eab))
        // The background job queue. `list`/`get` read; `cancel`/`run` are in
        // `mutating_endpoints()` and demand `operator`+.
        .route("/jobs", get(handlers::list_jobs))
        .route("/jobs/{id}", get(handlers::get_job))
        .route("/jobs/{id}/cancel", post(handlers::cancel_job))
        .route("/jobs/{id}/run", post(handlers::run_job))
        // Read-only, and therefore absent from `mutating_endpoints()`:
        // abandoning an in-flight relay is `POST /api/jobs/{id}/cancel` on the
        // `signer_relay_issue` job, which owns the state machine.
        .route("/upstream-orders", get(handlers::list_upstream_orders))
        .route("/upstream-orders/{id}", get(handlers::get_upstream_order))
        // Read-only, and therefore absent from `mutating_endpoints()`: there
        // is no route here that writes an audit row, by design. The trail is
        // pruned from the host (`acme-proxy audit cleanup`) or by
        // `audit.retention`, never through a browser session — a panel
        // that can delete its own audit history is a panel whose audit history
        // proves nothing.
        .route("/audit", get(handlers::list_audit))
        .route("/audit/{id}", get(handlers::get_audit))
        // Read-only for its own reason rather than the audit trail's: renewing
        // is the *client's* action, driven by its own ACME flow, so there is
        // nothing here for a route to write. Absent from `mutating_endpoints()`
        // accordingly.
        .route("/expiring", get(handlers::list_expiring))
        .route("/nonces", get(handlers::get_nonces))
        .route("/nonces/cleanup", post(handlers::cleanup_nonces))
        .route("/endpoints", get(handlers::list_endpoints))
        // Read-only for a third reason again: a policy is *configuration*,
        // edited in `config.toml` and reloaded, so there is nothing here for a
        // route to write — hence its absence from `mutating_endpoints()`. Note
        // this is `filter show` and never `filter explain`: the latter runs the
        // operator's scripts and queries the inventory against caller-chosen
        // inputs, and has no web surface at all.
        .route(
            "/endpoints/{name}/filter",
            get(handlers::get_endpoint_filter),
        );

    Router::new()
        // Unauthenticated and touching no database: an orchestrator probing
        // this port should not need a session to learn the process is alive.
        .route(
            "/health",
            get(acme_proxy_protocol::handlers::get_health_check),
        )
        // Readiness: the same answer the ACME listener gives, over the same
        // database. Unauthenticated for `/health`'s reason.
        .route(
            "/ready",
            get(
                |axum::extract::State(state): axum::extract::State<AdminState>| async move {
                    acme_proxy_protocol::handlers::readiness(&state.database).await
                },
            ),
        )
        // The panel is what somebody opening this port in a browser wants.
        .route("/", get(|| async { Redirect::to("/ui/") }))
        .merge(api_with_fallbacks(api))
        .merge(pages::pages_router())
        // HTML, because this listener is browser-facing and every path that
        // reaches here is one a person typed. `/api`'s own JSON fallback is
        // scoped inside its nest and is unaffected, so a script still gets the
        // admin error shape on the paths a script uses.
        .fallback(|| async { PageError::not_found("no such page") })
        .with_state(state)
        // Innermost layer: a panic in any page handler (or the `/api` nest, if
        // its own catch layer somehow did not fire) becomes an HTML 500 rather
        // than an aborted connection, and the header layers and the access line
        // above still see a real response. ASVS V16.5.4.
        .layer(catch_panic_admin_pages())
        .layer(DefaultBodyLimit::max(config.admin.max_body_bytes))
        // `no-store` is not decoration: account contacts and a freshly minted
        // EAB secret must not sit in a disk cache after the operator closes
        // the tab.
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        ))
        // The same three the ACME app applies. This router is not nested
        // inside `build_app` and inherits none of its layers, so they have to
        // be applied again here — but from the one constructor, since two
        // hand-written copies of a security control are a control that drifts.
        .layer(acme_proxy_protocol::router::security_headers())
        // Strict, and affordable only because of how the pages are built:
        // htmx is served from this origin (`script-src 'self'`) and drives
        // everything through `hx-*` attributes rather than inline handlers, so
        // no `'unsafe-inline'` and no `'unsafe-eval'` are needed. `style-src
        // 'self'` is why `layout.html` sets htmx's `includeIndicatorStyles` to
        // false -- htmx would otherwise inject a <style> element this refuses.
        // `default-src 'none'` means anything added later has to be allowed
        // deliberately rather than inherited by accident.
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; \
                 img-src 'self' data:; connect-src 'self'; form-action 'self'; \
                 frame-ancestors 'none'; base-uri 'none'",
            ),
        ))
        // `[admin.filter]`, just inside the access line: a refused caller still
        // gets an `x-request-id` and is logged, and every header layer above
        // still applies to the refusal. Resolves the client address the login
        // limiter reads, too, so it runs whether or not a rule is configured.
        .layer(middleware::from_fn_with_state(
            policy,
            filter::admin_filter_middleware,
        ))
        // Outermost, and the same middleware the ACME listener uses: an admin
        // request gets an `x-request-id` and an access line on identical
        // terms. Its `endpoint` field stays `field::Empty` and renders as
        // absent, which is correct — an admin request belongs to no endpoint.
        .layer(middleware::from_fn(
            middlewares::access::add_access_middleware,
        ))
}

/// Mounts the API at `/api` with fallbacks that answer in the admin error
/// shape.
///
/// Without these, a typo'd path would fall through to an empty body — the same
/// reasoning the endpoint routers already encode, except that there the fallback
/// has to be an ACME problem document and here it must not be.
fn api_with_fallbacks(api: Router<AdminState>) -> Router<AdminState> {
    Router::new().nest(
        "/api",
        api.method_not_allowed_fallback(|| async {
            AdminError::with_code(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "that method is not allowed on this resource",
            )
        })
        .fallback(|| async { AdminError::not_found("no such admin API resource") })
        // A panic below here answers a script in the JSON admin error shape,
        // not the HTML page the outer router's own catch layer produces —
        // the same split `AdminError` and `PageError` exist for. ASVS V16.5.4.
        .layer(catch_panic_admin_api()),
    )
}

/// The response a caught panic produces on the admin **API** surface: the JSON
/// `{"error":"internal", ...}` shape a script gets everywhere else on `/api`,
/// never the HTML document a browser gets. The panic message goes to the log
/// only (ASVS V16.5.1). Relies on `panic = "unwind"`.
fn admin_api_panic_response(err: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!(
        event = "request_handler_panicked",
        outcome = "failure",
        listener = "admin",
        surface = "api",
        error = %acme_proxy_protocol::router::panic_message(err.as_ref()),
    );
    AdminError::internal().into_response()
}

/// The response a caught panic produces on every other admin surface (`/ui`,
/// `/`, the HTML fallback): a standalone HTML error document, matching the outer
/// router's own `.fallback()`. The panic message goes to the log only.
fn admin_page_panic_response(err: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!(
        event = "request_handler_panicked",
        outcome = "failure",
        listener = "admin",
        surface = "ui",
        error = %acme_proxy_protocol::router::panic_message(err.as_ref()),
    );
    PageError::internal().into_response()
}

/// The last-resort panic layer for the admin `/api` nest — see
/// [`admin_api_panic_response`].
pub fn catch_panic_admin_api() -> CatchPanicLayer<fn(Box<dyn Any + Send + 'static>) -> Response> {
    CatchPanicLayer::custom(
        admin_api_panic_response as fn(Box<dyn Any + Send + 'static>) -> Response,
    )
}

/// The last-resort panic layer for the admin pages and the HTML fallback — see
/// [`admin_page_panic_response`]. `pub` on the same terms as [`build_admin_app`].
pub fn catch_panic_admin_pages() -> CatchPanicLayer<fn(Box<dyn Any + Send + 'static>) -> Response> {
    CatchPanicLayer::custom(
        admin_page_panic_response as fn(Box<dyn Any + Send + 'static>) -> Response,
    )
}

/// Rejects an `[admin]` section that cannot work, before anything binds.
///
/// Runs only when the panel is enabled: an operator who has not turned it on
/// must never be stopped from starting by a section they never edited.
pub fn check_config(config: &Config) -> anyhow::Result<()> {
    let admin = &config.admin;
    if !admin.enabled {
        return Ok(());
    }

    if admin.bind_address == config.server.bind_address {
        bail!(
            "admin.bind_address and server.bind_address are both `{}`: the web admin is a \
             second listener on its own socket, not a path on the ACME one",
            admin.bind_address
        );
    }

    let url = url::Url::parse(&admin.base_url).map_err(|error| {
        anyhow::anyhow!("admin.base_url `{}` is not a URL: {error}", admin.base_url)
    })?;
    if url.host_str().is_none_or(str::is_empty) {
        bail!(
            "admin.base_url `{}` has no host: it names the origin the panel is reached at, \
             and a generated certificate takes its name from it",
            admin.base_url
        );
    }

    // A hard error, not a warning, and the reasoning is worth keeping: the
    // session cookie is always sent `Secure` (never conditionally -- that is
    // how a session cookie leaks). Browsers accept a `Secure` cookie on
    // `http://localhost` and silently refuse it on `http://192.0.2.10:3001`.
    // The operator would see "login succeeds, then I am immediately logged
    // out" with nothing in any log to explain it. Refuse, and name both keys.
    // Same reasoning as `filter.allowed_ip` with two empty lists being a
    // startup error rather than an accept-everything default.
    if !admin.tls.enabled && !binds_loopback_only(&admin.bind_address) {
        bail!(
            "admin.bind_address `{}` is not loopback while admin.tls.enabled is false: the \
             session cookie is sent `Secure`, which a browser will not store over plain HTTP \
             on anything but localhost, so signing in would appear to succeed and then fail \
             silently. Set admin.tls.enabled = true, or bind 127.0.0.1 and reach it through \
             an SSH tunnel",
            admin.bind_address
        );
    }

    // The `tls_base_url_mismatch` treatment: a warning, because the reverse
    // proxy case (https:// in the URL, TLS terminated in front) is legitimate.
    if admin.tls.enabled && url.scheme() == "http" {
        warn!(event = "admin_base_url_mismatch",
              outcome = "advisory",
              base_url = %admin.base_url,
              "admin.base_url names http:// while admin.tls.enabled is true: the CSRF origin \
               check compares against it, so browser requests will be refused until it names \
               https://");
    }

    // `admin.base_url` is load-bearing in three unrelated ways -- the CSRF
    // origin check, the generated certificate's name, and later the WebAuthn
    // relying-party id -- and is easy to leave at its default while binding
    // somewhere else. Logging the resolved origin makes the mismatch visible
    // at startup rather than at the first refused request.
    info!(event = "admin_origin_resolved",
          outcome = "success",
          origin = %url.origin().ascii_serialization(),
          bind_address = %admin.bind_address);

    check_templates(&admin.template_dir)?;
    filter::build(config)?;
    check_auth(&admin.auth, admin.require_mfa)?;

    Ok(())
}

/// Refuses an `[admin.auth]` nobody could sign in through, or one that would
/// send a credential somewhere it should not go. Checks shape only: secrets
/// and CA files are read, and nothing is contacted, when the providers are
/// built.
///
/// With `require_mfa` on, an OpenID Connect realm must assert a second factor
/// (`required_amr` or `required_acr`): its operators never meet the local one,
/// so a realm that asserts nothing would admit them single-factor while the
/// configuration reads as MFA-only.
fn check_auth(
    auth: &acme_proxy_core::config::AdminAuthConfig,
    require_mfa: bool,
) -> anyhow::Result<()> {
    use crate::identity::is_loopback;

    acme_proxy_core::config::validate_key_names("admin.auth.oidc", auth.oidc.keys())?;
    acme_proxy_core::config::validate_key_names("admin.auth.ldap", auth.ldap.keys())?;
    if !auth.local && auth.oidc.is_empty() && auth.ldap.is_empty() {
        bail!(
            "admin.auth.local is false and no [admin.auth.oidc.*] or [admin.auth.ldap.*] \
             provider is configured: nobody could sign in to the panel"
        );
    }

    for (name, provider) in &auth.oidc {
        let key = format!("admin.auth.oidc.{name}");
        let issuer = url::Url::parse(&provider.issuer)
            .map_err(|error| anyhow::anyhow!("{key}.issuer `{}`: {error}", provider.issuer))?;
        if issuer.scheme() != "https" && !(issuer.scheme() == "http" && is_loopback(&issuer)) {
            bail!(
                "{key}.issuer `{}` must be https: the client secret and every ID token's \
                 keys are fetched from it",
                provider.issuer
            );
        }
        if provider.client_id.trim().is_empty() {
            bail!("{key}.client_id is empty");
        }
        if provider.roles.is_empty() {
            bail!("{key}.roles grants no role to any group: nobody could sign in through it");
        }
        if require_mfa && provider.required_amr.is_empty() && provider.required_acr.is_empty() {
            bail!(
                "admin.require_mfa is on but {key} asserts no second factor: its operators \
                 sign in through the provider alone. Set {key}.required_amr (e.g. [\"mfa\"]) \
                 or {key}.required_acr"
            );
        }
    }

    for (name, provider) in &auth.ldap {
        let key = format!("admin.auth.ldap.{name}");
        let url = url::Url::parse(&provider.url)
            .map_err(|error| anyhow::anyhow!("{key}.url `{}`: {error}", provider.url))?;
        match (url.scheme(), provider.start_tls) {
            ("ldaps", true) => bail!(
                "{key}: start_tls is set on an ldaps:// URL, which is already TLS; use one or \
                 the other"
            ),
            ("ldaps", false) | ("ldap", true) => {}
            ("ldap", false) if is_loopback(&url) => {}
            ("ldap", false) => bail!(
                "{key}.url `{}` is plain ldap:// without start_tls: every operator's password \
                 would cross the network in the clear. Use ldaps://, or set start_tls = true",
                provider.url
            ),
            (other, _) => bail!(
                "{key}.url `{}`: scheme `{other}` (expected ldaps or ldap)",
                provider.url
            ),
        }
        if provider.user_base_dn.trim().is_empty() {
            bail!("{key}.user_base_dn is empty");
        }
        if !provider.user_filter.contains("{username}") {
            bail!(
                "{key}.user_filter `{}` does not mention {{username}}: it would match the same \
                 entries whoever signs in",
                provider.user_filter
            );
        }
        if provider.nested_groups && provider.group_search_base.trim().is_empty() {
            bail!(
                "{key}.nested_groups needs group_search_base: nested membership is a group search"
            );
        }
        if provider.roles.is_empty() {
            bail!("{key}.roles grants no role to any group: nobody could sign in through it");
        }
    }
    Ok(())
}

/// Compiles every page template, so a broken override stops the process here
/// rather than serving a `500` at three in the morning.
///
/// The same posture as the rest of startup: a path that can fail fast should.
/// The cost is one compile of ~20 small templates, once.
fn check_templates(template_dir: &str) -> anyhow::Result<()> {
    if !template_dir.is_empty() {
        let path = std::path::Path::new(template_dir);
        if !path.is_dir() {
            bail!(
                "admin.template_dir `{template_dir}` is not a directory: it holds per-file \
                 overrides of the compiled-in page templates, checked by name before the \
                 default. Leave it empty to use the defaults"
            );
        }
        // The endpoint pages were `profiles/` before 0.8; an override left
        // there is never looked up, and the page silently reverts.
        if path.join("profiles").is_dir() {
            bail!(
                "admin.template_dir `{template_dir}` holds `profiles/`, which was renamed \
                 `endpoints/` in 0.8: move the overrides there, or they are never used"
            );
        }
    }

    let env = pages::templates::build_environment(template_dir);
    for name in pages::templates::template_names() {
        env.get_template(name).map_err(|error| {
            anyhow::anyhow!(
                "admin page template `{name}` does not compile: {error}. \
                 It was loaded from admin.template_dir `{template_dir}`"
            )
        })?;
    }

    if !template_dir.is_empty() {
        info!(event = "admin_templates_overridden", outcome = "success", template_dir = %template_dir);
    }

    Ok(())
}

/// Whether every address `bind` can accept on is a loopback address.
///
/// Deliberately conservative: an address that does not parse, or a hostname
/// this does not resolve, counts as *not* loopback. Being wrong in that
/// direction costs an operator one explicit `admin.tls.enabled = true`; being
/// wrong in the other silently ships a panel whose login does not work.
fn binds_loopback_only(bind: &str) -> bool {
    let Ok(addr) = bind.parse::<std::net::SocketAddr>() else {
        // Not a bare socket address -- e.g. `localhost:3001`, which the
        // listener resolves later. Accept the two spellings that can only
        // ever be loopback, and refuse everything else.
        return matches!(
            bind.rsplit_once(':').map(|(host, _)| host),
            Some("localhost" | "ip6-localhost")
        );
    };
    addr.ip().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_proxy_core::config::AdminConfig;
    use acme_proxy_core::config::Config;

    /// `[admin]` enabled, with everything else at its default.
    ///
    /// Built by mutation rather than struct-update syntax: `Config` keeps a
    /// private `raw` field, so `..Config::default()` is not available outside
    /// `acme_proxy_core::config`.
    fn enabled() -> Config {
        let mut config = Config::default();
        config.admin = AdminConfig {
            enabled: true,
            ..AdminConfig::default()
        };
        config
    }

    #[test]
    fn a_disabled_panel_is_never_checked() {
        // Every one of these would be refused if the panel were on.
        let mut config = Config::default();
        config.admin = AdminConfig {
            enabled: false,
            bind_address: "0.0.0.0:3001".to_string(),
            base_url: "not a url".to_string(),
            ..AdminConfig::default()
        };
        assert!(check_config(&config).is_ok());
    }

    #[test]
    fn the_defaults_are_a_working_configuration() {
        check_config(&enabled()).expect("loopback + the default base_url must start");
    }

    /// The compiled-in templates are checked on every start, so a page that
    /// stopped compiling fails the build's own test suite rather than the first
    /// operator to open it.
    #[test]
    fn the_embedded_templates_all_compile_at_startup() {
        check_templates("").expect("the shipped templates must compile");
    }

    #[test]
    fn a_template_dir_that_is_not_a_directory_is_refused() {
        let dir = acme_proxy_core::testutil::TempDir::new("admin-template-dir");
        let file = dir.write("not-a-directory", "");

        let error = check_templates(file.to_str().unwrap()).unwrap_err();
        assert!(error.to_string().contains("is not a directory"));
    }

    /// Overrides left under the pre-0.8 `profiles/` directory are refused by
    /// name rather than silently ignored.
    #[test]
    fn a_template_dir_holding_the_renamed_profiles_pages_is_refused() {
        let dir = acme_proxy_core::testutil::TempDir::new("admin-profiles-dir");
        std::fs::create_dir_all(dir.join("profiles")).unwrap();
        dir.write("profiles/list.html", "old");

        let error = check_templates(dir.path().to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(error.contains("`endpoints/`"), "{error}");
    }

    /// A broken override should stop the process, not serve a `500` at three in
    /// the morning — the same fail-fast posture as the rest of startup.
    #[test]
    fn an_override_that_does_not_compile_is_refused_at_startup() {
        let dir = acme_proxy_core::testutil::TempDir::new("admin-bad-template");
        dir.write("index.html", "{% for x in %}");

        let error = check_templates(dir.path().to_str().unwrap()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("index.html"));
        assert!(message.contains("does not compile"));
    }

    #[test]
    fn a_valid_override_directory_starts() {
        let dir = acme_proxy_core::testutil::TempDir::new("admin-good-template");
        dir.write("login.html", "<p>{{ flash }}</p>");

        check_templates(dir.path().to_str().unwrap())
            .expect("one overridden template must not stop the other twenty");
    }

    #[test]
    fn a_bind_shared_with_the_acme_listener_is_refused() {
        let mut config = enabled();
        config.admin.bind_address = config.server.bind_address.clone();
        let error = check_config(&config).unwrap_err().to_string();
        assert!(error.contains("second listener"), "got: {error}");
        assert!(error.contains(&config.server.bind_address));
    }

    #[test]
    fn a_base_url_that_is_not_a_url_or_has_no_host_is_refused() {
        let mut config = enabled();
        config.admin.base_url = "not a url".to_string();
        assert!(
            check_config(&config)
                .unwrap_err()
                .to_string()
                .contains("is not a URL")
        );

        // Parses, but names no host.
        config.admin.base_url = "unix:/run/admin.sock".to_string();
        let error = check_config(&config).unwrap_err().to_string();
        assert!(error.contains("has no host"), "got: {error}");
    }

    #[test]
    fn a_non_loopback_bind_without_tls_is_a_startup_error_not_a_warning() {
        for bind in [
            "0.0.0.0:3001",
            "192.0.2.10:3001",
            "[::]:3001",
            "[2001:db8::1]:3001",
        ] {
            let mut config = enabled();
            config.admin.bind_address = bind.to_string();
            let error = check_config(&config).unwrap_err().to_string();
            assert!(
                error.contains("is not loopback"),
                "`{bind}` must be refused without TLS, got: {error}"
            );
        }
    }

    /// A policy that would refuse to build refuses the process, at startup and
    /// on `SIGHUP` alike, since both run `check_config`.
    #[test]
    fn a_broken_admin_filter_is_a_startup_error() {
        let mut config = enabled();
        config.admin.filter.trusted_proxies = vec!["not-a-network".to_string()];
        let error = check_config(&config).unwrap_err().to_string();
        assert!(error.starts_with("admin.filter: "), "{error}");
    }

    /// `require_mfa` is a promise about every operator, and an OpenID Connect
    /// realm keeps it only by asserting the provider's second factor.
    /// An LDAP realm that would start: `ldaps://`, a base DN, a filter naming
    /// the user, and one group granting a role.
    fn ldap_provider() -> acme_proxy_core::config::LdapProviderConfig {
        let mut provider = acme_proxy_core::config::LdapProviderConfig {
            url: "ldaps://ldap.example".to_string(),
            user_base_dn: "ou=people,dc=example".to_string(),
            ..Default::default()
        };
        provider.roles.admin = vec!["cn=admins,dc=example".to_string()];
        provider
    }

    /// An OpenID Connect realm that would start.
    fn oidc_provider() -> acme_proxy_core::config::OidcProviderConfig {
        let mut provider = acme_proxy_core::config::OidcProviderConfig {
            issuer: "https://idp.example".to_string(),
            client_id: "acme-proxy".to_string(),
            ..Default::default()
        };
        provider.roles.admin = vec!["admins".to_string()];
        provider
    }

    #[test]
    fn every_ldap_realm_refusal_names_its_key() {
        type Edit = fn(&mut acme_proxy_core::config::LdapProviderConfig);
        let cases: [(Edit, &str); 8] = [
            (
                |p| p.url = "not a url".to_string(),
                "admin.auth.ldap.corp.url `not a url`",
            ),
            (
                |p| p.start_tls = true,
                "start_tls is set on an ldaps:// URL",
            ),
            (
                |p| p.url = "ldap://ldap.example".to_string(),
                "is plain ldap:// without start_tls",
            ),
            (
                |p| p.url = "http://ldap.example".to_string(),
                "scheme `http` (expected ldaps or ldap)",
            ),
            (
                |p| p.user_base_dn = " ".to_string(),
                "admin.auth.ldap.corp.user_base_dn is empty",
            ),
            (
                |p| p.user_filter = "(uid=alice)".to_string(),
                "does not mention {username}",
            ),
            (
                |p| p.nested_groups = true,
                "admin.auth.ldap.corp.nested_groups needs group_search_base",
            ),
            (
                |p| p.roles = acme_proxy_core::config::RoleMapConfig::default(),
                "admin.auth.ldap.corp.roles grants no role",
            ),
        ];
        for (edit, expected) in cases {
            let mut provider = ldap_provider();
            edit(&mut provider);
            let mut config = enabled();
            config.admin.auth.ldap.insert("corp".to_string(), provider);
            let error = check_config(&config).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }

        // The accepted shapes: ldaps, ldap with StartTLS, plain ldap on loopback.
        for (url, start_tls) in [
            ("ldaps://ldap.example", false),
            ("ldap://ldap.example", true),
            ("ldap://127.0.0.1:3389", false),
        ] {
            let mut provider = ldap_provider();
            provider.url = url.to_string();
            provider.start_tls = start_tls;
            let mut config = enabled();
            config.admin.auth.ldap.insert("corp".to_string(), provider);
            check_config(&config).unwrap_or_else(|error| panic!("{url}: {error}"));
        }
    }

    #[test]
    fn every_oidc_realm_refusal_names_its_key() {
        type Edit = fn(&mut acme_proxy_core::config::OidcProviderConfig);
        let cases: [(Edit, &str); 4] = [
            (
                |p| p.issuer = "not a url".to_string(),
                "admin.auth.oidc.corp.issuer `not a url`",
            ),
            (
                |p| p.issuer = "http://idp.example".to_string(),
                "must be https",
            ),
            (
                |p| p.client_id = " ".to_string(),
                "admin.auth.oidc.corp.client_id is empty",
            ),
            (
                |p| p.roles = acme_proxy_core::config::RoleMapConfig::default(),
                "admin.auth.oidc.corp.roles grants no role",
            ),
        ];
        for (edit, expected) in cases {
            let mut provider = oidc_provider();
            edit(&mut provider);
            let mut config = enabled();
            config.admin.auth.oidc.insert("corp".to_string(), provider);
            let error = check_config(&config).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn a_panel_with_no_way_to_sign_in_is_refused() {
        let mut config = enabled();
        config.admin.auth.local = false;
        let error = check_config(&config).unwrap_err().to_string();
        assert!(
            error.contains("nobody could sign in to the panel"),
            "{error}"
        );

        config
            .admin
            .auth
            .ldap
            .insert("corp".to_string(), ldap_provider());
        check_config(&config).expect("an LDAP realm is a way in");
    }

    #[test]
    fn require_mfa_refuses_an_oidc_realm_that_asserts_no_second_factor() {
        let mut config = enabled();
        config.admin.require_mfa = true;
        let mut provider = acme_proxy_core::config::OidcProviderConfig {
            issuer: "https://idp.example".to_string(),
            client_id: "acme-proxy".to_string(),
            ..Default::default()
        };
        provider.roles.admin = vec!["admins".to_string()];
        config
            .admin
            .auth
            .oidc
            .insert("corp".to_string(), provider.clone());
        let error = check_config(&config).unwrap_err().to_string();
        assert!(
            error.contains("admin.auth.oidc.corp asserts no second factor"),
            "{error}"
        );

        for (amr, acr) in [(vec!["mfa"], vec![]), (vec![], vec!["gold"])] {
            let mut asserting = provider.clone();
            asserting.required_amr = amr.into_iter().map(String::from).collect();
            asserting.required_acr = acr.into_iter().map(String::from).collect();
            config.admin.auth.oidc.insert("corp".to_string(), asserting);
            check_config(&config).expect("a realm asserting a factor starts");
        }

        config.admin.require_mfa = false;
        config.admin.auth.oidc.insert("corp".to_string(), provider);
        check_config(&config).expect("without require_mfa nothing is asserted");
    }

    #[test]
    fn a_non_loopback_bind_is_allowed_once_tls_is_on() {
        let mut config = enabled();
        config.admin.bind_address = "0.0.0.0:3001".to_string();
        config.admin.tls.enabled = true;
        config.admin.base_url = "https://admin.example.com".to_string();
        check_config(&config).expect("TLS is what the loopback rule was standing in for");
    }

    #[test]
    fn every_loopback_spelling_is_accepted_without_tls() {
        for bind in [
            "127.0.0.1:3001",
            "127.0.0.53:3001",
            "[::1]:3001",
            "localhost:3001",
        ] {
            let mut config = enabled();
            config.admin.bind_address = bind.to_string();
            check_config(&config).unwrap_or_else(|error| panic!("`{bind}` must start: {error}"));
        }
    }

    #[test]
    fn an_unparseable_bind_is_treated_as_non_loopback() {
        // Conservative on purpose: the cost of being wrong this way is one
        // explicit config key, the other way is a panel nobody can log in to.
        let mut config = enabled();
        config.admin.bind_address = "not-a-socket-address".to_string();
        assert!(
            check_config(&config)
                .unwrap_err()
                .to_string()
                .contains("is not loopback")
        );
    }

    #[test]
    fn tls_with_an_http_base_url_warns_but_starts() {
        let mut config = enabled();
        config.admin.tls.enabled = true;
        // Still http://, which the CSRF origin check will compare against.
        check_config(&config).expect("a scheme mismatch is a warning, not a refusal");
    }

    mod catch_panic {
        use super::*;
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        async fn boom() -> &'static str {
            panic!("this handler panics on purpose")
        }

        /// An `/api` panic keeps the JSON admin error shape a script gets
        /// everywhere else — never the HTML document, never an ACME URN.
        #[tokio::test]
        async fn an_api_panic_is_the_json_admin_error() {
            let response = admin_api_panic_response(Box::new("secret internal detail"));
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/json"),
            );
            let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"], "internal");
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.contains("urn:ietf:params:acme"));
            assert!(
                !text.contains("secret internal detail"),
                "the panic message must not reach the client",
            );
        }

        /// A page panic is a standalone HTML document, matching the outer
        /// router's own `.fallback()`.
        #[tokio::test]
        async fn a_page_panic_is_an_html_document() {
            let response = admin_page_panic_response(Box::new(String::from("boom")));
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(text.starts_with("<!doctype html>"), "got: {text}");
            assert!(text.contains("internal"));
        }

        #[tokio::test]
        async fn each_layer_catches_a_panicking_route() {
            for layer_name in ["api", "pages"] {
                let router: Router = if layer_name == "api" {
                    Router::new()
                        .route("/boom", get(boom))
                        .layer(catch_panic_admin_api())
                } else {
                    Router::new()
                        .route("/boom", get(boom))
                        .layer(catch_panic_admin_pages())
                };
                let response = router
                    .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the {layer_name} layer must catch the panic",
                );
            }
        }
    }
}
