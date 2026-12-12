//! `/api/nonces` and `/api/endpoints` — the two small read surfaces.
//!
//! Nonce values are bearer credentials, so `/api/nonces` answers a count and
//! never a value. The endpoint list is what is *mounted*, which between an edit
//! and its `SIGHUP` may differ from what the file says.

use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

use crate::admin;
use crate::webadmin::AdminState;
use crate::webadmin::error::AdminError;
use crate::webadmin::handlers::Caller;
use crate::webadmin::session::{Authenticated, AuthenticatedWrite};
use acme_proxy_store::nonce::Nonce;

/// The optional body of `POST /api/nonces/cleanup`.
#[derive(Debug, Deserialize, Default)]
pub struct CleanupRequest {
    /// Age past which a nonce is swept. Absent means `nonce.ttl`.
    #[serde(rename = "ttlSeconds")]
    pub ttl_seconds: Option<u64>,
}

/// `GET /api/nonces` — how many rows the table holds.
///
/// The shape is [`admin::render_nonce_stats_json`], which `nonce count --json`
/// also answers with: a count is not worth two spellings.
pub async fn get_nonces(
    State(state): State<AdminState>,
    _auth: Authenticated,
) -> Result<Json<Value>, AdminError> {
    let count = Nonce::count(&state.database).await?;
    Ok(Json(admin::render_nonce_stats_json(
        count,
        state.config.nonce.ttl.as_secs(),
    )))
}

/// `POST /api/nonces/cleanup` — sweep now, rather than waiting for the reaper.
pub async fn cleanup_nonces(
    State(state): State<AdminState>,
    AuthenticatedWrite(auth): AuthenticatedWrite,
    request_context: acme_proxy_core::audit::RequestContext,
    body: Option<Json<CleanupRequest>>,
) -> Result<Json<Value>, AdminError> {
    let seconds = body
        .and_then(|Json(body)| body.ttl_seconds)
        .unwrap_or(state.config.nonce.ttl.as_secs());

    let removed =
        apply_cleanup_nonces(&state, &Caller::api(&auth, &request_context), seconds).await?;
    Ok(Json(json!({ "removed": removed })))
}

/// Deletes every nonce older than `seconds`, answering how many went.
pub(crate) async fn apply_cleanup_nonces(
    state: &AdminState,
    caller: &Caller<'_>,
    seconds: u64,
) -> Result<u64, AdminError> {
    let removed =
        admin::cleanup_nonces(Duration::from_secs(seconds), state.database.clone()).await?;
    // Only when it removed something, the rule `audit cleanup` follows: a
    // sweep that changed nothing is not an administrative action worth a row.
    if removed > 0 {
        state
            .record_admin_action(caller.request, caller.username(), |actor, client| {
                acme_proxy_jobs::auditor::admin::nonce_cleanup_completed(actor, client, removed)
            })
            .await;
    }
    tracing::info!(event = "admin_nonces_cleaned",
                   outcome = "success",
                   surface = caller.surface,
                   rows_removed = removed,
                   ttl_seconds = seconds,
                   username = %caller.username());
    Ok(removed)
}

/// `GET /api/endpoints` — the endpoints this process is serving.
///
/// Read straight from the mounted [`acme_proxy_protocol::endpoint::Endpoint`]s rather than from
/// configuration, so it describes what is actually running: an endpoint parked
/// with `enabled = false` is absent here, which is the honest answer.
pub async fn list_endpoints(State(state): State<AdminState>, _auth: Authenticated) -> Json<Value> {
    Json(Value::Array(endpoint_rows(&state)))
}

/// The mounted endpoints, name-sorted.
///
/// Shared with the `/ui` pages, which show the same list on the overview, on
/// its own page, and in the endpoint filter of every list -- one assembly, so
/// the two front ends cannot come to describe an endpoint differently.
pub(crate) fn endpoint_rows(state: &AdminState) -> Vec<Value> {
    let mut names: Vec<&String> = state.endpoints.keys().collect();
    names.sort();

    names
        .into_iter()
        .filter_map(|name| state.endpoints.get(name))
        .map(|endpoint| endpoint_row(endpoint, &state.config))
        .collect()
}

/// One endpoint, as every surface describes it.
///
/// Split out of [`endpoint_rows`] for the filter-policy page, which shows one
/// endpoint rather than the list and still has to say the same things about it
/// -- `challengeBypass` above all, since that page is where the warning
/// matters most.
///
/// The document itself is [`admin::render_endpoint_json`], which
/// `acme-proxy endpoint list` renders too. The two reach it from opposite
/// directions -- a mounted endpoint here, a resolved configuration there -- and
/// [`admin::EndpointSummary`] is where that difference is written down.
pub(crate) fn endpoint_row(
    endpoint: &acme_proxy_protocol::endpoint::Endpoint,
    config: &acme_proxy_core::config::Config,
) -> Value {
    admin::render_endpoint_json(&admin::EndpointSummary::mounted(endpoint, config))
}
