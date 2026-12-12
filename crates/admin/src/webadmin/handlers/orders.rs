//! `/api/orders` — the orders across every mounted endpoint, and revocation.
//!
//! Each handler is extractor, an `admin` operation shared with the CLI and the
//! `/ui` pages, and `admin::render`'s JSON, so the three cannot describe one
//! row differently. Revocation goes through the same queue and ledger
//! `POST /revokeCert` does; this process holds no signing backend.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::admin;
use crate::admin::ops::{RevokeError, RevokeOutcome};
use crate::webadmin::AdminState;
use crate::webadmin::error::AdminError;
use crate::webadmin::handlers::Caller;
use crate::webadmin::handlers::paging::{PageParams, page_envelope};
use crate::webadmin::handlers::params::{bad_status, empty_is_absent, empty_is_absent_serial};
use crate::webadmin::session::{Authenticated, AuthenticatedWrite};
use acme_proxy_store::authz::Authorization;
use acme_proxy_store::order::Order;
use acme_proxy_store::order::OrderQuery;
use acme_proxy_store::status::OrderStatus;
use acme_proxy_store::status::UnknownStatus;

/// The window fields are inline, not `#[serde(flatten)]` — see the note on
/// [`super::accounts::AccountListParams`].
#[derive(Debug, Deserialize, Default)]
pub struct OrderListParams {
    #[serde(default, deserialize_with = "empty_is_absent")]
    pub endpoint: Option<String>,
    #[serde(rename = "accountId", default, deserialize_with = "empty_is_absent")]
    pub account_id: Option<String>,
    #[serde(default, deserialize_with = "empty_is_absent")]
    pub status: Option<String>,
    /// Exact identifier match (case-insensitive).
    #[serde(default, deserialize_with = "empty_is_absent")]
    pub identifier: Option<String>,
    /// Substring identifier match (case-insensitive). Mutually exclusive with
    /// `identifier` — [`OrderListParams::check_identifier_filters`] rejects both.
    #[serde(
        rename = "identifierContains",
        default,
        deserialize_with = "empty_is_absent"
    )]
    pub identifier_contains: Option<String>,
    /// Exact issued-certificate serial match (hex, no separators).
    #[serde(
        rename = "certSerial",
        default,
        deserialize_with = "empty_is_absent_serial"
    )]
    pub cert_serial: Option<String>,
    /// Exact ACME profile match.
    #[serde(default, deserialize_with = "empty_is_absent")]
    pub profile: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

impl OrderListParams {
    /// The `status=` filter, parsed.
    ///
    /// Refused by name rather than passed to SQL: an unknown status matches no
    /// rows, which a caller cannot tell from "nothing is in that state". Both
    /// front ends call this, so `/api/orders?status=typo` and
    /// `/ui/orders?status=typo` give the same answer.
    pub fn parsed_status(&self) -> Result<Option<OrderStatus>, UnknownStatus> {
        self.status.as_deref().map(str::parse).transpose()
    }

    /// `identifier` and `identifierContains` are two spellings of one filter and
    /// asking for both at once is a caller mistake, not a narrower query. Both
    /// front ends call this so `/api` and `/ui` refuse it the same way; the
    /// message is returned bare so each can wrap it in its own error shape.
    pub fn check_identifier_filters(&self) -> Result<(), &'static str> {
        if self.identifier.is_some() && self.identifier_contains.is_some() {
            return Err("give either identifier or identifierContains, not both");
        }
        Ok(())
    }
}

/// Turns the `identifier`/`identifierContains` conflict into a `400`.
fn bad_identifier_filters(message: &'static str) -> AdminError {
    AdminError::with_code(
        StatusCode::BAD_REQUEST,
        "conflicting_identifier_filter",
        message,
    )
}

/// The optional body of `POST /api/orders/{id}/revoke`.
#[derive(Debug, Deserialize, Default)]
pub struct RevokeRequest {
    /// RFC 5280 §5.3.1 reason code. Absent means "no reason recorded".
    #[serde(default)]
    pub reason: Option<u32>,
}

/// The listing query `params` asks for, refusals and all.
///
/// Both front ends build it here: the two copies this replaced had the same
/// three refusals worded twice, and the page answered a generic
/// `bad_request` where the API named `invalid_status` or
/// `conflicting_identifier_filter`. `Order::search` is the one listing filter
/// (see `crates/CLAUDE.md`), so this is the one place its parameters are
/// assembled.
pub(crate) fn order_query(
    params: OrderListParams,
    page: crate::webadmin::handlers::paging::Page,
) -> Result<OrderQuery, AdminError> {
    // Parsed before the move, since the helpers borrow `params`.
    let status = params.parsed_status().map_err(bad_status)?;
    params
        .check_identifier_filters()
        .map_err(bad_identifier_filters)?;
    Ok(OrderQuery {
        endpoint: params.endpoint,
        account_id: params.account_id,
        status,
        identifier: params.identifier,
        identifier_contains: params.identifier_contains,
        cert_serial: params.cert_serial,
        profile: params.profile,
        limit: page.limit,
        offset: page.offset,
    })
}

/// `GET /api/orders?endpoint=&accountId=&status=&identifier=&identifierContains=&certSerial=&profile=&limit=&offset=`
pub async fn list_orders(
    State(state): State<AdminState>,
    Query(params): Query<OrderListParams>,
    _auth: Authenticated,
) -> Result<Json<Value>, AdminError> {
    let page = PageParams::from(params.limit, params.offset).resolve(&state.config);
    let query = order_query(params, page)?;
    let (orders, total) = Order::search(&query, &state.database).await?;

    let items = render_orders(&orders, &state).await?;
    Ok(Json(page_envelope(items, total, page)))
}

/// `GET /api/orders/{id}` — the order plus its authorizations and challenges.
pub async fn get_order(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    _auth: Authenticated,
) -> Result<Json<Value>, AdminError> {
    let detail = admin::load_order_detail(&id, state.database.clone())
        .await?
        .ok_or_else(|| not_found(&id))?;
    Ok(Json(admin::render_order_detail_json(
        &detail,
        &state.config.server.base_url,
    )))
}

/// `POST /api/orders/{id}/revoke`
///
/// The signer comes from **the order's own endpoint**, not from any ambient
/// default: two endpoints can hold two different CAs, and revoking against the
/// wrong one would record nothing useful and leave the real CRL untouched.
///
/// No backend is built here, and none is held: the panel runs in the `admin`
/// role, which has no signing key. A `local_ca` revocation is a ledger row and
/// a queued regeneration; a `relay`'s or a script's is a `signer_revoke` job
/// the worker runs. That is the same route `POST /revokeCert` and
/// `acme-proxy order revoke` take — see `acme_proxy_signer::revocation_route`.
pub async fn revoke_order(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    request_context: acme_proxy_core::audit::RequestContext,
    AuthenticatedWrite(auth): AuthenticatedWrite,
    body: Option<Json<RevokeRequest>>,
) -> Result<Response, AdminError> {
    let reason = body.and_then(|Json(body)| body.reason);
    match apply_revoke_order(&state, &Caller::api(&auth, &request_context), &id, reason).await? {
        Revoked::Now(order) => {
            let authz_ids = authz_ids(order.id, &state).await?;
            Ok(Json(admin::render_order_json(
                &order,
                &state.config.server.base_url,
                &authz_ids,
            ))
            .into_response())
        }
        // Accepted, not refused: the worker revokes, and the job is where to
        // follow it.
        Revoked::Queued(job) => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "status": "queued", "job": job.to_string() })),
        )
            .into_response()),
    }
}

/// What an accepted revocation came to.
pub(crate) enum Revoked {
    /// Revoked now; the order as it reads afterwards.
    Now(Box<Order>),
    /// Queued for the worker as this job, which had not answered by the end of
    /// the wait. Not a failure: the revocation carries on.
    Queued(Uuid),
}

/// Revokes an order's certificate against **its own endpoint's** revocation
/// route, attributed to the operator rather than the certificate's owner. The
/// audit row is written by [`admin::revoke_order`]; this adds the refusals'
/// wording and the log line.
///
/// `404` for no such order or an unmounted endpoint, `409 order_not_issued` and
/// `409 already_revoked` for an order whose state does not allow it.
pub(crate) async fn apply_revoke_order(
    state: &AdminState,
    caller: &Caller<'_>,
    id: &str,
    reason: Option<u32>,
) -> Result<Revoked, AdminError> {
    // Resolve the endpoint before doing anything: an order belonging to an
    // endpoint this process no longer mounts cannot be revoked here, and saying
    // so plainly beats revoking against whatever backend happened to be first.
    let endpoint = resolve_order_endpoint(state, id).await?;

    // The operator's username, not the order's account: this revocation was an
    // administrative act, and a row attributing it to the certificate's owner
    // would say the opposite of what happened.
    let route = endpoint.signer_info.revocation_route();
    let outcome = admin::revoke_order(
        id,
        reason,
        acme_proxy_core::audit::Actor::admin(caller.username()),
        state.audit.client(caller.request).await,
        acme_proxy_protocol::acme::revoke::Revocations {
            database: &state.database,
            audit: &state.audit,
            notify: Some(&endpoint.notify),
            revoker: revoker(state, &route),
        },
    )
    .await
    .map_err(revoke_error)?;

    match outcome {
        RevokeOutcome::NotFound => Err(not_found(id)),
        RevokeOutcome::NotIssued => Err(AdminError::conflict(
            "order_not_issued",
            admin::order_not_issued_refusal(id),
        )),
        RevokeOutcome::AlreadyRevoked => Err(AdminError::conflict(
            "already_revoked",
            admin::order_already_revoked_refusal(id),
        )),
        RevokeOutcome::Revoked(order) => {
            tracing::info!(event = "admin_order_revoked",
                           outcome = "success",
                           surface = caller.surface,
                           order_id = %id,
                           endpoint = %order.endpoint,
                           reason = ?reason,
                           username = %caller.username());
            Ok(Revoked::Now(order))
        }
        RevokeOutcome::Queued(job) => {
            tracing::info!(event = "admin_order_revoke_queued",
                           outcome = "progress",
                           surface = caller.surface,
                           order_id = %id,
                           job_id = %job,
                           username = %caller.username());
            Ok(Revoked::Queued(job))
        }
    }
}

/// How a request on this listener revokes for an endpoint whose read side
/// answered `route`: a local CA's ledger, or the queue — never a backend, which
/// only the `worker` role holds. Waits as long as an ACME request would.
pub(crate) fn revoker<'a>(
    state: &'a AdminState,
    route: &'a acme_proxy_signer::RevocationRoute,
) -> acme_proxy_protocol::acme::revoke::Revoker<'a> {
    acme_proxy_protocol::acme::revoke::Revoker::for_route(
        route,
        &state.jobs,
        acme_proxy_protocol::acme::revoke::request_wait(
            state.config.server.request_timeout.as_millis(),
        ),
    )
}

/// `DELETE /api/orders/{id}` — hard delete, cascading to its authorizations.
pub async fn delete_order(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    AuthenticatedWrite(auth): AuthenticatedWrite,
    request_context: acme_proxy_core::audit::RequestContext,
) -> Result<Response, AdminError> {
    let cascaded = apply_delete_order(&state, &Caller::api(&auth, &request_context), &id).await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "deleted": { "authorizations": cascaded } })),
    )
        .into_response())
}

/// Hard-deletes an order and its authorizations, answering how many
/// authorizations went with it. `409 live_certificates` while it holds one.
pub(crate) async fn apply_delete_order(
    state: &AdminState,
    caller: &Caller<'_>,
    id: &str,
) -> Result<u64, AdminError> {
    let deleted =
        match admin::delete_order(id, state.database.clone(), &caller.trail(state)).await? {
            admin::Deletion::NotFound => return Err(not_found(id)),
            admin::Deletion::LiveCertificates(live) => {
                return Err(AdminError::conflict(
                    "live_certificates",
                    admin::live_certificates_refusal(&format!("order {id}"), live),
                ));
            }
            admin::Deletion::Deleted(deleted) => deleted,
        };
    tracing::info!(event = "admin_order_deleted",
                   outcome = "success",
                   surface = caller.surface,
                   order_id = %id,
                   username = %caller.username(),
                   cascaded_authorizations = deleted.cascaded);
    Ok(deleted.cascaded)
}

/// Renders a page of orders, each with its authorization ids
/// ([`admin::orders_json`]).
pub(crate) async fn render_orders(
    orders: &[Order],
    state: &AdminState,
) -> Result<Vec<Value>, AdminError> {
    Ok(admin::orders_json(orders, &state.config.server.base_url, &state.database).await?)
}

/// The authorization ids `Order::to_json` needs to build its `authorizations`
/// URLs.
async fn authz_ids(order_id: Uuid, state: &AdminState) -> Result<Vec<Uuid>, AdminError> {
    Ok(Authorization::find_by_order(order_id, &state.database)
        .await?
        .into_iter()
        .map(|authz| authz.id)
        .collect())
}

/// Maps a failed revocation onto a status the operator can act on.
///
/// A signer failure is `502`, not `500`: the CA-side call is what did not
/// happen — the worker's queued revocation was retired without revoking — the
/// request itself was fine, and since the order is only ever stamped after the
/// backend succeeds, it is still un-revoked and the request can simply be
/// retried.
pub(crate) fn revoke_error(error: RevokeError) -> AdminError {
    match error {
        RevokeError::BadReason(_) => AdminError::bad_request(error.to_string()),
        RevokeError::Signer(_) | RevokeError::Abandoned { .. } => {
            tracing::error!(event = "admin_revoke_signer_failed", outcome = "failure", error = %error);
            AdminError::signer_failed("the signer backend refused the revocation; retry")
        }
        RevokeError::Database(inner) => AdminError::from(inner),
        RevokeError::Internal(detail) => {
            tracing::error!(event = "admin_revoke_internal_error", outcome = "failure", error = %detail);
            AdminError::internal()
        }
    }
}

/// The endpoint that issued `id`'s certificate — its signer and its notifier —
/// or the refusal saying why not.
///
/// Revocation is per-endpoint: another endpoint's backend holds a different CA,
/// or none at all, so an order belonging to an endpoint this process no longer
/// mounts cannot be revoked here — and saying so plainly beats revoking against
/// whichever backend happened to be first.
///
/// Shared with `pages::orders`, which had the same nine lines and the same
/// error string character for character. `render_orders` and `revoke_error`
/// were already shared between the two; this was the one that was not.
pub(crate) async fn resolve_order_endpoint(
    state: &AdminState,
    id: &str,
) -> Result<std::sync::Arc<acme_proxy_protocol::endpoint::Endpoint>, AdminError> {
    let order = Order::find_by_id(id, &state.database)
        .await?
        .ok_or_else(|| not_found(id))?;
    let endpoint = state.endpoints.get(&order.endpoint).ok_or_else(|| {
        AdminError::conflict(
            "endpoint_not_mounted",
            admin::order_endpoint_unmounted_refusal(id, &order.endpoint),
        )
    })?;
    Ok(endpoint.clone())
}

fn not_found(id: &str) -> AdminError {
    AdminError::not_found(crate::admin::subject::Subject::Order.missing(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    /// The status an operator acts on: their own mistake is `400`, a signer
    /// that did not revoke is `502` (retry), and anything of ours is `500`.
    #[test]
    fn revoke_error_maps_each_failure_onto_the_status_an_operator_acts_on() {
        let cases = [
            (
                RevokeError::BadReason(7),
                StatusCode::BAD_REQUEST,
                "bad_request",
            ),
            (
                RevokeError::Signer(acme_proxy_signer::SignerError::Internal("down".to_string())),
                StatusCode::BAD_GATEWAY,
                "signer_failed",
            ),
            (
                RevokeError::Abandoned {
                    job: uuid::Uuid::nil(),
                    reason: "cancelled".to_string(),
                },
                StatusCode::BAD_GATEWAY,
                "signer_failed",
            ),
            (
                RevokeError::Database(sqlx::Error::PoolClosed),
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            ),
            (
                RevokeError::Internal("unparsable chain".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            ),
        ];
        for (error, status, code) in cases {
            let label = error.to_string();
            let mapped = revoke_error(error);
            assert_eq!(mapped.status, status, "{label}");
            assert_eq!(mapped.code, code, "{label}");
        }
    }
}
