//! The mapping between a local order and the order the `relay` signer
//! backend opened for it at the upstream CA.
//!
//! Kept in the database alongside the rest of the data model, as
//! `signer::local_ca`'s revocation ledger now is too: this state *is*
//! per-order, so it belongs with the orders.
//!
//! ## Methods
//!
//! - `create`: record a newly opened upstream order, `processing`
//! - `find_by_order_id`: the mapping for one local order
//! - `mark_valid` / `mark_invalid`: terminal outcomes
//! - `list_processing`: rows whose background task was lost to a restart

use crate::sql::Row;
use tracing::debug;
use uuid::Uuid;

use crate::db::Database;
use crate::nonce::now_secs;
use crate::status::{self, OrderStatus, UpstreamOrderStatus};
use acme_proxy_core::identifier::Identifier;

/// The most rows [`UpstreamOrder::list_processing`] returns in one call.
///
/// A restart after a long upstream outage can leave a very large number of
/// orders `processing`; loading them all at once would spike memory before the
/// relay semaphore ever got a say in how fast they are worked through.
pub const MAX_PROCESSING_BATCH: usize = 500;

/// One `upstream_orders` row: the order the `relay` backend opened at its
/// upstream for a local order, keyed by the local order's id, and the URLs and
/// error text the relay needs to resume or explain it.
#[derive(Debug, Clone)]
pub struct UpstreamOrder {
    pub order_id: Uuid,
    pub upstream_order_url: String,
    pub upstream_finalize_url: Option<String>,
    pub upstream_certificate_url: Option<String>,
    /// The client's CSR, kept so a relay interrupted by a restart can still
    /// finalize upstream. See the migration for why it cannot be recovered
    /// any other way.
    pub csr_der: Vec<u8>,
    pub status: String,
    pub error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The finalize request's context, stored by [`UpstreamOrder::set_client`]
    /// so [`UpstreamOrder::client`] can hand it back to the audit row written
    /// when the relay settles — long after that request returned. See the
    /// migration for why it cannot come from anywhere else.
    pub client_ip: Option<String>,
    pub client_ptr: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

impl UpstreamOrder {
    fn from_row(row: Row) -> Result<Self, sqlx::Error> {
        Ok(UpstreamOrder {
            order_id: row.try_get("order_id")?,
            upstream_order_url: row.try_get("upstream_order_url")?,
            upstream_finalize_url: row.try_get("upstream_finalize_url")?,
            upstream_certificate_url: row.try_get("upstream_certificate_url")?,
            csr_der: row.try_get("csr_der")?,
            status: row.try_get("status")?,
            error: row.try_get("error")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            client_ip: row.try_get("client_ip")?,
            client_ptr: row.try_get("client_ptr")?,
            user_agent: row.try_get("user_agent")?,
            request_id: row.try_get("request_id")?,
        })
    }

    /// The stored finalize context, in the shape an audit row takes.
    #[must_use]
    pub fn client(&self) -> acme_proxy_core::audit::ClientContext {
        acme_proxy_core::audit::ClientContext {
            ip: self.client_ip.clone(),
            ptr: self.client_ptr.clone(),
            user_agent: self.user_agent.clone(),
            request_id: self.request_id.clone(),
        }
    }

    /// Records the finalize request's context on an already-created mapping row.
    ///
    /// A separate `UPDATE` rather than a parameter of [`UpstreamOrder::create`]
    /// because that runs inside `SignerBackend::issue`, which is handed a CSR
    /// and an order id and deliberately knows nothing about HTTP. The
    /// `signer_issue` job calls this the moment the backend answers
    /// `Processing`, with the context `finalize` parked on the job row.
    ///
    /// That leaves a window — between the backend's own `create` and this
    /// `UPDATE` — in which a relay could theoretically settle and find no
    /// context. It cannot happen in practice: settling takes at least one
    /// round trip to the upstream CA, and this statement is a few microseconds
    /// of local work on the same task. If it ever did, the audit row would
    /// simply carry no address, which is the same degradation as a resumed
    /// order and not a wrong answer.
    pub async fn set_client(
        order_id: &str,
        client: &acme_proxy_core::audit::ClientContext,
        database: &Database,
    ) -> Result<(), sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(());
        };
        crate::sql::query(
            "UPDATE upstream_orders \
             SET client_ip = ?, client_ptr = ?, user_agent = ?, request_id = ? \
             WHERE order_id = ?;",
        )
        .bind(&client.ip)
        .bind(&client.ptr)
        .bind(&client.user_agent)
        .bind(&client.request_id)
        .bind(order_id)
        .execute(database)
        .await?;
        Ok(())
    }

    /// Records a newly opened upstream order as `processing`.
    ///
    /// Returns `Ok(None)` when a row for `order_id` already exists — the
    /// primary key rejecting a duplicate is how two concurrent finalize
    /// requests are stopped from opening two upstream orders for one local
    /// order. The caller treats that as "a relay is already running".
    pub async fn create(
        order_id: &str,
        upstream_order_url: &str,
        upstream_finalize_url: Option<&str>,
        csr_der: &[u8],
        database: &Database,
    ) -> Result<Option<UpstreamOrder>, sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(None);
        };
        let now = now_secs();
        let record = UpstreamOrder {
            order_id,
            upstream_order_url: upstream_order_url.to_string(),
            upstream_finalize_url: upstream_finalize_url.map(str::to_string),
            upstream_certificate_url: None,
            csr_der: csr_der.to_vec(),
            status: "processing".to_string(),
            error: None,
            created_at: now,
            updated_at: now,
            client_ip: None,
            client_ptr: None,
            user_agent: None,
            request_id: None,
        };

        debug!(event = "db_upstream_order_create_started", outcome = "progress", order_id = ?order_id);
        let result = crate::sql::query(
            "INSERT INTO upstream_orders \
             (order_id, upstream_order_url, upstream_finalize_url, csr_der, status, \
              created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT DO NOTHING;",
        )
        .bind(record.order_id)
        .bind(&record.upstream_order_url)
        .bind(&record.upstream_finalize_url)
        .bind(&record.csr_der)
        .bind(&record.status)
        .bind(record.created_at)
        .bind(record.updated_at)
        .execute(database)
        .await?;

        if result.rows_affected() == 0 {
            return Ok(None);
        }
        Ok(Some(record))
    }

    /// The upstream order behind the local order `order_id`, if this server
    /// relayed it.
    pub async fn find_by_order_id(
        order_id: &str,
        database: &Database,
    ) -> Result<Option<UpstreamOrder>, sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(None);
        };
        let row = crate::sql::query("SELECT * FROM upstream_orders WHERE order_id = ?;")
            .bind(order_id)
            .fetch_optional(database)
            .await?;
        row.map(UpstreamOrder::from_row).transpose()
    }

    /// Marks the relay finished, recording where the certificate came from.
    pub async fn mark_valid(
        order_id: &str,
        certificate_url: Option<&str>,
        database: &Database,
    ) -> Result<(), sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(());
        };
        crate::sql::query(
            "UPDATE upstream_orders \
             SET status = 'valid', upstream_certificate_url = ?, updated_at = ? \
             WHERE order_id = ?;",
        )
        .bind(certificate_url)
        .bind(now_secs())
        .bind(order_id)
        .execute(database)
        .await?;
        Ok(())
    }

    /// Marks the relay failed, recording why for an operator to read later —
    /// the client only ever sees the problem document on the order itself.
    pub async fn mark_invalid(
        order_id: &str,
        error: &str,
        database: &Database,
    ) -> Result<(), sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(());
        };
        crate::sql::query(
            "UPDATE upstream_orders SET status = 'invalid', error = ?, updated_at = ? \
             WHERE order_id = ?;",
        )
        .bind(error)
        .bind(now_secs())
        .bind(order_id)
        .execute(database)
        .await?;
        Ok(())
    }

    /// Rows still `processing`, oldest first — relays whose in-memory task
    /// died with the process and need one respawned at startup.
    ///
    /// Restricted to the `endpoints` the calling backend actually serves, via
    /// the owning order's own `endpoint`: several endpoints may relay to
    /// several different upstreams, and resuming another one's order would
    /// drive it against the wrong CA. An empty `endpoints` therefore matches
    /// nothing, which is the safe reading of "this backend serves nothing".
    pub async fn list_processing(
        endpoints: &[String],
        database: &Database,
    ) -> Result<Vec<UpstreamOrder>, sqlx::Error> {
        if endpoints.is_empty() {
            return Ok(Vec::new());
        }

        // sqlx has no array binding for SQLite, so the IN list is built from
        // one placeholder per endpoint — never from the values themselves.
        let placeholders = std::iter::repeat_n("?", endpoints.len())
            .collect::<Vec<_>>()
            .join(", ");
        // Bounded so a pathological backlog is not loaded into memory whole;
        // the oldest are taken first, and a later restart picks up the rest.
        let limit = MAX_PROCESSING_BATCH;
        let sql = format!(
            "SELECT u.* FROM upstream_orders u \
             JOIN orders o ON o.id = u.order_id \
             WHERE u.status = 'processing' AND o.endpoint IN ({placeholders}) \
             ORDER BY u.created_at ASC LIMIT {limit};"
        );

        // `AssertSqlSafe` because sqlx refuses a non-`'static` query string
        // outright: the only runtime part of this one is the count of `?`
        // placeholders, never a value.
        let mut query = crate::sql::query(sqlx::AssertSqlSafe(sql));
        for endpoint in endpoints {
            query = query.bind(endpoint);
        }
        let rows = query.fetch_all(database).await?;
        rows.into_iter().map(UpstreamOrder::from_row).collect()
    }
}

/// One `upstream_orders` row joined to its local order, for the operator
/// surface (`acme-proxy upstream order list`, `GET /api/upstream-orders`).
///
/// **`csr_der` is deliberately not a field.** It is the end client's CSR, kept
/// only so an interrupted relay can finalize; no operator view has a reason to
/// render DER, and leaving it off the struct makes that structural rather than
/// a rule a renderer has to remember. The relay flow keeps using
/// [`UpstreamOrder`] (which carries it) via [`UpstreamOrder::find_by_order_id`].
#[derive(Debug, Clone)]
pub struct UpstreamOrderRow {
    pub order_id: Uuid,
    pub upstream_order_url: String,
    pub upstream_finalize_url: Option<String>,
    pub upstream_certificate_url: Option<String>,
    pub status: String,
    /// Text the upstream CA wrote — untrusted, HTML-escape it on any web
    /// surface.
    pub error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub client_ip: Option<String>,
    pub client_ptr: Option<String>,
    /// The finalize request's `User-Agent` — caller-controlled, untrusted.
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    // --- joined from `orders` ---
    pub endpoint: String,
    pub account_id: Uuid,
    pub identifiers: Vec<Identifier>,
    pub local_status: OrderStatus,
    pub local_expires: i64,
}

impl UpstreamOrderRow {
    /// Columns selected by [`UpstreamOrder::search`] and
    /// [`UpstreamOrder::find_row_by_order_id`] — the same set or
    /// [`Self::from_joined_row`] fails on whichever forgot one. `csr_der` is
    /// deliberately absent.
    const COLUMNS: &'static str = "u.order_id, u.upstream_order_url, u.upstream_finalize_url, \
         u.upstream_certificate_url, u.status, u.error, u.created_at, u.updated_at, \
         u.client_ip, u.client_ptr, u.user_agent, u.request_id, \
         o.endpoint, o.account_id, o.identifiers, o.status AS local_status, \
         o.expires AS local_expires";

    fn from_joined_row(row: Row) -> Result<Self, sqlx::Error> {
        let identifiers_json: String = row.try_get("identifiers")?;
        let identifiers: Vec<Identifier> = serde_json::from_str(&identifiers_json)
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;

        Ok(UpstreamOrderRow {
            order_id: row.try_get("order_id")?,
            upstream_order_url: row.try_get("upstream_order_url")?,
            upstream_finalize_url: row.try_get("upstream_finalize_url")?,
            upstream_certificate_url: row.try_get("upstream_certificate_url")?,
            status: row.try_get("status")?,
            error: row.try_get("error")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            client_ip: row.try_get("client_ip")?,
            client_ptr: row.try_get("client_ptr")?,
            user_agent: row.try_get("user_agent")?,
            request_id: row.try_get("request_id")?,
            endpoint: row.try_get("endpoint")?,
            account_id: row.try_get("account_id")?,
            identifiers,
            local_status: status::from_column(row.try_get::<String>("local_status")?.as_str())?,
            local_expires: row.try_get("local_expires")?,
        })
    }

    /// The stored finalize context, in the shape an audit row takes — the
    /// [`UpstreamOrder::client`] equivalent for the joined row.
    #[must_use]
    pub fn client(&self) -> acme_proxy_core::audit::ClientContext {
        acme_proxy_core::audit::ClientContext {
            ip: self.client_ip.clone(),
            ptr: self.client_ptr.clone(),
            user_agent: self.user_agent.clone(),
            request_id: self.request_id.clone(),
        }
    }
}

/// The filters and page window [`UpstreamOrder::search`] applies. `status` is a
/// [`UpstreamOrderStatus`] because both front ends refuse an unknown value by
/// name; `endpoint` is a free `String`, matched over the joined `orders.endpoint`.
#[derive(Debug, Clone, Default)]
pub struct UpstreamOrderQuery {
    pub endpoint: Option<String>,
    pub status: Option<UpstreamOrderStatus>,
    pub limit: i64,
    pub offset: i64,
}

impl UpstreamOrderQuery {
    /// The `WHERE` shared by the page query and the count, over the aliases
    /// `u` (`upstream_orders`) and `o` (`orders`). Every value is `push_bind`.
    fn push_predicates(&self, builder: &mut crate::sql::Builder) {
        crate::query::push_equalities(
            builder,
            crate::query::WHERE,
            &[
                ("o.endpoint = ", self.endpoint.as_deref()),
                ("u.status = ", self.status.map(UpstreamOrderStatus::as_str)),
            ],
        );
    }
}

impl UpstreamOrder {
    /// One page of upstream orders matching `query`, plus the total the same
    /// predicates match unpaged — the operator surface's cross-endpoint listing.
    ///
    /// An `INNER JOIN` to `orders`: `order_id` is a foreign key with
    /// `ON DELETE CASCADE`, so a row with no local order cannot exist, and the
    /// join is what carries the identifiers and local status a mapping row does
    /// not. **Not** [`Self::list_processing`], which is `processing`-only,
    /// `LIMIT 500`, oldest-first and endpoint-list-scoped for restart recovery.
    ///
    /// The one index on this table is `(status)`; `o.endpoint` and the
    /// `ORDER BY` scan. The table is bounded by the cascade from `orders`
    /// (`order.retention_days`), so this is the `Order::find_expiring` tradeoff
    /// again — a dedicated index is a future migration if a deployment says so.
    pub async fn search(
        query: &UpstreamOrderQuery,
        database: &Database,
    ) -> Result<(Vec<UpstreamOrderRow>, i64), sqlx::Error> {
        debug!(
            event = "db_upstream_order_search_started",
            outcome = "progress",
            endpoint = ?query.endpoint,
            status = ?query.status,
            limit = query.limit,
            offset = query.offset,
        );

        let mut page = crate::sql::Builder::new(
            database.dialect(),
            format!(
                "SELECT {} FROM upstream_orders u JOIN orders o ON o.id = u.order_id",
                UpstreamOrderRow::COLUMNS
            ),
        );
        query.push_predicates(&mut page);
        page.push(" ORDER BY u.created_at DESC, u.order_id DESC LIMIT ");
        page.push_bind(query.limit);
        page.push(" OFFSET ");
        page.push_bind(query.offset);

        let rows = page.build().fetch_all(database).await?;
        let items: Vec<UpstreamOrderRow> = rows
            .into_iter()
            .map(UpstreamOrderRow::from_joined_row)
            .collect::<Result<_, _>>()?;

        let mut count = crate::sql::Builder::new(
            database.dialect(),
            "SELECT COUNT(*) FROM upstream_orders u JOIN orders o ON o.id = u.order_id",
        );
        query.push_predicates(&mut count);
        let total: i64 = count.build().fetch_one(database).await?.try_get::<i64>(0)?;

        Ok((items, total))
    }

    /// The joined row for one local order, or `None` — the operator-detail
    /// counterpart to [`Self::find_by_order_id`] (which carries `csr_der` and
    /// serves the relay flow).
    pub async fn find_row_by_order_id(
        order_id: &str,
        database: &Database,
    ) -> Result<Option<UpstreamOrderRow>, sqlx::Error> {
        let Some(order_id) = crate::id::parse(order_id) else {
            return Ok(None);
        };
        let mut query = crate::sql::Builder::new(
            database.dialect(),
            format!(
                "SELECT {} FROM upstream_orders u JOIN orders o ON o.id = u.order_id \
             WHERE u.order_id = ",
                UpstreamOrderRow::COLUMNS
            ),
        );
        query.push_bind(order_id);
        let row = query.build().fetch_optional(database).await?;
        row.map(UpstreamOrderRow::from_joined_row).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Account;
    use crate::order::Order;
    use acme_proxy_core::audit::ClientContext;
    use acme_proxy_core::identifier::Identifier;
    use std::sync::Arc;

    /// `upstream_orders.order_id` is a foreign key, so a real order has to
    /// exist behind every row these tests create.
    async fn order(database: &Database) -> Order {
        let (account, _) = Account::find_or_create(
            "default",
            &acme_proxy_core::random::random_bytes::<16>(),
            Vec::new(),
            &ClientContext::default(),
            database,
        )
        .await
        .unwrap();
        Order::create(
            "default",
            account.id,
            vec![Identifier::dns("example.com")],
            now_secs() + 3600,
            None,
            None,
            database,
        )
        .await
        .unwrap()
    }

    async fn database() -> Arc<Database> {
        Arc::new(Database::connect_for_test().await.unwrap())
    }

    /// The relay settles minutes after the finalize request returned, from a
    /// task with no request in scope — so the context it audits has to come
    /// back off this row. A row that never had one hands back an empty context
    /// rather than a half-filled one.
    #[tokio::test]
    async fn the_finalize_context_is_stored_and_handed_back_for_the_audit_row() {
        let database = database().await;
        let order = order(&database).await;

        UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/order/1",
            None,
            b"csr",
            &database,
        )
        .await
        .unwrap()
        .unwrap();

        // Before `post_finalize` stores anything: empty, not partial.
        let mapping = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapping.client(), ClientContext::default());

        let client = ClientContext {
            ip: Some("203.0.113.7".to_string()),
            ptr: Some("host.example.com".to_string()),
            user_agent: Some("lego".to_string()),
            request_id: Some("req-1".to_string()),
        };
        UpstreamOrder::set_client(order.id.to_string().as_str(), &client, &database)
            .await
            .unwrap();

        let mapping = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapping.client(), client);
        // The joined listing row hands back the same context.
        let row = UpstreamOrder::find_row_by_order_id(order.id.to_string().as_str(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.client(), client);

        // Setting it for an order with no mapping row is a no-op, not an error:
        // `signer_issue` calls this straight after the backend answered, and a
        // backend that answered `Processing` without creating a row would be a
        // different bug that must not surface here as a 500.
        UpstreamOrder::set_client("no-such-order", &client, &database)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn create_then_find_round_trips() {
        let db = database().await;
        let order = order(&db).await;

        let created = UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/order/1",
            Some("https://up.example/order/1/finalize"),
            b"csr-bytes",
            &db,
        )
        .await
        .unwrap()
        .expect("a first insert must succeed");
        assert_eq!(created.status, "processing");

        let found = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &db)
            .await
            .unwrap()
            .expect("the row just written must be found");
        assert_eq!(found.upstream_order_url, "https://up.example/order/1");
        assert_eq!(
            found.upstream_finalize_url.as_deref(),
            Some("https://up.example/order/1/finalize")
        );
        assert!(found.upstream_certificate_url.is_none());
    }

    /// The concurrency guard: the primary key must refuse a second relay for
    /// the same order rather than opening a duplicate upstream order.
    #[tokio::test]
    async fn a_second_create_for_one_order_is_refused() {
        let db = database().await;
        let order = order(&db).await;

        assert!(
            UpstreamOrder::create(
                order.id.to_string().as_str(),
                "https://up.example/order/1",
                None,
                b"csr",
                &db
            )
            .await
            .unwrap()
            .is_some()
        );
        assert!(
            UpstreamOrder::create(
                order.id.to_string().as_str(),
                "https://up.example/order/2",
                None,
                b"csr",
                &db
            )
            .await
            .unwrap()
            .is_none(),
            "a duplicate must be reported as already-in-flight, not inserted"
        );

        // And the original row is untouched by the refused attempt.
        let found = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.upstream_order_url, "https://up.example/order/1");
    }

    #[tokio::test]
    async fn mark_valid_records_the_certificate_url() {
        let db = database().await;
        let order = order(&db).await;
        UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/order/1",
            None,
            b"csr",
            &db,
        )
        .await
        .unwrap();

        UpstreamOrder::mark_valid(
            order.id.to_string().as_str(),
            Some("https://up.example/cert/1"),
            &db,
        )
        .await
        .unwrap();

        let found = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.status, "valid");
        assert_eq!(
            found.upstream_certificate_url.as_deref(),
            Some("https://up.example/cert/1")
        );
    }

    #[tokio::test]
    async fn mark_invalid_records_the_reason() {
        let db = database().await;
        let order = order(&db).await;
        UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/order/1",
            None,
            b"csr",
            &db,
        )
        .await
        .unwrap();

        UpstreamOrder::mark_invalid(order.id.to_string().as_str(), "upstream said no", &db)
            .await
            .unwrap();

        let found = UpstreamOrder::find_by_order_id(order.id.to_string().as_str(), &db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.status, "invalid");
        assert_eq!(found.error.as_deref(), Some("upstream said no"));
    }

    /// Only `processing` rows come back — a finished relay must not be
    /// respawned at the next startup.
    #[tokio::test]
    async fn list_processing_skips_settled_rows() {
        let db = database().await;
        let still_running = order(&db).await;
        let finished = order(&db).await;

        UpstreamOrder::create(
            still_running.id.to_string().as_str(),
            "https://up.example/a",
            None,
            b"csr",
            &db,
        )
        .await
        .unwrap();
        UpstreamOrder::create(
            finished.id.to_string().as_str(),
            "https://up.example/b",
            None,
            b"csr",
            &db,
        )
        .await
        .unwrap();
        UpstreamOrder::mark_valid(finished.id.to_string().as_str(), None, &db)
            .await
            .unwrap();

        let processing = UpstreamOrder::list_processing(&["default".to_string()], &db)
            .await
            .unwrap();
        assert_eq!(processing.len(), 1);
        assert_eq!(processing[0].order_id, still_running.id);
    }

    #[tokio::test]
    async fn find_by_order_id_is_none_for_an_unknown_order() {
        let db = database().await;
        assert!(
            UpstreamOrder::find_by_order_id("nope", &db)
                .await
                .unwrap()
                .is_none()
        );
    }

    // --- the operator surface: `UpstreamOrderQuery` / `search` ---------------

    use crate::status::{OrderStatus, UpstreamOrderStatus};

    async fn order_on(endpoint: &str, names: &[&str], database: &Database) -> Order {
        let (account, _) = Account::find_or_create(
            endpoint,
            &acme_proxy_core::random::random_bytes::<16>(),
            Vec::new(),
            &ClientContext::default(),
            database,
        )
        .await
        .unwrap();
        Order::create(
            endpoint,
            account.id,
            names.iter().map(|n| Identifier::dns(*n)).collect(),
            now_secs() + 3600,
            None,
            None,
            database,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn search_joins_the_local_order_for_identifiers_and_status() {
        let db = database().await;
        let ord = order_on("default", &["a.example.com", "b.example.com"], &db).await;
        UpstreamOrder::create(
            ord.id.to_string().as_str(),
            "https://up.example/order/1",
            Some("https://up.example/order/1/finalize"),
            b"secret-csr-bytes",
            &db,
        )
        .await
        .unwrap();

        let (rows, total) = UpstreamOrder::search(
            &UpstreamOrderQuery {
                limit: 50,
                ..UpstreamOrderQuery::default()
            },
            &db,
        )
        .await
        .unwrap();
        assert_eq!(total, 1);
        let row = &rows[0];
        assert_eq!(row.order_id, ord.id);
        assert_eq!(row.endpoint, "default");
        assert_eq!(row.local_status, OrderStatus::Pending);
        let names: Vec<&str> = row.identifiers.iter().map(|i| i.value.as_str()).collect();
        assert_eq!(names, vec!["a.example.com", "b.example.com"]);
        // The struct has no `csr_der` field, and the rendered JSON must never
        // carry the bytes — see `render_upstream_order_json` tests.
    }

    #[tokio::test]
    async fn search_filters_endpoint_and_status_together_and_pages() {
        let db = database().await;
        let a = order_on("default", &["a.example.com"], &db).await;
        let b = order_on("default", &["b.example.com"], &db).await;
        let c = order_on("other", &["c.example.com"], &db).await;
        for ord in [&a, &b, &c] {
            UpstreamOrder::create(
                ord.id.to_string().as_str(),
                "https://up.example/o",
                None,
                b"csr",
                &db,
            )
            .await
            .unwrap();
        }
        UpstreamOrder::mark_invalid(b.id.to_string().as_str(), "upstream said no", &db)
            .await
            .unwrap();

        // Endpoint narrows page and total together.
        let (rows, total) = UpstreamOrder::search(
            &UpstreamOrderQuery {
                endpoint: Some("default".to_string()),
                limit: 50,
                ..UpstreamOrderQuery::default()
            },
            &db,
        )
        .await
        .unwrap();
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);

        // Endpoint + status together.
        let (rows, total) = UpstreamOrder::search(
            &UpstreamOrderQuery {
                endpoint: Some("default".to_string()),
                status: Some(UpstreamOrderStatus::Invalid),
                limit: 50,
                offset: 0,
            },
            &db,
        )
        .await
        .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].order_id, b.id);
        assert_eq!(rows[0].error.as_deref(), Some("upstream said no"));

        // A hostile endpoint value is bound, not interpolated.
        let (rows, total) = UpstreamOrder::search(
            &UpstreamOrderQuery {
                endpoint: Some("' OR 1=1 --".to_string()),
                limit: 50,
                ..UpstreamOrderQuery::default()
            },
            &db,
        )
        .await
        .unwrap();
        assert_eq!(total, 0);
        assert!(rows.is_empty());

        // Single-row pages over the three rows see each once; total stays 3.
        let mut seen = std::collections::BTreeSet::new();
        for offset in 0..3 {
            let (rows, total) = UpstreamOrder::search(
                &UpstreamOrderQuery {
                    limit: 1,
                    offset,
                    ..UpstreamOrderQuery::default()
                },
                &db,
            )
            .await
            .unwrap();
            assert_eq!(total, 3);
            assert!(seen.insert(rows[0].order_id));
        }
        assert_eq!(seen.len(), 3);
    }

    #[tokio::test]
    async fn find_row_by_order_id_is_none_for_junk_and_for_an_unrelayed_order() {
        let db = database().await;
        assert!(
            UpstreamOrder::find_row_by_order_id("nope", &db)
                .await
                .unwrap()
                .is_none()
        );
        let ord = order_on("default", &["a.example.com"], &db).await;
        // The order exists but no relay was opened for it.
        assert!(
            UpstreamOrder::find_row_by_order_id(ord.id.to_string().as_str(), &db)
                .await
                .unwrap()
                .is_none()
        );
    }
}
