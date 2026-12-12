//! The store, run against **both** backends, over the paths where the two
//! dialects are not the same query.
//!
//! The other suites run on SQLite and stay there: they test rules, and a rule
//! does not change with the backend. What changes is the handful of places
//! `crates/store/src/sql.rs` had to fork, plus the idioms whose correctness is
//! a property of the *engine* rather than of the SQL —  `rows_affected() == 1`
//! deciding a race, a partial unique index refusing a second claim, a typed
//! null. Each of those is a place a dialect bug would be silent rather than
//! loud, so each gets a test that runs twice.
//!
//! **Skips when `TEST_POSTGRES_URL` is unset**, so `cargo nextest run` on a
//! developer machine is unaffected. CI's `postgres` job sets it together with
//! `ACME_PROXY_REQUIRE_POSTGRES`, which turns a skip into a failure — without
//! that, a service that never started would take this whole file green.
//!
//! Every test here takes its own schema; see
//! `acme_proxy_store::testutil::postgres_database`.

use std::sync::Arc;

use acme_proxy_core::audit::ClientContext;
use acme_proxy_store::db::Database;
use acme_proxy_store::order::{Order, OrderQuery};
use acme_proxy_store::testutil;

/// Runs `body` against an in-memory SQLite and, when one is configured, against
/// a PostgreSQL schema of its own.
///
/// A macro rather than a loop over two databases: the body is `async` and
/// borrows, and a closure returning a future that borrows its argument needs
/// more ceremony than the thing it would save.
macro_rules! each_backend {
    (|$db:ident| $body:expr) => {{
        {
            let $db = Arc::new(
                Database::connect_in_memory()
                    .await
                    .expect("an in-memory SQLite always opens"),
            );
            $body;
        }
        if let Some(database) = testutil::postgres_database().await {
            let $db = Arc::new(database);
            $body;
        }
    }};
}

/// An account, and an order carrying `identifiers`.
async fn order_with(database: &Arc<Database>, names: &[&str]) -> Order {
    let account_id = testutil::account_id(database).await;
    Order::create(
        "default",
        account_id,
        testutil::dns_identifiers(names),
        EXPIRES,
        None,
        None,
        database,
    )
    .await
    .expect("an order should be storable")
}

/// Far enough out that nothing here is swept as expired.
const EXPIRES: i64 = 4_102_444_800;

/// The identifier search is the one query written twice: `json_each` and
/// `json_extract` against `jsonb_array_elements` and `->>`.
///
/// Exact match is the misissuance-hunt answer, so the negative case is the
/// load-bearing one — `example.com` must not also return `evil-example.com`.
#[tokio::test]
async fn the_identifier_search_matches_exactly_on_both_backends() {
    each_backend!(|db| {
        order_with(&db, &["example.com"]).await;
        order_with(&db, &["evil-example.com"]).await;

        let found = |value: &str| {
            let db = db.clone();
            let value = value.to_string();
            async move {
                let query = OrderQuery {
                    identifier: Some(value),
                    ..Default::default()
                };
                Order::search(&query, &db).await.expect("search works").1
            }
        };

        assert_eq!(found("example.com").await, 1, "the exact name");
        assert_eq!(
            found("evil-example.com").await,
            1,
            "and the other one, on its own"
        );
        assert_eq!(found("ample.com").await, 0, "a suffix is not a match");
        assert_eq!(found("nothing.invalid").await, 0);
    });
}

/// The substring search is `instr` on one backend and `strpos` on the other.
///
/// Deliberately not `LIKE`: a `%` or `_` an operator typed is a literal. That
/// is also why the wildcard case is here — it is the assertion that would fail
/// if either arm were ever rewritten to `LIKE`.
#[tokio::test]
async fn the_substring_search_treats_wildcards_as_literals_on_both_backends() {
    each_backend!(|db| {
        order_with(&db, &["shop.example.com"]).await;

        let found = |value: &str| {
            let db = db.clone();
            let value = value.to_string();
            async move {
                let query = OrderQuery {
                    identifier_contains: Some(value),
                    ..Default::default()
                };
                Order::search(&query, &db).await.expect("search works").1
            }
        };

        assert_eq!(found("example").await, 1, "a fragment in the middle");
        assert_eq!(found("SHOP").await, 1, "folded to lower case");
        assert_eq!(
            found("%").await,
            0,
            "a percent is a character, not a wildcard"
        );
        assert_eq!(found("_").await, 0, "and so is an underscore");
        assert_eq!(found("zzz").await, 0);
    });
}

/// A nonce is spent exactly once, whoever asks.
///
/// `Nonce::verify` is a single guarded `DELETE` whose `rows_affected() == 1`
/// names the winner. On SQLite one writer at a time makes that trivially true;
/// on PostgreSQL it rests on row-level locking and the re-check that follows
/// it. It is the hottest write in the server and the one place a dialect
/// difference would be a security hole rather than an error, so it is asserted
/// rather than assumed.
#[tokio::test]
async fn a_nonce_is_spent_exactly_once_on_both_backends() {
    use acme_proxy_store::nonce::Nonce;
    use std::time::Duration;

    each_backend!(|db| {
        let nonce = Nonce::new();
        let value = nonce.value.clone();
        nonce.save(&db).await.expect("a nonce should be storable");

        let ttl = Duration::from_secs(300);
        let mut wins = 0;
        for _ in 0..5 {
            if Nonce::verify(&value, &db, ttl).await.expect("verify works") {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "exactly one caller may spend a nonce");
    });
}

/// One predecessor, one live claim — enforced by a partial unique index.
///
/// The index is `(endpoint, replaces) WHERE replaces IS NOT NULL AND status !=
/// 'invalid'`, and both dialects spell it the same way. What differs is the
/// *error*: SQLite names the columns and gives sqlx no constraint name, while
/// PostgreSQL names the index and never the columns. `is_replaces_conflict`
/// reads both, and before it did, a second claim was a `500` here instead of
/// RFC 9773's `409 alreadyReplaced`.
#[tokio::test]
async fn one_predecessor_can_only_be_claimed_once_on_both_backends() {
    each_backend!(|db| {
        let account_id = testutil::account_id(&db).await;
        let cert_id = "some-certID";

        // `replaces` is set between `new` and `insert`, which is the shape the
        // handler uses too.
        let claim = |suffix: &str| {
            let db = db.clone();
            let name = format!("{suffix}.example");
            async move {
                let mut order = Order::new(
                    "default",
                    account_id,
                    testutil::dns_identifiers(&[&name]),
                    EXPIRES,
                    None,
                    None,
                );
                order.replaces = Some(cert_id.to_string());
                order.insert(&db).await.map(|()| order)
            }
        };

        claim("first").await.expect("the first claim is taken");

        let error = claim("second")
            .await
            .expect_err("a second live claim on one predecessor is refused");
        assert!(
            acme_proxy_store::sql::is_unique_violation_on(
                &error,
                "orders.replaces",
                "idx_orders_replaces_claim",
            ),
            "the refusal has to be recognisable as the replaces claim, or the \
             handler answers 500 instead of 409 alreadyReplaced: {error}"
        );
    });
}

/// An absent value keeps the type of the column it was bound to.
///
/// SQLite has no typed null. PostgreSQL sends a type OID with every parameter,
/// and a `None` bound as `bigint` against `accounts.eab_kid` is `column
/// "eab_kid" is of type uuid but expression is of type bigint` — which failed
/// every single `newAccount` until `Value::Null` started carrying its kind.
/// A fresh account leaves four nullable columns of three different types unset,
/// so storing and reading one back is the whole test.
#[tokio::test]
async fn an_account_with_every_nullable_column_unset_round_trips_on_both_backends() {
    use acme_proxy_store::account::Account;

    each_backend!(|db| {
        let (created, fresh) = Account::find_or_create(
            "default",
            &[7u8, 8, 9],
            vec![],
            &ClientContext::default(),
            &db,
        )
        .await
        .expect("an account with no optional column set should store");
        assert!(fresh, "the first call creates it");

        let read = Account::find_by_id("default", &created.id.to_string(), &db)
            .await
            .expect("the account should be readable")
            .expect("and present");

        assert_eq!(read.id, created.id);
        assert_eq!(read.pubkey, vec![7u8, 8, 9], "a blob survives as bytes");
        assert_eq!(read.eab_kid, None, "an unset uuid reads back as absent");
        assert_eq!(read.terms_of_service_agreed, None, "and an unset boolean");
        assert!(!read.listener, "a defaulted boolean reads back false");
        assert_eq!(read.created_ip, None, "and an unset text column");
        // And a bound `true` is accepted against the boolean column: an
        // integer literal would be refused by PostgreSQL.
        let mut marked = read;
        marked
            .mark_listener(&db)
            .await
            .expect("the mark is storable");
        let reread = Account::find_by_id("default", &created.id.to_string(), &db)
            .await
            .expect("the account should be readable")
            .expect("and present");
        assert!(reread.listener, "the listener mark reads back");
        // And compared against a bound `true` in a WHERE clause.
        let listeners = Account::find_listeners("default", &db)
            .await
            .expect("the listener accounts are listable");
        assert_eq!(
            listeners
                .iter()
                .map(|account| account.id)
                .collect::<Vec<_>>(),
            vec![created.id]
        );

        // `accounts` has no nullable integer left unset -- `last_seen_at` is
        // stamped at creation -- so the fourth type comes from an order, whose
        // `not_before`/`not_after` are absent unless the client asked for them.
        let order = order_with(&db, &["nulls.example"]).await;
        let read = Order::find_by_id(&order.id.to_string(), &db)
            .await
            .expect("the order should be readable")
            .expect("and present");
        assert_eq!(
            read.not_before, None,
            "an unset integer reads back as absent"
        );
        assert_eq!(read.not_after, None);
        assert_eq!(read.certificate, None);
    });
}

/// A paged listing pages the same way on both backends.
///
/// `LIMIT ?`/`OFFSET ?` are bound parameters, and the tie-break is
/// `created_at DESC, id DESC` over whole-second timestamps — so the ordering
/// rests on UUID v7 sorting the same way as bytes on one backend and as a
/// native `uuid` on the other. That is the assertion worth having here: if
/// PostgreSQL ordered `uuid` differently from SQLite's BLOB comparison, a row
/// could sit on two pages and never be seen.
#[tokio::test]
async fn paging_agrees_with_the_unpaged_total_on_both_backends() {
    each_backend!(|db| {
        for index in 0..7 {
            order_with(&db, &[&format!("page-{index}.example")]).await;
        }

        let page = |limit: i64, offset: i64| {
            let db = db.clone();
            async move {
                let query = OrderQuery {
                    limit,
                    offset,
                    ..Default::default()
                };
                Order::search(&query, &db).await.expect("search works")
            }
        };

        let (first, total) = page(3, 0).await;
        assert_eq!(total, 7, "the total ignores the page");
        assert_eq!(first.len(), 3);

        let (second, _) = page(3, 3).await;
        let (third, _) = page(3, 6).await;
        assert_eq!(third.len(), 1, "the last page is the remainder");

        let seen: Vec<_> = first
            .iter()
            .chain(&second)
            .chain(&third)
            .map(|order| order.id)
            .collect();
        let mut unique = seen.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            7,
            "no row may appear on two pages or on none: {seen:?}"
        );
    });
}

/// A job identity is held by one live row, and `ON CONFLICT DO NOTHING` says so
/// with `rows_affected() == 0` on both backends.
///
/// The index is partial — `WHERE status IN ('ready', 'running')` — so the
/// statement names no conflict target, which is what makes one spelling work
/// for both. A `DO NOTHING` that silently matched nothing would let two runners
/// hold one job.
#[tokio::test]
async fn a_job_identity_is_held_by_one_live_row_on_both_backends() {
    use acme_proxy_store::job::{Job, NewJob};

    each_backend!(|db| {
        let payload = serde_json::json!({});
        let spec = |id| NewJob {
            id,
            kind: "test_kind",
            dedup_key: "the-one-key",
            payload: &payload,
            run_at: 0,
            deadline: None,
            max_attempts: 3,
        };

        assert!(
            Job::enqueue(spec(acme_proxy_store::id::mint()), &db)
                .await
                .expect("the first enqueue works"),
            "the first job takes the identity"
        );
        assert!(
            !Job::enqueue(spec(acme_proxy_store::id::mint()), &db)
                .await
                .expect("the second enqueue is not an error"),
            "a live job already holds this (kind, dedup_key)"
        );

        assert_eq!(
            Job::count_live("test_kind", &db)
                .await
                .expect("counting works"),
            1
        );
    });
}

/// One client key registering twice is one account, on both backends.
///
/// `Account::is_pubkey_conflict` is the second matcher that reads a
/// constraint by name, and until now nothing exercised its PostgreSQL half:
/// the race that reaches it (`account::tests::concurrent_find_or_create…`) is
/// file-backed SQLite by construction, because it needs more than the one
/// connection `connect_in_memory` allows. If the name in
/// `migrations-postgres/` and the name in the matcher ever part company, the
/// recovery silently stops working and `newAccount` answers 500 to a client
/// that merely registered twice.
#[tokio::test]
async fn one_key_registering_twice_is_one_account_on_both_backends() {
    use acme_proxy_store::account::Account;

    each_backend!(|db| {
        let key = [9u8, 9, 9];
        let (first, created) =
            Account::find_or_create("default", &key, vec![], &ClientContext::default(), &db)
                .await
                .expect("the first registration works");
        assert!(created, "the first call creates the account");

        let (second, created) =
            Account::find_or_create("default", &key, vec![], &ClientContext::default(), &db)
                .await
                .expect("the second registration finds it");
        assert!(!created, "the second call finds the first account");
        assert_eq!(first.id, second.id);

        // And the raw violation is recognisable as *this* constraint, which is
        // what the recovery inside `find_or_create` rests on. Provoked with a
        // direct insert, since `find_or_create` is the thing that hides it.
        let error = acme_proxy_store::sql::query(
            "INSERT INTO accounts (id, endpoint, pubkey, contact, status, created_at) \
             VALUES (?, 'default', ?, '[]', 'valid', 0);",
        )
        .bind(acme_proxy_store::id::mint())
        .bind(&key[..])
        .execute(&db)
        .await
        .expect_err("a second row for one key is refused");
        assert!(
            acme_proxy_store::account::is_pubkey_conflict(&error),
            "the refusal has to be recognisable as the pubkey constraint, or a \
             repeat registration answers 500: {error}"
        );
    });
}

/// The declared widths, which PostgreSQL actually enforces.
///
/// `declared_token_widths_match_random_token` and its issuer twin read
/// `pragma_table_info` and so can only ever check SQLite — where the width is
/// decoration, since TEXT affinity enforces nothing. This is the same pin on
/// the backend where a wrong width is a rejected write: `nonces.value` was
/// `VARCHAR(36)` long after the nonce became a 43-character token, and on
/// PostgreSQL that would have refused every nonce the server mints.
/// The partial unique index on `(auth_provider, external_id)`: one provider
/// vouches for one person once, two local operators (both `NULL`) never
/// collide, and a single `DELETE ... RETURNING` consumes a sign-in exactly once.
#[tokio::test]
async fn one_external_identity_is_one_operator_on_both_backends() {
    use acme_proxy_store::admin_oidc_login::AdminOidcLogin;
    use acme_proxy_store::admin_user::{AdminRole, AdminUser};

    each_backend!(|database| {
        AdminUser::create_external("bob", AdminRole::Viewer, "oidc:corp", "iss sub", &database)
            .await
            .unwrap();
        let error = AdminUser::create_external(
            "robert",
            AdminRole::Viewer,
            "oidc:corp",
            "iss sub",
            &database,
        )
        .await
        .expect_err("one subject, one operator");
        assert!(
            acme_proxy_store::sql::is_unique_violation(&error),
            "{error}"
        );
        AdminUser::create_external("bob2", AdminRole::Viewer, "ldap:ad", "iss sub", &database)
            .await
            .expect("another provider's subject is another person");
        AdminUser::create("alice", "h", None, &database)
            .await
            .unwrap();
        AdminUser::create("carol", "h", None, &database)
            .await
            .unwrap();

        AdminOidcLogin {
            state_hash: "state".to_string(),
            provider: "corp".to_string(),
            binding_hash: "binding".to_string(),
            nonce: "nonce".to_string(),
            pkce_verifier: "verifier".to_string(),
            created_at: 0,
            expires_at: 100,
            // An ordinary sign-in: a typed null into a `bigint` column.
            max_age: None,
        }
        .create(&database)
        .await
        .unwrap();
        assert_eq!(
            AdminOidcLogin::take("state", 1, &database)
                .await
                .unwrap()
                .map(|login| login.max_age),
            Some(None)
        );
        assert!(
            AdminOidcLogin::take("state", 1, &database)
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[tokio::test]
async fn the_declared_widths_are_enforced_on_postgres() {
    use acme_proxy_core::random::random_token;

    let Some(db) = testutil::postgres_database().await else {
        return;
    };

    let width = |table: &'static str, column: &'static str| {
        let db = db.exec();
        async move {
            acme_proxy_store::sql::query(
                // `::bigint` because `information_schema` answers `int4`, and
                // the seam decodes the one integer width the schema uses.
                "SELECT character_maximum_length::bigint FROM information_schema.columns \
                 WHERE table_name = ? AND column_name = ?;",
            )
            .bind(table)
            .bind(column)
            .fetch_one(db)
            .await
            .expect("the column should exist")
            .try_get::<i64>(0usize)
            .expect("a varchar declares a length")
        }
    };

    let token = i64::try_from(random_token().len()).expect("a token length fits");
    assert_eq!(width("nonces", "value").await, token);
    assert_eq!(width("challenges", "token").await, token);

    let issuer = i64::try_from(acme_proxy_core::cert::issuer_id(&[1, 2, 3]).len())
        .expect("an issuer id fits");
    assert_eq!(width("revocations", "issuer").await, issuer);
    assert_eq!(width("crls", "issuer").await, issuer);

    // The two deliberate non-uuid id columns, which `every_id_column_is_declared_a_blob`
    // names as exceptions on the SQLite side.
    assert_eq!(width("audit_log", "account_id").await, 36);
    assert_eq!(width("audit_log", "order_id").await, 36);
}

/// Every row survives a trip to the other backend and back.
///
/// The manifest guards say the copy *names* every column. This says it carries
/// them: a `ColumnKind` that reads and writes consistently but wrongly — a
/// `Blob` where the schema means `Uuid`, say — passes introspection and loses
/// the value, and there is no second chance once the source file is gone.
///
/// Seeded through the real model APIs rather than hand-written SQL, so the rows
/// are shaped the way the server actually writes them, `CHECK` constraints and
/// foreign keys included.
#[tokio::test]
async fn a_database_survives_a_round_trip_through_the_other_backend() {
    let Some(postgres) = testutil::postgres_database().await else {
        return;
    };
    let source = Arc::new(
        Database::connect_in_memory()
            .await
            .expect("an in-memory SQLite always opens"),
    );

    testutil::seed_every_table(&source).await;
    let before = testutil::row_counts(&source).await;
    assert!(
        before.iter().all(|(_, rows)| *rows > 0),
        "every table must be seeded or the round trip proves nothing: {before:?}"
    );

    // Out…
    let out = source
        .transfer_to(&postgres)
        .await
        .expect("the copy into PostgreSQL works");
    assert_eq!(out.total(), before.iter().map(|(_, n)| n).sum::<u64>());
    assert_eq!(
        testutil::row_counts(&postgres).await,
        before,
        "counts after the copy out"
    );

    // …and back into a database that has never seen any of it.
    let returned = Database::connect_in_memory()
        .await
        .expect("a second SQLite");
    postgres
        .transfer_to(&returned)
        .await
        .expect("the copy back into SQLite works");
    assert_eq!(
        testutil::row_counts(&returned).await,
        before,
        "counts after the copy back"
    );

    // The values, not just the counts. A certificate whose serial did not
    // survive is one nobody can revoke, which is the whole reason this exists.
    let original = Order::search(&OrderQuery::default(), &source)
        .await
        .expect("the source lists")
        .0;
    let copied = Order::search(&OrderQuery::default(), &returned)
        .await
        .expect("the round-tripped database lists")
        .0;
    assert_eq!(copied.len(), original.len());
    for (was, now) in original.iter().zip(&copied) {
        assert_eq!(now.id, was.id, "the id an operator and a URL both carry");
        assert_eq!(
            now.cert_serial, was.cert_serial,
            "revocation finds it by this"
        );
        assert_eq!(now.cert_pubkey, was.cert_pubkey, "a blob column");
        assert_eq!(now.certificate, was.certificate);
        assert_eq!(now.identifiers, was.identifiers, "a JSON column");
        assert_eq!(now.status, was.status);
        assert_eq!(
            now.not_after, was.not_after,
            "an absent integer stays absent"
        );
    }

    // And the audit ids, which an operator types.
    async fn audit_ids(database: &Database) -> Vec<i64> {
        acme_proxy_store::sql::query("SELECT id FROM audit_log ORDER BY id;")
            .fetch_all(database)
            .await
            .expect("audit ids should be listable")
            .iter()
            .map(|row| row.try_get::<i64>(0usize).expect("an id"))
            .collect()
    }
    assert_eq!(audit_ids(&returned).await, audit_ids(&source).await);
}

/// The guard on the guard.
///
/// Every test above skips on its own when there is no server, which means a CI
/// job whose PostgreSQL never started would report this whole file green while
/// running half of it. This one names the cause directly instead of leaving it
/// to be inferred from a suspiciously fast run.
#[tokio::test]
async fn postgres_is_available_when_it_is_required() {
    if std::env::var_os(testutil::REQUIRE_POSTGRES).is_none() {
        return;
    }
    assert!(
        testutil::postgres_database().await.is_some(),
        "{} is set but no PostgreSQL could be reached through {}",
        testutil::REQUIRE_POSTGRES,
        testutil::TEST_POSTGRES_URL,
    );
}

/// Two verdicts on two authorizations of one order, committed concurrently,
/// must leave the second to commit seeing both — or neither promotes the order
/// and it sits `pending` with every authorization `valid` until it expires.
///
/// `commit_validation`'s shape, reduced to its store calls: write one
/// authorization, take the order's lock, read the set. Under PostgreSQL's READ
/// COMMITTED the second transaction's read would miss the first's uncommitted
/// write without the lock; with it, the second queues until the first commits.
#[tokio::test]
async fn a_second_verdict_on_one_order_sees_the_first_on_both_backends() {
    use acme_proxy_core::identifier::Identifier;
    use acme_proxy_store::authz::Authorization;
    use acme_proxy_store::status::AuthzStatus;

    each_backend!(|db| {
        let order = order_with(&db, &["a.example.com", "b.example.com"]).await;
        let mut authz_ids = Vec::new();
        for name in ["a.example.com", "b.example.com"] {
            let authz = Authorization::create(order.id, Identifier::dns(name), EXPIRES, &db)
                .await
                .unwrap();
            authz_ids.push(authz.id);
        }

        let valid_seen = |authzs: Vec<Authorization>| {
            authzs
                .iter()
                .filter(|authz| authz.status == AuthzStatus::Valid)
                .count()
        };

        let mut first = db.transaction().await.unwrap();
        assert!(
            Authorization::set_valid(authz_ids[0], first.conn())
                .await
                .unwrap()
        );
        Order::lock_on(order.id, first.conn()).await.unwrap();
        let seen = Authorization::find_by_order_with(order.id, first.conn())
            .await
            .unwrap();
        assert_eq!(valid_seen(seen), 1);

        let second = tokio::spawn({
            let db = db.clone();
            let (order_id, authz_id) = (order.id, authz_ids[1]);
            async move {
                let mut tx = db.transaction().await.unwrap();
                assert!(Authorization::set_valid(authz_id, tx.conn()).await.unwrap());
                Order::lock_on(order_id, tx.conn()).await.unwrap();
                let seen = Authorization::find_by_order_with(order_id, tx.conn())
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                seen
            }
        });
        // Long enough for the second to reach the lock; a slower start only
        // makes it read after the commit, which passes for the same reason.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        first.commit().await.unwrap();

        assert_eq!(
            valid_seen(second.await.unwrap()),
            2,
            "the second verdict must see the first's committed write"
        );
    });
}

/// `challenge.max_in_flight_per_account` holds under concurrent claims: the
/// cap's count is a read, and the account lock taken before it queues a second
/// claim behind the first so it counts the first's `processing`.
#[tokio::test]
async fn the_in_flight_cap_holds_under_concurrent_claims_on_both_backends() {
    use acme_proxy_core::identifier::Identifier;
    use acme_proxy_store::authz::{Authorization, Challenge, ValidationClaim};

    each_backend!(|db| {
        let order = order_with(&db, &["a.example.com", "b.example.com"]).await;
        let mut challenges = Vec::new();
        for name in ["a.example.com", "b.example.com"] {
            let authz = Authorization::create(order.id, Identifier::dns(name), EXPIRES, &db)
                .await
                .unwrap();
            challenges.push(Challenge::create(authz.id, "http-01", &db).await.unwrap());
        }
        let mut other = challenges.pop().unwrap();
        let mut challenge = challenges.pop().unwrap();

        let mut first = db.transaction().await.unwrap();
        assert_eq!(
            challenge
                .claim_for_validation_on(1, first.conn())
                .await
                .unwrap(),
            ValidationClaim::Claimed
        );

        let second = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = db.transaction().await.unwrap();
                let claim = other.claim_for_validation_on(1, tx.conn()).await.unwrap();
                tx.commit().await.unwrap();
                claim
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        first.commit().await.unwrap();

        assert_eq!(second.await.unwrap(), ValidationClaim::Limited);
    });
}

/// The PostgreSQL migration set, embedded as `acme_proxy_store::db` embeds it.
static PG_MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("crates/store/migrations-postgres");

/// Version of `20261026120000_profile_to_endpoint.sql`, which renamed every
/// `profile` column, table and index to `endpoint`.
const PROFILE_TO_ENDPOINT: i64 = 20_261_026_120_000;

/// The PostgreSQL twin of `acme_proxy_store::db`'s
/// `the_endpoint_rename_keeps_every_row_and_rewrites_queued_payloads`:
/// its payload rewrite is a `DO` block of its own, not a port of the
/// SQLite statements, and its constraint and index renames have no SQLite
/// counterpart at all. Here rather than beside its twin because it only ever
/// runs on the `postgres` job: in the crate, the coverage job counted its whole
/// body as missed.
#[tokio::test]
async fn the_endpoint_rename_keeps_every_row_on_postgres() {
    let Some(url) = testutil::postgres_url().await else {
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();

    let mut rename = None;
    for migration in PG_MIGRATIONS.iter() {
        if migration.version == PROFILE_TO_ENDPOINT {
            rename = Some(migration);
            break;
        }
        sqlx::raw_sql(migration.sql.clone())
            .execute(&pool)
            .await
            .unwrap();
    }
    let rename = rename.expect("the endpoint rename is in the PostgreSQL set");

    sqlx::raw_sql(
        "\
INSERT INTO accounts (id, profile, pubkey, contact, status, created_at) VALUES
  ('01900000-0000-7000-8000-000000000001', 'le', '\\xaa', '[]', 'valid', 100);
INSERT INTO audit_log (created_at, event, outcome, profile, actor_kind) VALUES
  (110, 'profile_issuer_accepted', 'success', 'le', 'cli');
INSERT INTO profile_issuers (profile, issuer, recorded_at) VALUES ('le', 'abcd', 111);
INSERT INTO jobs (id, kind, dedup_key, payload, status, run_at, max_attempts, created_at,
              updated_at) VALUES
  ('01900000-0000-7000-8000-000000000010', 'notify_deliver', 'n1',
   '{\"profile\":\"le\",\"backend\":\"b\",\"event\":{\"hook\":\"profile_mounted\",\"profile\":\"le\"}}',
   'ready', 1, 5, 1, 1),
  ('01900000-0000-7000-8000-000000000011', 'relay', 'r1',
   '{\"order_id\":\"o\",\"profile\":\"le\"}', 'ready', 1, 5, 1, 1),
  ('01900000-0000-7000-8000-000000000012', 'k', 'bad', 'not json, profile',
   'ready', 1, 5, 1, 1),
  ('01900000-0000-7000-8000-000000000013', 'k', 'arr', '[\"profile\"]', 'ready', 1, 5, 1, 1);
",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::raw_sql(rename.sql.clone())
        .execute(&pool)
        .await
        .unwrap();

    let audit: (String, String) = sqlx::query_as("SELECT endpoint, event FROM audit_log;")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(audit, ("le".into(), "endpoint_issuer_accepted".into()));
    for query in [
        "SELECT endpoint FROM accounts;",
        "SELECT endpoint FROM endpoint_issuers;",
    ] {
        let endpoint: String = sqlx::query_scalar(query).fetch_one(&pool).await.unwrap();
        assert_eq!(endpoint, "le", "{query}");
    }

    let payload = |dedup: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT payload FROM jobs WHERE dedup_key = $1;")
                .bind(dedup)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let notify: serde_json::Value = serde_json::from_str(&payload("n1").await).unwrap();
    assert_eq!(
        notify,
        serde_json::json!({
            "endpoint": "le",
            "backend": "b",
            "event": {"hook": "endpoint_mounted", "endpoint": "le"},
        })
    );
    let relay: serde_json::Value = serde_json::from_str(&payload("r1").await).unwrap();
    assert_eq!(
        relay,
        serde_json::json!({"order_id": "o", "endpoint": "le"})
    );
    assert_eq!(payload("bad").await, "not json, profile");
    assert_eq!(payload("arr").await, "[\"profile\"]");

    let names: Vec<String> = sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint \
         WHERE connamespace = current_schema()::regnamespace \
           AND conname::text ~ 'profile|endpoint' \
         UNION SELECT indexname::text FROM pg_indexes \
         WHERE schemaname = current_schema() AND indexname ~ 'profile|endpoint';",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "accounts_endpoint_pubkey_key",
        "endpoint_issuers_pkey",
        "idx_orders_endpoint",
    ] {
        assert!(names.iter().any(|name| name == expected), "{names:?}");
    }
    assert!(
        !names.iter().any(|name| name.contains("profile")),
        "{names:?}"
    );
}
