//! The admin command tree driven end to end over an in-memory database: each
//! `run_*_command` entry point with the arguments clap would hand it.
//!
//! Output goes to stdout, which this suite does not capture — the rendering is
//! pinned by `src/cli/render.rs`'s own tests. What a case here asserts is the
//! **state** a mutating command leaves behind, and that a read-only one
//! answers `Ok` on both its human and `--json` paths. A declined confirmation
//! must change nothing; `--yes` must do the work.

use std::sync::Arc;

use acme_proxy::cli::account::{AccountCommand, run_account_command};
use acme_proxy::cli::eab::{EabCommand, run_eab_command};
use acme_proxy::cli::nonce::{NonceCommand, run_nonce_command};
use acme_proxy::cli::order::{OrderCommand, OrderListArgs, run_order_command};
use acme_proxy::cli::window::DEFAULT_LIMIT;
use acme_proxy_core::audit::ClientContext;
use acme_proxy_core::config::Config;
use acme_proxy_core::identifier::Identifier;
use acme_proxy_core::palette::Palette;
use acme_proxy_store::account::Account;
use acme_proxy_store::db::Database;
use acme_proxy_store::order::Order;

#[tokio::test]
async fn account_cli_list_and_show() {
    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let (account, _) = Account::find_or_create(
        "default",
        &[1, 2, 3],
        vec!["mailto:admin@example.com".to_string()],
        &ClientContext::default(),
        &db,
    )
    .await
    .unwrap();

    let mut reader: &[u8] = &[];
    run_account_command(
        AccountCommand::List {
            endpoint: None,
            eab_kid: None,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: false,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    run_account_command(
        AccountCommand::List {
            endpoint: None,
            eab_kid: None,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: true,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    run_account_command(
        AccountCommand::Show {
            id: account.id.to_string(),
            json: false,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    run_account_command(
        AccountCommand::Show {
            id: account.id.to_string(),
            json: true,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn account_cli_update_deactivate_delete() {
    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let (account, _) = Account::find_or_create(
        "default",
        &[1, 2, 3],
        vec![],
        &ClientContext::default(),
        &db,
    )
    .await
    .unwrap();

    let mut reader: &[u8] = &[];
    run_account_command(
        AccountCommand::UpdateContact {
            id: account.id.to_string(),
            contact: vec!["mailto:updated@example.com".to_string()],
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        stored_account(&db, &account.id.to_string())
            .await
            .unwrap()
            .contact,
        ["mailto:updated@example.com"]
    );

    run_account_command(
        AccountCommand::Deactivate {
            id: account.id.to_string(),
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();

    assert!(
        stored_account(&db, &account.id.to_string())
            .await
            .unwrap()
            .is_deactivated()
    );

    let mut reader = b"no\n".as_slice();
    run_account_command(
        AccountCommand::Delete {
            id: account.id.to_string(),
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert!(
        stored_account(&db, &account.id.to_string()).await.is_some(),
        "a declined delete must delete nothing"
    );

    let mut reader: &[u8] = &[];
    run_account_command(
        AccountCommand::Delete {
            id: account.id.to_string(),
        },
        true,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert!(stored_account(&db, &account.id.to_string()).await.is_none());
}

async fn stored_account(db: &Database, id: &str) -> Option<Account> {
    Account::find_by_id("default", id, db).await.unwrap()
}

#[tokio::test]
async fn order_cli_list_show_delete() {
    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let (account, _) = Account::find_or_create(
        "default",
        &[1, 2, 3],
        vec![],
        &ClientContext::default(),
        &db,
    )
    .await
    .unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let order = Order::create(
        "default",
        account.id,
        vec![Identifier::dns("example.com")],
        now + 3600,
        None,
        None,
        &db,
    )
    .await
    .unwrap();

    let mut reader: &[u8] = &[];
    run_order_command(
        OrderCommand::List(OrderListArgs {
            endpoint: None,
            account_id: Some(account.id.to_string()),
            status: Some("pending".to_string()),
            identifier: None,
            identifier_contains: None,
            cert_serial: None,
            profile: None,
            expiring_in: None,
            hide_superseded: false,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: false,
        }),
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();

    run_order_command(
        OrderCommand::List(OrderListArgs {
            endpoint: None,
            account_id: None,
            status: None,
            identifier: None,
            identifier_contains: None,
            cert_serial: None,
            profile: None,
            expiring_in: None,
            hide_superseded: false,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: true,
        }),
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();

    run_order_command(
        OrderCommand::Show {
            id: order.id.to_string(),
            json: false,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();

    run_order_command(
        OrderCommand::Show {
            id: order.id.to_string(),
            json: true,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();

    let mut reader = b"no\n".as_slice();
    run_order_command(
        OrderCommand::Delete {
            id: order.id.to_string(),
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert!(
        Order::find_by_id(&order.id.to_string(), &db)
            .await
            .unwrap()
            .is_some(),
        "a declined delete must delete nothing"
    );

    let mut reader: &[u8] = &[];
    run_order_command(
        OrderCommand::Delete {
            id: order.id.to_string(),
        },
        true,
        Palette::plain(),
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert!(
        Order::find_by_id(&order.id.to_string(), &db)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn nonce_cli_cleanup() {
    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let now = acme_proxy_store::nonce::now_secs();
    for (value, created_at) in [("stale", now - 3_600), ("fresh", now)] {
        sqlx::query("INSERT INTO nonces (value, created_at) VALUES (?, ?)")
            .bind(value)
            .bind(created_at)
            .execute(db.raw_pool())
            .await
            .unwrap();
    }
    let count = |db: Arc<Database>| async move {
        acme_proxy_store::nonce::Nonce::count(&db).await.unwrap()
    };

    let mut reader = b"no\n".as_slice();
    run_nonce_command(
        NonceCommand::Cleanup {
            ttl_seconds: Some(60),
        },
        false,
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        count(db.clone()).await,
        2,
        "a declined cleanup removes nothing"
    );

    let mut reader: &[u8] = &[];
    run_nonce_command(
        NonceCommand::Cleanup { ttl_seconds: None },
        true,
        &mut reader,
        &config,
        db.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        count(db.clone()).await,
        1,
        "only the nonce past the configured ttl goes"
    );
}

#[tokio::test]
async fn eab_cli_create_list_show_revoke() {
    let db = Arc::new(Database::connect_in_memory().await.unwrap());

    run_eab_command(
        EabCommand::Create {
            endpoint: None,
            label: Some("test-label".to_string()),
            json: false,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();

    run_eab_command(
        EabCommand::Create {
            endpoint: None,
            label: None,
            json: true,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();

    run_eab_command(
        EabCommand::List {
            limit: 50,
            offset: 0,
            json: false,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();
    run_eab_command(
        EabCommand::List {
            limit: 50,
            offset: 0,
            json: true,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();

    let (keys, total) = acme_proxy_store::eab::Eab::search(50, 0, &db)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert!(
        keys.iter()
            .any(|key| key.label.as_deref() == Some("test-label"))
    );
    let kid = keys[0].kid;

    run_eab_command(
        EabCommand::Show {
            kid: kid.to_string(),
            json: false,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();

    run_eab_command(
        EabCommand::Show {
            kid: kid.to_string(),
            json: true,
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();

    run_eab_command(
        EabCommand::Revoke {
            kid: kid.to_string(),
        },
        true,
        Palette::plain(),
        &mut &b""[..],
        &Config::default(),
        db.clone(),
    )
    .await
    .unwrap();
    let (keys, _) = acme_proxy_store::eab::Eab::search(50, 0, &db)
        .await
        .unwrap();
    let revoked = keys.iter().find(|key| key.kid == kid).unwrap();
    assert_eq!(revoked.status, "revoked");
}

/// `order list --expiring-in <days>`, both output branches, over a listing
/// where one row has a successor and one does not.
///
/// The annotation itself is tested in `crates/admin/src/admin/ops.rs` over really-signed
/// rows; what this pins is that the CLI arm reaches it, that `--json` and the
/// human rendering are both driven, and that `--hide-superseded` narrows the
/// answer rather than erroring.
#[tokio::test]
async fn order_cli_lists_what_is_expiring() {
    const DAY: i64 = 24 * 60 * 60;

    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let (account, _) = Account::find_or_create(
        "default",
        &[9, 9, 9],
        vec![],
        &ClientContext::default(),
        &db,
    )
    .await
    .unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for (name, days) in [
        ("soon.example.com", 3),
        ("mid.example.com", 20),
        // Renews the first: one row carries the annotation, one does not.
        ("soon.example.com", 300),
    ] {
        let mut order = Order::create(
            "default",
            account.id,
            vec![Identifier::dns(name)],
            now + 3600,
            None,
            None,
            &db,
        )
        .await
        .unwrap();
        order
            .finalize(
                "-----BEGIN CERTIFICATE-----\nplaceholder\n".to_string(),
                format!("serial-{}", &order.id.to_string()[..8]),
                vec![1],
                Some(now + days * DAY),
                &db,
            )
            .await
            .unwrap();
    }

    let mut reader: &[u8] = &[];
    for (hide_superseded, json) in [(false, false), (false, true), (true, false), (true, true)] {
        run_order_command(
            OrderCommand::List(OrderListArgs {
                endpoint: None,
                account_id: None,
                status: None,
                identifier: None,
                identifier_contains: None,
                cert_serial: None,
                profile: None,
                expiring_in: Some(30),
                hide_superseded,
                limit: DEFAULT_LIMIT,
                offset: 0,
                json,
            }),
            false,
            Palette::plain(),
            &mut reader,
            &config,
            db.clone(),
        )
        .await
        .unwrap();
    }

    // The window is a filter, and an empty one is not an error.
    run_order_command(
        OrderCommand::List(OrderListArgs {
            endpoint: Some("default".to_string()),
            account_id: None,
            status: None,
            identifier: None,
            identifier_contains: None,
            cert_serial: None,
            profile: None,
            expiring_in: Some(1),
            hide_superseded: false,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: true,
        }),
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db,
    )
    .await
    .unwrap();
}

/// The two failure exit codes the CLI now distinguishes: a request that names
/// something absent is `BadRequest` (exit 3), where the plumbing to answer it
/// is the host's problem alone. Driven through `run_order_command` so the
/// classification travels the whole runner, not just the `not_found` helper.
#[tokio::test]
async fn a_missing_order_is_a_bad_request_exit_code() {
    use acme_proxy::cli::CliErrorKind;

    let db = Arc::new(Database::connect_in_memory().await.unwrap());
    let config = Config::default();
    let mut reader: &[u8] = &[];

    let error = run_order_command(
        OrderCommand::Show {
            id: "ord-nope".to_string(),
            json: false,
        },
        false,
        Palette::plain(),
        &mut reader,
        &config,
        db,
    )
    .await
    .expect_err("an unknown order id must fail");

    assert_eq!(error.kind(), CliErrorKind::BadRequest);
    assert_eq!(error.exit_code(), 3);
}
