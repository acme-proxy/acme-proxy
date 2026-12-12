//! `acme-proxy account` — list, show, update the contacts of, deactivate and
//! delete ACME accounts.
//!
//! Each write goes through `admin::ops`, the same operation the web admin runs,
//! and records an audit row. `delete` is refused while any of the account's
//! orders holds a live certificate, since the order row is the certificate's
//! only record.

use std::io::BufRead;
use std::sync::Arc;

use clap::Subcommand;

use crate::cli::CliError;
use crate::cli::render;
use crate::cli::window::{DEFAULT_LIMIT, Window};
use acme_proxy_admin::admin;
use acme_proxy_admin::admin::DeleteOutcome;
use acme_proxy_core::config::Config;
use acme_proxy_core::palette::Palette;
use acme_proxy_store::account::Account;
use acme_proxy_store::db::Database;

#[derive(Subcommand)]
pub enum AccountCommand {
    /// List accounts, newest first, of every endpoint unless one is named.
    List {
        /// Restrict the listing to one ACME endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Restrict the listing to the accounts one EAB credential bound.
        #[arg(long)]
        eab_kid: Option<String>,
        /// Rows per page. A value below 1 is read as 1.
        #[arg(long, default_value_t = DEFAULT_LIMIT)]
        limit: i64,
        /// Rows to skip before the page starts.
        #[arg(long, default_value_t = 0)]
        offset: i64,
        /// Print the page as JSON: `{items, total, limit, offset}`.
        #[arg(long)]
        json: bool,
    },
    /// Show one account.
    Show {
        /// The account id.
        id: String,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Replace an account's contact list.
    UpdateContact {
        /// The account id.
        id: String,
        /// A contact URL, `mailto:` for an address. Repeat it for several;
        /// omit it to clear the list.
        #[arg(long = "contact")]
        contact: Vec<String>,
    },
    /// Deactivate an account (RFC 8555 §7.3.6). There is no way back.
    Deactivate {
        /// The account id.
        id: String,
    },
    /// Hard-delete the account and everything under it.
    Delete {
        /// The account id.
        id: String,
    },
}

pub async fn run_account_command(
    command: AccountCommand,
    yes: bool,
    palette: Palette,
    reader: &mut impl BufRead,
    config: &Config,
    database: Arc<Database>,
) -> Result<(), CliError> {
    match command {
        AccountCommand::List {
            endpoint,
            eab_kid,
            limit,
            offset,
            json,
        } => {
            let window = Window::resolve(limit, offset);
            let (accounts, total) = Account::search(
                endpoint.as_deref(),
                eab_kid.as_deref(),
                window.limit,
                window.offset,
                &database,
            )
            .await?;
            render::print_page(
                &accounts,
                total,
                window,
                json,
                |a| admin::render_account_json(a, &config.server.base_url),
                |a| render::render_account_line(a, palette),
            );
        }
        AccountCommand::Show { id, json } => match Account::find_any_by_id(&id, &database).await? {
            None => return Err(not_found(&id)),
            Some(account) if json => {
                println!(
                    "{}",
                    admin::render_account_json(&account, &config.server.base_url)
                );
            }
            Some(account) => print!("{}", render::render_account_detail_text(&account, palette)),
        },
        AccountCommand::UpdateContact { id, contact } => {
            let trail = admin::trail::CliActions::new(&database);
            match admin::update_account_contact(&id, contact, database.clone(), &trail)
                .await
                .map_err(|error| match error {
                    admin::ContactError::Invalid(detail) => CliError::bad_request(detail),
                    admin::ContactError::Database(error) => CliError::from(error),
                })? {
                None => return Err(not_found(&id)),
                Some(account) => {
                    println!("{}", render::render_account_line(&account, palette));
                }
            }
        }
        AccountCommand::Deactivate { id } => {
            // The listener's own account asks first: deactivating it is final,
            // and the listener answers by registering a new account with a new
            // key on its next pass. A client's account keeps the old, unprompted
            // behaviour.
            if let Some(account) = Account::find_any_by_id(&id, &database).await?
                && account.listener
                && !admin::confirm(
                    &format!(
                        "Account {id} renews this server's own listener certificate at \
                         endpoint `{}`; deactivating it makes the listener register a new \
                         account on its next pass. Deactivate it?",
                        account.endpoint
                    ),
                    yes,
                    reader,
                )
            {
                println!("Cancelled.");
                return Ok(());
            }
            // Queued, not sent: the running server's worker delivers it. A
            // configuration that mounts no endpoint has nothing to notify
            // through, which is not a reason to refuse the deactivation.
            let notifiers = super::offline_notifiers(config, database.clone()).unwrap_or_default();
            match admin::deactivate_account(
                &id,
                database.clone(),
                |endpoint| notifiers.get(endpoint).cloned(),
                None,
                &admin::trail::CliActions::new(&database),
            )
            .await?
            {
                None => return Err(not_found(&id)),
                Some(account) => {
                    println!("{}", render::render_account_line(&account, palette));
                }
            }
        }
        AccountCommand::Delete { id } => {
            let trail = admin::trail::CliActions::new(&database);
            match admin::confirm_delete_account(&id, yes, reader, database.clone(), &trail).await? {
                DeleteOutcome::NotFound => return Err(not_found(&id)),
                DeleteOutcome::LiveCertificates(live) => {
                    return Err(CliError::bad_request(admin::live_certificates_refusal(
                        &format!("account {id}"),
                        live,
                    )));
                }
                DeleteOutcome::Cancelled => println!("Cancelled."),
                DeleteOutcome::Deleted(deleted) => {
                    println!(
                        "Deleted account {id} ({} order(s) cascaded).",
                        deleted.cascaded
                    );
                }
            }
        }
    }
    Ok(())
}

fn not_found(id: &str) -> CliError {
    CliError::bad_request(acme_proxy_admin::admin::subject::Subject::Account.missing(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_proxy_core::audit::ClientContext;

    /// Every arm taking an id reports the same thing for one that does not
    /// exist — and reports it as a value, so the caller decides the exit code.
    #[tokio::test]
    async fn every_arm_refuses_an_unknown_account() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let expected = CliError::bad_request("no such account: acct-nope".to_string());

        let commands = vec![
            AccountCommand::Show {
                id: "acct-nope".to_string(),
                json: false,
            },
            AccountCommand::UpdateContact {
                id: "acct-nope".to_string(),
                contact: vec!["mailto:someone@example.com".to_string()],
            },
            AccountCommand::Deactivate {
                id: "acct-nope".to_string(),
            },
            AccountCommand::Delete {
                id: "acct-nope".to_string(),
            },
        ];
        for command in commands {
            let mut reader: &[u8] = &[];
            let error = run_account_command(
                command,
                true,
                Palette::plain(),
                &mut reader,
                &config,
                database.clone(),
            )
            .await
            .expect_err("an unknown account must fail");
            assert_eq!(error, expected);
        }
    }

    /// A contact `newAccount` would refuse is refused here too, as the
    /// operator's error, and the account keeps the contact it had.
    #[tokio::test]
    async fn update_contact_refuses_what_new_account_refuses() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (account, _) = Account::find_or_create(
            "default",
            &[2, 7, 1],
            vec!["mailto:ops@example.com".to_string()],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();

        let mut reader: &[u8] = &[];
        let error = run_account_command(
            AccountCommand::UpdateContact {
                id: account.id.to_string(),
                contact: vec!["tel:+15555550100".to_string()],
            },
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .expect_err("an unsupported scheme must be refused");
        assert_eq!(error.kind(), crate::cli::CliErrorKind::BadRequest);

        let reloaded = Account::find_any_by_id(&account.id.to_string(), &database)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.contact, vec!["mailto:ops@example.com".to_string()]);
    }

    /// Deactivating the listener's own account asks first, and a declined
    /// prompt leaves it valid; `--yes` deactivates it. Its line and detail say
    /// whose it is.
    #[tokio::test]
    async fn deactivating_the_listener_account_asks_first() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (mut account, _) = Account::find_or_create(
            "default",
            &[2, 7, 1],
            vec![],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();
        account.mark_listener(&database).await.unwrap();
        assert!(render::render_account_line(&account, Palette::plain()).contains("(listener)"));
        assert!(
            render::render_account_detail_text(&account, Palette::plain())
                .contains("listener certificate")
        );

        let status = |database: Arc<Database>, id: String| async move {
            Account::find_any_by_id(&id, &database)
                .await
                .unwrap()
                .unwrap()
                .status
        };
        let deactivate = || AccountCommand::Deactivate {
            id: account.id.to_string(),
        };

        let mut declined: &[u8] = b"n\n";
        run_account_command(
            deactivate(),
            false,
            Palette::plain(),
            &mut declined,
            &config,
            database.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            status(database.clone(), account.id.to_string()).await,
            "valid"
        );

        let mut reader: &[u8] = &[];
        run_account_command(
            deactivate(),
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            status(database.clone(), account.id.to_string()).await,
            "deactivated"
        );
    }

    /// A successful mutation leaves one `cli`-attributed audit row carrying the
    /// account's own id and endpoint; a declined delete leaves none.
    #[tokio::test]
    async fn a_mutation_writes_an_audit_row_and_a_decline_does_not() {
        use acme_proxy_store::audit::AuditEntry;
        use acme_proxy_store::audit::AuditQuery;

        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (account, _) = Account::find_or_create(
            "default",
            &[3, 1, 4],
            vec![],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();

        let mut reader: &[u8] = &[];
        run_account_command(
            AccountCommand::Deactivate {
                id: account.id.to_string(),
            },
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .unwrap();

        let mut declined: &[u8] = b"n\n";
        run_account_command(
            AccountCommand::Delete {
                id: account.id.to_string(),
            },
            false,
            Palette::plain(),
            &mut declined,
            &config,
            database.clone(),
        )
        .await
        .unwrap();

        let (rows, _) = AuditEntry::search(
            &AuditQuery {
                limit: 50,
                ..AuditQuery::default()
            },
            &database,
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 1, "only the deactivation is a mutation");
        assert_eq!(rows[0].event, "account_deactivated");
        assert_eq!(rows[0].actor_kind, "cli");
        assert_eq!(rows[0].endpoint, "default");
        assert_eq!(
            rows[0].account_id.as_deref(),
            Some(account.id.to_string().as_str())
        );
    }

    /// `account delete`'s audit row names how many orders went with the
    /// account.
    ///
    /// It counted them *after* the delete, so the `ON DELETE CASCADE` had
    /// already removed them and every row read `0 order(s) cascaded` however
    /// many there were. The count now travels out of the confirmation, which is
    /// where it was already computed to word the prompt.
    #[tokio::test]
    async fn deleting_an_account_records_what_actually_cascaded() {
        use acme_proxy_core::identifier::Identifier;
        use acme_proxy_store::audit::AuditEntry;
        use acme_proxy_store::audit::AuditQuery;
        use acme_proxy_store::order::Order;

        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (account, _) = Account::find_or_create(
            "default",
            &[2, 7, 1],
            vec![],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();
        for name in ["a.example.com", "b.example.com"] {
            Order::create(
                "default",
                account.id,
                vec![Identifier::dns(name)],
                acme_proxy_store::nonce::now_secs() + 3600,
                None,
                None,
                &database,
            )
            .await
            .unwrap();
        }

        let mut reader: &[u8] = &[];
        run_account_command(
            AccountCommand::Delete {
                id: account.id.to_string(),
            },
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .unwrap();

        let (rows, _) = AuditEntry::search(
            &AuditQuery {
                limit: 5,
                ..AuditQuery::default()
            },
            &database,
        )
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event, "account_deleted");
        assert_eq!(
            rows[0].detail.as_deref(),
            Some("2 order(s) cascaded"),
            "the count must be what the cascade actually took"
        );
    }

    /// `delete` without `--yes` asks first, and a refusal is a success: the
    /// operator answered, nothing was destroyed.
    #[tokio::test]
    async fn a_declined_delete_is_not_a_failure() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (account, _) = Account::find_or_create(
            "default",
            &[7, 7, 7],
            vec![],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();

        let mut reader: &[u8] = b"n\n";
        run_account_command(
            AccountCommand::Delete {
                id: account.id.to_string(),
            },
            false,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .unwrap();

        assert!(
            Account::find_any_by_id(account.id.to_string().as_str(), &database)
                .await
                .unwrap()
                .is_some(),
            "a declined delete must leave the account in place"
        );
    }

    /// The listing takes a window, and a nonsense one is corrected rather than
    /// handed to SQL — where `LIMIT -1` means *no limit* in SQLite, the one
    /// answer a page must never accidentally give. `audit list`'s rule, now
    /// this one's.
    #[tokio::test]
    async fn list_runs_in_both_shapes_and_clamps_a_nonsense_window() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        for key in [&[1u8][..], &[2u8][..], &[3u8][..]] {
            Account::find_or_create("default", key, vec![], &ClientContext::default(), &database)
                .await
                .unwrap();
        }

        let mut reader: &[u8] = &[];
        for (limit, offset, json) in [(2, 0, false), (2, 2, false), (2, 0, true), (0, -5, false)] {
            run_account_command(
                AccountCommand::List {
                    endpoint: None,
                    eab_kid: None,
                    limit,
                    offset,
                    json,
                },
                true,
                Palette::plain(),
                &mut reader,
                &config,
                database.clone(),
            )
            .await
            .unwrap_or_else(|error| panic!("--limit {limit} --offset {offset}: {error}"));
        }
    }

    /// The window reaches the query rather than being clamped and dropped: two
    /// pages of two over three rows do not overlap, and the total stays the
    /// unpaged count on both. Asserted against the model the command calls,
    /// since a command body prints rather than returns.
    #[tokio::test]
    async fn consecutive_pages_do_not_overlap_and_the_total_stays_unpaged() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        for key in [&[1u8][..], &[2u8][..], &[3u8][..]] {
            Account::find_or_create("default", key, vec![], &ClientContext::default(), &database)
                .await
                .unwrap();
        }

        let (first, total) = Account::search(None, None, 2, 0, &database).await.unwrap();
        let (second, also_total) = Account::search(None, None, 2, 2, &database).await.unwrap();

        assert_eq!(total, 3);
        assert_eq!(also_total, 3, "the total is the table, not the page");
        assert_eq!(first.len(), 2);
        assert_eq!(second.len(), 1);
        for account in &second {
            assert!(
                !first.iter().any(|earlier| earlier.id == account.id),
                "a row appeared on two pages"
            );
        }
    }

    /// The JSON arms render through `admin::render_account_json`, which needs
    /// the configured `base_url` — a separate branch from the line renderer.
    #[tokio::test]
    async fn the_json_arms_render() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let config = Config::default();
        let (account, _) = Account::find_or_create(
            "default",
            &[9, 9, 9],
            vec![],
            &ClientContext::default(),
            &database,
        )
        .await
        .unwrap();

        let mut reader: &[u8] = &[];
        run_account_command(
            AccountCommand::List {
                endpoint: Some("default".to_string()),
                eab_kid: None,
                limit: DEFAULT_LIMIT,
                offset: 0,
                json: true,
            },
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database.clone(),
        )
        .await
        .unwrap();

        run_account_command(
            AccountCommand::Show {
                id: account.id.to_string(),
                json: true,
            },
            true,
            Palette::plain(),
            &mut reader,
            &config,
            database,
        )
        .await
        .unwrap();
    }

    /// `account delete` over a live certificate fails with the shared wording
    /// and writes no audit row, even with `--yes`.
    #[tokio::test]
    async fn delete_refuses_an_account_holding_a_live_certificate() {
        let database = Arc::new(Database::connect_in_memory().await.unwrap());
        let account = acme_proxy_store::testutil::account_id(&database).await;
        acme_proxy_store::testutil::certified_order(&database, account, None).await;

        let error = run_account_command(
            AccountCommand::Delete {
                id: account.to_string(),
            },
            true,
            Palette::plain(),
            &mut &b""[..],
            &Config::default(),
            database.clone(),
        )
        .await
        .expect_err("a live certificate must refuse the delete");
        assert_eq!(
            error,
            CliError::bad_request(admin::live_certificates_refusal(
                &format!("account {account}"),
                1
            ))
        );
        let (rows, _) = acme_proxy_store::audit::AuditEntry::search(
            &acme_proxy_store::audit::AuditQuery::default(),
            &database,
        )
        .await
        .unwrap();
        assert!(rows.is_empty());
    }
}
