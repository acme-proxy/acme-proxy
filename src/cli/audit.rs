//! `acme-proxy audit` — read the audit trail, and prune it.
//!
//! An unknown `--event` or `--outcome` is refused by name rather than passed
//! to SQL, where it would answer "no rows". `cleanup` is the only command in the
//! binary that destroys audit history, so it prompts with the row count and
//! records its own row.

use std::io::BufRead;
use std::sync::Arc;

use clap::Subcommand;

use crate::cli::CliError;
use crate::cli::render;
use crate::cli::window::{DEFAULT_LIMIT, Window};
use acme_proxy_admin::admin;
use acme_proxy_core::palette::Palette;
use acme_proxy_store::audit::AuditQuery;
use acme_proxy_store::db::Database;

#[derive(Subcommand)]
pub enum AuditCommand {
    /// List audit rows, newest first.
    List {
        /// Only rows about this ACME endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Only rows about this account.
        #[arg(long = "account-id")]
        account_id: Option<String>,
        /// Only rows about this order.
        #[arg(long = "order-id")]
        order_id: Option<String>,
        /// Only rows about the certificate with this serial, in hex. Case and
        /// `:` or `-` separators do not matter.
        #[arg(long = "cert-serial")]
        cert_serial: Option<String>,
        /// An audit event name — `certificate_issued`, `account_deleted`,
        /// `operator_disabled`, … An unknown value is refused by name and the
        /// full list printed.
        #[arg(long)]
        event: Option<String>,
        /// `success` or `failure`.
        #[arg(long)]
        outcome: Option<String>,
        /// Only rows from the last N days.
        #[arg(long = "since-days")]
        since_days: Option<u64>,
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
    /// Show one audit row in full.
    Show {
        /// The row id, as `audit list` prints it.
        id: i64,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Delete audit rows older than a number of days.
    ///
    /// The only command in this binary that destroys audit history, which is
    /// why it prompts with the number of rows it is about to remove.
    Cleanup {
        /// Delete rows older than this many days.
        #[arg(long = "older-than", value_name = "DAYS")]
        older_than: u64,
    },
}

pub async fn run_audit_command(
    command: AuditCommand,
    yes: bool,
    palette: Palette,
    reader: &mut impl BufRead,
    database: Arc<Database>,
) -> Result<(), CliError> {
    match command {
        AuditCommand::List {
            endpoint,
            account_id,
            order_id,
            cert_serial,
            event,
            outcome,
            since_days,
            limit,
            offset,
            json,
        } => {
            let window = Window::resolve(limit, offset);
            let query = AuditQuery {
                endpoint,
                account_id,
                order_id,
                // See `order list --cert-serial`: the same fold, for the same
                // reason, on the same column.
                cert_serial: cert_serial
                    .as_deref()
                    .map(acme_proxy_core::cert::normalize_serial),
                event,
                outcome,
                since: since_days.map(acme_proxy_store::audit::audit_cutoff),
                limit: window.limit,
                offset: window.offset,
            };
            let (entries, total) =
                admin::list_audit(&query, database)
                    .await
                    .map_err(|error| match error {
                        admin::AuditListError::Invalid(detail) => CliError::bad_request(detail),
                        admin::AuditListError::Database(error) => CliError::from(error),
                    })?;
            render::print_page(
                &entries,
                total,
                window,
                json,
                acme_proxy_store::audit::AuditEntry::to_json,
                |entry| render::render_audit_line(entry, palette),
            );
        }
        AuditCommand::Show { id, json } => {
            let Some(entry) = admin::find_audit(id, database).await? else {
                return Err(CliError::bad_request(format!("audit row {id} not found")));
            };
            if json {
                println!("{}", entry.to_json());
            } else {
                print!("{}", render::render_audit_detail_text(&entry, palette));
            }
        }
        AuditCommand::Cleanup { older_than } => {
            match admin::confirm_cleanup_audit(older_than, yes, reader, database.clone()).await? {
                None => println!("Cancelled."),
                Some(removed) => {
                    // Written after the sweep, so the prune records its own
                    // action rather than being caught by it. Only when it
                    // actually removed something — a no-op prune changed
                    // nothing, the `RevokeOutcome::AlreadyRevoked` rule.
                    if removed > 0 {
                        acme_proxy_jobs::auditor::admin::record_cli_action(
                            &database,
                            |actor, client| {
                                acme_proxy_jobs::auditor::admin::audit_pruned(
                                    actor, client, removed, older_than,
                                )
                            },
                        )
                        .await;
                    }
                    println!("Removed {removed} audit row(s).");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliErrorKind;
    use acme_proxy_core::audit::ALL_AUDIT_EVENTS;
    use acme_proxy_core::audit::{Actor, AuditRecord};
    use acme_proxy_store::audit::AuditEntry;
    use acme_proxy_store::db::Database;

    async fn db_with_rows() -> Arc<Database> {
        let db = Arc::new(Database::connect_in_memory().await.unwrap());
        for event in ALL_AUDIT_EVENTS {
            AuditEntry::insert(
                AuditRecord::new(*event, "default", Actor::acme("acct-1"))
                    .with_account("acct-1")
                    .with_serial("0a0b"),
                &db,
            )
            .await
            .unwrap();
        }
        db
    }

    /// A typo'd filter must be an error, not an empty result. "No rows" for a
    /// misspelt `--event` is the most misleading answer an audit tool can give,
    /// because it looks exactly like "nothing happened". The check is the op
    /// layer's; this proves the CLI reports it as the operator's mistake.
    #[tokio::test]
    async fn an_unknown_event_or_outcome_is_refused_by_name() {
        let db = db_with_rows().await;
        let refused = |event: Option<&str>, outcome: Option<&str>| {
            let command = AuditCommand::List {
                endpoint: None,
                account_id: None,
                order_id: None,
                cert_serial: None,
                event: event.map(str::to_string),
                outcome: outcome.map(str::to_string),
                since_days: None,
                limit: DEFAULT_LIMIT,
                offset: 0,
                json: false,
            };
            let db = db.clone();
            async move {
                let mut stdin = std::io::Cursor::new(Vec::new());
                run_audit_command(command, true, Palette::plain(), &mut stdin, db)
                    .await
                    .unwrap_err()
            }
        };

        let error = refused(Some("certificate_renewed"), None).await;
        assert!(error.message.contains("certificate_renewed"), "{error}");
        // The message lists what *is* accepted, so the operator can fix it
        // without reaching for the docs.
        assert!(error.message.contains("certificate_issued"), "{error}");
        assert_eq!(error.kind(), CliErrorKind::BadRequest);

        let error = refused(None, Some("maybe")).await;
        assert!(error.message.contains("maybe"), "{error}");
        assert!(error.message.contains("success"), "{error}");
        assert_eq!(error.kind(), CliErrorKind::BadRequest);
    }

    /// `AuditCommand::List` is an enum variant, so there is no functional
    /// record update to lean on — each shape is spelled out.
    fn list(json: bool) -> AuditCommand {
        AuditCommand::List {
            endpoint: None,
            account_id: None,
            order_id: None,
            cert_serial: None,
            event: None,
            outcome: None,
            since_days: None,
            limit: DEFAULT_LIMIT,
            offset: 0,
            json,
        }
    }

    fn list_window(limit: i64, offset: i64) -> AuditCommand {
        AuditCommand::List {
            endpoint: None,
            account_id: None,
            order_id: None,
            cert_serial: None,
            event: None,
            outcome: None,
            since_days: None,
            limit,
            offset,
            json: false,
        }
    }

    /// Every filter set at once, so none of them is a predicate that fails to
    /// build once combined.
    fn list_every_filter() -> AuditCommand {
        AuditCommand::List {
            endpoint: Some("default".to_string()),
            account_id: Some("acct-1".to_string()),
            order_id: Some("order-1".to_string()),
            cert_serial: Some("0a0b".to_string()),
            event: Some("certificate_issued".to_string()),
            outcome: Some("success".to_string()),
            since_days: Some(7),
            limit: DEFAULT_LIMIT,
            offset: 0,
            json: false,
        }
    }

    /// Both output shapes of `list`, plus the clamps: a `--limit 0` or a
    /// negative `--offset` is nonsense the command corrects rather than a SQL
    /// error the operator has to decode.
    #[tokio::test]
    async fn list_runs_in_both_shapes_and_clamps_a_nonsense_window() {
        let db = db_with_rows().await;
        let mut reader: &[u8] = &[];

        run_audit_command(list(false), true, Palette::plain(), &mut reader, db.clone())
            .await
            .unwrap();
        run_audit_command(list(true), true, Palette::plain(), &mut reader, db.clone())
            .await
            .unwrap();
        run_audit_command(
            list_window(0, -5),
            true,
            Palette::plain(),
            &mut reader,
            db.clone(),
        )
        .await
        .unwrap();
        run_audit_command(list_every_filter(), true, Palette::plain(), &mut reader, db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn show_renders_both_shapes_and_names_an_unknown_id() {
        let db = db_with_rows().await;
        let mut reader: &[u8] = &[];

        for json in [false, true] {
            run_audit_command(
                AuditCommand::Show { id: 1, json },
                true,
                Palette::plain(),
                &mut reader,
                db.clone(),
            )
            .await
            .unwrap();
        }

        let error = run_audit_command(
            AuditCommand::Show {
                id: 9_999,
                json: false,
            },
            true,
            Palette::plain(),
            &mut reader,
            db,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("9999"), "{error}");
        assert_eq!(error.kind(), CliErrorKind::BadRequest);
    }

    /// Declining leaves the trail alone; accepting prunes by age.
    #[tokio::test]
    async fn cleanup_honours_the_prompt() {
        let db = db_with_rows().await;

        let mut declined: &[u8] = b"n\n";
        run_audit_command(
            AuditCommand::Cleanup { older_than: 0 },
            false,
            Palette::plain(),
            &mut declined,
            db.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            AuditEntry::count_older_than(i64::MAX, &db).await.unwrap(),
            ALL_AUDIT_EVENTS.len() as i64
        );

        // Nothing is a year old, so an accepted sweep still removes nothing —
        // the cutoff, not the confirmation, is what bounds it.
        let mut reader: &[u8] = &[];
        run_audit_command(
            AuditCommand::Cleanup { older_than: 365 },
            true,
            Palette::plain(),
            &mut reader,
            db.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            AuditEntry::count_older_than(i64::MAX, &db).await.unwrap(),
            ALL_AUDIT_EVENTS.len() as i64
        );
    }

    /// A prune that removed something leaves exactly one row saying so, written
    /// after the sweep so the sweep cannot take it.
    #[tokio::test]
    async fn a_prune_that_removes_rows_records_itself() {
        let db = db_with_rows().await;
        sqlx::query("UPDATE audit_log SET created_at = 0;")
            .execute(db.raw_pool())
            .await
            .unwrap();

        let mut reader: &[u8] = &[];
        run_audit_command(
            AuditCommand::Cleanup { older_than: 1 },
            true,
            Palette::plain(),
            &mut reader,
            db.clone(),
        )
        .await
        .unwrap();
        let (left, _) = AuditEntry::search(
            &acme_proxy_store::audit::AuditQuery {
                limit: 10,
                ..Default::default()
            },
            &db,
        )
        .await
        .unwrap();
        assert_eq!(left.len(), 1, "only the prune's own row is left");
        assert_eq!(left[0].event, "audit_pruned");
        assert_eq!(left[0].actor_kind, "cli");
    }
}
