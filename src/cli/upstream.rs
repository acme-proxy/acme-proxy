//! `acme-proxy upstream …` — managing this server's own ACME account at the
//! upstream CA, when the `relay` signer backend is in use.
//!
//! ## Why this command exists alongside `signer.relay.eab`
//!
//! An upstream that requires External Account Binding hands the operator a
//! `kid` and an HMAC secret out of band. That credential authorizes exactly
//! one thing — a single `newAccount` call — and is useless afterwards. This
//! command takes the secret on **stdin** (or from a file), uses it once, and
//! never writes it anywhere — no bootstrap secret is left readable on disk
//! for the life of the server, unlike the alternative of setting
//! `signer.relay.eab` in configuration (see
//! [`acme_proxy_core::config::RelayEabConfig`]), which trades that property away
//! for not needing this separate step. The secret is deliberately not
//! accepted as a command-line flag either way: argv is visible to every
//! process on the host via `ps` and is routinely written to shell history.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Subcommand;

use crate::cli::render;
use crate::cli::window::{DEFAULT_LIMIT, Window};
use crate::cli::{CliError, resolve_endpoint};
use acme_proxy_admin::admin;
use acme_proxy_core::config::Config;
use acme_proxy_core::palette::Palette;
use acme_proxy_signer::relay;
use acme_proxy_store::db::Database;
use acme_proxy_store::status::UpstreamOrderStatus;
use acme_proxy_store::upstream_order::UpstreamOrder;
use acme_proxy_store::upstream_order::UpstreamOrderQuery;

#[derive(Subcommand)]
pub enum UpstreamCommand {
    /// Register this server's account at the upstream ACME server, writing the
    /// `kid` it returns so `serve` never needs the credential again.
    Register {
        /// The EAB key id the upstream's operator issued. Omit when the
        /// upstream requires no External Account Binding.
        #[arg(long = "eab-kid")]
        eab_kid: Option<String>,
        /// Read the EAB HMAC secret (base64, URL-safe or standard, padded or
        /// not) from this file instead of prompting on stdin. The file is read, used, and never copied.
        #[arg(long = "eab-hmac-key-file")]
        eab_hmac_key_file: Option<PathBuf>,
        /// Which endpoint's upstream to register with. Optional when the
        /// configuration defines exactly one endpoint.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Show the configured upstream and whether this server is registered.
    Show {
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
        /// Which endpoint's upstream to describe. Optional when the
        /// configuration defines exactly one endpoint.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// The relay backend's per-order upstream state. Read-only — abandoning an
    /// in-flight relay is done through `acme-proxy jobs cancel` on the
    /// `signer_relay_issue` job, which owns the state machine.
    Order {
        #[command(subcommand)]
        command: UpstreamOrderCommand,
    },
}

#[derive(Subcommand)]
pub enum UpstreamOrderCommand {
    /// List upstream orders, optionally filtered.
    List {
        /// Restrict to one ACME endpoint (the local order's endpoint).
        #[arg(long)]
        endpoint: Option<String>,
        /// Only upstream orders in this state: `processing`, `valid` or
        /// `invalid`.
        #[arg(long)]
        status: Option<String>,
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
    /// Show one upstream order by its local order id, cross-linked to its
    /// relay job.
    Show {
        /// The local order id.
        id: String,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Resolves which endpoint's `[signer.relay]` a command should act on.
///
/// `signer` is a **per-endpoint** section, but this command read
/// `config.signer.relay` — the global base every endpoint overlays, which
/// nothing serves from. An operator who configured the upstream only under
/// `[endpoints.le].signer.relay` was told "directory_url is not set", which
/// was simply false; and if a *different* upstream happened to be configured
/// globally, `register` would write the account key and `.kid` sidecar for the
/// [`resolve_endpoint`], refusing an endpoint whose signer is not `relay`.
///
/// Its `[signer.relay]` section still deserializes, defaults and all, so
/// without this `upstream show` would describe an upstream the endpoint never
/// talks to and `register` would write an account key nothing reads. Worded
/// like `endpoint issuer accept`'s refusal of a non-`local_ca` endpoint.
fn relay_endpoint(
    config: &Config,
    wanted: Option<&str>,
) -> Result<acme_proxy_core::config::EndpointConfig, CliError> {
    let resolved = resolve_endpoint(config, wanted)?;
    let backend = &resolved.sections.signer.backend;
    if backend != "relay" {
        return Err(CliError::failed(format!(
            "endpoint `{}` uses the `{backend}` signer, which has no upstream CA",
            resolved.name
        )));
    }
    Ok(resolved)
}

pub async fn run_upstream_command(
    command: UpstreamCommand,
    reader: &mut impl BufRead,
    palette: Palette,
    config: &Config,
    database: Arc<Database>,
) -> Result<(), CliError> {
    match command {
        UpstreamCommand::Register {
            eab_kid,
            eab_hmac_key_file,
            endpoint,
        } => {
            let resolved = relay_endpoint(config, endpoint.as_deref())?;
            let cfg = &resolved.sections.signer.relay;
            if cfg.directory_url.is_empty() {
                return Err(CliError::failed(
                    "signer.relay.directory_url is not set: there is no upstream to register \
                     with"
                        .to_string(),
                ));
            }

            // Only read a secret when a kid names one; an upstream that needs
            // no EAB must not prompt for something the operator does not have.
            let secret = eab_kid
                .as_ref()
                .map(|_| read_secret(eab_hmac_key_file.as_deref(), reader))
                .transpose()?;
            let eab = eab_kid.as_deref().zip(secret.as_deref());

            // A throwaway resolver, for the same reason `order revoke` builds
            // one: a one-shot command has no server around it to share the
            // process-wide one.
            let resolver = acme_proxy_net::dns::resolver_addr(&config.dns)
                .and_then(acme_proxy_net::challenge::build_resolver)
                .map_err(|error| CliError::failed(format!("configuration error: {error}")))?;
            let proxies = acme_proxy_net::proxy::from_config(&config.proxy)
                .map_err(|error| CliError::failed(format!("configuration error: {error}")))?;
            let outbound = acme_proxy_net::http_client::Outbound::new(resolver, proxies);
            match relay::register_upstream_account(cfg, outbound, eab).await {
                Ok(kid) => println!("Registered. kid = {kid}"),
                Err(error) => {
                    return Err(CliError::failed(format!(
                        "upstream registration failed: {error}"
                    )));
                }
            }
        }

        UpstreamCommand::Show { json, endpoint } => {
            let resolved = relay_endpoint(config, endpoint.as_deref())?;
            let cfg = &resolved.sections.signer.relay;
            let kid = relay::stored_kid(cfg);
            let key_present = std::path::Path::new(&cfg.account_key_path).exists();

            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "directoryUrl": cfg.directory_url,
                        "accountKeyPath": cfg.account_key_path,
                        "accountKeyPresent": key_present,
                        "kid": kid,
                        "registered": kid.is_some(),
                    })
                );
            } else {
                println!("directory:   {}", none_if_empty(&cfg.directory_url));
                println!(
                    "account key: {} ({})",
                    cfg.account_key_path,
                    if key_present { "present" } else { "absent" }
                );
                match kid {
                    Some(kid) => println!("kid:         {kid}"),
                    None => println!("kid:         (not registered)"),
                }
            }
        }

        UpstreamCommand::Order { command } => match command {
            UpstreamOrderCommand::List {
                endpoint,
                status,
                limit,
                offset,
                json,
            } => {
                let status = super::parse_flag::<UpstreamOrderStatus>("--status", status)?;
                let window = Window::resolve(limit, offset);
                let query = UpstreamOrderQuery {
                    endpoint,
                    status,
                    limit: window.limit,
                    offset: window.offset,
                };
                let (rows, total) = UpstreamOrder::search(&query, &database).await?;
                render::print_page(
                    &rows,
                    total,
                    window,
                    json,
                    admin::render_upstream_order_json,
                    |row| render::render_upstream_order_line(row, palette),
                );
            }
            UpstreamOrderCommand::Show { id, json } => {
                let Some(detail) = admin::load_upstream_order_detail(&id, database).await? else {
                    return Err(CliError::bad_request(format!(
                        "no upstream order for local order {id}"
                    )));
                };
                if json {
                    println!("{}", admin::render_upstream_order_detail_json(&detail));
                } else {
                    print!(
                        "{}",
                        render::render_upstream_order_detail_text(&detail, palette)
                    );
                }
            }
        },
    }
    Ok(())
}

fn none_if_empty(value: &str) -> &str {
    if value.is_empty() { "(not set)" } else { value }
}

/// Reads the EAB HMAC secret from `path`, or prompts for it on stdin.
///
/// Accepts the base64url form `acme-proxy eab create` prints, and falls back
/// to standard base64 so a credential from another CA's console pastes in
/// unchanged. A value that decodes as neither is an error rather than being
/// silently used as raw bytes — that would produce a valid-looking binding the
/// upstream rejects for no visible reason.
fn read_secret(
    path: Option<&std::path::Path>,
    reader: &mut impl BufRead,
) -> Result<Vec<u8>, CliError> {
    let raw = match path {
        Some(path) => std::fs::read_to_string(path).map_err(|error| {
            CliError::failed(format!("cannot read {}: {error}", path.display()))
        })?,
        None => {
            eprintln!("Enter the upstream EAB HMAC key (base64), then press Enter:");
            let mut line = String::new();
            // `bad_request` for the same reason the unparseable-key refusal two
            // lines below is one: nothing usable was supplied, and re-running
            // the identical command will not change that. A read failure is the
            // host's problem and stays `failed`.
            match reader.read_line(&mut line) {
                Ok(0) => return Err(CliError::bad_request("no EAB key supplied".to_string())),
                Ok(_) => {}
                Err(error) => {
                    return Err(CliError::failed(format!(
                        "cannot read the EAB key from stdin: {error}"
                    )));
                }
            }
            line
        }
    };

    relay::decode_secret(raw.trim())
        .ok_or_else(|| CliError::bad_request("the EAB key is not valid base64".to_string()))
}

#[cfg(test)]
mod tests {
    use acme_proxy_core::config::ENV_LOCK;

    /// Loads a `Config` from TOML the way the server does, so `resolve_endpoints`
    /// has the raw sources it needs for per-key inheritance.
    fn config_from(body: &str) -> Config {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = acme_proxy_core::testutil::TempDir::new("upstream");
        std::fs::write(dir.join("config.toml"), body).unwrap();
        // SAFETY: single-threaded test holding ENV_LOCK; removed before return.
        unsafe {
            std::env::set_var("ACME_PROXY_CONFIG", dir.join("config").to_str().unwrap());
        }
        let config = Config::load().expect("the configuration must load");
        unsafe {
            std::env::remove_var("ACME_PROXY_CONFIG");
        }
        config
    }

    /// The bug this resolution fixes: `[signer.relay]` written *inside* an
    /// endpoint was invisible, because the command read the global base section
    /// that nothing ever serves from. An operator saw "directory_url is not
    /// set" for a configuration where it plainly was.
    #[test]
    fn an_endpoints_own_upstream_is_what_gets_resolved() {
        let config = config_from(
            r#"
            [endpoints.le]
            signer.backend = "relay"
            signer.relay.directory_url = "https://upstream.example/directory"
            signer.relay.account_key_path = "/tmp/le-upstream.key"
            "#,
        );

        let resolved = resolve_endpoint(&config, None).unwrap();
        assert_eq!(resolved.name, "le");
        assert_eq!(
            resolved.sections.signer.relay.directory_url,
            "https://upstream.example/directory"
        );
        assert_eq!(
            resolved.sections.signer.relay.account_key_path,
            "/tmp/le-upstream.key"
        );
    }

    /// With several endpoints there is no right answer to guess — and guessing
    /// wrong means `register` writing an account key and `.kid` for the wrong
    /// CA at the wrong paths.
    #[test]
    fn several_endpoints_require_saying_which() {
        let config = config_from(
            r#"
            [endpoints.le]
            [endpoints.internal]
            "#,
        );

        let error = resolve_endpoint(&config, None).unwrap_err().to_string();
        assert!(error.contains("--endpoint"), "{error}");
        assert!(
            error.contains("le") && error.contains("internal"),
            "{error}"
        );

        // Named explicitly, it resolves.
        assert_eq!(resolve_endpoint(&config, Some("le")).unwrap().name, "le");
        // And an unknown name is refused rather than falling back.
        let error = resolve_endpoint(&config, Some("nope"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("nope"), "{error}");
    }

    /// An endpoint that does not relay has no upstream: `show` and `register`
    /// refuse it by name rather than describing (or writing) a `[signer.relay]`
    /// made of defaults nothing reads.
    #[test]
    fn a_non_relay_endpoint_has_no_upstream() {
        let config = config_from(
            r#"
            [endpoints.le]
            signer.backend = "relay"
            [endpoints.internal]
            "#,
        );
        assert_eq!(relay_endpoint(&config, Some("le")).unwrap().name, "le");
        let error = relay_endpoint(&config, Some("internal")).unwrap_err();
        assert_eq!(error.kind(), CliErrorKind::Failed);
        assert!(error.message.contains("`internal`"), "{error}");
        assert!(error.message.contains("`local_ca`"), "{error}");
    }

    use super::*;
    use base64::prelude::*;

    use crate::cli::CliErrorKind;

    // `decode_secret`'s own decoding tests (base64url, standard base64, a
    // refused non-base64 value) live in `signer::relay::eab`, which now
    // owns the one implementation both this module and `provision()` call.

    #[test]
    fn an_empty_directory_url_renders_as_unset() {
        assert_eq!(none_if_empty(""), "(not set)");
        assert_eq!(none_if_empty("https://x/dir"), "https://x/dir");
    }

    /// The secret must be readable from stdin, so it never reaches argv.
    #[test]
    fn the_secret_can_come_from_stdin() {
        let secret = b"01234567890123456789012345678901";
        let encoded = BASE64_URL_SAFE_NO_PAD.encode(secret);
        let mut reader = std::io::Cursor::new(format!("{encoded}\n").into_bytes());
        assert_eq!(read_secret(None, &mut reader).unwrap(), secret.to_vec());
    }

    #[test]
    fn the_secret_can_come_from_a_file() {
        let secret = b"01234567890123456789012345678901";
        let dir = acme_proxy_core::testutil::TempDir::new("eab");
        let path = dir.join("key.b64");
        // Trailing newline is what an editor or `echo` leaves behind.
        std::fs::write(
            &path,
            format!("{}\n", BASE64_URL_SAFE_NO_PAD.encode(secret)),
        )
        .unwrap();

        let mut empty = std::io::Cursor::new(Vec::new());
        assert_eq!(
            read_secret(Some(&path), &mut empty).unwrap(),
            secret.to_vec()
        );
    }

    #[test]
    fn a_missing_secret_file_is_reported() {
        let mut empty = std::io::Cursor::new(Vec::new());
        let error = read_secret(
            Some(std::path::Path::new("/nonexistent/eab.b64")),
            &mut empty,
        )
        .expect_err("a missing file must be reported");
        assert!(error.to_string().starts_with("cannot read "), "{error}");
    }

    /// Closed stdin means the operator has nothing to give; prompting forever
    /// or reading an empty secret would both be worse than saying so.
    #[test]
    fn an_empty_stdin_is_reported() {
        // `bad_request` (exit 3), not `failed` (exit 1): nothing usable was
        // supplied, and re-running the identical command cannot change that --
        // the same class as the unparseable key below.
        let mut empty = std::io::Cursor::new(Vec::new());
        assert_eq!(
            read_secret(None, &mut empty),
            Err(CliError::bad_request("no EAB key supplied".to_string()))
        );
    }

    #[test]
    fn a_secret_that_is_not_base64_is_reported() {
        let mut reader = std::io::Cursor::new(b"not base64!!!\n".to_vec());
        assert_eq!(
            read_secret(None, &mut reader),
            Err(CliError::bad_request(
                "the EAB key is not valid base64".to_string()
            ))
        );
    }

    /// Without `signer.relay.directory_url` there is no upstream at all,
    /// so registration stops before it can prompt for a credential.
    #[tokio::test]
    async fn registering_without_an_upstream_is_refused() {
        // A relay endpoint with no upstream named — which is what the message
        // must say. (A `local_ca` endpoint is refused earlier, by
        // `a_non_relay_endpoint_has_no_upstream`, and `Config::default()` on
        // having no endpoints at all.)
        let config = config_from("[endpoints.default]\nsigner.backend = \"relay\"\n");
        let mut reader: &[u8] = &[];
        let error = run_upstream_command(
            UpstreamCommand::Register {
                eab_kid: None,
                eab_hmac_key_file: None,
                endpoint: None,
            },
            &mut reader,
            Palette::plain(),
            &config,
            test_db().await,
        )
        .await
        .expect_err("there is no upstream to register with");
        assert!(error.to_string().contains("directory_url"), "{error}");
    }

    /// An upstream that cannot be reached is reported, not retried forever:
    /// `register` is a one-shot operator command.
    #[tokio::test]
    async fn an_unreachable_upstream_is_reported() {
        let dir = acme_proxy_core::testutil::TempDir::new("upstream");

        // Port 1 on loopback: nothing listens, so the directory fetch fails
        // fast rather than hanging on a routable-but-silent address.
        let config = config_from(&format!(
            r#"
            [endpoints.default]
            signer.backend = "relay"
            signer.relay.directory_url = "http://127.0.0.1:1/directory"
            signer.relay.account_key_path = "{}"
            "#,
            dir.join("upstream.key").display()
        ));

        // A kid means a secret is read first — the path that proves the
        // credential comes off stdin and never from argv.
        let secret = BASE64_URL_SAFE_NO_PAD.encode(b"01234567890123456789012345678901");
        let mut reader = std::io::Cursor::new(format!("{secret}\n").into_bytes());
        let error = run_upstream_command(
            UpstreamCommand::Register {
                eab_kid: Some("kid-1".to_string()),
                eab_hmac_key_file: None,
                endpoint: None,
            },
            &mut reader,
            Palette::plain(),
            &config,
            test_db().await,
        )
        .await
        .expect_err("nothing is listening on that port");
        assert!(
            error
                .to_string()
                .starts_with("upstream registration failed: "),
            "{error}"
        );
    }

    /// `show` reports an unconfigured, unregistered upstream in both forms
    /// rather than failing — "nothing is set up" is a valid answer.
    #[tokio::test]
    async fn show_renders_an_unregistered_upstream() {
        let config = config_from("[endpoints.default]\nsigner.backend = \"relay\"\n");
        for json in [true, false] {
            let mut reader: &[u8] = &[];
            run_upstream_command(
                UpstreamCommand::Show {
                    json,
                    endpoint: None,
                },
                &mut reader,
                Palette::plain(),
                &config,
                test_db().await,
            )
            .await
            .unwrap();
        }
    }

    async fn test_db() -> Arc<Database> {
        Arc::new(Database::connect_in_memory().await.unwrap())
    }

    /// `upstream order list` renders both ways, and `--status` is refused by
    /// name.
    #[tokio::test]
    async fn upstream_order_list_and_show() {
        let config = config_from("[endpoints.default]\n");
        let db = test_db().await;
        for json in [true, false] {
            run_upstream_command(
                UpstreamCommand::Order {
                    command: UpstreamOrderCommand::List {
                        endpoint: None,
                        status: None,
                        limit: 50,
                        offset: 0,
                        json,
                    },
                },
                &mut &b""[..],
                Palette::plain(),
                &config,
                db.clone(),
            )
            .await
            .unwrap();
        }

        let err = run_upstream_command(
            UpstreamCommand::Order {
                command: UpstreamOrderCommand::List {
                    endpoint: None,
                    status: Some("bogus".to_string()),
                    limit: 50,
                    offset: 0,
                    json: false,
                },
            },
            &mut &b""[..],
            Palette::plain(),
            &config,
            db.clone(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--status"), "{err}");
        assert_eq!(err.kind(), CliErrorKind::BadRequest);

        let err = run_upstream_command(
            UpstreamCommand::Order {
                command: UpstreamOrderCommand::Show {
                    id: "nope".to_string(),
                    json: false,
                },
            },
            &mut &b""[..],
            Palette::plain(),
            &config,
            db,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no upstream order"), "{err}");
        assert_eq!(err.kind(), CliErrorKind::BadRequest);
    }

    /// With a relayed order on file, the listing renders its row and `show`
    /// renders its detail, both ways.
    #[tokio::test]
    async fn a_relayed_order_lists_and_shows_both_ways() {
        let config = config_from("[endpoints.default]\n");
        let db = test_db().await;
        let account = acme_proxy_store::testutil::account_id(&db).await;
        let order = acme_proxy_store::order::Order::create(
            "default",
            account,
            vec![acme_proxy_core::identifier::Identifier::dns(
                "relay.example.com",
            )],
            acme_proxy_store::nonce::now_secs() + 3600,
            None,
            None,
            &db,
        )
        .await
        .unwrap();
        UpstreamOrder::create(
            order.id.to_string().as_str(),
            "https://up.example/order/1",
            None,
            b"csr",
            &db,
        )
        .await
        .unwrap()
        .unwrap();

        for json in [true, false] {
            for command in [
                UpstreamOrderCommand::List {
                    endpoint: None,
                    status: None,
                    limit: 50,
                    offset: 0,
                    json,
                },
                UpstreamOrderCommand::Show {
                    id: order.id.to_string(),
                    json,
                },
            ] {
                run_upstream_command(
                    UpstreamCommand::Order { command },
                    &mut &b""[..],
                    Palette::plain(),
                    &config,
                    db.clone(),
                )
                .await
                .unwrap();
            }
        }
    }
}
