//! An operator script publishes and retracts the record: certbot's
//! `--manual-auth-hook`/`--manual-cleanup-hook`, and the answer for every DNS
//! host without a provider of its own here (Azure, PowerDNS's API, a
//! registrar's, an in-house IPAM).
//!
//! The script runs under [`acme_proxy_core::script_hook`], the contract every
//! hook in this server shares: a cleared environment (so it cannot read the
//! other providers' credentials, which may be in this process's environment),
//! a minimal `PATH`, a deadline that kills it, and a ceiling on its output. A
//! script that needs a credential reads it from a file of its own.
//!
//! ## The interface
//!
//! One run per record and action. stdin carries
//! `{"action": "upsert"|"delete", "name": "<absolute name>", "value": "<TXT value>"}`;
//! the same three are in `ACME_PROXY_DNS01_ACTION`, `ACME_PROXY_DNS01_NAME`
//! and `ACME_PROXY_DNS01_VALUE` for a shell script. Exit `0` is success; any
//! other exit is a failure, reported with the script's first line of output.
//! The script owes the relay what every provider does: `upsert` adds the
//! value beside any already at the name, `delete` removes only this value, and
//! either succeeds when there is nothing to do.
//!
//! There is no zone here, so `challenge_alias` is not checked at startup: the
//! script owns which names it can write.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use acme_proxy_core::config::ScriptDnsConfig;
use acme_proxy_core::script_hook::{ScriptHook, ScriptStdin};

use super::DnsUpdater;

#[derive(Debug)]
pub(crate) struct ScriptUpdater {
    hook: ScriptHook,
}

impl ScriptUpdater {
    /// Refuses an unset path, and a timeout the attempt cannot afford: a run
    /// as long as `poll_timeout` (the relay job's lease) would have every
    /// attempt killed mid-script.
    ///
    /// The bound is on one run. An attempt runs the script once per record
    /// and action, so `timeout` × 2 × names can still exceed `poll_timeout`;
    /// the number of names is the order's, unknown here, and the book says so
    /// beside the key.
    pub(crate) fn from_config(
        cfg: &ScriptDnsConfig,
        poll_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let timeout = cfg.timeout.as_std();
        if timeout.is_zero() {
            anyhow::bail!("signer.relay.dns01.script.timeout must be greater than zero");
        }
        if timeout >= poll_timeout {
            anyhow::bail!(
                "signer.relay.dns01.script.timeout ({timeout:?}) must be shorter than \
                 signer.relay.poll_timeout ({poll_timeout:?}), which bounds the whole attempt"
            );
        }
        let hook = ScriptHook::new(&cfg.script_path, &cfg.args, cfg.timeout.as_millis())
            .ok_or_else(|| anyhow::anyhow!("signer.relay.dns01.script.script_path is not set"))?;
        Ok(Self { hook })
    }

    async fn run(&self, action: &str, name: &str, value: &str) -> Result<(), String> {
        let payload = json!({"action": action, "name": name, "value": value});
        let outcome = self
            .hook
            .run(
                &[
                    ("ACME_PROXY_DNS01_ACTION", action),
                    ("ACME_PROXY_DNS01_NAME", name),
                    ("ACME_PROXY_DNS01_VALUE", value),
                ],
                ScriptStdin::Json(&payload),
            )
            .await
            .map_err(|error| format!("dns01 script ({action} {name}): {error}"))?;
        if outcome.output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "dns01 script ({action} {name}) failed: {}",
                ScriptHook::detail(&outcome, "dns01 script")
            ))
        }
    }
}

#[async_trait]
impl DnsUpdater for ScriptUpdater {
    fn provider(&self) -> &'static str {
        "script"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        self.run("upsert", name, value).await
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        self.run("delete", name, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_proxy_core::config::ConfigDuration;
    use acme_proxy_core::testutil::TempDir;

    const POLL: Duration = Duration::from_secs(60);

    /// Writes `body` as an executable script in `dir`.
    fn script(dir: &TempDir, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("hook.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn config(path: &str) -> ScriptDnsConfig {
        ScriptDnsConfig {
            script_path: path.to_string(),
            args: Vec::new(),
            timeout: ConfigDuration::from_secs(5),
        }
    }

    #[test]
    fn an_unusable_config_is_a_startup_error() {
        let error = ScriptUpdater::from_config(&config(""), POLL)
            .unwrap_err()
            .to_string();
        assert!(error.contains("script.script_path is not set"), "{error}");

        let mut cfg = config("/bin/true");
        cfg.timeout = ConfigDuration::from_secs(60);
        let error = ScriptUpdater::from_config(&cfg, POLL)
            .unwrap_err()
            .to_string();
        assert!(error.contains("must be shorter than"), "{error}");

        cfg.timeout = ConfigDuration::ZERO;
        let error = ScriptUpdater::from_config(&cfg, POLL)
            .unwrap_err()
            .to_string();
        assert!(error.contains("greater than zero"), "{error}");
    }

    /// The script hears the action, the name and the value both ways — on
    /// stdin and in its environment — and its arguments come first.
    #[tokio::test]
    async fn each_action_reaches_the_script() {
        let dir = TempDir::new("dns01-script");
        let log = dir.path().join("log");
        let body = format!(
            "printf '%s %s %s %s|' \"$1\" \"$ACME_PROXY_DNS01_ACTION\" \
             \"$ACME_PROXY_DNS01_NAME\" \"$ACME_PROXY_DNS01_VALUE\" >> {log}\n\
             cat >> {log}\nprintf '\\n' >> {log}",
            log = log.display()
        );
        let mut cfg = config(&script(&dir, &body));
        cfg.args = vec!["--zone=example.com".to_string()];
        let updater = ScriptUpdater::from_config(&cfg, POLL).unwrap();
        updater
            .upsert_txt("_acme-challenge.example.com.", "v1")
            .await
            .unwrap();
        updater
            .delete_txt("_acme-challenge.example.com.", "v1")
            .await
            .unwrap();

        let written = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 2, "{written}");
        for (line, action) in lines.iter().zip(["upsert", "delete"]) {
            let (env, stdin) = line.split_once('|').unwrap();
            assert_eq!(
                env,
                format!("--zone=example.com {action} _acme-challenge.example.com. v1")
            );
            let payload: serde_json::Value = serde_json::from_str(stdin).unwrap();
            assert_eq!(
                payload,
                json!({"action": action, "name": "_acme-challenge.example.com.", "value": "v1"})
            );
        }
    }

    /// The environment is cleared: what this process holds in its own
    /// environment — where an `ACME_PROXY_*` credential would be — never
    /// reaches the script. Cargo sets `CARGO_MANIFEST_DIR` for every test
    /// process, which makes it a variable this test can count on without
    /// touching the process environment.
    #[tokio::test]
    async fn the_script_sees_no_inherited_environment() {
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let dir = TempDir::new("dns01-script-env");
        let path = script(
            &dir,
            "[ -z \"$CARGO_MANIFEST_DIR\" ] || { echo inherited; exit 1; }",
        );
        ScriptUpdater::from_config(&config(&path), POLL)
            .unwrap()
            .upsert_txt("_acme-challenge.example.com.", "v")
            .await
            .expect("nothing inherited may reach the script");
    }

    #[tokio::test]
    async fn a_failing_script_is_reported_with_its_words() {
        let dir = TempDir::new("dns01-script-fail");
        let path = script(&dir, "echo 'zone example.com is read-only' >&2; exit 3");
        let error = ScriptUpdater::from_config(&config(&path), POLL)
            .unwrap()
            .upsert_txt("_acme-challenge.example.com.", "v")
            .await
            .unwrap_err();
        assert!(
            error.contains("upsert _acme-challenge.example.com."),
            "{error}"
        );
        assert!(error.contains("zone example.com is read-only"), "{error}");
    }

    /// A script failing without a word is reported by its exit status, so the
    /// error still says which run and how it ended.
    #[tokio::test]
    async fn a_silent_failure_names_the_exit_status() {
        let dir = TempDir::new("dns01-script-silent");
        let path = script(&dir, "exit 4");
        let error = ScriptUpdater::from_config(&config(&path), POLL)
            .unwrap()
            .delete_txt("_acme-challenge.example.com.", "v")
            .await
            .unwrap_err();
        assert!(
            error.contains("delete _acme-challenge.example.com."),
            "{error}"
        );
        assert!(
            error.contains("exited with status") && error.contains('4'),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_script_past_its_deadline_is_stopped() {
        let dir = TempDir::new("dns01-script-slow");
        let path = script(&dir, "exec sleep 30");
        let mut cfg = config(&path);
        cfg.timeout = ConfigDuration::from_millis(200);
        let error = ScriptUpdater::from_config(&cfg, POLL)
            .unwrap()
            .delete_txt("_acme-challenge.example.com.", "v")
            .await
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
    }

    #[tokio::test]
    async fn a_missing_script_is_named() {
        let error = ScriptUpdater::from_config(&config("/nonexistent/hook"), POLL)
            .unwrap()
            .upsert_txt("_acme-challenge.example.com.", "v")
            .await
            .unwrap_err();
        assert!(error.contains("/nonexistent/hook"), "{error}");
    }
}
