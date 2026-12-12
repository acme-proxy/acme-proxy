use crate::common::LAB_TSIG_SECRET;
use crate::common::Lab;
use crate::common::{certbot_order, require_issued};

#[tokio::test]
#[ignore]
async fn test_relay_signer_bypass_order() {
    let lab = Lab::new_with_upstream(
        vec![
            ("ACME_PROXY_SIGNER__BACKEND", "relay"),
            ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
            (
                "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
                "/tmp/upstream_account.key",
            ),
            ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "bypass"),
        ],
        vec![],
    )
    .await;

    println!("PROXY LOGS: {}", lab.get_proxy_logs().await);
    println!("UPSTREAM LOGS: {}", lab.get_proxy_upstream_logs().await);

    require_issued(&lab, certbot_order(&lab, &["example.com"]).await).await;

    let (success, out, _) = lab.exec_in_with_output(&lab.certbot, "openssl x509 -in /tmp/certbot/config/live/example.com/fullchain.pem -noout -issuer 2>/dev/null | tr -d '\\r' | tail -n 1").await;
    assert!(success, "Failed to get issuer");
    let issuer = out.trim();

    let (success, out, _) = lab.exec_in_with_output(lab.proxy_upstream.as_ref().unwrap(), "openssl x509 -in /tmp/upstream-ca.pem -noout -subject 2>/dev/null | tr -d '\\r' | tail -n 1").await;
    assert!(success, "Failed to get upstream subject");
    let upstream_subject = out.trim();

    let proxy_logs = lab.get_proxy_logs().await;
    assert!(
        proxy_logs.contains("upstream_order_opened"),
        "the downstream never opened an upstream order"
    );
    assert!(
        proxy_logs.contains("upstream_relay_succeeded"),
        "the relay never completed"
    );

    let upstream_logs = lab.get_proxy_upstream_logs().await;
    assert!(
        upstream_logs.contains("local_ca_leaf_issued"),
        "the upstream never issued a leaf"
    );

    let upstream_dn = upstream_subject.replace("subject=", "").replace(" ", "");
    let issuer_dn = issuer.replace("issuer=", "").replace(" ", "");
    assert_eq!(
        issuer_dn, upstream_dn,
        "the certificate was not issued by the upstream CA"
    );
}

#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01() {
    let lab = Lab::new_with_upstream(
        vec![
            ("ACME_PROXY_SIGNER__BACKEND", "relay"),
            ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
            (
                "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
                "/tmp/upstream_account.key",
            ),
            ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "dns01"),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__SERVER",
                "DNS_SERVER_HOST:53",
            ),
            ("ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__ZONE", "lab."),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_NAME",
                "tsig-key.",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET",
                LAB_TSIG_SECRET,
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_ALGORITHM",
                "hmac-sha256",
            ),
            ("ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL", "500ms"),
            ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "60s"),
        ],
        vec![
            ("ACME_PROXY_CHALLENGE__ENABLED", "dns-01"),
            ("ACME_PROXY_CHALLENGE__BYPASS", "false"),
            ("ACME_PROXY_DNS__RESOLVER", "DNS_SERVER_HOST:53"),
        ],
    )
    .await;

    println!("PROXY LOGS:\n{}", lab.get_proxy_logs().await);

    require_issued(&lab, certbot_order(&lab, &["signer-dns01.lab"]).await).await;

    let proxy_logs = lab.get_proxy_logs().await;
    assert!(
        proxy_logs.contains("upstream_order_opened"),
        "the downstream never opened an upstream order"
    );
    assert!(
        proxy_logs.contains("upstream_relay_succeeded"),
        "the relay never completed"
    );

    let upstream_logs = lab.get_proxy_upstream_logs().await;
    assert!(
        upstream_logs.contains("challenge_dns_01_matched"),
        "the upstream never logged a successful dns-01 match"
    );
}

/// The `dns01` strategy in DNS alias mode (#13): the update key writes only the
/// `acme-alias` zone, the identifier lives in `lab`, and a CNAME joins them.
/// The upstream validates by resolving `_acme-challenge.signer-alias.lab`
/// through the CNAME, as a public CA would.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_alias() {
    let lab = Lab::new_with_upstream(
        vec![
            ("ACME_PROXY_SIGNER__BACKEND", "relay"),
            ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
            (
                "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
                "/tmp/upstream_account.key",
            ),
            ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "dns01"),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__CHALLENGE_ALIAS",
                "acme-alias.",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__SERVER",
                "DNS_SERVER_HOST:53",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__ZONE",
                "acme-alias.",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_NAME",
                "tsig-key.",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET",
                LAB_TSIG_SECRET,
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_ALGORITHM",
                "hmac-sha256",
            ),
            ("ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL", "500ms"),
            ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "60s"),
        ],
        vec![
            ("ACME_PROXY_CHALLENGE__ENABLED", "dns-01"),
            ("ACME_PROXY_CHALLENGE__BYPASS", "false"),
            ("ACME_PROXY_DNS__RESOLVER", "DNS_SERVER_HOST:53"),
        ],
    )
    .await;

    lab.dns_add_zone("acme-alias").await;
    lab.dns_add_cname(
        "_acme-challenge.signer-alias.lab.",
        "_acme-challenge.acme-alias.",
    )
    .await;

    require_issued(&lab, certbot_order(&lab, &["signer-alias.lab"]).await).await;

    let proxy_logs = lab.get_proxy_logs().await;
    assert!(
        proxy_logs.contains("upstream_relay_succeeded"),
        "the relay never completed"
    );
    let upstream_logs = lab.get_proxy_upstream_logs().await;
    assert!(
        upstream_logs.contains("challenge_dns_01_matched"),
        "the upstream never matched the record behind the CNAME"
    );
}

/// The relaying backend's `http01` strategy: the downstream proxy answers the
/// upstream's own challenge from its root router, and the upstream validates it
/// for real (`challenge.bypass = false`, `challenge.enabled = ["http-01"]`).
///
/// **The upstream fetches on port 3000, not 80.** A real deployment needs a
/// reverse proxy forwarding or redirecting `/.well-known/acme-challenge/` from
/// port 80 of every name being issued — the downstream binds one socket and
/// this lab has no forwarder in front of it. Moving the *validator's* port
/// stands in for that hop: RFC 8555 fixes the path, not the port, so the code
/// path exercised here is the production one and only the nginx hop is missing,
/// which is a property of nginx rather than of this crate.
#[tokio::test]
#[ignore]
async fn test_relay_signer_http_01() {
    let lab = Lab::new_with_upstream(
        vec![
            ("ACME_PROXY_SIGNER__BACKEND", "relay"),
            ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
            (
                "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
                "/tmp/upstream_account.key",
            ),
            ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "http01"),
            ("ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL", "500ms"),
            ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "60s"),
        ],
        vec![
            ("ACME_PROXY_CHALLENGE__ENABLED", "http-01"),
            ("ACME_PROXY_CHALLENGE__BYPASS", "false"),
            ("ACME_PROXY_DNS__RESOLVER", "DNS_SERVER_HOST:53"),
            // Stands in for the reverse proxy a real deployment puts on port 80.
            ("ACME_PROXY_CHALLENGE__HTTP_01__PORT", "3000"),
        ],
    )
    .await;

    // The name the upstream validates resolves to the DOWNSTREAM proxy: it is
    // the one serving `.well-known`, because the key authorization is built
    // from *its* account at the upstream, not from certbot's account here.
    let proxy_ip = Lab::get_ip(lab.proxy.id(), &lab.network).await;
    lab.dns_add_a("signer-http01.lab", &proxy_ip).await;

    require_issued(&lab, certbot_order(&lab, &["signer-http01.lab"]).await).await;

    let proxy_logs = lab.get_proxy_logs().await;
    assert!(
        proxy_logs.contains("http_01_responder_mounted"),
        "the responder route was never mounted"
    );
    assert!(
        proxy_logs.contains("http_01_responder_served"),
        "the upstream never fetched the challenge file from this server"
    );
    assert!(
        proxy_logs.contains("upstream_order_opened"),
        "the downstream never opened an upstream order"
    );
    assert!(
        proxy_logs.contains("upstream_relay_succeeded"),
        "the relay never completed"
    );

    let upstream_logs = lab.get_proxy_upstream_logs().await;
    assert!(
        upstream_logs.contains("challenge_http_01_matched"),
        "the upstream never logged a successful http-01 match"
    );
}

/// The lab's TSIG key in the form `nsupdate -k` reads, so the `script`
/// provider's script finds its credential in a file of its own: its
/// environment is cleared, and argv is visible to every process on the host.
fn dns01_tsig_key() -> String {
    format!(
        "key \"tsig-key.\" {{\n    algorithm hmac-sha256;\n    secret \"{LAB_TSIG_SECRET}\";\n}};\n"
    )
}

/// A `script` DNS provider script, the shape `dns_providers.md` documents: it
/// adds or removes exactly one value with `nsupdate` (which finds the zone by
/// asking the server), and logs each call and its own environment under
/// `/tmp` — the server runs it as `acme-proxy`, which owns nothing else.
/// `$1` is the nameserver, from `signer.relay.dns01.script.args`.
const DNS01_SCRIPT: &str = r#"#!/bin/sh
set -eu
env >> /tmp/dns01-env.txt
echo "$ACME_PROXY_DNS01_ACTION $ACME_PROXY_DNS01_NAME $ACME_PROXY_DNS01_VALUE" >> /tmp/dns01-calls.log
case "$ACME_PROXY_DNS01_ACTION" in
    upsert) change="update add $ACME_PROXY_DNS01_NAME 60 TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
    delete) change="update delete $ACME_PROXY_DNS01_NAME TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
    *) echo "unknown action: $ACME_PROXY_DNS01_ACTION"; exit 2 ;;
esac
printf 'server %s\n%s\nsend\n' "$1" "$change" | nsupdate -k /data/dns01-tsig.key
"#;

/// A script that refuses, to see its own words reach the operator.
const DNS01_FAILING_SCRIPT: &str = "#!/bin/sh\necho 'the lab refuses this zone'\nexit 1\n";

/// A relaying lab whose `dns01` strategy publishes through `script`, with
/// `extra` added to the downstream's environment.
async fn script_lab(script: &str, extra: &[(&str, &str)]) -> Lab {
    let mut env = vec![
        ("ACME_PROXY_SIGNER__BACKEND", "relay"),
        ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
        (
            "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
            "/tmp/upstream_account.key",
        ),
        ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "dns01"),
        ("ACME_PROXY_SIGNER__RELAY__DNS01__PROVIDER", "script"),
        (
            "ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__SCRIPT_PATH",
            "/data/dns01.sh",
        ),
        (
            "ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__ARGS",
            "DNS_SERVER_HOST",
        ),
        ("ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL", "500ms"),
        ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "60s"),
    ];
    env.extend_from_slice(extra);
    Lab::new_with_upstream_and_files(
        env,
        vec![
            ("ACME_PROXY_CHALLENGE__ENABLED", "dns-01"),
            ("ACME_PROXY_CHALLENGE__BYPASS", "false"),
            ("ACME_PROXY_DNS__RESOLVER", "DNS_SERVER_HOST:53"),
        ],
        vec![
            ("/data/dns01.sh", script.as_bytes().to_vec()),
            ("/data/dns01-tsig.key", dns01_tsig_key().into_bytes()),
        ],
    )
    .await
}

/// The script's call log, one `action name value` per line.
async fn script_calls(lab: &Lab) -> Vec<Vec<String>> {
    let (ok, out, err) = lab
        .exec_in_with_output(&lab.proxy, "cat /tmp/dns01-calls.log")
        .await;
    assert!(ok, "the script never ran: {err}");
    out.lines()
        .map(|line| line.split(' ').map(str::to_string).collect())
        .collect()
}

/// What the lab's nameserver serves at `name` now.
///
/// Empty only for an answer that says so — `NOERROR` with no record, or
/// `NXDOMAIN` — never for a `dig` that failed or a zone that did not load,
/// which would otherwise read as "the record is gone".
async fn txt_at(lab: &Lab, name: &str) -> String {
    let (ok, out, err) = lab
        .exec_in_with_output(
            &lab.dns,
            &format!("dig +noall +comments +answer TXT {name} @127.0.0.1"),
        )
        .await;
    assert!(ok, "dig failed: {err}");
    assert!(
        out.contains("status: NOERROR") || out.contains("status: NXDOMAIN"),
        "the nameserver did not answer for {name}: {out}"
    );
    out.lines()
        .filter(|line| !line.starts_with(';') && !line.trim().is_empty())
        .filter_map(|line| line.split_once("TXT").map(|(_, value)| value.trim()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `script` DNS provider, end to end: the server runs an operator's
/// script as its own non-root user, the script publishes through the lab's
/// bind with `nsupdate`, the upstream CA resolves the record for real, and
/// the record is gone afterwards.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script() {
    let lab = script_lab(DNS01_SCRIPT, &[]).await;
    require_issued(&lab, certbot_order(&lab, &["signer-script.lab"]).await).await;

    assert!(
        lab.get_proxy_logs()
            .await
            .contains("upstream_relay_succeeded")
    );
    assert!(
        lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream never resolved the record the script published"
    );

    // One publish and one retraction per attempt; a retried job adds a pair,
    // never an unmatched publish.
    let calls = script_calls(&lab).await;
    assert!(
        !calls.is_empty() && calls.len() % 2 == 0,
        "publish/retract pairs: {calls:?}"
    );
    for pair in calls.chunks(2) {
        assert_eq!(pair[0][0], "upsert", "{calls:?}");
        assert_eq!(pair[1][0], "delete", "{calls:?}");
        assert_eq!(pair[0][1], "_acme-challenge.signer-script.lab.");
        assert_eq!(pair[0][1..], pair[1][1..], "the same record both times");
    }
    assert_eq!(txt_at(&lab, "_acme-challenge.signer-script.lab").await, "");
}

/// Two names in alias mode share one record name, so the script holds two
/// values there at once — the add-one, remove-one contract against a real
/// nameserver. Both are published before either is retracted, and the
/// propagation delay runs once for the order, not once per name.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script_shares_one_name() {
    let lab = script_lab(
        DNS01_SCRIPT,
        &[
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__CHALLENGE_ALIAS",
                "script-alias.",
            ),
            (
                "ACME_PROXY_SIGNER__RELAY__DNS01__PROPAGATION__MODE",
                "delay",
            ),
            ("ACME_PROXY_SIGNER__RELAY__DNS01__PROPAGATION__DELAY", "2s"),
            // One attempt: a retried one would add a publish/retract pair and
            // the exact call sequence below would fail for the wrong reason.
            ("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1"),
        ],
    )
    .await;
    lab.dns_add_zone("script-alias").await;
    for name in ["a-script", "b-script"] {
        lab.dns_add_cname(
            &format!("_acme-challenge.{name}.lab."),
            "_acme-challenge.script-alias.",
        )
        .await;
    }

    require_issued(
        &lab,
        certbot_order(&lab, &["a-script.lab", "b-script.lab"]).await,
    )
    .await;

    let calls = script_calls(&lab).await;
    let actions: Vec<&str> = calls.iter().map(|call| call[0].as_str()).collect();
    assert_eq!(
        actions,
        ["upsert", "upsert", "delete", "delete"],
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .all(|call| call[1] == "_acme-challenge.script-alias."),
        "{calls:?}"
    );
    assert_ne!(calls[0][2], calls[1][2], "two values at one name");

    let waits = lab
        .get_proxy_logs()
        .await
        .matches("signer_relay_dns_01_propagation_waited")
        .count();
    assert_eq!(waits, 1, "one propagation wait per order");
    assert_eq!(txt_at(&lab, "_acme-challenge.script-alias").await, "");
}

/// The script starts from an empty environment: a provider credential in the
/// server's own environment never reaches it, the documented variables do.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script_gets_a_cleared_environment() {
    let lab = script_lab(
        DNS01_SCRIPT,
        &[(
            "ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__API_TOKEN",
            "e2e-canary-token",
        )],
    )
    .await;
    require_issued(&lab, certbot_order(&lab, &["signer-env.lab"]).await).await;

    let (ok, env, err) = lab
        .exec_in_with_output(&lab.proxy, "cat /tmp/dns01-env.txt")
        .await;
    assert!(ok, "the script never wrote its environment: {err}");
    assert!(env.contains("ACME_PROXY_DNS01_ACTION=upsert"), "{env}");
    assert!(
        !env.contains("e2e-canary-token"),
        "the server's environment leaked into the script: {env}"
    );
    // Nothing beyond `PATH` and the three documented variables, save what
    // `sh` itself sets for the process it is (`PWD`, `SHLVL`, `_`).
    const ALLOWED: &[&str] = &[
        "PATH",
        "ACME_PROXY_DNS01_ACTION",
        "ACME_PROXY_DNS01_NAME",
        "ACME_PROXY_DNS01_VALUE",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
    ];
    for line in env.lines().filter(|line| !line.is_empty()) {
        let name = line.split_once('=').map_or(line, |(name, _)| name);
        assert!(
            ALLOWED.contains(&name),
            "`{name}` reached the script, which starts from an empty environment:\n{env}"
        );
    }
}

/// A script that refuses fails the order with its own words, and the
/// upstream is never asked to look for a record that does not exist.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script_failure() {
    // One attempt: the refusal is final rather than retried with backoff.
    let lab = script_lab(
        DNS01_FAILING_SCRIPT,
        &[("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1")],
    )
    .await;
    let (success, _, _) = certbot_order(&lab, &["signer-refused.lab"]).await;
    assert!(
        !success,
        "certbot got a certificate the script never proved"
    );

    let proxy_logs = lab.get_proxy_logs().await;
    let failure = proxy_logs
        .lines()
        .find(|line| line.contains("upstream_relay_failed"))
        .unwrap_or_else(|| panic!("the relay never failed:\n{proxy_logs}"));
    assert!(failure.contains("the lab refuses this zone"), "{failure}");
    assert!(
        !lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream validated a record that was never published"
    );
}

/// A relaying lab whose `rfc2136` provider reads its TSIG secret from
/// `/data/tsig.secret`, holding `secret`, with `extra` added to the
/// downstream's environment.
async fn tsig_file_lab(secret: &str, extra: &[(&str, &str)]) -> Lab {
    let mut env = vec![
        ("ACME_PROXY_SIGNER__BACKEND", "relay"),
        ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
        (
            "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
            "/tmp/upstream_account.key",
        ),
        ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "dns01"),
        (
            "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__SERVER",
            "DNS_SERVER_HOST:53",
        ),
        ("ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__ZONE", "lab."),
        (
            "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_NAME",
            "tsig-key.",
        ),
        (
            "ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET_FILE",
            "/data/tsig.secret",
        ),
        ("ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL", "500ms"),
        ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "60s"),
    ];
    env.extend_from_slice(extra);
    Lab::new_with_upstream_and_files(
        env,
        vec![
            ("ACME_PROXY_CHALLENGE__ENABLED", "dns-01"),
            ("ACME_PROXY_CHALLENGE__BYPASS", "false"),
            ("ACME_PROXY_DNS__RESOLVER", "DNS_SERVER_HOST:53"),
        ],
        // With the trailing newline an editor leaves.
        vec![("/data/tsig.secret", format!("{secret}\n").into_bytes())],
    )
    .await
}

/// `rfc2136.tsig_key_secret_file`: the TSIG secret read from a file (with the
/// trailing newline an editor leaves) signs the update as the inline key does.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_tsig_secret_from_a_file() {
    let lab = tsig_file_lab(LAB_TSIG_SECRET, &[]).await;
    require_issued(&lab, certbot_order(&lab, &["signer-tsig-file.lab"]).await).await;
    assert!(
        lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream never resolved the record signed with the file's key"
    );
    assert_eq!(
        txt_at(&lab, "_acme-challenge.signer-tsig-file.lab").await,
        ""
    );
}

/// The file's secret is what signs: a file holding another valid secret makes
/// the nameserver refuse the update, the order fails saying so,
/// and nothing is published for the upstream to find.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_tsig_wrong_secret_in_the_file_is_refused() {
    // Valid base64 of the right length, but not the key BIND holds.
    let wrong = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTBmZWRjYmE5ODc2NTQzMjEw";
    let lab = tsig_file_lab(wrong, &[("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1")]).await;
    let (success, _, _) = certbot_order(&lab, &["signer-tsig-wrong.lab"]).await;
    assert!(!success, "certbot got a certificate no update could prove");

    let proxy_logs = lab.get_proxy_logs().await;
    let failure = proxy_logs
        .lines()
        .find(|line| line.contains("upstream_relay_failed"))
        .unwrap_or_else(|| panic!("the relay never failed:\n{proxy_logs}"));
    assert!(failure.contains("rejected the TSIG signature"), "{failure}");
    assert_eq!(
        txt_at(&lab, "_acme-challenge.signer-tsig-wrong.lab").await,
        ""
    );
    assert!(
        !lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream validated a record that was never published"
    );
}

/// Publishes the first record, then refuses every later publish.
const DNS01_SECOND_PUBLISH_FAILS: &str = r#"#!/bin/sh
set -eu
echo "$ACME_PROXY_DNS01_ACTION $ACME_PROXY_DNS01_NAME $ACME_PROXY_DNS01_VALUE" >> /tmp/dns01-calls.log
case "$ACME_PROXY_DNS01_ACTION" in
    upsert)
        if [ -e /tmp/dns01-published-once ]; then echo 'the lab refuses a second record'; exit 1; fi
        touch /tmp/dns01-published-once
        change="update add $ACME_PROXY_DNS01_NAME 60 TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
    delete) change="update delete $ACME_PROXY_DNS01_NAME TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
esac
printf 'server %s\n%s\nsend\n' "$1" "$change" | nsupdate -k /data/dns01-tsig.key
"#;

/// Every `upsert` in the call log was followed by a `delete` of the same name
/// and value.
fn assert_every_publish_retracted(calls: &[Vec<String>]) {
    for (index, call) in calls.iter().enumerate() {
        if call[0] == "upsert" {
            assert!(
                calls[index + 1..]
                    .iter()
                    .any(|later| later[0] == "delete" && later[1..] == call[1..]),
                "{call:?} was never retracted: {calls:?}"
            );
        }
    }
}

/// A publish failing part-way through a two-name order retracts what was
/// already published — the refused one included — and the upstream is never
/// asked to look.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script_failed_publish_is_retracted() {
    let lab = script_lab(
        DNS01_SECOND_PUBLISH_FAILS,
        &[("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1")],
    )
    .await;
    let (success, _, _) = certbot_order(&lab, &["a-partial.lab", "b-partial.lab"]).await;
    assert!(
        !success,
        "certbot got a certificate for a half-published order"
    );

    let calls = script_calls(&lab).await;
    let upserts: Vec<_> = calls.iter().filter(|call| call[0] == "upsert").collect();
    assert_eq!(upserts.len(), 2, "{calls:?}");
    assert_every_publish_retracted(&calls);
    assert_eq!(txt_at(&lab, &upserts[0][1]).await, "", "{calls:?}");
    assert!(
        !lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream was asked to validate a half-published order"
    );
}

/// Hangs on a publish, answers a retraction at once.
const DNS01_HANGING_SCRIPT: &str = r#"#!/bin/sh
echo "$ACME_PROXY_DNS01_ACTION $ACME_PROXY_DNS01_NAME $ACME_PROXY_DNS01_VALUE" >> /tmp/dns01-calls.log
[ "$ACME_PROXY_DNS01_ACTION" = upsert ] && exec sleep 300
exit 0
"#;

/// A script past `script.timeout` is killed, the attempt fails naming the
/// timeout, and the publish it never finished is still retracted.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_script_timeout_kills_it() {
    let lab = script_lab(
        DNS01_HANGING_SCRIPT,
        &[
            ("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1"),
            ("ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__TIMEOUT", "2s"),
        ],
    )
    .await;
    let (success, _, _) = certbot_order(&lab, &["signer-slow.lab"]).await;
    assert!(
        !success,
        "certbot got a certificate the script never published"
    );

    let proxy_logs = lab.get_proxy_logs().await;
    let failure = proxy_logs
        .lines()
        .find(|line| line.contains("upstream_relay_failed"))
        .unwrap_or_else(|| panic!("the relay never failed:\n{proxy_logs}"));
    assert!(failure.contains("timed out"), "{failure}");

    let calls = script_calls(&lab).await;
    assert_every_publish_retracted(&calls);
    // No `ps` in the image: every process's command line, from /proc.
    let (_, processes, _) = lab
        .exec_in_with_output(
            &lab.proxy,
            "for f in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < \"$f\"; echo; done 2>/dev/null",
        )
        .await;
    assert!(
        !processes.contains("sleep 300"),
        "the killed script is still running:\n{processes}"
    );
}

/// Publishes like [`DNS01_SCRIPT`], then lingers three seconds after each
/// publish; a retraction answers at once.
const DNS01_SLOW_PUBLISH_SCRIPT: &str = r#"#!/bin/sh
set -eu
echo "$ACME_PROXY_DNS01_ACTION $ACME_PROXY_DNS01_NAME $ACME_PROXY_DNS01_VALUE" >> /tmp/dns01-calls.log
case "$ACME_PROXY_DNS01_ACTION" in
    upsert) change="update add $ACME_PROXY_DNS01_NAME 60 TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
    delete) change="update delete $ACME_PROXY_DNS01_NAME TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
esac
printf 'server %s\n%s\nsend\n' "$1" "$change" | nsupdate -k /data/dns01-tsig.key
[ "$ACME_PROXY_DNS01_ACTION" = upsert ] && sleep 3
exit 0
"#;

/// An attempt cut short by its budget (the relay's `poll_timeout`) is
/// dropped mid-call, not failed by an error it could clean up after. Startup
/// keeps every single wait under that budget (a propagation delay, one script
/// call), so two publishes of three seconds each against five seconds are
/// what get there: the first record is on the nameserver, the second call is
/// running when the attempt is aborted. The drop retracts both, rather than
/// leaving them for a retry that would skip them.
#[tokio::test]
#[ignore]
async fn test_relay_signer_dns_01_attempt_timeout_retracts() {
    let lab = script_lab(
        DNS01_SLOW_PUBLISH_SCRIPT,
        &[
            ("ACME_PROXY_JOBS__MAX_ATTEMPTS", "1"),
            ("ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT", "5s"),
            ("ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__TIMEOUT", "4s"),
        ],
    )
    .await;
    let (success, _, _) = certbot_order(&lab, &["a-cut-short.lab", "b-cut-short.lab"]).await;
    assert!(
        !success,
        "certbot got a certificate from an attempt that timed out"
    );

    let logs = lab.get_proxy_logs().await;
    assert!(logs.contains("the attempt timed out after 5s"), "{logs}");

    // The drop hands the retraction to the runtime: give it a moment.
    let mut calls = Vec::new();
    for _ in 0..40 {
        calls = script_calls(&lab).await;
        if calls.iter().filter(|call| call[0] == "delete").count() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let upserts: Vec<_> = calls.iter().filter(|call| call[0] == "upsert").collect();
    assert_eq!(upserts.len(), 2, "{calls:?}");
    assert_every_publish_retracted(&calls);
    for upsert in upserts {
        assert_eq!(txt_at(&lab, &upsert[1]).await, "", "{calls:?}");
    }
    assert!(
        !lab.get_proxy_upstream_logs()
            .await
            .contains("challenge_dns_01_matched"),
        "the upstream was asked to validate an attempt that never finished"
    );
}
