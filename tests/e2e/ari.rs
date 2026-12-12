use crate::common::Lab;

#[tokio::test]
#[ignore]
async fn test_ari_order() {
    // Six-hour leaves: ARI's `Retry-After` follows the certificate's own
    // window (half its width), far under the six-hour cap a long-lived
    // certificate gets, so a short-lived one is still polled inside it.
    let lab = Lab::new(vec![("ACME_PROXY_SIGNER__LOCAL_CA__LEAF_VALIDITY", "6h")]).await;

    let certbot_script = format!(
        r#"
        set -e
        mkdir -p /tmp/webroot
        certbot register \
            --agree-tos --email ari-test@example.com \
            --server {0} \
            --config-dir /tmp/certbot/config --work-dir /tmp/certbot/work --logs-dir /tmp/certbot/logs \
            --non-interactive
        certbot certonly \
            --domains ari.example.com \
            --server {0} \
            --config-dir /tmp/certbot/config --work-dir /tmp/certbot/work --logs-dir /tmp/certbot/logs \
            --non-interactive \
            --webroot --webroot-path /tmp/webroot
    "#,
        lab.proxy_url
    );

    lab.exec_in(&lab.certbot, &certbot_script).await;

    // The RFC 9773 §4.1 certID, built the way a real client does:
    // `base64url(AKI keyIdentifier) "." base64url(serial)`, both unpadded.
    //
    // Both halves matter — the server checks the AKI against the certificate,
    // so a placeholder is rejected — which makes this also the end-to-end proof
    // that the local CA emits an Authority Key Identifier at all. OpenSSL 1.1
    // prefixes the extension value with `keyid:`, OpenSSL 3 does not; strip it
    // either way.
    let extract_script = r#"
        set -e
        CERT=/tmp/certbot/config/live/ari.example.com/cert.pem
        CERT_SERIAL=$(openssl x509 -in $CERT -noout -serial | cut -d= -f2)
        CERT_AKI=$(openssl x509 -in $CERT -noout -ext authorityKeyIdentifier \
            | tail -n +2 | tr -d ' \n' | sed 's/^keyid://' | tr -d ':')
        test -n "$CERT_AKI"
        python3 -c "import base64
b = lambda h: base64.urlsafe_b64encode(bytes.fromhex(h)).decode().rstrip('=')
print(b('$CERT_AKI') + '.' + b('$CERT_SERIAL'))"
    "#;

    let (success, cert_id, stderr) = lab.exec_in_with_output(&lab.certbot, extract_script).await;
    assert!(
        success,
        "Failed to build the certID (does the leaf carry an AKI?): {}",
        stderr
    );
    let cert_id = cert_id.trim();

    let ari_url = format!(
        "{}/renewalInfo/{}",
        lab.proxy_url.replace("/directory", ""),
        cert_id
    );

    let curl_script = format!("curl -si -w \"\\nHTTP_STATUS:%{{http_code}}\" {}", ari_url);
    let (success, ari_response, _) = lab.exec_in_with_output(&lab.acme_sh, &curl_script).await;

    assert!(
        success,
        "Failed to fetch ARI info. Response: {}",
        ari_response
    );
    assert!(
        ari_response.contains("\"suggestedWindow\""),
        "ARI response does not contain suggestedWindow: {}",
        ari_response
    );

    let retry_after: i64 = ari_response
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("retry-after")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or_else(|| panic!("no Retry-After on renewalInfo: {ari_response}"));
    assert!(
        (60..=3600).contains(&retry_after),
        "a six-hour leaf's window is minutes wide, so Retry-After must be too \
         (not the six-hour cap): {retry_after}s"
    );
}

/// lego renews with RFC 9773's `replaces`: the renewal names the certificate
/// it supersedes, the server accepts the claim, and the old order is marked
/// superseded, so `--hide-superseded` lists the new one alone.
#[tokio::test]
#[ignore]
async fn lego_renewal_claims_replaces() {
    let lab = Lab::new(vec![("ACME_PROXY_SERVER__TLS__ENABLED", "true")]).await;

    let run = |extra: &str| {
        format!(
            r#"
        set -e
        lego run --accept-tos --email test@example.com \
            --server {0} \
            --tls-skip-verify \
            --path /tmp/lego \
            --domains replaces.example.com \
            --http --http.address :0 {extra}
    "#,
            lab.proxy_url
        )
    };
    lab.exec_in(&lab.lego, &run("")).await;
    lab.exec_in(&lab.lego, &run("--renew-force --no-random-sleep"))
        .await;

    let logs = lab.get_proxy_logs().await;
    assert!(
        logs.contains("replaces_accepted"),
        "lego's renewal did not claim `replaces`:\n{logs}"
    );

    let count = |flags: &'static str| {
        let lab = &lab;
        async move {
            let (ok, out, err) = lab
                .exec_in_with_output(
                    &lab.proxy,
                    &format!("acme-proxy order list --expiring-in 365 {flags} --json"),
                )
                .await;
            assert!(ok, "order list failed: {err}");
            let page: serde_json::Value =
                serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
            // `total` counts the window; the rows shown are `items`, and
            // the ones suppressed as superseded `hidden`.
            let items = page["items"].as_array().map_or(0, Vec::len);
            (items, page["hidden"].as_u64().unwrap_or(0))
        }
    };
    assert_eq!(count("").await, (2, 0), "the original and its renewal");
    assert_eq!(
        count("--hide-superseded").await,
        (1, 1),
        "the original is superseded by the renewal"
    );
}
