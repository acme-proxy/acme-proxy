//! `[server.tls.acme]` against a running process: the ACME listener gets its
//! certificate from one of its own endpoints, serves it on the socket it is
//! already listening on, and replaces it on its own when it stops being good.
//!
//! The unit suite drives the renewal decision and the file swap one call at a
//! time; what only a live process shows is the loop: the order through the
//! real worker, the hot swap on the socket a client is connected to, and a
//! renewal nobody asked for.

use crate::common::Lab;
use serde_json::Value;

/// Waits until the proxy has logged `event` at least `count` times.
async fn await_event(lab: &Lab, event: &str, count: usize, seconds: u64) {
    for _ in 0..seconds * 4 {
        if lab.get_proxy_logs().await.matches(event).count() >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!(
        "{event} was not logged {count} time(s) in {seconds}s:\n{}",
        lab.get_proxy_logs().await
    );
}

/// The serial of the leaf the listener serves now, in lowercase hex, read
/// from inside the proxy container (it has `openssl`).
async fn served_serial(lab: &Lab, host: &str) -> String {
    let script = format!(
        "openssl s_client -connect 127.0.0.1:3000 -servername {host} </dev/null 2>/dev/null \
         | openssl x509 -noout -serial"
    );
    let (ok, out, err) = lab.exec_in_with_output(&lab.proxy, &script).await;
    assert!(ok, "could not read the served certificate: {err}");
    out.trim()
        .strip_prefix("serial=")
        .unwrap_or_else(|| panic!("no serial in {out}"))
        .to_lowercase()
}

/// The listener's orders, newest first, as the admin CLI lists them.
async fn listener_orders(lab: &Lab, host: &str) -> Vec<Value> {
    let (ok, out, err) = lab
        .exec_in_with_output(
            &lab.proxy,
            &format!("acme-proxy order list --identifier {host} --json"),
        )
        .await;
    assert!(ok, "order list failed: {err}");
    let page: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    page["items"].as_array().cloned().unwrap_or_default()
}

/// A serial as hex, case and leading zeros aside.
fn same_serial(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_lowercase().trim_start_matches('0').replace(':', "");
    norm(a) == norm(b)
}

/// First start: the listener comes up self-signed, orders from `default`, and
/// swaps the endpoint's certificate in on the same socket. Revoking that
/// certificate's order is then a reason to renew, and the next check (one
/// minute, the shortest allowed) orders and serves a new one by itself.
#[tokio::test]
#[ignore]
async fn listener_certificate_from_an_endpoint_renews_itself() {
    let lab = Lab::new(vec![
        ("ACME_PROXY_SERVER__TLS__ENABLED", "true"),
        ("ACME_PROXY_SERVER__TLS__ACME__ENDPOINT", "default"),
        ("ACME_PROXY_SERVER__TLS__ACME__CHECK_INTERVAL", "1m"),
    ])
    .await;
    let host = lab
        .proxy_url
        .trim_start_matches("https://")
        .split(':')
        .next()
        .unwrap()
        .to_string();

    await_event(&lab, "tls_cert_reloaded", 1, 60).await;
    let logs = lab.get_proxy_logs().await;
    assert!(logs.contains("tls_cert_renewal_started"), "{logs}");

    // Served, and issued by an order of the endpoint: not self-signed.
    let serial = served_serial(&lab, &host).await;
    let orders = listener_orders(&lab, &host).await;
    let first = orders
        .iter()
        .find(|order| {
            order["certSerial"]
                .as_str()
                .is_some_and(|s| same_serial(s, &serial))
        })
        .unwrap_or_else(|| panic!("no order issued the served leaf {serial}: {orders:?}"))
        .clone();

    // The account that holds the order is labelled as the listener's.
    let (_, accounts, _) = lab
        .exec_in_with_output(&lab.proxy, "acme-proxy account list --json")
        .await;
    assert!(accounts.contains("\"listener\":true"), "{accounts}");

    let id = first["id"].as_str().expect("an order id");
    let (ok, out, err) = lab
        .exec_in_with_output(&lab.proxy, &format!("acme-proxy order revoke {id}"))
        .await;
    assert!(ok, "order revoke failed: {out}\n{err}");

    // The next check sees the revocation, orders again, and swaps.
    await_event(&lab, "tls_cert_reloaded", 2, 120).await;
    let logs = lab.get_proxy_logs().await;
    let started: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("tls_cert_renewal_started"))
        .collect();
    assert!(
        started.last().is_some_and(|line| line.contains("revoked")),
        "the second renewal did not name the revocation: {started:?}"
    );
    let renewed = served_serial(&lab, &host).await;
    assert!(
        !same_serial(&renewed, &serial),
        "the revoked certificate {serial} is still served"
    );
    assert!(
        listener_orders(&lab, &host)
            .await
            .iter()
            .any(|order| order["certSerial"]
                .as_str()
                .is_some_and(|s| same_serial(s, &renewed))),
        "the renewed leaf {renewed} came from no order of the endpoint"
    );
}
