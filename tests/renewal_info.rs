use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::prelude::*;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tower::ServiceExt;

use http_body_util::BodyExt;

mod common;
use common::{
    AriAnswer, EcSigner, PREFIX, ScriptedAriSigner, TestSigner, body_json, fetch_nonce,
    first_certificate, make_csr, p, test_app, test_app_with_db, test_app_with_signer,
};

/// An RFC3339 timestamp from the response, converted to epoch seconds — the
/// representation the server reasons in.
fn epoch(value: &Value) -> i64 {
    OffsetDateTime::parse(value.as_str().expect("timestamp is a string"), &Rfc3339)
        .expect("timestamp is RFC3339")
        .unix_timestamp()
}

async fn get(app: &Router, path: &str) -> Response {
    app.clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn post(app: &Router, path: &str, body: String) -> Response {
    app.clone()
        .oneshot(
            Request::post(path)
                .header("content-type", "application/jose+json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
}

const NEW_ACCOUNT_URL: &str = "http://localhost:3000/endpoint/default/newAccount";
const NEW_ORDER_URL: &str = "http://localhost:3000/endpoint/default/newOrder";

async fn register(app: &Router, signer: &impl TestSigner) -> String {
    let nonce = fetch_nonce(app).await;
    let payload = json!({ "termsOfServiceAgreed": true });
    let res = post(
        app,
        &p("/newAccount"),
        signer.sign(NEW_ACCOUNT_URL, &nonce, &payload),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    res.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("newAccount must set a Location header")
        .to_string()
}

async fn issue_certificate(
    app: &Router,
    signer: &impl TestSigner,
    account_url: &str,
    csr: String,
) -> String {
    let nonce = fetch_nonce(app).await;
    let payload = json!({ "identifiers": [{ "type": "dns", "value": "example.com" }] });
    let body = signer.sign_kid(account_url, NEW_ORDER_URL, &nonce, &payload);
    let res = post(app, &p("/newOrder"), body).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let order_url = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let order = body_json(res).await;
    let authz_url = order["authorizations"][0].as_str().unwrap().to_string();
    let order_path = order_url.strip_prefix(common::HOST).unwrap();

    let authz_path = authz_url.strip_prefix(common::HOST).unwrap();
    let nonce = fetch_nonce(app).await;
    let body = signer.sign_kid_empty(account_url, &authz_url, &nonce);
    let res = post(app, authz_path, body).await;
    let authz = body_json(res).await;
    let challenge_url = authz["challenges"][0]["url"].as_str().unwrap().to_string();

    let challenge_path = challenge_url.strip_prefix(common::HOST).unwrap();
    // Validation is queued work, so the trigger only starts it. Poll with the
    // repeat `{}` POST §7.5.1 makes explicitly not a state change.
    let mut status = serde_json::Value::Null;
    for _ in 0..600 {
        let nonce = fetch_nonce(app).await;
        let body = signer.sign_kid(account_url, &challenge_url, &nonce, &json!({}));
        let res = post(app, challenge_path, body).await;
        status = body_json(res).await["status"].clone();
        if status != "processing" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(status, "valid");

    let nonce = fetch_nonce(app).await;
    let body = signer.sign_kid_empty(account_url, &order_url, &nonce);
    let res = post(app, order_path, body).await;
    assert_eq!(body_json(res).await["status"], "ready");

    let finalize_url = format!("{order_url}/finalize");
    let finalize_path = finalize_url.strip_prefix(common::HOST).unwrap();
    let nonce = fetch_nonce(app).await;
    let payload = json!({ "csr": csr });
    let body = signer.sign_kid(account_url, &finalize_url, &nonce, &payload);
    let res = post(app, finalize_path, body).await;
    assert_eq!(res.status(), StatusCode::OK);
    // Issuance is queued work: finalize answers `processing`, and the client
    // polls until the worker has signed.
    assert_eq!(body_json(res).await["status"], "processing");
    let order = common::acme::await_order(app, signer, account_url, &order_url).await;
    assert_eq!(order["status"], "valid");
    let cert_url = order["certificate"].as_str().unwrap().to_string();

    let cert_path = cert_url.strip_prefix(common::HOST).unwrap();
    let nonce = fetch_nonce(app).await;
    let body = signer.sign_kid_empty(account_url, &cert_url, &nonce);
    let res = post(app, cert_path, body).await;

    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn cert_field(chain_pem: &str) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(first_certificate(chain_pem))
}

/// The RFC 9773 §4.1 certID a real client would build from its certificate:
/// `base64url(AKI keyIdentifier) "." base64url(serial)`.
///
/// Derived from the certificate itself rather than hand-assembled, because the
/// AKI half is now checked — which also makes this the regression test for the
/// local CA actually *emitting* an Authority Key Identifier: without it,
/// `ari_cert_id` fails and every test in this file panics here.
fn cert_id(chain_pem: &str) -> String {
    acme_proxy_core::cert::ari_cert_id(&first_certificate(chain_pem))
        .expect("an issued leaf must carry an AKI, or no client can build a certID for it")
}

/// A syntactically valid certID naming a certificate that does not exist: a
/// well-formed AKI half, so the request reaches the serial lookup rather than
/// stopping at the decode.
fn unknown_cert_id() -> String {
    format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD.encode([0xAAu8; 20]),
        BASE64_URL_SAFE_NO_PAD.encode([0x01u8, 0x02, 0x03])
    )
}

#[tokio::test]
async fn renewal_info_returns_window_for_valid_cert() {
    let app = test_app().await;
    let signer = EcSigner::new();
    let account_url = register(&app, &signer).await;
    let chain = issue_certificate(&app, &signer, &account_url, make_csr("example.com")).await;

    let id = cert_id(&chain);
    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", id)).await;

    assert_eq!(res.status(), StatusCode::OK);

    // RFC 9773 §4.3: "it indicates the desired (i.e., both requested minimum
    // and maximum) amount of time to wait" — for a 90-day certificate, the
    // six-hour cap, §4.2's own example.
    assert_eq!(
        res.headers().get("retry-after").unwrap().to_str().unwrap(),
        "21600"
    );

    let body = body_json(res).await;
    let window = &body["suggestedWindow"];
    assert!(window.get("start").is_some());
    assert!(window.get("end").is_some());
    // §4.2 makes `explanationURL` optional, and a locally computed window has
    // nothing to explain — so it must be absent, not present-and-empty.
    assert!(body.get("explanationURL").is_none());
}

/// Issue #54: a CA issuing short-lived certificates gets a window inside each
/// one's own lifetime and a `Retry-After` paced to it — half the window, so an
/// ARI client polling at that pace lands inside it. A fixed six-hour pace would
/// step clean over a 24-hour certificate's two-hour window.
#[tokio::test]
async fn a_short_lived_certificate_gets_a_window_and_pace_to_match() {
    let signer = Arc::new(
        acme_proxy_signer::local_ca::LocalCa::generate_in_memory_lasting(
            "ecdsa-p256",
            acme_proxy_core::config::ConfigDuration::from_hours(24),
            Arc::new(
                acme_proxy_store::db::Database::connect_in_memory()
                    .await
                    .unwrap(),
            ),
        )
        .unwrap(),
    );
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", cert_id(&chain))).await;
    assert_eq!(res.status(), StatusCode::OK);

    // 24 h plus the 1 h backdate: a window from 2/3 to 3/4 of 25 h is 2 h 5 min
    // wide, so the pace is half of it.
    let retry_after: i64 = res.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((3700..=3800).contains(&retry_after), "{retry_after}");

    let body = body_json(res).await;
    let parse = |field: &str| {
        time::OffsetDateTime::parse(
            body["suggestedWindow"][field].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .unix_timestamp()
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (start, end) = (parse("start"), parse("end"));
    assert!(
        start > now + 14 * 3600,
        "the window opens well before expiry"
    );
    assert!(end < now + 24 * 3600, "and closes before it");
    assert!(end - start <= 2 * 3600 + 600, "{start}..{end}");
}

/// RFC 9773 §4.1 builds the certID from *both* the issuer's key identifier and
/// the serial. Matching on the serial alone would answer for a certificate the
/// caller did not name — a different issuer's certificate that happens to share
/// a serial within this endpoint.
#[tokio::test]
async fn a_cert_id_whose_key_identifier_is_wrong_is_rejected() {
    let app = test_app().await;
    let signer = EcSigner::new();
    let account_url = register(&app, &signer).await;
    let chain = issue_certificate(&app, &signer, &account_url, make_csr("example.com")).await;

    let real = cert_id(&chain);
    let serial_b64 = real.split_once('.').unwrap().1;

    // Same serial, an AKI that names nobody.
    let forged = format!(
        "{}.{serial_b64}",
        BASE64_URL_SAFE_NO_PAD.encode([0xFFu8; 20])
    );
    assert_ne!(forged, real, "the forged AKI must actually differ");

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{forged}")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["type"], "urn:ietf:params:acme:error:malformed");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("key identifier"),
        "the refusal should name the mismatching half: {body}"
    );

    // The real one still works, so the check is discriminating rather than
    // simply broken.
    let res = get(&app, &format!("{PREFIX}/renewalInfo/{real}")).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// §4.1: "All trailing `=` characters MUST be stripped from both parts."
/// A padded half is therefore not a certID a conformant client would send.
#[tokio::test]
async fn a_padded_cert_id_is_rejected() {
    let app = test_app().await;

    for id in [
        "qrvM3Q==.AQID",
        "qrvM3Q.AQID=",
        // Exactly one '.' — three parts is not the §4.1 grammar.
        "qrvM3Q.AQID.AQID",
        // Neither half may be empty.
        ".AQID",
        "qrvM3Q.",
    ] {
        let res = get(&app, &p(&format!("/renewalInfo/{id}"))).await;
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "{id} should not parse as a certID"
        );
        assert_eq!(
            body_json(res).await["type"],
            "urn:ietf:params:acme:error:malformed"
        );
    }
}

#[tokio::test]
async fn renewal_info_returns_past_window_for_revoked_cert() {
    let app = test_app().await;
    let signer = EcSigner::new();
    let account_url = register(&app, &signer).await;
    let chain = issue_certificate(&app, &signer, &account_url, make_csr("example.com")).await;

    let id = cert_id(&chain);

    // Revoke the certificate
    let nonce = fetch_nonce(&app).await;
    let payload = json!({ "certificate": cert_field(&chain) });
    let body = signer.sign_kid(
        &account_url,
        "http://localhost:3000/endpoint/default/revokeCert",
        &nonce,
        &payload,
    );
    let res = post(&app, &p("/revokeCert"), body).await;
    assert_eq!(res.status(), StatusCode::OK);

    // Get renewal info
    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", id)).await;
    assert_eq!(res.status(), StatusCode::OK);

    let body = body_json(res).await;
    let window = &body["suggestedWindow"];

    let start_str = window["start"].as_str().unwrap();
    let end_str = window["end"].as_str().unwrap();

    // Convert back to timestamps to check they are in the past
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let start_dt = OffsetDateTime::parse(start_str, &Rfc3339).unwrap();
    let end_dt = OffsetDateTime::parse(end_str, &Rfc3339).unwrap();
    let now = OffsetDateTime::now_utc();

    // Since we set end = now, it should be slightly in the past due to execution time
    assert!(start_dt < now);
    assert!(end_dt <= now);
}

#[tokio::test]
async fn renewal_info_rejects_invalid_id_format() {
    let app = test_app().await;
    let res = get(&app, &p("/renewalInfo/invalidformat")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(res).await["type"],
        "urn:ietf:params:acme:error:malformed"
    );
}

/// Both halves must be *valid* base64url and the certificate merely unknown,
/// or the handler stops one step earlier, at decoding. `"dummy"` is 5
/// characters and `5 % 4 == 1` is not a possible base64 length, so an earlier
/// version of this test exercised "unreadable certID", not "unknown
/// certificate", while carrying the second name — and since both answer the
/// same 400 + `malformed`, nothing flagged it.
#[tokio::test]
async fn renewal_info_rejects_unknown_certificate() {
    let app = test_app().await;

    let res = get(&app, &p(&format!("/renewalInfo/{}", unknown_cert_id()))).await;

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["type"], "urn:ietf:params:acme:error:malformed");
    assert_eq!(
        body["detail"], "Unknown certificate",
        "must reach the serial-number lookup, not fail at decoding"
    );
}

#[tokio::test]
async fn renewal_info_rejects_a_serial_that_is_not_base64url() {
    let app = test_app().await;

    let res = get(&app, &p("/renewalInfo/qrvM3Q.dummy")).await;

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["type"], "urn:ietf:params:acme:error:malformed");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("serial number encoding"),
        "must name the faulty half: {body}"
    );
}

/// The window returned by a [`ScriptedAriSigner`]: a fixed date, unrelated
/// to the certificate's validity, so that no assertion can confuse the
/// upstream's opinion with the local calculation.
const START: i64 = 1_800_000_000;
const END: i64 = 1_800_086_400;

/// A backend that delegates to an upstream CA knows things that no local calculation
/// knows (its own rate limits, a planned mass revocation):
/// its window must take precedence over the local estimate.
#[tokio::test]
async fn an_upstream_window_is_preferred_over_the_local_estimate() {
    let signer = Arc::new(ScriptedAriSigner::new(AriAnswer::Window(START, END)).await);
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", cert_id(&chain))).await;

    assert_eq!(res.status(), StatusCode::OK);
    let window = body_json(res).await["suggestedWindow"].clone();
    assert_eq!(epoch(&window["start"]), START);
    assert_eq!(epoch(&window["end"]), END);
}

/// The opposite property, and the one that matters for availability: an
/// unreachable upstream CA must not fail the client's request, but only
/// make the server fall back on its local estimate.
#[tokio::test]
async fn an_unreachable_upstream_falls_back_to_the_local_window() {
    let signer = Arc::new(ScriptedAriSigner::new(AriAnswer::Unreachable).await);
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", cert_id(&chain))).await;

    assert_eq!(
        res.status(),
        StatusCode::OK,
        "a silent upstream must not reach the client"
    );
    let window = body_json(res).await["suggestedWindow"].clone();

    // The local window of an unrevoked 90-day certificate lies in the future.
    let start = OffsetDateTime::parse(window["start"].as_str().unwrap(), &Rfc3339).unwrap();
    let end = OffsetDateTime::parse(window["end"].as_str().unwrap(), &Rfc3339).unwrap();
    assert!(start < end);
    assert!(start > OffsetDateTime::now_utc());
}

/// RFC 9773 §4.2: "`explanationURL` […] Clients SHOULD provide this URL to
/// their operator, if present." Only a delegating backend has one, and it must
/// cross the proxy intact — it is the one piece of context this server cannot
/// reconstruct.
#[tokio::test]
async fn an_upstream_explanation_url_reaches_the_client() {
    const URL: &str = "https://ca.example/incidents/2026-08";
    let signer =
        Arc::new(ScriptedAriSigner::new(AriAnswer::WindowWithExplanation(START, END, URL)).await);
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", cert_id(&chain))).await;

    assert_eq!(res.status(), StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["explanationURL"], URL);
    assert_eq!(epoch(&body["suggestedWindow"]["start"]), START);
}

/// Revocation takes precedence over the upstream's opinion. An upstream that has
/// not yet learned of the revocation would return a future window and
/// deter the client from renewing — whereas this server *knows*
/// that the certificate is revoked.
#[tokio::test]
async fn revocation_beats_an_upstream_window_in_the_future() {
    let signer = Arc::new(ScriptedAriSigner::new(AriAnswer::Window(START, END)).await);
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;
    let id = cert_id(&chain);

    // Precondition: without revocation, it is indeed the upstream window.
    let res = get(&app, &format!("{PREFIX}/renewalInfo/{id}")).await;
    assert_eq!(
        epoch(&body_json(res).await["suggestedWindow"]["start"]),
        START
    );

    let nonce = fetch_nonce(&app).await;
    let body = ec.sign_kid(
        &account_url,
        "http://localhost:3000/endpoint/default/revokeCert",
        &nonce,
        &json!({ "certificate": cert_field(&chain) }),
    );
    assert_eq!(
        post(&app, &p("/revokeCert"), body).await.status(),
        StatusCode::OK
    );

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{id}")).await;
    assert_eq!(res.status(), StatusCode::OK);
    // §4.3.2: a window that has already passed is not re-queried in one day.
    assert_eq!(
        res.headers().get("retry-after").unwrap().to_str().unwrap(),
        "60"
    );

    let window = body_json(res).await["suggestedWindow"].clone();
    let now = OffsetDateTime::now_utc();
    let start = OffsetDateTime::parse(window["start"].as_str().unwrap(), &Rfc3339).unwrap();
    let end = OffsetDateTime::parse(window["end"].as_str().unwrap(), &Rfc3339).unwrap();
    assert!(
        start < now && end <= now,
        "a revoked certificate's window must lie wholly in the past, \
         not be the one the upstream proposed"
    );
}

/// An order found by its serial number whose `certificate` column is empty:
/// the row exists, the certificate does not.
#[tokio::test]
async fn renewal_info_rejects_an_order_whose_certificate_is_missing() {
    let (app, db) = test_app_with_db().await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;
    let id = cert_id(&chain);

    sqlx::query("UPDATE orders SET certificate = NULL")
        .execute(db.raw_pool())
        .await
        .unwrap();

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{id}")).await;

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = body_json(res).await;
    assert_eq!(body["type"], "urn:ietf:params:acme:error:malformed");
    assert_eq!(body["detail"], "Order does not have a certificate");
}

/// A certificate issued before the local CA set an AKI has none: checking the
/// AKI half must then mean "cannot be verified", not "rejected", or every
/// certificate issued by an earlier version becomes permanently unqueryable.
#[tokio::test]
async fn a_certificate_without_an_aki_still_answers_on_its_serial_alone() {
    let (app, db) = test_app_with_db().await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    // A self-signed certificate with no AKI, carrying the serial number the
    // order recorded — what `local_ca` produced before
    // `use_authority_key_identifier_extension` was set.
    let leaf = first_certificate(&chain);
    let (serial_hex, _) = acme_proxy_core::cert::cert_serial_and_spki(&leaf).unwrap();
    let serial_bytes = hex::decode(&serial_hex).unwrap();

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));
    let no_aki = params.self_signed(&key).unwrap();
    assert!(
        acme_proxy_core::cert::ari_cert_id(no_aki.der()).is_err(),
        "precondition: this certificate carries no AKI"
    );

    sqlx::query("UPDATE orders SET certificate = ?")
        .bind(no_aki.pem())
        .execute(db.raw_pool())
        .await
        .unwrap();

    // Any syntactically valid AKI half passes, for want of anything to compare
    // it against.
    let id = format!(
        "{}.{}",
        BASE64_URL_SAFE_NO_PAD.encode([0xAAu8; 20]),
        BASE64_URL_SAFE_NO_PAD.encode(&serial_bytes)
    );
    let res = get(&app, &format!("{PREFIX}/renewalInfo/{id}")).await;

    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_json(res).await["suggestedWindow"]["start"].is_string());
}

/// RFC 9773 §4.2: "A RenewalInfo object in which the end timestamp equals or
/// precedes the start timestamp is invalid. Servers MUST NOT serve such a
/// response." Checked on the way out, whoever produced the window — here an
/// upstream that returns a degenerate one.
#[tokio::test]
async fn a_degenerate_window_is_never_served() {
    let signer = Arc::new(ScriptedAriSigner::new(AriAnswer::Window(END, START)).await);
    let (app, _db) = test_app_with_signer(signer).await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{}", cert_id(&chain))).await;

    assert_eq!(
        res.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "better to serve nothing than a window the client must treat as no \
         answer at all"
    );
    assert_eq!(
        body_json(res).await["type"],
        "urn:ietf:params:acme:error:serverInternal"
    );
}

/// An unreadable stored chain is this server's bug, not the client's: a 500,
/// and above all not a 4xx inviting the client to "fix" its request.
#[tokio::test]
async fn renewal_info_reports_an_unparsable_stored_chain_as_internal() {
    let (app, db) = test_app_with_db().await;
    let ec = EcSigner::new();
    let account_url = register(&app, &ec).await;
    let chain = issue_certificate(&app, &ec, &account_url, make_csr("example.com")).await;
    let id = cert_id(&chain);

    sqlx::query("UPDATE orders SET certificate = ?")
        .bind("-----BEGIN CERTIFICATE-----\nnot really\n-----END CERTIFICATE-----\n")
        .execute(db.raw_pool())
        .await
        .unwrap();

    let res = get(&app, &format!("{PREFIX}/renewalInfo/{id}")).await;

    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        body_json(res).await["type"],
        "urn:ietf:params:acme:error:serverInternal"
    );
}
