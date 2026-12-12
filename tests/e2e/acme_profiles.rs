//! ACME profiles (draft-ietf-acme-profiles) with a real client: certbot's
//! `--required-profile` against a `local_ca` endpoint that offers two, and
//! against a relay that relays an upstream's profiles or forces one.
//!
//! What the unit suite (`tests/acme_profiles.rs`) cannot show: that a client
//! in the wild reads `meta.profiles`, names a profile in `newOrder`, takes the
//! `invalidProfile` refusal as final, and receives a leaf whose lifetime is
//! the profile's.

use crate::common::{
    Lab, certbot_order, certbot_order_with, certbot_seconds_left, directory, require_issued,
};

const SIX_HOURS: i64 = 6 * 3600;

/// A leaf whose `notAfter` is the profile's six hours from now, give or take
/// the minutes the order took.
fn assert_six_hours(left: i64, what: &str) {
    assert!(
        (SIX_HOURS - 600..=SIX_HOURS + 60).contains(&left),
        "{what}: {left}s left, not the profile's six hours"
    );
}

/// A leaf with the default thirty days, nowhere near six hours.
fn assert_thirty_days(left: i64, what: &str) {
    assert!(
        left > 29 * 24 * 3600,
        "{what}: {left}s left, not the default profile's thirty days"
    );
}

/// certbot was refused with `invalidProfile`: it prints only the problem's
/// detail, so the type is read from its debug log, which keeps the response.
async fn assert_invalid_profile(lab: &Lab, out: &str, err: &str) {
    assert!(
        format!("{out}{err}").contains("is not offered"),
        "certbot did not report the refusal:\n{out}\n{err}"
    );
    let (_, log, _) = lab
        .exec_in_with_output(&lab.certbot, "cat /tmp/certbot/logs/letsencrypt.log")
        .await;
    assert!(
        log.contains("urn:ietf:params:acme:error:invalidProfile"),
        "the refusal was not invalidProfile:\n{out}\n{err}"
    );
}

/// Offers `classic` (30 days, the default) and `shortlived` (six hours).
fn offering(prefix: &str) -> Vec<(String, String)> {
    [
        ("DEFAULT_PROFILE", "classic"),
        ("PROFILES__CLASSIC__DESCRIPTION", "30-day certificates"),
        ("PROFILES__CLASSIC__LEAF_VALIDITY", "30d"),
        ("PROFILES__SHORTLIVED__DESCRIPTION", "6-hour certificates"),
        ("PROFILES__SHORTLIVED__LEAF_VALIDITY", "6h"),
    ]
    .into_iter()
    .map(|(key, value)| (format!("{prefix}{key}"), value.to_string()))
    .collect()
}

fn borrowed(env: &[(String, String)]) -> Vec<(&str, &str)> {
    env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

/// A local CA: the directory lists both profiles, a client naming one gets
/// its lifetime, a client naming none gets the default's, and a client naming
/// one that is not offered is refused with `invalidProfile` and no order.
#[tokio::test]
#[ignore]
async fn local_ca_profiles_reach_a_real_client() {
    let env = offering("ACME_PROXY_SIGNER__LOCAL_CA__");
    let lab = Lab::new(borrowed(&env)).await;

    let dir = directory(&lab).await;
    assert!(dir.contains("\"profiles\""), "{dir}");
    assert!(
        dir.contains("\"shortlived\":\"6-hour certificates\""),
        "{dir}"
    );
    assert!(dir.contains("\"classic\":\"30-day certificates\""), "{dir}");

    require_issued(
        &lab,
        certbot_order_with(&lab, &["short.lab"], "--required-profile shortlived").await,
    )
    .await;
    assert_six_hours(certbot_seconds_left(&lab, "short.lab").await, "shortlived");

    require_issued(&lab, certbot_order(&lab, &["default.lab"]).await).await;
    assert_thirty_days(
        certbot_seconds_left(&lab, "default.lab").await,
        "no profile named",
    );

    let (success, out, err) =
        certbot_order_with(&lab, &["bogus.lab"], "--required-profile bogus").await;
    assert!(
        !success,
        "certbot got a certificate for an unoffered profile"
    );
    assert_invalid_profile(&lab, &out, &err).await;

    // The order object carries the profile, as the admin CLI reads it back.
    let (ok, orders, err) = lab
        .exec_in_with_output(&lab.proxy, "acme-proxy order list --json")
        .await;
    assert!(ok, "order list failed: {err}");
    assert!(orders.contains("\"profile\":\"shortlived\""), "{orders}");
    assert!(orders.contains("\"profile\":\"classic\""), "{orders}");
}

/// The downstream half of a relaying lab whose signer is `relay` with the
/// upstream's own challenges bypassed, plus `extra`.
fn relay_env<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut env = vec![
        ("ACME_PROXY_SIGNER__BACKEND", "relay"),
        ("ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL", "UPSTREAM_URL"),
        (
            "ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH",
            "/tmp/upstream_account.key",
        ),
        ("ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY", "bypass"),
    ];
    env.extend_from_slice(extra);
    env
}

/// A relay passes the upstream's profiles through: its directory lists the
/// upstream's, a client's choice reaches the upstream, and the leaf the
/// upstream signs has that profile's lifetime.
#[tokio::test]
#[ignore]
async fn relay_relays_the_upstreams_profiles() {
    let upstream = offering("ACME_PROXY_SIGNER__LOCAL_CA__");
    let lab = Lab::new_with_upstream(relay_env(&[]), borrowed(&upstream)).await;

    let dir = directory(&lab).await;
    assert!(
        dir.contains("\"shortlived\":\"6-hour certificates\""),
        "{dir}"
    );

    require_issued(
        &lab,
        certbot_order_with(&lab, &["relayed.lab"], "--required-profile shortlived").await,
    )
    .await;
    assert_six_hours(
        certbot_seconds_left(&lab, "relayed.lab").await,
        "relayed shortlived",
    );

    let (success, out, err) =
        certbot_order_with(&lab, &["relayed-bogus.lab"], "--required-profile bogus").await;
    assert!(
        !success,
        "a relay accepted a profile its upstream does not offer"
    );
    assert_invalid_profile(&lab, &out, &err).await;
}

/// A relay forcing `shortlived`: the directory lists that one alone, a client
/// naming nothing gets it, and a client naming the upstream's other profile is
/// refused here rather than relayed.
#[tokio::test]
#[ignore]
async fn relay_forces_one_profile() {
    let upstream = offering("ACME_PROXY_SIGNER__LOCAL_CA__");
    let lab = Lab::new_with_upstream(
        relay_env(&[("ACME_PROXY_SIGNER__RELAY__PROFILE", "shortlived")]),
        borrowed(&upstream),
    )
    .await;

    let dir = directory(&lab).await;
    assert!(dir.contains("\"shortlived\""), "{dir}");
    assert!(
        !dir.contains("\"classic\""),
        "a forced relay lists one profile: {dir}"
    );

    require_issued(&lab, certbot_order(&lab, &["forced.lab"]).await).await;
    assert_six_hours(
        certbot_seconds_left(&lab, "forced.lab").await,
        "forced, none named",
    );

    let (success, out, err) =
        certbot_order_with(&lab, &["forced-classic.lab"], "--required-profile classic").await;
    assert!(!success, "a forced relay accepted another profile");
    assert_invalid_profile(&lab, &out, &err).await;
}
