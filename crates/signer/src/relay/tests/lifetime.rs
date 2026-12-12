//! `signer.relay.leaf_validity`: the `notAfter` every upstream order asks for,
//! which is how an upstream with no short-lived profile — Google Trust
//! Services — is asked for a short-lived certificate (#54).

use super::*;

/// Issues one ready order through a relay configured with `leaf_validity`,
/// carrying `not_after` as the client's own request, and answers what the
/// upstream's `newOrder` received.
async fn relayed_order(
    script: Script,
    leaf_validity: ConfigDuration,
    not_after: Option<i64>,
) -> (Upstream, Result<IssueOutcome, SignerError>) {
    let request = OrderRequest {
        not_after,
        ..OrderRequest::default()
    };
    relayed_request(script, leaf_validity, request).await
}

/// [`relayed_order`] with the whole request: a profile, say.
async fn relayed_request(
    script: Script,
    leaf_validity: ConfigDuration,
    request: OrderRequest,
) -> (Upstream, Result<IssueOutcome, SignerError>) {
    let upstream = testsrv::start(script).await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let mut cfg = config(&upstream, &dir);
    cfg.leaf_validity = leaf_validity;
    let signer = RelaySigner::from_config(
        &cfg,
        &relay_parts(db.clone(), no_notifiers(), test_queue(db.clone())),
    )
    .unwrap();
    let order = ready_order(db).await;

    let outcome = signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            request,
        )
        .await;
    (upstream, outcome)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn epoch(rfc3339: &str) -> i64 {
    time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
        .unwrap()
        .unix_timestamp()
}

/// Unset — the default — sends no window at all, even when the client asked
/// for one: an upstream that refuses the field would refuse the order.
#[tokio::test(flavor = "multi_thread")]
async fn unset_sends_no_window_whatever_the_client_asked() {
    let script = Script {
        reject_validity_window: true,
        ..Script::default()
    };
    let (upstream, outcome) = relayed_order(script, ConfigDuration::ZERO, Some(now() + 3600)).await;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(upstream.orders_opened(), 1);
    assert_eq!(upstream.last_order_not_after(), None);
    assert!(!upstream.last_order_has_not_before());
}

/// Set, every upstream order asks for `now` plus it, and never a `notBefore`.
#[tokio::test(flavor = "multi_thread")]
async fn set_every_upstream_order_asks_for_now_plus_the_lifetime() {
    let before = now();
    let (upstream, outcome) =
        relayed_order(Script::default(), ConfigDuration::from_days(7), None).await;
    let after = now();

    assert!(outcome.is_ok(), "{outcome:?}");
    let sent = epoch(&upstream.last_order_not_after().expect("a notAfter"));
    let week = 7 * 86_400;
    assert!(
        (before + week..=after + week).contains(&sent),
        "{sent} not within [{}, {}]",
        before + week,
        after + week
    );
    assert!(!upstream.last_order_has_not_before());
}

/// A client may shorten the certificate, never extend it, and a `notAfter`
/// already past, or less than an hour away, is not sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_not_after_only_ever_shortens() {
    let week = 7 * 86_400;
    let earlier = now() + 86_400;
    for (requested, expected) in [
        (Some(earlier), Some(earlier)),
        (Some(now() + 30 * 86_400), None),
        (Some(now() - 60), None),
        (Some(now() + 60), None),
    ] {
        let (upstream, outcome) =
            relayed_order(Script::default(), ConfigDuration::from_days(7), requested).await;
        assert!(outcome.is_ok(), "{outcome:?}");

        let sent = epoch(&upstream.last_order_not_after().unwrap());
        match expected {
            Some(expected) => assert_eq!(sent, expected, "for {requested:?}"),
            None => assert!(
                (sent - (now() + week)).abs() <= 5,
                "for {requested:?}: {sent} is not the week-long cap"
            ),
        }
    }
}

/// An upstream that will not honour the window refuses the order with
/// `malformed`: a verdict on the request this server built, so the order is
/// refused at once (not retried until the attempts run out), naming the
/// upstream's reason.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_refusing_the_window_fails_the_issue() {
    let script = Script {
        reject_validity_window: true,
        ..Script::default()
    };
    let (_upstream, outcome) = relayed_order(script, ConfigDuration::from_days(7), None).await;

    match outcome {
        Err(SignerError::Refused {
            identifier: false,
            detail,
        }) => {
            assert!(detail.contains("NotAfter"), "{detail}");
        }
        other => panic!("expected the upstream's refusal, got {other:?}"),
    }
}

/// The upstream's stated refusals of a `newOrder` are verdicts, each the
/// signer error its finalize answer needs; anything else is still retried.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_refusing_the_order_is_a_verdict_and_anything_else_a_retry() {
    let refusing = |kind, status| Script {
        refuse_new_order: Some((kind, status)),
        ..Script::default()
    };
    let shortlived = || OrderRequest {
        profile: Some("shortlived".to_string()),
        ..OrderRequest::default()
    };

    let (_, outcome) = relayed_request(
        refusing("invalidProfile", 400),
        ConfigDuration::ZERO,
        shortlived(),
    )
    .await;
    assert!(
        matches!(&outcome, Err(SignerError::InvalidProfile(profile)) if profile == "shortlived"),
        "{outcome:?}"
    );

    for kind in ["rejectedIdentifier", "unsupportedIdentifier"] {
        let (_, outcome) =
            relayed_request(refusing(kind, 400), ConfigDuration::ZERO, shortlived()).await;
        match outcome {
            Err(SignerError::Refused {
                identifier: true,
                detail,
            }) => assert!(detail.contains(kind), "{detail}"),
            other => panic!("{kind}: {other:?}"),
        }
    }

    // Asking again may well work: a rate limit, an upstream fault, and an
    // `invalidProfile` for an order that named none (nothing to blame).
    for (kind, status, request) in [
        ("rateLimited", 429, OrderRequest::default()),
        ("serverInternal", 500, OrderRequest::default()),
        ("invalidProfile", 400, OrderRequest::default()),
    ] {
        let (_, outcome) =
            relayed_request(refusing(kind, status), ConfigDuration::ZERO, request).await;
        assert!(
            matches!(outcome, Err(SignerError::Internal(_))),
            "{kind}: {outcome:?}"
        );
    }
}

/// Bounded like `local_ca`'s lifetime, and refused before the upstream is
/// contacted rather than by it on every order.
#[tokio::test(flavor = "multi_thread")]
async fn a_lifetime_out_of_bounds_is_a_startup_error() {
    for (leaf_validity, expected) in [
        (ConfigDuration::from_mins(30), "floor"),
        (ConfigDuration::from_days(40_000), "ceiling"),
    ] {
        let upstream = testsrv::start(Script::default()).await;
        let dir = TempDir::new("upstream");
        let db = database().await;
        let mut cfg = config(&upstream, &dir);
        cfg.leaf_validity = leaf_validity;

        let error = startup_error(RelaySigner::from_config(
            &cfg,
            &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
        ));
        assert!(error.contains("signer.relay.leaf_validity"), "{error}");
        assert!(error.contains(expected), "{error}");
        assert_eq!(upstream.orders_opened(), 0);
    }
}

/// The arithmetic alone, at its edges.
#[test]
fn the_upstream_not_after_is_the_cap_unless_the_client_shortens_it() {
    let day = Duration::from_secs(86_400);
    assert_eq!(upstream_not_after(1_000, day, None), 87_400);
    // An hour away is the shortest a client may ask for.
    assert_eq!(upstream_not_after(1_000, day, Some(4_600)), 4_600);
    assert_eq!(upstream_not_after(1_000, day, Some(50_000)), 50_000);
    // Equal to the cap, past it, less than an hour away, at `now` or before
    // it: the cap.
    for requested in [87_400, 99_999, 4_599, 1_060, 1_000, 0] {
        assert_eq!(upstream_not_after(1_000, day, Some(requested)), 87_400);
    }
}
