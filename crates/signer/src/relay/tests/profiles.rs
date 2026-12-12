//! ACME profiles through a relay: the upstream's list passed through, a
//! forced `signer.relay.profile`, and the profile an upstream order carries.

use super::*;

const UPSTREAM_PROFILES: &[(&str, &str)] = &[
    ("classic", "90-day certificates"),
    ("shortlived", "160-hour certificates"),
];

fn advertising(profiles: &[(&'static str, &'static str)]) -> Script {
    Script {
        profiles: profiles.to_vec(),
        ..Script::default()
    }
}

/// Every upstream order would ask for it, so a forced profile the upstream
/// does not offer is refused before the worker serves anything — naming what
/// it does offer, or that it offers nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_profile_the_upstream_does_not_advertise_is_a_startup_error() {
    for (script, expected) in [
        (
            advertising(UPSTREAM_PROFILES),
            "it offers classic, shortlived",
        ),
        (Script::default(), "lists no profiles at all"),
    ] {
        let upstream = testsrv::start(script).await;
        let dir = TempDir::new("upstream");
        let db = database().await;
        let mut cfg = config(&upstream, &dir);
        cfg.profile = "tlsserver".to_string();

        let error = startup_error(RelaySigner::from_config(
            &cfg,
            &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
        ));
        assert!(error.contains("signer.relay.profile"), "{error}");
        assert!(error.contains(expected), "{error}");
    }
}

/// Issue #54 on a relay: `signer.relay.profile = "shortlived"` is the only
/// profile listed, whatever the upstream offers; an order naming none gets it
/// and one naming another is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_forced_profile_is_the_only_one_offered_and_refuses_any_other() {
    let upstream = testsrv::start(advertising(UPSTREAM_PROFILES)).await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let mut cfg = config(&upstream, &dir);
    cfg.profile = "shortlived".to_string();
    let signer = RelaySigner::from_config(
        &cfg,
        &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
    )
    .unwrap();

    let profiles = signer.info().acme_profiles().await;
    assert_eq!(
        profiles.directory(),
        Some(std::collections::BTreeMap::from([(
            "shortlived".to_string(),
            "160-hour certificates".to_string()
        )]))
    );
    for requested in [None, Some("shortlived")] {
        assert_eq!(
            profiles.resolve(requested).unwrap().as_deref(),
            Some("shortlived"),
            "{requested:?}"
        );
    }
    // Another name is refused, even one the upstream offers: the directory
    // lists only the forced profile, and the refusal says so.
    for requested in ["classic", "nonsense"] {
        let refusal = profiles.resolve(Some(requested)).unwrap_err();
        assert_eq!(refusal.offered, ["shortlived"], "{requested}");
    }
}

/// The profile an order was accepted under is what the upstream order asks
/// for, and an order with none asks for none.
#[tokio::test(flavor = "multi_thread")]
async fn the_order_profile_is_relayed_in_the_upstream_new_order() {
    for profile in [Some("shortlived"), None] {
        let upstream = testsrv::start(advertising(UPSTREAM_PROFILES)).await;
        let dir = TempDir::new("upstream");
        let db = database().await;
        let signer = RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), test_queue(db.clone())),
        )
        .unwrap();
        let order = ready_order(db.clone()).await;

        signer
            .issue(
                order.id.to_string().as_str(),
                &csr_der(),
                &identifiers(),
                OrderRequest {
                    profile: profile.map(str::to_string),
                    ..OrderRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(upstream.last_order_profile().as_deref(), profile);
    }
}

/// The read side alone — a process with no worker — learns the upstream's
/// profiles on first use and passes them through, holding a client's choice
/// to them.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_forced_profile_the_upstream_list_is_passed_through() {
    let upstream = testsrv::start(advertising(UPSTREAM_PROFILES)).await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let info = RelayInfo::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
    )
    .unwrap();

    let profiles = info.acme_profiles().await;
    assert_eq!(
        profiles.directory().unwrap().keys().collect::<Vec<_>>(),
        ["classic", "shortlived"]
    );
    assert_eq!(
        profiles.resolve(Some("classic")).unwrap().as_deref(),
        Some("classic")
    );
    assert_eq!(
        profiles.resolve(None).unwrap(),
        None,
        "the upstream picks its own default"
    );
    assert!(profiles.resolve(Some("tlsserver")).is_err());
}

/// An upstream that cannot be reached leaves the offer unknown: the directory
/// lists nothing rather than failing, and a client's choice is passed on for
/// the upstream to judge when the order is relayed.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_upstream_leaves_the_offer_unknown() {
    let dir = TempDir::new("upstream");
    let db = database().await;
    let cfg = RelayConfig {
        // A port nothing listens on, on loopback: refused at once.
        directory_url: "http://127.0.0.1:9/directory".to_string(),
        account_key_path: key_path(&dir),
        ..RelayConfig::default()
    };
    let info = RelayInfo::from_config(
        &cfg,
        &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
    )
    .unwrap();

    let profiles = info.acme_profiles().await;
    assert_eq!(profiles.offered, None);
    assert_eq!(profiles.directory(), None);
    assert_eq!(
        profiles.resolve(Some("shortlived")).unwrap().as_deref(),
        Some("shortlived")
    );
}

/// A loopback port that accepts every connection and closes it at once, and
/// counts them: an upstream that is up at the TCP level and answers nothing.
async fn counting_dead_upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/directory", listener.local_addr().unwrap());
    let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = dials.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    (url, dials)
}

/// A failed discovery is remembered: while the upstream is down, the next
/// `GET /directory` answers at once rather than dialling it again — until the
/// retry interval has passed.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_discovery_is_not_repeated_on_every_request() {
    use std::sync::atomic::Ordering;
    let (url, dials) = counting_dead_upstream().await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let cfg = RelayConfig {
        directory_url: url,
        account_key_path: key_path(&dir),
        ..RelayConfig::default()
    };
    let info = RelayInfo::from_config(
        &cfg,
        &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
    )
    .unwrap();

    assert_eq!(info.acme_profiles().await.offered, None);
    let first = dials.load(Ordering::SeqCst);
    assert!(first >= 1);
    assert_eq!(info.acme_profiles().await.offered, None);
    assert_eq!(dials.load(Ordering::SeqCst), first, "answered from memory");

    info.set_intervals(Duration::from_secs(3600), Duration::ZERO)
        .await;
    assert_eq!(info.acme_profiles().await.offered, None);
    assert!(dials.load(Ordering::SeqCst) > first, "asked again once due");
}

/// A directory is read again once due; if that read fails, the last one goes
/// on serving rather than the offer turning unknown.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_directory_serves_while_the_upstream_is_down() {
    let upstream = testsrv::start(advertising(UPSTREAM_PROFILES)).await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let info = RelayInfo::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), test_queue(db)),
    )
    .unwrap();
    assert!(info.acme_profiles().await.offered.is_some());

    drop(upstream);
    info.set_intervals(Duration::ZERO, Duration::ZERO).await;
    let profiles = info.acme_profiles().await;
    assert_eq!(
        profiles.directory().unwrap().keys().collect::<Vec<_>>(),
        ["classic", "shortlived"]
    );
}
