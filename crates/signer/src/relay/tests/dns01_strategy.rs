//! The `dns-01` answering strategy: publishing the upstream's TXT record over
//! RFC 2136.

use super::*;
use acme_proxy_store::status::OrderStatus;

/// A `DnsUpdater` that records what it was asked to publish, so a test can
/// assert on the record without a DNS server.
#[derive(Default)]
struct RecordingUpdater {
    published: std::sync::Mutex<Vec<(String, String)>>,
    deleted: std::sync::Mutex<Vec<(String, String)>>,
    /// Every call, in order, as `upsert <name>`, `applied <name>` or
    /// `delete <name>` — what the multi-name tests read the sequence from.
    events: std::sync::Mutex<Vec<String>>,
    /// When the last publish and the last retraction happened, so a test can
    /// measure what the relay did between the two.
    published_at: std::sync::Mutex<Option<std::time::Instant>>,
    deleted_at: std::sync::Mutex<Option<std::time::Instant>>,
    fail: bool,
    /// Refuse every publish after this many have succeeded.
    fail_after: Option<usize>,
    /// Refuse every retraction.
    fail_delete: bool,
    /// Report every change as never applied.
    fail_applied: bool,
    /// Never answer `await_applied`, so the attempt runs into its lease.
    hang_applied: bool,
    /// How long a retraction takes, as a provider's read-modify-write does.
    delete_delay: Option<Duration>,
}

impl RecordingUpdater {
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl dns01::DnsUpdater for RecordingUpdater {
    fn provider(&self) -> &'static str {
        "stub"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let so_far = self.published.lock().unwrap().len();
        if self.fail || self.fail_after.is_some_and(|limit| so_far >= limit) {
            self.events.lock().unwrap().push(format!("refused {name}"));
            return Err("no DNS for you".to_string());
        }
        self.events.lock().unwrap().push(format!("upsert {name}"));
        self.published
            .lock()
            .unwrap()
            .push((name.to_string(), value.to_string()));
        *self.published_at.lock().unwrap() = Some(std::time::Instant::now());
        Ok(())
    }
    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        self.events.lock().unwrap().push(format!("delete {name}"));
        if let Some(delay) = self.delete_delay {
            tokio::time::sleep(delay).await;
        }
        if self.fail_delete {
            return Err("the record is stuck".to_string());
        }
        self.deleted
            .lock()
            .unwrap()
            .push((name.to_string(), value.to_string()));
        *self.deleted_at.lock().unwrap() = Some(std::time::Instant::now());
        Ok(())
    }
    async fn await_applied(&self, name: &str, _value: &str) -> Result<(), String> {
        self.events.lock().unwrap().push(format!("applied {name}"));
        if self.hang_applied {
            std::future::pending::<()>().await;
        }
        if self.fail_applied {
            return Err("never in sync".to_string());
        }
        Ok(())
    }
}

/// Swaps the strategy on an already-built signer, so these tests do not
/// need a live RFC 2136 server to exercise the orchestration around it.
fn with_updater(signer: RelaySigner, updater: Arc<RecordingUpdater>) -> RelaySigner {
    let inner = Arc::try_unwrap(signer.0).unwrap_or_else(|_| panic!("sole owner"));
    RelaySigner(Arc::new(Inner {
        strategy: ChallengeStrategy::Dns01(updater),
        ..inner
    }))
}

/// The `bypass` strategy against an upstream that *does* pose a challenge.
///
/// Bypass does not mean "the upstream asks nothing" — it means this server
/// publishes nothing and simply triggers whatever is offered, which is the
/// right behaviour against an upstream validating by some out-of-band
/// arrangement. Whichever challenge comes first is triggered, without
/// caring about its type.
#[tokio::test(flavor = "multi_thread")]
async fn bypass_triggers_the_offered_challenge() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    // No `with_updater`: the default strategy is bypass.
    let queue = test_queue(db.clone());
    let signer = RelaySigner::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), queue.clone()),
    )
    .unwrap();
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    assert_eq!(
        upstream.challenge_triggered(),
        1,
        "bypass still has to trigger the challenge the upstream posed"
    );
}

/// Bypass is type-agnostic: an `http-01`-only authorization is triggered
/// just the same, where the `dns01` strategy refuses it for lack of a
/// record it could publish.
#[tokio::test(flavor = "multi_thread")]
async fn bypass_triggers_a_challenge_of_any_type() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        offer_http01: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = RelaySigner::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), queue.clone()),
    )
    .unwrap();
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;
}

/// A rejected challenge fails the order rather than hanging: under bypass
/// there is nothing to retract, so the only thing to get right is that the
/// failure reaches the local order.
#[tokio::test(flavor = "multi_thread")]
async fn bypass_fails_the_order_when_the_upstream_rejects() {
    let upstream = testsrv::start(Script {
        pose_challenge: true,
        fail_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = RelaySigner::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), queue.clone()),
    )
    .unwrap();
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Invalid).await;
}

/// The dns-01 path end to end: publish the record the upstream asked for,
/// trigger it, and clean up afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_publishes_triggers_and_cleans_up() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater.clone(),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    assert_eq!(
        upstream.challenge_triggered(),
        1,
        "the challenge must be triggered"
    );

    let published = updater.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    let (name, value) = &published[0];
    assert_eq!(name, "_acme-challenge.example.com.");

    // The value must be the digest of a key authorization built from THIS
    // proxy's thumbprint at the upstream — not the end client's, which is
    // the whole reason the client cannot answer this itself.
    let thumbprint =
        acme_proxy_core::jws::signature::jwk_thumbprint(signer.0.account.spki_der()).unwrap();
    let expected = acme_proxy_net::challenge::dns_01::expected_value(&format!(
        "upstream-token-value.{thumbprint}"
    ));
    assert_eq!(value, &expected);

    // And the record must not be left behind.
    assert_eq!(updater.deleted.lock().unwrap().clone(), published);
}

/// `config` selecting `dns01` through an RFC 2136 key over `zone`, with
/// `challenge_alias` set to `alias`. Building it contacts no nameserver.
fn aliased_config(upstream: &Upstream, dir: &TempDir, zone: &str, alias: &str) -> RelayConfig {
    use base64::prelude::*;
    let mut cfg = config(upstream, dir);
    cfg.challenge_strategy = "dns01".to_string();
    cfg.dns01.challenge_alias = alias.to_string();
    cfg.dns01.rfc2136 = acme_proxy_core::config::Rfc2136Config {
        server: "127.0.0.1:53".to_string(),
        zone: zone.to_string(),
        tsig_key_name: "acme-key.".to_string(),
        tsig_key_secret: BASE64_STANDARD.encode(b"0123456789abcdef0123456789abcdef"),
        tsig_key_secret_file: String::new(),
        tsig_algorithm: "hmac-sha256".to_string(),
    };
    cfg
}

/// Alias mode: the record goes to `_acme-challenge.<alias>`, not the
/// identifier's own name, carrying the same digest — the operator's CNAME is
/// what sends the CA there. Built through `from_config`, so the configured
/// alias survives `with_updater` swapping only the transport.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_publishes_at_the_alias_when_set() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &aliased_config(&upstream, &dir, "acme-alias.net.", "acme-alias.net"),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater.clone(),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    let thumbprint =
        acme_proxy_core::jws::signature::jwk_thumbprint(signer.0.account.spki_der()).unwrap();
    let expected = acme_proxy_net::challenge::dns_01::expected_value(&format!(
        "upstream-token-value.{thumbprint}"
    ));
    let published = updater.published.lock().unwrap().clone();
    assert_eq!(
        published,
        vec![("_acme-challenge.acme-alias.net.".to_string(), expected)]
    );
    assert_eq!(updater.deleted.lock().unwrap().clone(), published);
}

/// An alias the update key cannot write, or that is not a usable domain,
/// stops the server rather than failing the first issuance.
#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_challenge_alias_is_a_startup_error() {
    let upstream = testsrv::start(Script::default()).await;
    let dir = TempDir::new("upstream");

    for (alias, expected) in [
        ("acme-alias.org.", "outside the zone"),
        ("*.acme-alias.net.", "cannot be a wildcard"),
        ("_acme-challenge.acme-alias.net.", "drop the leading"),
    ] {
        let error = startup_error(RelaySigner::from_config(
            &aliased_config(&upstream, &dir, "acme-alias.net.", alias),
            &relay_parts(
                database().await,
                no_notifiers(),
                test_queue(database().await),
            ),
        ));
        assert!(
            error.contains(expected) && error.contains("challenge_alias"),
            "{alias}: expected {expected:?} in: {error}"
        );
    }
}

/// Replaces the configured propagation wait on an already-built signer, the
/// `with_updater` way — a delay short enough for a test, which configuration
/// cannot express in whole seconds.
fn with_propagation(signer: RelaySigner, propagation: propagation::Propagation) -> RelaySigner {
    let inner = Arc::try_unwrap(signer.0).unwrap_or_else(|_| panic!("sole owner"));
    RelaySigner(Arc::new(Inner {
        dns01_propagation: propagation,
        ..inner
    }))
}

/// A configured delay sits between publishing the record and the trigger.
///
/// Measured from publish to retraction: cleanup runs only once the triggered
/// challenge has resolved, so a gap at least as long as the delay places the
/// wait before the trigger finished — and the code orders it before the
/// trigger started. Without the wait the gap is a few loopback round trips.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_waits_the_configured_delay_before_triggering() {
    const DELAY: Duration = Duration::from_millis(400);

    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_propagation(
        with_updater(
            RelaySigner::from_config(
                &config(&upstream, &dir),
                &relay_parts(db.clone(), no_notifiers(), queue.clone()),
            )
            .unwrap(),
            updater.clone(),
        ),
        propagation::Propagation::Delay(DELAY),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    assert_eq!(upstream.challenge_triggered(), 1);
    let published_at = updater.published_at.lock().unwrap().expect("published");
    let deleted_at = updater.deleted_at.lock().unwrap().expect("retracted");
    assert!(
        deleted_at.duration_since(published_at) >= DELAY,
        "the challenge was answered {:?} after publishing, inside the {DELAY:?} delay",
        deleted_at.duration_since(published_at)
    );
}

/// A propagation setting that cannot work stops the server, before any
/// round trip to the upstream: an unknown mode, and a delay the attempt budget
/// (`poll_timeout`, the job's lease) could never let finish.
#[tokio::test(flavor = "multi_thread")]
async fn an_unworkable_propagation_setting_is_a_startup_error() {
    let upstream = testsrv::start(Script::default()).await;
    let dir = TempDir::new("upstream");

    for (mode, delay_secs, expected) in [
        ("sometimes", 30, "propagation.mode: sometimes"),
        ("delay", 5, "must be less than signer.relay.poll_timeout"),
    ] {
        let mut cfg = config(&upstream, &dir);
        cfg.challenge_strategy = "dns01".to_string();
        cfg.dns01.propagation.mode = mode.to_string();
        cfg.dns01.propagation.delay =
            acme_proxy_core::config::ConfigDuration::from_secs(delay_secs);

        let error = startup_error(RelaySigner::from_config(
            &cfg,
            &relay_parts(
                database().await,
                no_notifiers(),
                test_queue(database().await),
            ),
        ));
        assert!(
            error.contains(expected),
            "expected {expected:?} in: {error}"
        );
    }
}

/// The record must be retracted even when validation fails, so a failed
/// attempt does not litter the zone.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_cleans_up_after_a_rejected_challenge() {
    let upstream = testsrv::start(Script {
        pose_challenge: true,
        fail_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater.clone(),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Invalid).await;

    assert_eq!(
        updater.deleted.lock().unwrap().len(),
        1,
        "a failed attempt must still retract its record"
    );
}

/// An upstream offering no dns-01 cannot be satisfied by this server, and
/// must say so rather than trying a challenge it cannot answer.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_refuses_an_upstream_offering_only_http01() {
    let upstream = testsrv::start(Script {
        pose_challenge: true,
        offer_http01: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        Arc::new(RecordingUpdater::default()),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    let (_, mapping) = await_abandoned(db.clone(), order.id.to_string().as_str()).await;
    assert!(
        mapping.error.unwrap().contains("no dns-01"),
        "the reason must name what was missing"
    );
    assert_eq!(upstream.challenge_triggered(), 0);
}

/// A DNS provider that cannot publish must fail the order rather than
/// triggering a challenge that is guaranteed to fail.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_fails_when_the_record_cannot_be_published() {
    let upstream = testsrv::start(Script {
        pose_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        Arc::new(RecordingUpdater {
            fail: true,
            ..RecordingUpdater::default()
        }),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Invalid).await;
    assert_eq!(
        upstream.challenge_triggered(),
        0,
        "nothing should be triggered when the record was never published"
    );
}

/// The regression: an upstream offering a challenge type this server does not
/// implement, ahead of the one it does.
///
/// Let's Encrypt began posing `dns-persist-01` beside the three familiar types,
/// and it carries no `token` — which is legal, since its TXT value derives from
/// the account URI. The relay's view of a challenge required one, so serde
/// failed the parse of the **whole** authorization and the `dns-01` challenge
/// next to it was never reached: every relayed order sat `processing` until the
/// client gave up. Nothing here is about `dns-persist-01` in particular; what is
/// asserted is that a type the relay does not answer cannot break an
/// authorization it does not participate in.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_answers_past_a_challenge_type_carrying_no_token() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        offer_tokenless_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater.clone(),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    // The record published must still be the dns-01 one, derived from the
    // token of the challenge the relay actually answered.
    let thumbprint =
        acme_proxy_core::jws::signature::jwk_thumbprint(signer.0.account.spki_der()).unwrap();
    let expected = acme_proxy_net::challenge::dns_01::expected_value(&format!(
        "{}.{thumbprint}",
        testsrv::CHALLENGE_TOKEN
    ));
    assert_eq!(
        updater.published.lock().unwrap().clone(),
        vec![("_acme-challenge.example.com.".to_string(), expected)]
    );
    assert_eq!(upstream.challenge_triggered(), 1);
    assert_eq!(
        upstream.tokenless_triggered(),
        0,
        "the relay must never trigger a challenge it has no way to answer"
    );
}

/// Bypass triggers *something*, and with a tokenless type on offer that has to
/// be the one it could actually satisfy — an upstream validating out of band
/// still decides against the challenge it was told to look at.
#[tokio::test(flavor = "multi_thread")]
async fn bypass_prefers_a_challenge_it_could_answer() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        offer_tokenless_challenge: true,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = RelaySigner::from_config(
        &config(&upstream, &dir),
        &relay_parts(db.clone(), no_notifiers(), queue.clone()),
    )
    .unwrap();
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    assert_eq!(upstream.challenge_triggered(), 1);
    assert_eq!(upstream.tokenless_triggered(), 0);
}

/// An order for several names: every record is published, then every change
/// awaited, then the one propagation wait, then the triggers — and only then
/// the retractions. Answering name by name would interleave publish and
/// retract and wait once per name, which with an API provider outruns
/// `poll_timeout`.
#[tokio::test(flavor = "multi_thread")]
async fn dns01_publishes_every_name_before_triggering_any() {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        extra_authorizations: 2,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let updater = Arc::new(RecordingUpdater::default());
    let queue = test_queue(db.clone());
    let signer = with_propagation(
        with_updater(
            RelaySigner::from_config(
                &config(&upstream, &dir),
                &relay_parts(db.clone(), no_notifiers(), queue.clone()),
            )
            .unwrap(),
            updater.clone(),
        ),
        propagation::Propagation::Delay(Duration::from_millis(50)),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Valid).await;

    assert_eq!(upstream.challenge_triggered(), 3, "one trigger per name");
    let names = [
        "_acme-challenge.example.com.",
        "_acme-challenge.name2.example.com.",
        "_acme-challenge.name3.example.com.",
    ];
    // Each name holds its own authorization's value, and exactly that value is
    // retracted from it: a mix-up between names would pass the sequence below.
    let mut published = updater.published.lock().unwrap().clone();
    let mut deleted = updater.deleted.lock().unwrap().clone();
    published.sort();
    deleted.sort();
    assert_eq!(deleted, published);
    let thumbprint =
        acme_proxy_core::jws::signature::jwk_thumbprint(signer.0.account.spki_der()).unwrap();
    let mut expected_pairs: Vec<(String, String)> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let token = testsrv::challenge_token(index + 1);
            (
                name.to_string(),
                acme_proxy_net::challenge::dns_01::expected_value(&format!("{token}.{thumbprint}")),
            )
        })
        .collect();
    expected_pairs.sort();
    assert_eq!(published, expected_pairs);
    let expected: Vec<String> = ["upsert", "applied", "delete"]
        .iter()
        .flat_map(|step| names.iter().map(move |name| format!("{step} {name}")))
        .collect();
    assert_eq!(updater.events(), expected);
}

/// A publish failing part-way retracts what was already published and
/// triggers nothing: the upstream must not look at an order half of whose
/// records do not exist.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_publish_retracts_the_records_already_published() {
    let updater = Arc::new(RecordingUpdater {
        fail_after: Some(1),
        ..RecordingUpdater::default()
    });
    let upstream = run_order(
        Script {
            extra_authorizations: 1,
            ..Script::default()
        },
        updater.clone(),
        OrderStatus::Invalid,
    )
    .await;
    assert_eq!(upstream.challenge_triggered(), 0);
    let events = updater.events();
    // The refused publish is retracted too: an API that answered an error may
    // still have created the record.
    assert_eq!(
        &events[..4],
        [
            "upsert _acme-challenge.example.com.",
            "refused _acme-challenge.name2.example.com.",
            "delete _acme-challenge.example.com.",
            "delete _acme-challenge.name2.example.com.",
        ],
        "{events:?}"
    );
}

/// The job runner's per-attempt timeout drops the attempt mid-wait, before the
/// explicit retraction: the records are retracted all the same. Nothing else
/// would retract them — the next attempt skips an authorization the upstream
/// no longer holds `pending`.
#[tokio::test(flavor = "multi_thread")]
async fn an_attempt_cut_off_by_its_lease_still_retracts_its_records() {
    let upstream = testsrv::start(Script {
        pose_challenge: true,
        extra_authorizations: 1,
        ..Script::default()
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let updater = Arc::new(RecordingUpdater {
        hang_applied: true,
        ..RecordingUpdater::default()
    });
    let signer = with_updater(
        RelaySigner::from_config(
            &RelayConfig {
                poll_timeout: acme_proxy_core::config::ConfigDuration::from_millis(300),
                ..config(&upstream, &dir)
            },
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater.clone(),
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;

    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), OrderStatus::Invalid).await;

    // The guard hands the retraction to the runtime: it may land just after
    // the order is marked.
    let wanted = [
        "delete _acme-challenge.example.com.",
        "delete _acme-challenge.name2.example.com.",
    ];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let events = updater.events();
        if wanted
            .iter()
            .all(|event| events.contains(&event.to_string()))
        {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{events:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(upstream.challenge_triggered(), 0);
}

/// A retraction a dropped attempt left running is waited for before the next
/// attempt publishes. Both carry the same value (same token, same account),
/// and every provider deletes by value, so a retraction landing after the
/// next publish would delete the record the upstream is about to look for.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_attempts_retraction_is_waited_for() {
    let updater = Arc::new(RecordingUpdater {
        delete_delay: Some(Duration::from_millis(200)),
        ..RecordingUpdater::default()
    });
    let retractions = Arc::new(flow::PendingRetractions::default());
    let mut dropped = flow::PublishedRecords::new(updater.clone(), retractions.clone());
    dropped.add_record("_acme-challenge.example.com.", "value", "example.com");
    drop(dropped);
    assert!(updater.deleted.lock().unwrap().is_empty());

    retractions.settled().await;
    assert_eq!(
        *updater.deleted.lock().unwrap(),
        vec![(
            "_acme-challenge.example.com.".to_string(),
            "value".to_string()
        )]
    );
    // Waited for once: the next attempt does not wait again.
    tokio::time::timeout(Duration::from_millis(50), retractions.settled())
        .await
        .unwrap();
}

/// A rejected trigger stops the rest — once one authorization is `invalid` so
/// is the order — and every record is still retracted.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_name_stops_the_triggers_and_cleans_up_every_record() {
    let updater = Arc::new(RecordingUpdater::default());
    let upstream = run_order(
        Script {
            fail_challenge: true,
            extra_authorizations: 1,
            ..Script::default()
        },
        updater.clone(),
        OrderStatus::Invalid,
    )
    .await;
    assert_eq!(
        upstream.challenge_triggered(),
        1,
        "the second is never asked"
    );
    let mut published = updater.published.lock().unwrap().clone();
    let mut deleted = updater.deleted.lock().unwrap().clone();
    published.sort();
    deleted.sort();
    assert_eq!(published.len(), 2);
    assert_eq!(deleted, published);
}

/// Runs one relayed order against `script` through `updater`, and waits for
/// the local order to reach `expected`.
async fn run_order(
    script: Script,
    updater: Arc<RecordingUpdater>,
    expected: OrderStatus,
) -> Upstream {
    let upstream = testsrv::start(Script {
        chain: real_chain().await,
        pose_challenge: true,
        ..script
    })
    .await;
    let dir = TempDir::new("upstream");
    let db = database().await;
    let queue = test_queue(db.clone());
    let signer = with_updater(
        RelaySigner::from_config(
            &config(&upstream, &dir),
            &relay_parts(db.clone(), no_notifiers(), queue.clone()),
        )
        .unwrap(),
        updater,
    );
    let _runner = TestRunner::start(queue, &signer);
    let order = ready_order(db.clone()).await;
    signer
        .issue(
            order.id.to_string().as_str(),
            &csr_der(),
            &identifiers(),
            OrderRequest::default(),
        )
        .await
        .unwrap();
    await_status(db, order.id.to_string().as_str(), expected).await;
    upstream
}

/// An authorization the account already proved is neither published nor
/// triggered: only the name still pending is.
#[tokio::test(flavor = "multi_thread")]
async fn an_authorization_already_valid_is_skipped() {
    let updater = Arc::new(RecordingUpdater::default());
    let upstream = run_order(
        Script {
            extra_authorizations: 1,
            prevalidated: 1,
            ..Script::default()
        },
        updater.clone(),
        OrderStatus::Valid,
    )
    .await;
    assert_eq!(upstream.challenge_triggered(), 1);
    assert_eq!(
        updater.events(),
        [
            "upsert _acme-challenge.name2.example.com.",
            "applied _acme-challenge.name2.example.com.",
            "delete _acme-challenge.name2.example.com.",
        ]
    );
}

/// Every authorization already proved (a re-run after a restart): nothing
/// is published, waited for, triggered or retracted, and the order issues.
#[tokio::test(flavor = "multi_thread")]
async fn an_order_with_nothing_left_to_prove_touches_no_record() {
    let updater = Arc::new(RecordingUpdater::default());
    let upstream = run_order(
        Script {
            prevalidated: 1,
            ..Script::default()
        },
        updater.clone(),
        OrderStatus::Valid,
    )
    .await;
    assert_eq!(upstream.challenge_triggered(), 0);
    assert!(updater.events().is_empty(), "{:?}", updater.events());
}

/// Dropped where no runtime runs (a backend torn down after its runtime),
/// the guard can spawn nothing: it neither panics nor registers a
/// retraction for the next attempt to wait on.
#[test]
fn records_dropped_without_a_runtime_neither_panic_nor_register() {
    let updater = Arc::new(RecordingUpdater::default());
    let retractions = Arc::new(flow::PendingRetractions::default());
    let mut dropped = flow::PublishedRecords::new(updater.clone(), retractions.clone());
    dropped.add_record("_acme-challenge.example.com.", "value", "example.com");
    drop(dropped);
    assert!(updater.deleted.lock().unwrap().is_empty());
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_millis(50), retractions.settled())
                .await
                .unwrap();
        });
}

/// A record that cannot be removed is a warning, not a failed issuance: the
/// certificate was already proved.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_cleanup_does_not_fail_the_order() {
    let updater = Arc::new(RecordingUpdater {
        fail_delete: true,
        ..RecordingUpdater::default()
    });
    run_order(Script::default(), updater.clone(), OrderStatus::Valid).await;
    assert!(
        updater
            .events()
            .contains(&"delete _acme-challenge.example.com.".to_string())
    );
}

/// A change the provider never reports applied triggers nothing — the
/// upstream would look at a record that may not exist — and is retracted.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_never_applied_triggers_nothing_and_is_retracted() {
    let updater = Arc::new(RecordingUpdater {
        fail_applied: true,
        ..RecordingUpdater::default()
    });
    let upstream = run_order(Script::default(), updater.clone(), OrderStatus::Invalid).await;
    assert_eq!(upstream.challenge_triggered(), 0);
    let events = updater.events();
    assert_eq!(
        &events[..3],
        [
            "upsert _acme-challenge.example.com.",
            "applied _acme-challenge.example.com.",
            "delete _acme-challenge.example.com.",
        ],
        "{events:?}"
    );
}
