//! OVHcloud's API: an application key and secret, a consumer key, and a
//! signature on every request.
//!
//! ## The signature
//!
//! `X-Ovh-Signature` is `$1$` and the hex SHA-1 of
//! `application_secret+consumer_key+METHOD+URL+BODY+TIMESTAMP` — the `+` kept
//! even when the body is empty, the URL exactly as sent, query included. SHA-1
//! is OVH's choice, not a strength claim (`ring` offers it for legacy
//! protocols, which this is). The timestamp is OVH's clock, not this host's:
//! `/auth/time` is read once, unauthenticated, and the offset applied after,
//! as OVH's own clients do — a host whose clock drifted would otherwise be
//! refused with a signature error that says nothing about time.
//!
//! ## Records
//!
//! Records are named by id: a publish is one `POST` with a name relative to
//! the zone; a retraction lists the ids at that name (a listing gives ids
//! only, so each is fetched for its value) and deletes the ones holding this
//! value. A change is not served until the zone is **refreshed**, which every
//! change is followed by.
//!
//! The consumer key wants only `/domain/zone/<zone>/*` (and `GET /auth/time`
//! needs none); the book's provider page has the access rules to ask for.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use hickory_proto::rr::Name;
use hyper::Method;
use ring::digest;
use serde_json::{Value, json};
use url::Url;

use acme_proxy_core::config::OvhConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, RECORD_TTL, Secret};
use super::{DnsUpdater, bare, check_in_zone, relative_name, txt_eq, zone_name};

/// Records fetched one by one before a retraction gives up: a name holding
/// more TXT records than this is not a challenge name this server wrote.
const MAX_RECORDS: usize = 50;
const REFUSAL: &[&str] = &["/message"];

#[derive(Debug)]
pub(crate) struct OvhUpdater {
    base: String,
    zone: Name,
    application_key: String,
    application_secret: Secret,
    consumer_key: Secret,
    client: ApiClient,
    /// OVH's clock minus this host's, in seconds, read once.
    clock_offset: tokio::sync::OnceCell<i64>,
    /// This host's clock, in Unix seconds: [`unix_now`], or a fixed one under
    /// test so a signed timestamp can be asserted exactly.
    now: fn() -> i64,
}

impl OvhUpdater {
    pub(crate) fn from_config(cfg: &OvhConfig, outbound: Outbound) -> anyhow::Result<Self> {
        let base = match cfg.endpoint.trim() {
            "ovh-eu" => "https://eu.api.ovh.com/1.0",
            "ovh-ca" => "https://ca.api.ovh.com/1.0",
            "ovh-us" => "https://api.us.ovhcloud.com/1.0",
            "" => anyhow::bail!(
                "signer.relay.dns01.ovh.endpoint is not set (ovh-eu, ovh-ca or ovh-us)"
            ),
            other => anyhow::bail!(
                "unknown signer.relay.dns01.ovh.endpoint: {other} (supported: ovh-eu, ovh-ca, \
                 ovh-us)"
            ),
        };
        Self::build(cfg, outbound, base)
    }

    #[cfg(test)]
    fn at_base(cfg: &OvhConfig, base: &str) -> anyhow::Result<Self> {
        Self::build(cfg, super::stub::outbound(), base)
    }

    fn build(cfg: &OvhConfig, outbound: Outbound, base: &str) -> anyhow::Result<Self> {
        let application_key = api::path_segment(
            &cfg.application_key,
            "signer.relay.dns01.ovh.application_key",
            |c| c.is_ascii_alphanumeric(),
            "an OVH application key",
        )?;
        let application_secret = Secret::from_config(
            &cfg.application_secret,
            &cfg.application_secret_file,
            "signer.relay.dns01.ovh.application_secret",
        )?;
        let consumer_key = Secret::from_config(
            &cfg.consumer_key,
            &cfg.consumer_key_file,
            "signer.relay.dns01.ovh.consumer_key",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.ovh.zone")?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            zone,
            application_key,
            application_secret,
            consumer_key,
            client: ApiClient::new(outbound),
            clock_offset: tokio::sync::OnceCell::new(),
            now: unix_now,
        })
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }

    /// `/domain/zone/<zone>` followed by `segments`.
    fn zone_url(&self, segments: &[&str]) -> Result<Url, String> {
        let mut all = vec!["domain", "zone"];
        let zone = bare(&self.zone);
        all.push(&zone);
        all.extend_from_slice(segments);
        api::url_with(&self.base, &all)
    }

    /// OVH's clock minus this host's, read from `/auth/time` the first time it
    /// is needed.
    async fn clock_offset(&self) -> Result<i64, String> {
        self.clock_offset
            .get_or_try_init(|| async {
                let url = api::url_with(&self.base, &["auth", "time"])?;
                let answer = self.client.send(Method::GET, &url, &[], None).await?;
                let server = api::checked(&url, &answer, REFUSAL)?
                    .as_i64()
                    .ok_or_else(|| format!("{url} did not answer with a time"))?;
                Ok(server - (self.now)())
            })
            .await
            .copied()
    }

    /// One signed request.
    async fn call(&self, method: Method, url: &Url, body: Option<Value>) -> Result<Value, String> {
        let deleting = method == Method::DELETE;
        let answer = self.signed(method, url, body).await?;
        // Gone between the listing and the call: already what was asked.
        if deleting && answer.status == hyper::StatusCode::NOT_FOUND {
            return Ok(Value::Null);
        }
        api::checked(url, &answer, REFUSAL)
    }

    /// One signed request, answered whatever its status.
    async fn signed(
        &self,
        method: Method,
        url: &Url,
        body: Option<Value>,
    ) -> Result<api::Response, String> {
        let timestamp = ((self.now)() + self.clock_offset().await?).to_string();
        let payload = body
            .map(|document| document.to_string())
            .unwrap_or_default();
        let signature = sign(
            self.application_secret.expose(),
            self.consumer_key.expose(),
            method.as_str(),
            url.as_str(),
            &payload,
            &timestamp,
        );
        let body = (!payload.is_empty()).then(|| ("application/json", payload.into_bytes()));
        self.client
            .send(
                method,
                url,
                &[
                    ("x-ovh-application", &self.application_key),
                    ("x-ovh-consumer", self.consumer_key.expose()),
                    ("x-ovh-timestamp", &timestamp),
                    ("x-ovh-signature", &signature),
                ],
                body,
            )
            .await
    }

    /// The URLs of the TXT records at `relative` holding `value`.
    async fn records_holding(&self, relative: &str, value: &str) -> Result<Vec<Url>, String> {
        let mut url = self.zone_url(&["record"])?;
        url.query_pairs_mut()
            .append_pair("fieldType", "TXT")
            .append_pair("subDomain", relative);
        let listed = self.call(Method::GET, &url, None).await?;
        let ids = listed
            .as_array()
            .ok_or_else(|| format!("{url} did not answer with a list of record ids"))?;
        if ids.len() > MAX_RECORDS {
            return Err(format!(
                "{url} lists {} TXT records, more than {MAX_RECORDS}; refusing to read them",
                ids.len()
            ));
        }
        let mut holding = Vec::new();
        for id in ids {
            let id = id
                .as_u64()
                .ok_or_else(|| format!("{url} listed a record id that is not a number"))?
                .to_string();
            let record_url = self.zone_url(&["record", &id])?;
            let record = self.call(Method::GET, &record_url, None).await?;
            // The listing's filters are `like`/`ilike`, not equality — and
            // `_` is a `like` wildcard — so each record is checked in full.
            let ours = record["fieldType"] == "TXT"
                && record["subDomain"]
                    .as_str()
                    .is_some_and(|sub| sub.eq_ignore_ascii_case(relative))
                && record["target"]
                    .as_str()
                    .is_some_and(|target| txt_eq(target, value));
            if ours {
                holding.push(record_url);
            }
        }
        Ok(holding)
    }

    /// Makes the zone's changes served.
    async fn refresh(&self) -> Result<(), String> {
        let url = self.zone_url(&["refresh"])?;
        self.call(Method::POST, &url, None).await?;
        Ok(())
    }
}

#[async_trait]
impl DnsUpdater for OvhUpdater {
    fn provider(&self) -> &'static str {
        "ovh"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let body = json!({
            "fieldType": "TXT",
            "subDomain": relative_name(&self.zone, &name),
            "target": value,
            "ttl": RECORD_TTL,
        });
        let url = self.zone_url(&["record"])?;
        let answer = self.signed(Method::POST, &url, Some(body)).await?;
        if !answer.status.is_success() {
            // As for every provider: a value already there is a success (a
            // retried publish whose first answer was lost), found in the
            // listing. Not after a 401/403, which the listing would share.
            let refusal = api::checked(&url, &answer, REFUSAL).unwrap_err();
            if matches!(
                answer.status,
                hyper::StatusCode::UNAUTHORIZED | hyper::StatusCode::FORBIDDEN
            ) {
                return Err(refusal);
            }
            let relative = relative_name(&self.zone, &name);
            match self.records_holding(&relative, value).await {
                Ok(found) if !found.is_empty() => {}
                Ok(_) => {
                    return Err(format!(
                        "{refusal}; and {} carries no such value now, so the record was not \
                         published",
                        bare(&name)
                    ));
                }
                Err(check) => {
                    return Err(format!(
                        "{refusal}; and the check for whether it exists anyway failed: {check}"
                    ));
                }
            }
        }
        self.refresh().await
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let relative = relative_name(&self.zone, &name);
        let holding = self.records_holding(&relative, value).await?;
        for record_url in &holding {
            self.call(Method::DELETE, record_url, None).await?;
        }
        if !holding.is_empty() {
            self.refresh().await?;
        }
        Ok(())
    }
}

/// `X-Ovh-Signature` for one request.
fn sign(
    application_secret: &str,
    consumer_key: &str,
    method: &str,
    url: &str,
    body: &str,
    timestamp: &str,
) -> String {
    let signed = format!("{application_secret}+{consumer_key}+{method}+{url}+{body}+{timestamp}");
    format!(
        "$1${}",
        hex::encode(digest::digest(
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
            signed.as_bytes()
        ))
    )
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Stub, json as canned};
    use super::*;

    const SECRET: &str = "ovh-sentinel-secret";
    const CONSUMER: &str = "ovhconsumerkey";
    const NAME: &str = "_acme-challenge.example.com.";

    fn config() -> OvhConfig {
        OvhConfig {
            endpoint: "ovh-eu".to_string(),
            application_key: "appkey".to_string(),
            application_secret: SECRET.to_string(),
            application_secret_file: String::new(),
            consumer_key: CONSUMER.to_string(),
            consumer_key_file: String::new(),
            zone: "example.com".to_string(),
        }
    }

    /// This host's clock under test: fixed, so a signed timestamp is exact.
    const NOW: i64 = 1_700_000_000;

    fn updater(stub: &Stub) -> OvhUpdater {
        let mut updater = OvhUpdater::at_base(&config(), &stub.base("/1.0")).unwrap();
        updater.now = || NOW;
        updater
    }

    /// `/auth/time`, an hour ahead of this host, so the offset is visible.
    fn time() -> super::super::stub::Canned {
        canned(200, json!(NOW + 3600))
    }

    /// Every secret can come from its `*_file` alone, trimmed of its newline,
    /// and lands in the field it names.
    #[test]
    fn the_secrets_can_come_from_files() {
        let dir = acme_proxy_core::testutil::TempDir::new("ovh-files");
        let mut cfg = config();
        cfg.application_secret.clear();
        cfg.consumer_key.clear();
        cfg.application_secret_file =
            super::super::stub::secret_file(&dir, "secret", "secret-from-file");
        cfg.consumer_key_file =
            super::super::stub::secret_file(&dir, "consumer", "consumer-from-file");
        let updater = OvhUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
        assert_eq!(updater.application_secret.expose(), "secret-from-file");
        assert_eq!(updater.consumer_key.expose(), "consumer-from-file");
    }

    /// Computed independently (Python's `hashlib`) from the formula OVH
    /// documents, so a change to the separator or the order fails here.
    #[test]
    fn the_signature_follows_ovhs_formula() {
        assert_eq!(
            sign(
                "as-secret",
                "ck-key",
                "POST",
                "https://eu.api.ovh.com/1.0/domain/zone/example.com/record",
                "{\"a\":1}",
                "1366560945"
            ),
            "$1$d0166a03de1fb4641cc1892668599e8ddb56bab8"
        );
        assert_eq!(
            sign(
                "as-secret",
                "ck-key",
                "GET",
                "https://eu.api.ovh.com/1.0/auth/time",
                "",
                "1366560945"
            ),
            "$1$d16fe63cdb9697eb9fcdda613c79787c184273e8"
        );
    }

    /// A refused publish whose value is at the name anyway (a retried
    /// publish whose first answer was lost) succeeds, and the zone is still
    /// refreshed; one with the value absent fails, with nothing refreshed.
    #[tokio::test]
    async fn a_refused_publish_of_a_value_already_there_succeeds() {
        let refused = || canned(409, json!({"message": "conflict"}));
        let ours = json!({"fieldType": "TXT", "subDomain": "_acme-challenge", "target": "digest"});
        let stub = Stub::start(vec![
            time(),
            refused(),
            canned(200, json!([5])),
            canned(200, ours),
            canned(200, Value::Null),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(targets[3], "GET /1.0/domain/zone/example.com/record/5");
        assert_eq!(targets[4], "POST /1.0/domain/zone/example.com/refresh");

        let stub = Stub::start(vec![time(), refused(), canned(200, json!([]))]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(
            error.contains("conflict") && error.contains("no such value"),
            "{error}"
        );
        assert_eq!(stub.targets().len(), 3);

        let stub = Stub::start(vec![time(), canned(403, json!({"message": "denied"}))]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("denied"), "{error}");
        assert_eq!(stub.targets().len(), 2);
    }

    #[test]
    fn every_unusable_field_is_a_startup_error() {
        type Breaker = fn(&mut OvhConfig);
        let cases: Vec<(Breaker, &str)> = vec![
            (|c| c.endpoint.clear(), "ovh.endpoint is not set"),
            (
                |c| c.endpoint = "ovh-mars".into(),
                "unknown signer.relay.dns01.ovh.endpoint: ovh-mars",
            ),
            (
                |c| c.application_key.clear(),
                "ovh.application_key is not set",
            ),
            (
                |c| c.application_key = "a b".into(),
                "ovh.application_key (a b) is not",
            ),
            (
                |c| c.application_secret.clear(),
                "ovh.application_secret is not set",
            ),
            (|c| c.consumer_key.clear(), "ovh.consumer_key is not set"),
            (|c| c.zone.clear(), "ovh.zone is not set"),
        ];
        for (break_it, expected) in cases {
            let mut cfg = config();
            break_it(&mut cfg);
            let error = OvhUpdater::from_config(&cfg, super::super::stub::outbound())
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        for (endpoint, base) in [
            ("ovh-eu", "https://eu.api.ovh.com/1.0"),
            ("ovh-ca", "https://ca.api.ovh.com/1.0"),
            ("ovh-us", "https://api.us.ovhcloud.com/1.0"),
        ] {
            let mut cfg = config();
            cfg.endpoint = endpoint.into();
            let updater = OvhUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
            assert_eq!(updater.base, base);
            assert!(!format!("{updater:?}").contains(SECRET));
        }
    }

    /// The clock is read once, every later request is signed against OVH's
    /// time, and a publish is followed by a refresh.
    #[tokio::test]
    async fn a_publish_is_signed_and_refreshed() {
        let stub = Stub::start(vec![
            time(),
            canned(200, json!({"id": 1})),
            canned(200, Value::Null),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let seen = stub.requests();
        assert_eq!(seen[0].target(), "GET /1.0/auth/time");
        assert!(
            seen[0].header("x-ovh-signature").is_none(),
            "the clock is unsigned"
        );
        assert_eq!(seen[1].target(), "POST /1.0/domain/zone/example.com/record");
        assert_eq!(
            seen[1].json(),
            json!({"fieldType": "TXT", "subDomain": "_acme-challenge",
                   "target": "digest", "ttl": 60})
        );
        assert_eq!(
            seen[2].target(),
            "POST /1.0/domain/zone/example.com/refresh"
        );

        let request = &seen[1];
        assert_eq!(request.header("x-ovh-application"), Some("appkey"));
        assert_eq!(request.header("x-ovh-consumer"), Some(CONSUMER));
        let timestamp = request.header("x-ovh-timestamp").unwrap();
        assert_eq!(timestamp, (NOW + 3600).to_string(), "OVH's clock, not ours");
        let url = format!("{}/domain/zone/example.com/record", stub.base("/1.0"));
        assert_eq!(
            request.header("x-ovh-signature").unwrap(),
            sign(SECRET, CONSUMER, "POST", &url, &request.body, timestamp)
        );
        for request in &seen {
            assert!(!request.raw().contains(SECRET), "the secret is never sent");
        }
    }

    /// Ids first, each record read for its value, then only this value
    /// deleted, one refresh after.
    #[tokio::test]
    async fn a_retraction_reads_each_record_and_deletes_its_own() {
        let record = |id: u64, sub: &str, target: &str| {
            canned(
                200,
                json!({"id": id, "fieldType": "TXT", "subDomain": sub, "target": target}),
            )
        };
        let stub = Stub::start(vec![
            time(),
            canned(200, json!([11, 12, 13])),
            record(11, "_acme-challenge", "theirs"),
            record(12, "_acme-challenge", "\"digest\""),
            // `_` matched `x` under `like`: the same value, at another name.
            record(13, "xacme-challenge", "digest"),
            canned(200, Value::Null),
            canned(200, Value::Null),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        assert_eq!(
            stub.targets()[1..],
            [
                "GET /1.0/domain/zone/example.com/record?fieldType=TXT&subDomain=_acme-challenge",
                "GET /1.0/domain/zone/example.com/record/11",
                "GET /1.0/domain/zone/example.com/record/12",
                "GET /1.0/domain/zone/example.com/record/13",
                "DELETE /1.0/domain/zone/example.com/record/12",
                "POST /1.0/domain/zone/example.com/refresh",
            ]
        );
    }

    /// A record gone between the listing and its `DELETE` (`404`) is already
    /// what was asked; any other refusal of the `DELETE` is an error.
    #[tokio::test]
    async fn a_delete_finding_nothing_passes_and_a_refused_one_fails() {
        let record = |id: u64| {
            canned(
                200,
                json!({"id": id, "fieldType": "TXT", "subDomain": "_acme-challenge", "target": "digest"}),
            )
        };
        let stub = Stub::start(vec![
            time(),
            canned(200, json!([11, 12])),
            record(11),
            record(12),
            canned(404, json!({"message": "gone"})),
            canned(403, json!({"message": "read-only credentials"})),
        ])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("read-only credentials"), "{error}");
    }

    /// A clock that could not be read is not remembered: the next call asks
    /// again, rather than failing for the life of the process.
    #[tokio::test]
    async fn a_failed_clock_read_is_retried_on_the_next_call() {
        let stub = Stub::start(vec![
            canned(503, json!({"message": "maintenance"})),
            time(),
            canned(200, json!({"id": 1})),
            canned(200, Value::Null),
        ])
        .await;
        let updater = updater(&stub);
        let error = updater.upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("503"), "{error}");
        assert!(error.contains("maintenance"), "{error}");
        updater.upsert_txt(NAME, "digest").await.unwrap();
        assert_eq!(stub.targets()[1], "GET /1.0/auth/time");
        stub.assert_spent();
    }

    /// A refresh refused after the record was created is a failed publish —
    /// the record exists but is not served — and the relay retracts it.
    #[tokio::test]
    async fn a_refused_refresh_fails_the_publish() {
        let stub = Stub::start(vec![
            time(),
            canned(200, json!({"id": 1})),
            canned(500, json!({"message": "refresh broke"})),
        ])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("refresh broke"), "{error}");
        stub.assert_spent();
    }

    /// Every signed request is signed over the URL it is sent to, query
    /// included, and with an empty body for a GET or a DELETE.
    #[tokio::test]
    async fn a_listing_and_a_delete_are_signed_as_sent() {
        let stub = Stub::start(vec![
            time(),
            canned(200, json!([12])),
            canned(
                200,
                json!({"id": 12, "fieldType": "TXT", "subDomain": "_acme-challenge", "target": "digest"}),
            ),
            canned(200, Value::Null),
            canned(200, Value::Null),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        stub.assert_spent();
        let seen = stub.requests();
        for request in &seen[1..] {
            let target = request.target();
            let (method, path) = target.split_once(' ').unwrap();
            let url = stub.base(path);
            let timestamp = request.header("x-ovh-timestamp").unwrap();
            assert_eq!(
                request.header("x-ovh-signature").unwrap(),
                sign(SECRET, CONSUMER, method, &url, &request.body, timestamp),
                "{target}"
            );
        }
        assert!(
            seen[1].target().contains("?fieldType=TXT"),
            "a query is signed too"
        );
        assert!(seen[3].target().starts_with("DELETE "));
    }

    #[tokio::test]
    async fn retracting_what_is_absent_changes_nothing() {
        let stub = Stub::start(vec![time(), canned(200, json!([]))]).await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 2, "no refresh without a change");
    }

    #[tokio::test]
    async fn a_refusal_quotes_ovh() {
        let stub = Stub::start(vec![
            time(),
            canned(
                403,
                json!({"errorCode": "INVALID_SIGNATURE", "message": "Invalid signature"}),
            ),
        ])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("Invalid signature"), "{error}");
    }

    #[tokio::test]
    async fn an_unusable_answer_is_refused() {
        let many: Vec<u64> = (0..=MAX_RECORDS as u64).collect();
        for (script, expected) in [
            (
                vec![canned(200, json!("noon"))],
                "did not answer with a time",
            ),
            (
                vec![time(), canned(200, json!({}))],
                "not answer with a list",
            ),
            (vec![time(), canned(200, json!(["x"]))], "not a number"),
            (vec![time(), canned(200, json!(many))], "more than 50"),
        ] {
            let stub = Stub::start(script).await;
            let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[tokio::test]
    async fn a_name_outside_the_zone_costs_no_request() {
        let stub = Stub::start(vec![]).await;
        super::super::stub::assert_refused_outside_the_zone(&updater(&stub), &stub, false).await;
    }
}
