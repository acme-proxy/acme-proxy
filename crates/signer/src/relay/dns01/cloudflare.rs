//! Cloudflare's DNS API, for a zone on Cloudflare's own nameservers, which take
//! no RFC 2136 update and know no TSIG key.
//!
//! Derived from PR #53's provider, whose shape is kept: a scoped API token in
//! `Authorization: Bearer` (never the legacy global key, which authenticates
//! the whole *account*), publish as one `POST`, retraction as a listing of the
//! name's TXT records followed by a `DELETE` of each id whose content is this
//! value — Cloudflare names a record by id, and matching by content is what
//! keeps the trait's retract-by-value promise.
//!
//! ## Two traps
//!
//! - **The envelope, not the status, is the verdict.** Cloudflare answers with
//!   `{success, errors, result}`, and a `200` whose `success` is `false` is a
//!   refusal: reading the status alone would report a record that does not
//!   exist as published.
//! - **The content may come back quoted.** Cloudflare stores TXT content in
//!   zone-file form and may list a value sent bare as `"value"`. Every
//!   comparison goes through [`txt_eq`]; a plain `==` would never find this
//!   server's own record, failing the retry check below and leaving every
//!   record behind on cleanup. The value is sent bare, as certbot's plugin
//!   does, which Cloudflare serves as one character-string either way.
//!
//! ## A publish that is refused may still have happened
//!
//! A retry of a publish whose answer was lost in transit, and a concurrent
//! order for the same name and value, both meet Cloudflare declining to hold a
//! second identical record. What the relay needs is the value at the name, so
//! on a refusal the listing is consulted — except on `401`/`403`, where the
//! credential that was refused cannot be the one to explain it, and a second
//! error would only bury the first.

use async_trait::async_trait;
use hickory_proto::rr::Name;
use hyper::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::debug;
use url::Url;

use acme_proxy_core::config::CloudflareConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, MAX_PAGES, RECORD_TTL, Response, Secret};
use super::{DnsUpdater, bare, check_in_zone, txt_eq, zone_name};

const API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Records asked for per page: Cloudflare's maximum, so the common case — a
/// challenge name with one or two values — is one request.
const PAGE_SIZE: u32 = 100;

#[derive(Debug, Deserialize)]
struct DnsRecord {
    id: String,
    content: String,
}

#[derive(Debug)]
pub(crate) struct CloudflareUpdater {
    base: String,
    zone_id: String,
    zone: Name,
    token: Secret,
    client: ApiClient,
}

impl CloudflareUpdater {
    pub(crate) fn from_config(cfg: &CloudflareConfig, outbound: Outbound) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, API_BASE)
    }

    #[cfg(test)]
    fn at_base(cfg: &CloudflareConfig, base: &str) -> anyhow::Result<Self> {
        Self::build(cfg, super::stub::outbound(), base)
    }

    fn build(cfg: &CloudflareConfig, outbound: Outbound, base: &str) -> anyhow::Result<Self> {
        let token = Secret::from_config(
            &cfg.api_token,
            &cfg.api_token_file,
            "signer.relay.dns01.cloudflare.api_token",
        )?;
        // Concatenated into every path, so held to the shape Cloudflare gives
        // it: an id with a `/` in it would address another resource with the
        // same token.
        let zone_id = api::path_segment(
            &cfg.zone_id,
            "signer.relay.dns01.cloudflare.zone_id",
            |c| c.is_ascii_hexdigit(),
            "a Cloudflare zone id (32 hexadecimal digits)",
        )?
        .to_ascii_lowercase();
        if zone_id.len() != 32 {
            anyhow::bail!(
                "signer.relay.dns01.cloudflare.zone_id ({zone_id}) is not a Cloudflare zone id \
                 (32 hexadecimal digits)"
            );
        }
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.cloudflare.zone")?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            zone_id,
            zone,
            token,
            client: ApiClient::new(outbound),
        })
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }

    fn records_url(&self) -> String {
        format!("{}/zones/{}/dns_records", self.base, self.zone_id)
    }

    /// One request, answered with the envelope once both the status and
    /// Cloudflare's own `success` agree that it worked. The status travels with
    /// a refusal, for the `401`/`403` rule above.
    async fn call(
        &self,
        method: Method,
        url: &Url,
        body: Option<Value>,
    ) -> Result<Value, (Option<StatusCode>, String)> {
        let authorization = format!("Bearer {}", self.token.expose());
        let answer = self
            .client
            .send(
                method,
                url,
                &[("authorization", &authorization)],
                body.map(|document| ("application/json", document.to_string().into_bytes())),
            )
            .await
            .map_err(|error| (None, error))?;
        let refused = |answer: &Response| {
            (
                Some(answer.status),
                format!(
                    "{url} answered {}: {}",
                    answer.status,
                    refusal_detail(answer)
                ),
            )
        };
        if !answer.status.is_success() {
            return Err(refused(&answer));
        }
        let document = answer.json(url).map_err(|error| (None, error))?;
        if document.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(refused(&answer));
        }
        Ok(document)
    }

    /// The TXT records at `name` (bare), across every page Cloudflare reports.
    async fn list_txt(&self, name: &str) -> Result<Vec<DnsRecord>, String> {
        let mut records = Vec::new();
        for page in 1..=MAX_PAGES {
            let url = Url::parse_with_params(
                &self.records_url(),
                &[
                    ("type", "TXT"),
                    ("name", name),
                    ("per_page", &PAGE_SIZE.to_string()),
                    ("page", &page.to_string()),
                ],
            )
            .map_err(|error| format!("{}: {error}", self.records_url()))?;
            let answer = self
                .call(Method::GET, &url, None)
                .await
                .map_err(|(_, error)| error)?;
            let listed = answer["result"]
                .as_array()
                .ok_or_else(|| format!("{url} named no `result` array"))?;
            for entry in listed {
                records
                    .push(serde_json::from_value(entry.clone()).map_err(|error| {
                        format!("{url} returned an unreadable record: {error}")
                    })?);
            }
            // `total_pages` is in the reference's example but not its schema,
            // and absent under cursor paging: without it, a short page is the
            // last.
            let last = match answer["result_info"]["total_pages"].as_u64() {
                Some(total_pages) => u64::from(page) >= total_pages,
                None => listed.len() < PAGE_SIZE as usize,
            };
            if listed.is_empty() || last {
                return Ok(records);
            }
        }
        Err(format!(
            "{} lists more than {MAX_PAGES} pages of TXT records at {name}; refusing to walk them",
            self.records_url()
        ))
    }
}

#[async_trait]
impl DnsUpdater for CloudflareUpdater {
    fn provider(&self) -> &'static str {
        "cloudflare"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = bare(&check_in_zone(&self.zone, name)?);
        let url = Url::parse(&self.records_url()).map_err(|error| error.to_string())?;
        let body = json!({"type": "TXT", "name": name, "content": value, "ttl": RECORD_TTL});
        let refusal = match self.call(Method::POST, &url, Some(body)).await {
            Ok(_) => return Ok(()),
            Err((Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN), refusal)) => {
                return Err(refusal);
            }
            Err((_, refusal)) => refusal,
        };
        match self.list_txt(&name).await {
            Ok(found) if found.iter().any(|record| txt_eq(&record.content, value)) => {
                debug!(
                    event = "signer_relay_dns_01_record_found",
                    outcome = "success",
                    provider = "cloudflare",
                    name = %name,
                    refusal = %refusal,
                );
                Ok(())
            }
            Ok(_) => Err(format!(
                "{refusal}; and {name} carries no such value now, so the record was not published"
            )),
            // Claiming the record is absent here would be a guess that reads
            // like a finding: both failures are the operator's to see.
            Err(check) => Err(format!(
                "{refusal}; and the check for whether it exists anyway failed: {check}"
            )),
        }
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = bare(&check_in_zone(&self.zone, name)?);
        for record in self.list_txt(&name).await? {
            if !txt_eq(&record.content, value) {
                continue;
            }
            // The id came from the API; it still goes through `Url`, so a
            // hostile listing cannot steer the `DELETE` off this collection.
            let mut url = Url::parse(&self.records_url()).map_err(|error| error.to_string())?;
            url.path_segments_mut()
                .map_err(|()| format!("{} cannot take a record id", self.records_url()))?
                .push(&record.id);
            match self.call(Method::DELETE, &url, None).await {
                // Gone between the listing and the call: already what was asked.
                Ok(_) | Err((Some(StatusCode::NOT_FOUND), _)) => {}
                Err((_, error)) => return Err(error),
            }
        }
        Ok(())
    }
}

/// Cloudflare's own words about a refusal: its `errors` array, `code: message`
/// each (operators search Cloudflare's docs by the code), or the body's start
/// when the answer was not the envelope at all.
fn refusal_detail(answer: &Response) -> String {
    let joined = serde_json::from_slice::<Value>(&answer.body)
        .ok()
        .and_then(|document| {
            Some(
                document["errors"]
                    .as_array()?
                    .iter()
                    .filter_map(|error| {
                        let message = error["message"].as_str()?;
                        Some(match error["code"].as_u64() {
                            Some(code) => format!("{code}: {message}"),
                            None => message.to_string(),
                        })
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })
        .unwrap_or_default();
    if joined.is_empty() {
        answer.excerpt()
    } else {
        api::quoted(&joined)
    }
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Stub, json as canned, text};
    use super::*;

    const TOKEN: &str = "cf-sentinel-token";
    const ZONE_ID: &str = "0123456789abcdef0123456789abcdef";
    const NAME: &str = "_acme-challenge.example.com.";

    fn config() -> CloudflareConfig {
        CloudflareConfig {
            api_token: TOKEN.to_string(),
            api_token_file: String::new(),
            zone: "example.com".to_string(),
            zone_id: ZONE_ID.to_string(),
        }
    }

    fn ok(result: Value) -> super::super::stub::Canned {
        canned(
            200,
            json!({"success": true, "errors": [], "messages": [], "result": result}),
        )
    }

    fn page(result: Value, total_pages: u64) -> super::super::stub::Canned {
        canned(
            200,
            json!({"success": true, "errors": [], "result": result,
                   "result_info": {"total_pages": total_pages}}),
        )
    }

    fn refused(status: u16, code: u64, message: &str) -> super::super::stub::Canned {
        canned(
            status,
            json!({"success": false, "errors": [{"code": code, "message": message}]}),
        )
    }

    async fn updater(stub: &Stub) -> CloudflareUpdater {
        CloudflareUpdater::at_base(&config(), &stub.base("/client/v4")).unwrap()
    }

    #[test]
    fn a_well_formed_config_builds_and_hides_its_token() {
        let updater =
            CloudflareUpdater::from_config(&config(), super::super::stub::outbound()).unwrap();
        assert_eq!(
            updater.records_url(),
            format!("{API_BASE}/zones/{ZONE_ID}/dns_records")
        );
        let rendered = format!("{updater:?}");
        assert!(!rendered.contains(TOKEN), "{rendered}");
    }

    #[test]
    fn every_unusable_field_is_a_startup_error() {
        type Breaker = fn(&mut CloudflareConfig);
        let cases: Vec<(&str, Breaker)> = vec![
            ("api_token is not set", |c| c.api_token = String::new()),
            ("api_token contains whitespace", |c| {
                c.api_token = "line1\nline2".into();
            }),
            ("zone_id is not set", |c| c.zone_id = String::new()),
            ("zone_id (../x) is not", |c| c.zone_id = "../x".into()),
            ("zone_id (abc) is not", |c| c.zone_id = "abc".into()),
            ("zone is not set", |c| c.zone = String::new()),
            ("zone (a/b) is not a DNS name", |c| c.zone = "a/b".into()),
        ];
        for (expected, break_it) in cases {
            let mut cfg = config();
            break_it(&mut cfg);
            let error = CloudflareUpdater::from_config(&cfg, super::super::stub::outbound())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("signer.relay.dns01.cloudflare.{expected}")),
                "expected {expected:?} in: {error}"
            );
        }
    }

    #[test]
    fn the_token_may_come_from_a_file_and_the_zone_id_any_case() {
        let dir = acme_proxy_core::testutil::TempDir::new("cf-token");
        let path = dir.path().join("token");
        std::fs::write(&path, "from-file\n").unwrap();
        let mut cfg = config();
        cfg.api_token = String::new();
        cfg.api_token_file = path.to_str().unwrap().to_string();
        cfg.zone_id = ZONE_ID.to_ascii_uppercase();
        let updater = CloudflareUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
        assert_eq!(updater.token.expose(), "from-file");
        assert_eq!(updater.zone_id, ZONE_ID);
    }

    /// The request on the wire: the path Cloudflare routes on, the header it
    /// authenticates with, and the body fields it requires — the name without
    /// its trailing dot, which Cloudflare refuses.
    #[tokio::test]
    async fn a_publish_posts_one_txt_record() {
        let stub = Stub::start(vec![ok(json!({"id": "rec-1"}))]).await;
        updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap();
        let seen = stub.requests();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].target(),
            format!("POST /client/v4/zones/{ZONE_ID}/dns_records")
        );
        assert_eq!(
            seen[0].header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            seen[0].json(),
            json!({"type": "TXT", "name": "_acme-challenge.example.com",
                   "content": "digest", "ttl": RECORD_TTL})
        );
    }

    #[tokio::test]
    async fn a_name_outside_the_zone_costs_no_request() {
        let stub = Stub::start(vec![]).await;
        super::super::stub::assert_refused_outside_the_zone(&updater(&stub).await, &stub, false)
            .await;
    }

    /// A publish lost in transport (the record may have landed before the
    /// connection broke) is checked like a refusal: the value found means
    /// success, and a check that fails too reports both failures.
    #[tokio::test]
    async fn a_publish_lost_in_transport_is_checked() {
        use super::super::stub::broken;
        let found = json!([{"id": "rec-1", "content": "\"digest\""}]);
        let stub = Stub::start(vec![broken(), ok(found)]).await;
        updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap();
        stub.assert_spent();

        let stub = Stub::start(vec![broken(), broken()]).await;
        let error = updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(
            error.contains("the check for whether it exists anyway failed"),
            "{error}"
        );
        assert!(error.starts_with("POST "), "{error}");
    }

    /// A refusal names Cloudflare's code and is followed by one check, which
    /// finds nothing: the record really was not published.
    #[tokio::test]
    async fn a_refusal_names_cloudflares_error() {
        let stub = Stub::start(vec![refused(400, 1003, "Invalid request"), ok(json!([]))]).await;
        let error = updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("1003: Invalid request"), "{error}");
        assert!(error.contains("so the record was not published"), "{error}");
        assert_eq!(stub.requests().len(), 2);
    }

    /// An error Cloudflare gives no `code` is quoted by its message alone.
    #[tokio::test]
    async fn a_refusal_without_a_code_quotes_its_message() {
        let stub = Stub::start(vec![
            canned(
                400,
                json!({"success": false, "errors": [{"message": "Malformed request"}]}),
            ),
            ok(json!([])),
        ])
        .await;
        let error = updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(
            error.contains("400 Bad Request: Malformed request"),
            "{error}"
        );
        stub.assert_spent();
    }

    /// A `200` whose `success` is `false` is a refusal.
    #[tokio::test]
    async fn an_envelope_saying_failure_is_a_failure() {
        let stub = Stub::start(vec![refused(200, 1061, "Already exists"), ok(json!([]))]).await;
        let error = updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("1061: Already exists"), "{error}");
    }

    /// The retry case: the value is already at the name — bare or quoted, as
    /// Cloudflare may list it — so the record the relay needs exists.
    #[tokio::test]
    async fn a_record_already_there_counts_as_published_in_either_spelling() {
        for content in ["digest", "\"digest\""] {
            let stub = Stub::start(vec![
                refused(400, 81058, "An identical record already exists."),
                ok(json!([{"id": "rec-1", "content": content}])),
            ])
            .await;
            updater(&stub)
                .await
                .upsert_txt(NAME, "digest")
                .await
                .unwrap_or_else(|error| panic!("{content}: {error}"));
            let listing = stub.requests()[1].target();
            assert!(listing.starts_with("GET "), "{listing}");
            assert!(listing.contains("type=TXT"), "{listing}");
            assert!(
                listing.contains("name=_acme-challenge.example.com"),
                "{listing}"
            );
        }
    }

    /// A rejected credential cannot explain itself: no second request, and the
    /// refusal is reported as it came.
    #[tokio::test]
    async fn a_rejected_token_is_not_followed_by_a_check() {
        for status in [401, 403] {
            let stub = Stub::start(vec![refused(status, 10000, "Authentication error")]).await;
            let error = updater(&stub)
                .await
                .upsert_txt(NAME, "digest")
                .await
                .unwrap_err();
            assert!(error.contains("10000: Authentication error"), "{error}");
            assert!(!error.contains(TOKEN), "{error}");
            assert_eq!(stub.requests().len(), 1, "{status}");
        }
    }

    #[tokio::test]
    async fn a_refusal_the_check_cannot_explain_is_reported_whole() {
        let stub = Stub::start(vec![
            refused(400, 1003, "Invalid"),
            refused(503, 1001, "Service unavailable"),
        ])
        .await;
        let error = updater(&stub)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("1003: Invalid"), "{error}");
        assert!(error.contains("1001: Service unavailable"), "{error}");
        assert!(error.contains("the check for whether it exists anyway failed"));
    }

    /// Retraction deletes the ids holding this value — in either spelling —
    /// and leaves every other value at the name.
    #[tokio::test]
    async fn a_retraction_deletes_only_its_own_value() {
        let stub = Stub::start(vec![
            ok(json!([
                {"id": "rec-1", "content": "\"digest\""},
                {"id": "rec-2", "content": "another-orders-value"},
                {"id": "rec-3", "content": "digest"},
            ])),
            ok(json!({"id": "rec-1"})),
            ok(json!({"id": "rec-3"})),
        ])
        .await;
        updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        let targets = stub.targets();
        assert_eq!(targets.len(), 3);
        assert_eq!(
            targets[1],
            format!("DELETE /client/v4/zones/{ZONE_ID}/dns_records/rec-1")
        );
        assert_eq!(
            targets[2],
            format!("DELETE /client/v4/zones/{ZONE_ID}/dns_records/rec-3")
        );
    }

    /// A record gone between the listing and its `DELETE` (`404`) is already
    /// what was asked; any other refusal of the `DELETE` is an error.
    #[tokio::test]
    async fn a_delete_finding_nothing_passes_and_a_refused_one_fails() {
        let stub = Stub::start(vec![
            ok(json!([
                {"id": "rec-1", "content": "digest"},
                {"id": "rec-2", "content": "digest"},
            ])),
            refused(404, 81044, "Record does not exist."),
            refused(403, 10000, "Authentication error"),
        ])
        .await;
        let error = updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("10000: Authentication error"), "{error}");
        assert!(!error.contains("81044"), "{error}");
    }

    /// A listing that names no page count is walked until a page comes back
    /// short.
    #[tokio::test]
    async fn a_listing_without_a_page_count_is_walked_to_a_short_page() {
        let full: Vec<Value> = (0..PAGE_SIZE)
            .map(|n| json!({"id": format!("other-{n}"), "content": "theirs"}))
            .collect();
        let stub = Stub::start(vec![
            ok(json!(full)),
            ok(json!([{"id": "rec-1", "content": "digest"}])),
            ok(json!({"id": "rec-1"})),
        ])
        .await;
        updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        let targets = stub.targets();
        assert_eq!(targets.len(), 3, "{targets:?}");
        assert!(targets[1].ends_with("page=2"), "{}", targets[1]);
    }

    #[tokio::test]
    async fn retracting_what_is_absent_is_not_an_error() {
        let stub = Stub::start(vec![ok(json!([]))]).await;
        updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        assert_eq!(stub.requests().len(), 1);
    }

    /// An id from the listing is a path *segment*: one with a `/` in it is
    /// escaped, never followed.
    #[tokio::test]
    async fn a_hostile_record_id_stays_inside_the_collection() {
        let stub = Stub::start(vec![
            ok(json!([{"id": "../../../user/tokens", "content": "digest"}])),
            ok(json!({})),
        ])
        .await;
        updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        let deletion = &stub.targets()[1];
        assert!(
            deletion.starts_with(&format!("DELETE /client/v4/zones/{ZONE_ID}/dns_records/")),
            "{deletion}"
        );
        assert!(deletion.contains("%2F"), "{deletion}");
    }

    #[tokio::test]
    async fn a_listing_is_walked_to_its_last_page() {
        let stub = Stub::start(vec![
            page(json!([{"id": "rec-1", "content": "other"}]), 2),
            page(json!([{"id": "rec-2", "content": "digest"}]), 2),
            ok(json!({})),
        ])
        .await;
        updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        let targets = stub.targets();
        assert!(targets[1].contains("page=2"), "{}", targets[1]);
        assert!(targets[2].ends_with("/dns_records/rec-2"), "{}", targets[2]);
    }

    #[tokio::test]
    async fn a_listing_that_never_ends_is_refused() {
        let endless = (1..=MAX_PAGES)
            .map(|n| page(json!([{"id": format!("rec-{n}"), "content": "other"}]), 99))
            .collect();
        let stub = Stub::start(endless).await;
        let error = updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("more than 10 pages"), "{error}");
    }

    #[tokio::test]
    async fn an_unreadable_listing_is_named() {
        for (answer, expected) in [
            (ok(json!([{"name": "x"}])), "unreadable record"),
            (ok(json!({"not": "an array"})), "no `result` array"),
            (
                text(200, "application/json", "definitely not JSON"),
                "unreadable JSON",
            ),
        ] {
            let stub = Stub::start(vec![answer]).await;
            let error = updater(&stub)
                .await
                .delete_txt(NAME, "digest")
                .await
                .unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    /// A page where the envelope belongs: what did arrive is quoted.
    #[tokio::test]
    async fn a_non_json_refusal_quotes_what_arrived() {
        let stub = Stub::start(vec![text(502, "text/html", "<html>Bad gateway</html>")]).await;
        let error = updater(&stub)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("502"), "{error}");
        assert!(error.contains("Bad gateway"), "{error}");
    }
}
