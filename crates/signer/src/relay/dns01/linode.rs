//! Linode's (Akamai Cloud's) domains API: a bearer token, records named by id.
//!
//! The zone is addressed by its numeric `domain_id`. A publish is one `POST`
//! with a name relative to the zone; a retraction walks the domain's records,
//! keeps the TXT records at this name holding this value, and deletes each.
//!
//! **Linode is slow to serve a change**: its nameservers pick records up on a
//! schedule, and certbot's plugin waits two minutes by default. Its minimum
//! TTL is also 300 seconds, which this provider uses. Configure
//! `signer.relay.dns01.propagation` with `mode = "delay"` and a `delay` of at
//! least `120s`, and raise `signer.relay.poll_timeout` above it.

use async_trait::async_trait;
use hickory_proto::rr::Name;
use hyper::Method;
use serde_json::{Value, json};

use acme_proxy_core::config::LinodeConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, MAX_PAGES, Secret};
use super::{DnsUpdater, bare, check_in_zone, relative_name, txt_eq, zone_name};

const API_BASE: &str = "https://api.linode.com/v4";
const PAGE_SIZE: u32 = 500;
/// Linode's floor: a lower `ttl_sec` is rounded up to it anyway.
const RECORD_TTL: u32 = 300;
const REFUSAL: &[&str] = &["/errors/0/reason"];

#[derive(Debug)]
pub(crate) struct LinodeUpdater {
    /// `…/domains/<id>/records`.
    records: String,
    zone: Name,
    token: Secret,
    client: ApiClient,
}

impl LinodeUpdater {
    pub(crate) fn from_config(cfg: &LinodeConfig, outbound: Outbound) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, API_BASE)
    }

    #[cfg(test)]
    fn at_base(cfg: &LinodeConfig, base: &str) -> anyhow::Result<Self> {
        Self::build(cfg, super::stub::outbound(), base)
    }

    fn build(cfg: &LinodeConfig, outbound: Outbound, base: &str) -> anyhow::Result<Self> {
        let token = Secret::from_config(
            &cfg.api_token,
            &cfg.api_token_file,
            "signer.relay.dns01.linode.api_token",
        )?;
        let domain_id = api::path_segment(
            &cfg.domain_id,
            "signer.relay.dns01.linode.domain_id",
            |c| c.is_ascii_digit(),
            "a Linode domain id (a number)",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.linode.zone")?;
        let records = api::url_with(base, &["domains", &domain_id, "records"])
            .map_err(anyhow::Error::msg)?
            .to_string();
        Ok(Self {
            records,
            zone,
            token,
            client: ApiClient::new(outbound),
        })
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }

    async fn call(
        &self,
        method: Method,
        url: &url::Url,
        body: Option<Value>,
    ) -> Result<Value, String> {
        self.client
            .bearer_json(&self.token, method, url, body, REFUSAL)
            .await
    }
}

#[async_trait]
impl DnsUpdater for LinodeUpdater {
    fn provider(&self) -> &'static str {
        "linode"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let body = json!({
            "type": "TXT",
            "name": relative_name(&self.zone, &name),
            "target": value,
            "ttl_sec": RECORD_TTL,
        });
        let url = api::url_with(&self.records, &[])?;
        self.call(Method::POST, &url, Some(body)).await?;
        Ok(())
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let relative = relative_name(&self.zone, &name);
        let full = bare(&name);
        let mut ids = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut url = api::url_with(&self.records, &[])?;
            url.query_pairs_mut()
                .append_pair("page", &page.to_string())
                .append_pair("page_size", &PAGE_SIZE.to_string());
            let answer = self.call(Method::GET, &url, None).await?;
            let listed = answer["data"]
                .as_array()
                .ok_or_else(|| format!("{url} named no `data` array"))?;
            for record in listed {
                let ours = record["type"] == "TXT"
                    // Relative is what Linode takes; its reference does not say
                    // what it lists, so the full name counts too.
                    && record["name"].as_str().is_some_and(|name| {
                        name.eq_ignore_ascii_case(&relative)
                            || name.trim_end_matches('.').eq_ignore_ascii_case(&full)
                    })
                    && record["target"]
                        .as_str()
                        .is_some_and(|target| txt_eq(target, value));
                if ours {
                    let id = record["id"]
                        .as_u64()
                        .ok_or_else(|| format!("{url} listed a record with no numeric id"))?;
                    ids.push(id.to_string());
                }
            }
            if u64::from(page) >= answer["pages"].as_u64().unwrap_or(1) {
                for id in &ids {
                    let url = api::url_with(&self.records, &[id])?;
                    self.call(Method::DELETE, &url, None).await?;
                }
                return Ok(());
            }
        }
        Err(format!(
            "{} lists more than {MAX_PAGES} pages of records; refusing to walk them",
            self.records
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Stub, json as canned};
    use super::*;

    const TOKEN: &str = "linode-sentinel-token";
    const NAME: &str = "_acme-challenge.example.com.";

    fn config() -> LinodeConfig {
        LinodeConfig {
            api_token: TOKEN.to_string(),
            api_token_file: String::new(),
            domain_id: "1234".to_string(),
            zone: "example.com".to_string(),
        }
    }

    fn updater(stub: &Stub) -> LinodeUpdater {
        LinodeUpdater::at_base(&config(), &stub.base("/v4")).unwrap()
    }

    fn page(records: Value, page: u64, pages: u64) -> super::super::stub::Canned {
        canned(200, json!({"data": records, "page": page, "pages": pages}))
    }

    /// Every secret can come from its `*_file` alone, trimmed of its newline,
    /// and lands in the field it names.
    #[test]
    fn the_secrets_can_come_from_files() {
        let dir = acme_proxy_core::testutil::TempDir::new("linode-files");
        let mut cfg = config();
        cfg.api_token.clear();
        cfg.api_token_file = super::super::stub::secret_file(&dir, "token", "from-file");
        let updater = LinodeUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
        assert_eq!(updater.token.expose(), "from-file");
    }

    #[test]
    fn an_unusable_config_is_a_startup_error() {
        for (break_it, expected) in [
            (
                (|c: &mut LinodeConfig| c.domain_id = "12/34".into()) as fn(&mut LinodeConfig),
                "linode.domain_id (12/34) is not a Linode domain id",
            ),
            (|c| c.domain_id.clear(), "linode.domain_id is not set"),
            (|c| c.api_token.clear(), "linode.api_token is not set"),
            (|c| c.zone.clear(), "linode.zone is not set"),
        ] {
            let mut cfg = config();
            break_it(&mut cfg);
            let error = LinodeUpdater::from_config(&cfg, super::super::stub::outbound())
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[tokio::test]
    async fn a_publish_posts_a_relative_name_at_linodes_ttl() {
        let stub = Stub::start(vec![canned(200, json!({"id": 9}))]).await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let seen = &stub.requests()[0];
        assert_eq!(seen.target(), "POST /v4/domains/1234/records");
        assert_eq!(
            seen.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            seen.json(),
            json!({"type": "TXT", "name": "_acme-challenge", "target": "digest", "ttl_sec": 300})
        );
    }

    #[tokio::test]
    async fn a_refusal_quotes_linode() {
        let stub = Stub::start(vec![canned(
            400,
            json!({"errors": [{"reason": "Invalid target", "field": "target"}]}),
        )])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("Invalid target"), "{error}");
    }

    /// Only TXT records at this name holding this value, across pages.
    #[tokio::test]
    async fn a_retraction_deletes_only_its_own_records() {
        let stub = Stub::start(vec![
            page(
                json!([
                    {"id": 1, "type": "TXT", "name": "_acme-challenge", "target": "digest"},
                    {"id": 2, "type": "TXT", "name": "_acme-challenge", "target": "theirs"},
                    {"id": 3, "type": "TXT", "name": "other", "target": "digest"},
                ]),
                1,
                2,
            ),
            page(
                json!([
                    {"id": 4, "type": "CNAME", "name": "_acme-challenge", "target": "digest"},
                    {"id": 5, "type": "TXT", "name": "_ACME-challenge", "target": "\"digest\""},
                    {"id": 6, "type": "TXT", "name": "_acme-challenge.example.com", "target": "digest"},
                ]),
                2,
                2,
            ),
            canned(200, json!({})),
            canned(200, json!({})),
            canned(200, json!({})),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(
            targets[0],
            "GET /v4/domains/1234/records?page=1&page_size=500"
        );
        assert_eq!(targets[2], "DELETE /v4/domains/1234/records/1");
        assert_eq!(targets[3], "DELETE /v4/domains/1234/records/5");
        assert_eq!(targets[4], "DELETE /v4/domains/1234/records/6");
        assert_eq!(targets.len(), 5);
    }

    /// A record gone between the listing and its `DELETE` (`404`) is already
    /// what was asked; any other refusal of the `DELETE` is an error.
    #[tokio::test]
    async fn a_delete_finding_nothing_passes_and_a_refused_one_fails() {
        let stub = Stub::start(vec![
            page(
                json!([
                    {"id": 1, "type": "TXT", "name": "_acme-challenge", "target": "digest"},
                    {"id": 2, "type": "TXT", "name": "_acme-challenge", "target": "digest"},
                ]),
                1,
                1,
            ),
            canned(404, json!({"errors": [{"reason": "Not found"}]})),
            canned(403, json!({"errors": [{"reason": "read-only token"}]})),
        ])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("read-only token"), "{error}");
        assert!(!error.contains("Not found"), "{error}");
    }

    #[tokio::test]
    async fn an_unusable_listing_is_refused() {
        let endless = (1..=u64::from(MAX_PAGES))
            .map(|n| page(json!([]), n, 99))
            .collect();
        for (script, expected) in [
            (endless, "more than 10 pages"),
            (vec![canned(200, json!({}))], "no `data` array"),
            (
                vec![page(
                    json!([{"type": "TXT", "name": "_acme-challenge", "target": "digest"}]),
                    1,
                    1,
                )],
                "no numeric id",
            ),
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
