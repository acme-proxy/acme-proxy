//! DigitalOcean's domains API: a bearer token, records named by id.
//!
//! A publish is one `POST`. DigitalOcean holds duplicate records without
//! complaint, so a retried publish may leave two copies of one value; a
//! retraction lists the name's TXT records and deletes **every** id holding
//! this value, which removes both. Records are created with a name relative
//! to the zone (`@` for the apex) and listed by their full name.

use async_trait::async_trait;
use hickory_proto::rr::Name;
use hyper::Method;
use serde_json::{Value, json};

use acme_proxy_core::config::DigitalOceanConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, MAX_PAGES, RECORD_TTL, Secret};
use super::{DnsUpdater, bare, check_in_zone, relative_name, txt_eq, zone_name};

const API_BASE: &str = "https://api.digitalocean.com/v2";
const PAGE_SIZE: u32 = 200;
/// Where DigitalOcean puts its words about a refusal.
const REFUSAL: &[&str] = &["/message", "/id"];

#[derive(Debug)]
pub(crate) struct DigitalOceanUpdater {
    /// `…/domains/<zone>/records`.
    records: String,
    zone: Name,
    token: Secret,
    client: ApiClient,
}

impl DigitalOceanUpdater {
    pub(crate) fn from_config(
        cfg: &DigitalOceanConfig,
        outbound: Outbound,
    ) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, API_BASE)
    }

    #[cfg(test)]
    fn at_base(cfg: &DigitalOceanConfig, base: &str) -> anyhow::Result<Self> {
        Self::build(cfg, super::stub::outbound(), base)
    }

    fn build(cfg: &DigitalOceanConfig, outbound: Outbound, base: &str) -> anyhow::Result<Self> {
        let token = Secret::from_config(
            &cfg.api_token,
            &cfg.api_token_file,
            "signer.relay.dns01.digitalocean.api_token",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.digitalocean.zone")?;
        let records = api::url_with(base, &["domains", &bare(&zone), "records"])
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
impl DnsUpdater for DigitalOceanUpdater {
    fn provider(&self) -> &'static str {
        "digitalocean"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let relative = relative_name(&self.zone, &name);
        let body = json!({
            "type": "TXT",
            "name": if relative.is_empty() { "@" } else { relative.as_str() },
            "data": value,
            "ttl": RECORD_TTL,
        });
        let url = api::url_with(&self.records, &[])?;
        self.call(Method::POST, &url, Some(body)).await?;
        Ok(())
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = bare(&check_in_zone(&self.zone, name)?);
        let mut ids = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut url = api::url_with(&self.records, &[])?;
            url.query_pairs_mut()
                .append_pair("type", "TXT")
                .append_pair("name", &name)
                .append_pair("per_page", &PAGE_SIZE.to_string())
                .append_pair("page", &page.to_string());
            let answer = self.call(Method::GET, &url, None).await?;
            let listed = answer["domain_records"]
                .as_array()
                .ok_or_else(|| format!("{url} named no `domain_records` array"))?;
            for record in listed {
                if record["data"]
                    .as_str()
                    .is_some_and(|data| txt_eq(data, value))
                {
                    let id = record["id"]
                        .as_u64()
                        .ok_or_else(|| format!("{url} listed a record with no numeric id"))?;
                    ids.push(id.to_string());
                }
            }
            if answer["links"]["pages"]["next"].as_str().is_none() {
                for id in &ids {
                    let url = api::url_with(&self.records, &[id])?;
                    self.call(Method::DELETE, &url, None).await?;
                }
                return Ok(());
            }
        }
        Err(format!(
            "{} lists more than {MAX_PAGES} pages of TXT records at {name}; refusing to walk them",
            self.records
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Stub, json as canned};
    use super::*;

    const TOKEN: &str = "do-sentinel-token";
    const NAME: &str = "_acme-challenge.www.example.com.";

    fn config() -> DigitalOceanConfig {
        DigitalOceanConfig {
            api_token: TOKEN.to_string(),
            api_token_file: String::new(),
            zone: "example.com".to_string(),
        }
    }

    fn updater(stub: &Stub) -> DigitalOceanUpdater {
        DigitalOceanUpdater::at_base(&config(), &stub.base("/v2")).unwrap()
    }

    fn page(records: Value, next: bool) -> super::super::stub::Canned {
        let links = if next {
            json!({"pages": {"next": "https://api.digitalocean.com/v2/x?page=2"}})
        } else {
            json!({})
        };
        canned(200, json!({"domain_records": records, "links": links}))
    }

    /// Every secret can come from its `*_file` alone, trimmed of its newline,
    /// and lands in the field it names.
    #[test]
    fn the_secrets_can_come_from_files() {
        let dir = acme_proxy_core::testutil::TempDir::new("digitalocean-files");
        let mut cfg = config();
        cfg.api_token.clear();
        cfg.api_token_file = super::super::stub::secret_file(&dir, "token", "from-file");
        let updater =
            DigitalOceanUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
        assert_eq!(updater.token.expose(), "from-file");
    }

    #[test]
    fn an_unusable_config_is_a_startup_error_and_the_token_never_renders() {
        let mut cfg = config();
        cfg.api_token.clear();
        let error = DigitalOceanUpdater::from_config(&cfg, super::super::stub::outbound())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("digitalocean.api_token is not set"),
            "{error}"
        );
        let mut cfg = config();
        cfg.zone = "a/b".into();
        let error = DigitalOceanUpdater::from_config(&cfg, super::super::stub::outbound())
            .unwrap_err()
            .to_string();
        assert!(error.contains("digitalocean.zone (a/b)"), "{error}");
        let updater =
            DigitalOceanUpdater::from_config(&config(), super::super::stub::outbound()).unwrap();
        assert!(!format!("{updater:?}").contains(TOKEN));
    }

    /// The name is relative to the zone; the apex is `@`.
    #[tokio::test]
    async fn a_publish_posts_a_relative_name() {
        let stub = Stub::start(vec![
            canned(201, json!({"domain_record": {"id": 1}})),
            canned(201, json!({"domain_record": {"id": 2}})),
        ])
        .await;
        let updater = updater(&stub);
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.upsert_txt("example.com.", "apex").await.unwrap();
        let seen = stub.requests();
        assert_eq!(seen[0].target(), "POST /v2/domains/example.com/records");
        assert_eq!(
            seen[0].header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            seen[0].json(),
            json!({"type": "TXT", "name": "_acme-challenge.www", "data": "digest", "ttl": 60})
        );
        assert_eq!(seen[1].json()["name"], "@");
    }

    #[tokio::test]
    async fn a_refusal_quotes_digitalocean() {
        let stub = Stub::start(vec![canned(
            401,
            json!({"id": "unauthorized", "message": "Unable to authenticate you"}),
        )])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("401"), "{error}");
        assert!(error.contains("Unable to authenticate you"), "{error}");
        assert!(!error.contains(TOKEN), "{error}");
    }

    /// Every id holding the value goes — duplicates from a retried publish
    /// included — across pages, and nothing else does.
    #[tokio::test]
    async fn a_retraction_deletes_every_copy_of_its_value_only() {
        let stub = Stub::start(vec![
            page(
                json!([{"id": 1, "data": "digest"}, {"id": 2, "data": "theirs"}]),
                true,
            ),
            page(json!([{"id": 3, "data": "\"digest\""}]), false),
            canned(204, Value::Null),
            canned(204, Value::Null),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(
            targets[0],
            "GET /v2/domains/example.com/records?type=TXT&\
             name=_acme-challenge.www.example.com&per_page=200&page=1"
        );
        assert!(targets[1].ends_with("page=2"), "{}", targets[1]);
        assert_eq!(targets[2], "DELETE /v2/domains/example.com/records/1");
        assert_eq!(targets[3], "DELETE /v2/domains/example.com/records/3");
        assert_eq!(targets.len(), 4);
    }

    /// A record gone between the listing and its `DELETE` (`404`) is already
    /// what was asked; any other refusal of the `DELETE` is an error.
    #[tokio::test]
    async fn a_delete_finding_nothing_passes_and_a_refused_one_fails() {
        let stub = Stub::start(vec![
            page(
                json!([{"id": 1, "data": "digest"}, {"id": 2, "data": "digest"}]),
                false,
            ),
            canned(404, json!({"id": "not_found", "message": "gone"})),
            canned(
                403,
                json!({"id": "forbidden", "message": "read-only token"}),
            ),
        ])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("read-only token"), "{error}");
        assert!(!error.contains("gone"), "{error}");
    }

    #[tokio::test]
    async fn retracting_what_is_absent_is_not_an_error() {
        let stub = Stub::start(vec![page(json!([]), false)]).await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 1);
    }

    #[tokio::test]
    async fn an_unusable_listing_is_refused() {
        let endless = (0..MAX_PAGES).map(|_| page(json!([]), true)).collect();
        for (script, expected) in [
            (endless, "more than 10 pages"),
            (vec![canned(200, json!({}))], "no `domain_records` array"),
            (
                vec![page(json!([{"id": "x", "data": "digest"}]), false)],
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
