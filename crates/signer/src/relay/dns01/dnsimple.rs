//! DNSimple's v2 API: an account token, records named by id.
//!
//! Every path carries the numeric `account_id` the zone belongs to. A publish
//! is one `POST` with a name relative to the zone, a refused one checked
//! against the listing (DNSimple refuses a duplicate record); a retraction
//! lists the TXT records at that name (DNSimple filters by exact name) and
//! deletes each id holding this value.

use async_trait::async_trait;
use hickory_proto::rr::Name;
use serde_json::{Value, json};

use acme_proxy_core::config::DnsimpleConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, RECORD_TTL, Secret, TxtListing};
use super::{DnsUpdater, bare, check_in_zone, relative_name, zone_name};

const API_BASE: &str = "https://api.dnsimple.com/v2";
const PAGE_SIZE: u32 = 100;
const REFUSAL: &[&str] = &["/message"];

#[derive(Debug)]
pub(crate) struct DnsimpleUpdater {
    /// `…/<account>/zones/<zone>/records`.
    records: String,
    zone: Name,
    token: Secret,
    client: ApiClient,
}

impl DnsimpleUpdater {
    pub(crate) fn from_config(cfg: &DnsimpleConfig, outbound: Outbound) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, API_BASE)
    }

    #[cfg(test)]
    fn at_base(cfg: &DnsimpleConfig, base: &str) -> anyhow::Result<Self> {
        Self::build(cfg, super::stub::outbound(), base)
    }

    fn build(cfg: &DnsimpleConfig, outbound: Outbound, base: &str) -> anyhow::Result<Self> {
        let token = Secret::from_config(
            &cfg.api_token,
            &cfg.api_token_file,
            "signer.relay.dns01.dnsimple.api_token",
        )?;
        let account_id = api::path_segment(
            &cfg.account_id,
            "signer.relay.dns01.dnsimple.account_id",
            |c| c.is_ascii_digit(),
            "a DNSimple account id (a number)",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.dnsimple.zone")?;
        let records = api::url_with(base, &[&account_id, "zones", &bare(&zone), "records"])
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
}

#[async_trait]
impl DnsUpdater for DnsimpleUpdater {
    fn provider(&self) -> &'static str {
        "dnsimple"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let relative = relative_name(&self.zone, &name);
        let body = json!({
            "name": relative,
            "type": "TXT",
            "content": value,
            "ttl": RECORD_TTL,
        });
        let page_size = PAGE_SIZE.to_string();
        let query = listing_query(&relative, &page_size);
        self.client
            .publish_txt(&self.token, &self.listing(&relative, &query), body, value)
            .await
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let name = check_in_zone(&self.zone, name)?;
        let relative = relative_name(&self.zone, &name);
        let page_size = PAGE_SIZE.to_string();
        let query = listing_query(&relative, &page_size);
        self.client
            .retract_txt(&self.token, &self.listing(&relative, &query), value)
            .await
    }
}

/// The TXT records at `relative`, filtered by DNSimple (by exact name).
fn listing_query<'a>(relative: &'a str, page_size: &'a str) -> [(&'a str, &'a str); 3] {
    [("name", relative), ("type", "TXT"), ("per_page", page_size)]
}

/// DNSimple says how many pages there are.
fn last_page(answer: &Value, page: u32) -> bool {
    u64::from(page) >= answer["pagination"]["total_pages"].as_u64().unwrap_or(1)
}

impl DnsimpleUpdater {
    fn listing<'a>(&'a self, shown: &'a str, query: &'a [(&'a str, &'a str)]) -> TxtListing<'a> {
        TxtListing {
            provider: "dnsimple",
            collection: &self.records,
            shown,
            query,
            headers: &[],
            page_parameter: "page",
            items: "data",
            content: "content",
            ours: &api::any_record,
            last_page: &last_page,
            pointers: REFUSAL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::api::MAX_PAGES;
    use super::super::stub::{Stub, json as canned};
    use super::*;

    const TOKEN: &str = "dnsimple-sentinel-token";
    const NAME: &str = "_acme-challenge.example.com.";

    fn config() -> DnsimpleConfig {
        DnsimpleConfig {
            api_token: TOKEN.to_string(),
            api_token_file: String::new(),
            account_id: "1010".to_string(),
            zone: "example.com.".to_string(),
        }
    }

    fn updater(stub: &Stub) -> DnsimpleUpdater {
        DnsimpleUpdater::at_base(&config(), &stub.base("/v2")).unwrap()
    }

    fn page(records: Value, total_pages: u64) -> super::super::stub::Canned {
        canned(
            200,
            json!({"data": records, "pagination": {"total_pages": total_pages}}),
        )
    }

    /// Every secret can come from its `*_file` alone, trimmed of its newline,
    /// and lands in the field it names.
    #[test]
    fn the_secrets_can_come_from_files() {
        let dir = acme_proxy_core::testutil::TempDir::new("dnsimple-files");
        let mut cfg = config();
        cfg.api_token.clear();
        cfg.api_token_file = super::super::stub::secret_file(&dir, "token", "from-file");
        let updater = DnsimpleUpdater::from_config(&cfg, super::super::stub::outbound()).unwrap();
        assert_eq!(updater.token.expose(), "from-file");
    }

    #[test]
    fn an_unusable_config_is_a_startup_error() {
        for (break_it, expected) in [
            (
                (|c: &mut DnsimpleConfig| c.account_id = "../1".into()) as fn(&mut DnsimpleConfig),
                "dnsimple.account_id (../1) is not",
            ),
            (|c| c.account_id.clear(), "dnsimple.account_id is not set"),
            (|c| c.api_token.clear(), "dnsimple.api_token is not set"),
            (|c| c.zone = "a b".into(), "dnsimple.zone (a b)"),
        ] {
            let mut cfg = config();
            break_it(&mut cfg);
            let error = DnsimpleUpdater::from_config(&cfg, super::super::stub::outbound())
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[tokio::test]
    async fn a_publish_posts_a_relative_name() {
        let stub = Stub::start(vec![canned(201, json!({"data": {"id": 1}}))]).await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let seen = &stub.requests()[0];
        assert_eq!(seen.target(), "POST /v2/1010/zones/example.com/records");
        assert_eq!(
            seen.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            seen.json(),
            json!({"name": "_acme-challenge", "type": "TXT", "content": "digest", "ttl": 60})
        );
    }

    #[tokio::test]
    async fn a_refusal_quotes_dnsimple() {
        let stub = Stub::start(vec![canned(
            401,
            json!({"message": "Authentication failed"}),
        )])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("Authentication failed"), "{error}");
        assert!(!error.contains(TOKEN), "{error}");
        // A listing would be refused the same way: not tried.
        assert_eq!(stub.requests().len(), 1);
    }

    /// DNSimple refuses a duplicate record. A retried publish whose first
    /// answer was lost is then a success, found in the listing; a refusal
    /// with the value absent fails and says both things.
    #[tokio::test]
    async fn a_refused_publish_of_a_value_already_there_succeeds() {
        let duplicate = || canned(400, json!({"message": "Zone record already exists"}));
        let stub = Stub::start(vec![
            duplicate(),
            page(json!([{"id": 3, "content": "\"digest\""}]), 1),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        assert_eq!(
            stub.targets()[1],
            "GET /v2/1010/zones/example.com/records?name=_acme-challenge&type=TXT&\
             per_page=100&page=1"
        );

        let stub = Stub::start(vec![
            duplicate(),
            page(json!([{"id": 3, "content": "other"}]), 1),
        ])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(
            error.contains("already exists") && error.contains("carries no such value"),
            "{error}"
        );

        let stub = Stub::start(vec![duplicate(), canned(500, json!({"message": "down"}))]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(
            error.contains("check for whether it exists anyway failed"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_retraction_deletes_only_its_own_value() {
        let stub = Stub::start(vec![
            page(json!([{"id": 1, "content": "theirs"}]), 2),
            page(json!([{"id": 2, "content": "\"digest\""}]), 2),
            canned(204, Value::Null),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(
            targets[0],
            "GET /v2/1010/zones/example.com/records?name=_acme-challenge&type=TXT&\
             per_page=100&page=1"
        );
        assert_eq!(targets[2], "DELETE /v2/1010/zones/example.com/records/2");
        assert_eq!(targets.len(), 3);
    }

    /// A record gone between the listing and its `DELETE` (`404`) is already
    /// what was asked; any other refusal of the `DELETE` is an error.
    #[tokio::test]
    async fn a_delete_finding_nothing_passes_and_a_refused_one_fails() {
        let stub = Stub::start(vec![
            page(
                json!([{"id": 1, "content": "digest"}, {"id": 2, "content": "digest"}]),
                1,
            ),
            canned(404, json!({"message": "gone"})),
            canned(403, json!({"message": "read-only token"})),
        ])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("read-only token"), "{error}");
        assert!(!error.contains("gone"), "{error}");
    }

    #[tokio::test]
    async fn an_unusable_listing_is_refused() {
        let endless = (0..MAX_PAGES).map(|_| page(json!([]), 99)).collect();
        for (script, expected) in [
            (endless, "more than 10 pages"),
            (vec![canned(200, json!({}))], "no `data` array"),
            (
                vec![page(json!([{"content": "digest"}]), 1)],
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
