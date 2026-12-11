//! Amazon Route 53, signed with an IAM access key (AWS Signature Version 4).
//!
//! No AWS SDK: it would bring its own crypto backend and process-global
//! configuration, both of which ADR 0009 rules out. What this needs of AWS is
//! three calls and a signature, which [`sigv4`] computes on `ring`, pinned by
//! AWS's published test vectors.
//!
//! ## The unit is the record *set*
//!
//! Route 53 has no "add one value": a change replaces the whole set of TXT
//! values at a name. So a publish reads the set, adds this value, and writes
//! the result back — and the write is a **compare-and-swap**: one change batch
//! that `DELETE`s the exact set that was read (same TTL, same values) and
//! `CREATE`s the new one. Route 53 applies a batch atomically and refuses a
//! `DELETE` that does not match, so a value another worker added in between is
//! never lost: the batch fails with `InvalidChangeBatch`, and the read-modify-
//! write starts over, a bounded number of times. A retraction is the same
//! dance with one value fewer, and a plain `DELETE` when it was the last.
//!
//! ## Two traps
//!
//! - **The listing starts *at* a name, it does not filter by it.**
//!   `ListResourceRecordSets?name=x&type=TXT` answers the first set at or after
//!   `x` in Route 53's order — the next name's set when `x` has none. The name
//!   and type that come back are compared before anything is believed.
//! - **TXT values are stored in zone-file form**, quoted. A value is written
//!   as `"value"` and compared through [`txt_eq`](super::txt_eq).
//!
//! ## Waiting for `INSYNC`
//!
//! An accepted change is `PENDING` until every Route 53 nameserver serves it
//! (usually well under a minute). [`DnsUpdater::await_applied`] polls
//! `GetChange` until `INSYNC`, as certbot's plugin does, so the propagation
//! delay need not guess at it.
//!
//! Static keys only: no instance metadata, no STS role assumption, and the
//! commercial partition only (`route53.amazonaws.com`).

use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::rr::Name;
use hyper::Method;
use ring::{digest, hmac};
use tracing::debug;
use url::Url;

use acme_proxy_core::config::Route53Config;
use acme_proxy_net::http_client::{Destination, Outbound};

use super::api::{self, ApiClient, RECORD_TTL, Response, Secret};
use super::{
    DnsUpdater, PendingChanges, SetChange, Settle, TxtSet, await_change, check_in_zone, plan_add,
    plan_remove, zone_name,
};

const API_BASE: &str = "https://route53.amazonaws.com/2013-04-01";
const REGION: &str = "us-east-1";
const SERVICE: &str = "route53";
const XMLNS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";

/// Read-modify-write rounds before a contended or throttled change is given
/// up on (the relay's job retries the attempt later).
const MAX_ATTEMPTS: u32 = 3;

/// One `<Change>` of a batch.
enum Change<'a> {
    Create(&'a TxtSet),
    Delete(&'a TxtSet),
}

/// A refused change, and whether reading again and retrying could help.
struct Refusal {
    retry: bool,
    message: String,
}

#[derive(Debug)]
pub(crate) struct Route53Updater {
    base: String,
    hosted_zone_id: String,
    zone: Name,
    access_key_id: String,
    secret_access_key: Secret,
    client: ApiClient,
    settle: Settle,
    /// Pause between read-modify-write rounds; zero in tests.
    backoff: Duration,
    /// The change that published each `(name, value)`, for `await_applied`.
    changes: PendingChanges,
}

impl Route53Updater {
    pub(crate) fn from_config(
        cfg: &Route53Config,
        outbound: Outbound,
        settle: Settle,
    ) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, settle, API_BASE)
    }

    #[cfg(test)]
    fn at_base(cfg: &Route53Config, settle: Settle, base: &str) -> anyhow::Result<Self> {
        let mut updater = Self::build(cfg, super::stub::outbound(), settle, base)?;
        updater.backoff = Duration::ZERO;
        Ok(updater)
    }

    fn build(
        cfg: &Route53Config,
        outbound: Outbound,
        settle: Settle,
        base: &str,
    ) -> anyhow::Result<Self> {
        let access_key_id = api::path_segment(
            &cfg.access_key_id,
            "signer.relay.dns01.route53.access_key_id",
            |c| c.is_ascii_alphanumeric(),
            "an AWS access key id",
        )?;
        let secret_access_key = Secret::from_config(
            &cfg.secret_access_key,
            &cfg.secret_access_key_file,
            "signer.relay.dns01.route53.secret_access_key",
        )?;
        let raw_id = cfg.hosted_zone_id.trim();
        let hosted_zone_id = api::path_segment(
            raw_id.strip_prefix("/hostedzone/").unwrap_or(raw_id),
            "signer.relay.dns01.route53.hosted_zone_id",
            |c| c.is_ascii_alphanumeric(),
            "a Route 53 hosted zone id",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.route53.zone")?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            hosted_zone_id,
            zone,
            access_key_id,
            secret_access_key,
            client: ApiClient::new(outbound),
            settle,
            backoff: Duration::from_millis(500),
            changes: PendingChanges::default(),
        })
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }

    /// One signed request. `query` is sent exactly as it is signed.
    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<String>,
    ) -> Result<(Url, Response), String> {
        let mut url = Url::parse(&format!("{}{path}", self.base))
            .map_err(|error| format!("{}{path}: {error}", self.base))?;
        let canonical_query = canonical_query(query);
        url.set_query((!canonical_query.is_empty()).then_some(canonical_query.as_str()));

        let payload = body.unwrap_or_default();
        // Signed exactly as `ApiClient` sends it in `Host`: a signature over
        // any other spelling of the authority is refused by AWS.
        let host = Destination::from_url(&url)?.authority();
        let amz_date = amz_date(time::OffsetDateTime::now_utc());
        let authorization = sigv4(&Signing {
            method: method.as_str(),
            path: url.path(),
            query,
            host: &host,
            amz_date: &amz_date,
            payload: payload.as_bytes(),
            region: REGION,
            service: SERVICE,
            access_key_id: &self.access_key_id,
            secret_access_key: self.secret_access_key.expose(),
        });
        let body = (!payload.is_empty()).then(|| ("application/xml", payload.into_bytes()));
        let answer = self
            .client
            .send(
                method,
                &url,
                &[("authorization", &authorization), ("x-amz-date", &amz_date)],
                body,
            )
            .await?;
        Ok((url, answer))
    }

    /// The TXT set at `fqdn` (absolute), if there is one.
    async fn read(&self, fqdn: &str) -> Result<Option<TxtSet>, String> {
        let path = format!("/hostedzone/{}/rrset", self.hosted_zone_id);
        let (url, answer) = self
            .call(
                Method::GET,
                &path,
                &[("maxitems", "1"), ("name", fqdn), ("type", "TXT")],
                None,
            )
            .await?;
        if !answer.status.is_success() {
            return Err(format!(
                "{url} answered {}: {}",
                answer.status,
                refusal(&answer).message
            ));
        }
        let xml = String::from_utf8_lossy(&answer.body);
        let Some(set) = element(&xml, "ResourceRecordSet") else {
            return Ok(None);
        };
        // The first set at or *after* the name: believed only when it is this
        // name's TXT set.
        let name = element(set, "Name").map(unescape).unwrap_or_default();
        let typ = element(set, "Type").unwrap_or_default();
        if !name.eq_ignore_ascii_case(fqdn) || typ != "TXT" {
            return Ok(None);
        }
        let ttl = element(set, "TTL")
            .and_then(|ttl| ttl.parse().ok())
            .ok_or_else(|| format!("{url} listed {fqdn} with no readable TTL"))?;
        let values = elements(set, "Value").into_iter().map(unescape).collect();
        Ok(Some(TxtSet { ttl, values }))
    }

    /// Submits one change batch; the change id on success.
    async fn submit(&self, fqdn: &str, changes: &[Change<'_>]) -> Result<String, Refusal> {
        // With the trailing slash, as the API reference's request syntax and
        // AWS's own SDKs spell it (the reference's examples omit it).
        let path = format!("/hostedzone/{}/rrset/", self.hosted_zone_id);
        let (url, answer) = self
            .call(Method::POST, &path, &[], Some(change_batch(fqdn, changes)))
            .await
            .map_err(|message| Refusal {
                retry: false,
                message,
            })?;
        if !answer.status.is_success() {
            let refusal = refusal(&answer);
            return Err(Refusal {
                retry: refusal.retry,
                message: format!("{url} answered {}: {}", answer.status, refusal.message),
            });
        }
        let xml = String::from_utf8_lossy(&answer.body);
        // The id goes into the path `await_applied` polls: AWS's are
        // alphanumeric, and anything else is refused rather than escaped.
        element(&xml, "Id")
            .map(|id| id.trim_start_matches("/change/"))
            .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
            .map(str::to_string)
            .ok_or_else(|| Refusal {
                retry: false,
                message: format!("{url} accepted the change but named no usable change id"),
            })
    }

    /// Reads the set at `fqdn`, lets `plan` decide the batch, submits it —
    /// again from the read when the set moved underneath, up to
    /// [`MAX_ATTEMPTS`]. `plan` answering `None` means there is nothing to do.
    async fn read_modify_write(
        &self,
        fqdn: &str,
        plan: impl Fn(Option<TxtSet>) -> Option<SetChange>,
    ) -> Result<Option<String>, String> {
        let mut attempt = 1;
        loop {
            let current = self.read(fqdn).await?;
            let Some((old, new)) = plan(current) else {
                return Ok(None);
            };
            let mut batch = Vec::new();
            if let Some(old) = &old {
                batch.push(Change::Delete(old));
            }
            if let Some(new) = &new {
                batch.push(Change::Create(new));
            }
            match self.submit(fqdn, &batch).await {
                Ok(id) => return Ok(Some(id)),
                Err(refusal) if refusal.retry && attempt < MAX_ATTEMPTS => {
                    debug!(
                        event = "signer_relay_dns_01_change_retried",
                        outcome = "progress",
                        provider = "route53",
                        name = %fqdn,
                        attempt,
                        refusal = %refusal.message,
                    );
                    tokio::time::sleep(self.backoff * attempt).await;
                    attempt += 1;
                }
                Err(refusal) => return Err(refusal.message),
            }
        }
    }
}

#[async_trait]
impl DnsUpdater for Route53Updater {
    fn provider(&self) -> &'static str {
        "route53"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let fqdn = check_in_zone(&self.zone, name)?
            .to_ascii()
            .to_ascii_lowercase();
        let change = self
            .read_modify_write(&fqdn, |current| plan_add(current, value, RECORD_TTL))
            .await?;
        if let Some(id) = change {
            self.changes.submitted(&fqdn, value, id);
        }
        Ok(())
    }

    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let fqdn = check_in_zone(&self.zone, name)?
            .to_ascii()
            .to_ascii_lowercase();
        self.changes.take(&fqdn, value);
        self.read_modify_write(&fqdn, |current| plan_remove(current, value))
            .await?;
        Ok(())
    }

    async fn await_applied(&self, name: &str, value: &str) -> Result<(), String> {
        let fqdn = check_in_zone(&self.zone, name)?
            .to_ascii()
            .to_ascii_lowercase();
        let Some((id, submitted)) = self.changes.take(&fqdn, value) else {
            return Ok(());
        };
        let path = format!("/change/{id}");
        await_change(
            self.settle,
            submitted,
            "route53",
            &fqdn,
            &id,
            "PENDING",
            || async {
                let (url, answer) = self.call(Method::GET, &path, &[], None).await?;
                if !answer.status.is_success() {
                    return Err(format!(
                        "{url} answered {}: {}",
                        answer.status,
                        refusal(&answer).message
                    ));
                }
                let xml = String::from_utf8_lossy(&answer.body);
                match element(&xml, "Status") {
                    Some("INSYNC") => Ok(true),
                    Some("PENDING") => Ok(false),
                    other => Err(format!("{url} reported the change as {other:?}")),
                }
            },
        )
        .await
    }
}

/// A `ChangeResourceRecordSets` request body.
fn change_batch(fqdn: &str, changes: &[Change<'_>]) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ChangeResourceRecordSetsRequest xmlns=\"{XMLNS}\"><ChangeBatch>\
         <Comment>acme-proxy dns-01</Comment><Changes>"
    );
    for change in changes {
        let (action, set) = match change {
            Change::Create(set) => ("CREATE", set),
            Change::Delete(set) => ("DELETE", set),
        };
        xml.push_str(&format!(
            "<Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name>\
             <Type>TXT</Type><TTL>{}</TTL><ResourceRecords>",
            escape(fqdn),
            set.ttl
        ));
        for value in &set.values {
            xml.push_str(&format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                escape(value)
            ));
        }
        xml.push_str("</ResourceRecords></ResourceRecordSet></Change>");
    }
    xml.push_str("</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>");
    xml
}

/// Route 53's own words about a refusal, and whether it is one a fresh read
/// can get past: a batch that no longer matches (`InvalidChangeBatch`, which
/// is what a lost compare-and-swap looks like), a change still in flight, or
/// throttling.
fn refusal(answer: &Response) -> Refusal {
    let xml = String::from_utf8_lossy(&answer.body);
    // `InvalidChangeBatch` comes as its own root element, every other error in
    // the `<ErrorResponse><Error><Code>` envelope.
    let code = if xml.contains("<InvalidChangeBatch") {
        Some("InvalidChangeBatch")
    } else {
        element(&xml, "Code")
    };
    let messages: Vec<String> = elements(&xml, "Message")
        .into_iter()
        .map(unescape)
        .collect();
    let message = match (code, messages.is_empty()) {
        (Some(code), false) => api::quoted(&format!("{code}: {}", messages.join("; "))),
        (Some(code), true) => api::quoted(code),
        (None, _) => answer.excerpt(),
    };
    let retry = match code {
        // Only a lost compare-and-swap: the set changed between the read and
        // the write. Every other `InvalidChangeBatch` (a name the zone does
        // not permit, an unusable value) says the same on the next read.
        Some("InvalidChangeBatch") => messages.iter().any(|message| {
            [
                "but it was not found",
                "do not match the current values",
                "but it already exists",
            ]
            .iter()
            .any(|race| message.contains(race))
        }),
        // `ThrottlingException` is the documented code; `Throttling` is what
        // older answers and AWS's SDKs also retry on.
        Some("PriorRequestNotComplete" | "Throttling" | "ThrottlingException") => true,
        _ => false,
    };
    Refusal { retry, message }
}

/// The text of the first `<tag>…</tag>` in `xml`. Route 53's answers carry no
/// attributes on the elements read here and no CDATA, which is what keeps a
/// parser out of the dependency graph.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// Every `<tag>…</tag>` in `xml`, in order.
fn elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let close = format!("</{tag}>");
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(text) = element(rest, tag) {
        found.push(text);
        let consumed = rest.find(&close).map_or(rest.len(), |at| at + close.len());
        rest = &rest[consumed..];
    }
    found
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// `20150830T123600Z`, the form `X-Amz-Date` takes.
fn amz_date(now: time::OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// RFC 3986 percent-encoding of everything but the unreserved characters, as
/// SigV4 canonicalises.
fn uri_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The query string as SigV4 canonicalises it — sorted, each half encoded —
/// which is also exactly what is sent, so the two cannot differ.
fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(key, value)| (uri_encode(key), uri_encode(value)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// What a SigV4 signature covers.
struct Signing<'a> {
    method: &'a str,
    /// Already percent-encoded, as on the request line.
    path: &'a str,
    query: &'a [(&'a str, &'a str)],
    host: &'a str,
    amz_date: &'a str,
    payload: &'a [u8],
    region: &'a str,
    service: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
}

/// The `Authorization` header value for `input`: AWS Signature Version 4 over
/// the `host` and `x-amz-date` headers.
fn sigv4(input: &Signing<'_>) -> String {
    let hex_sha256 = |bytes: &[u8]| hex::encode(digest::digest(&digest::SHA256, bytes));
    let canonical_request = format!(
        "{}\n{}\n{}\nhost:{}\nx-amz-date:{}\n\nhost;x-amz-date\n{}",
        input.method,
        input.path,
        canonical_query(input.query),
        input.host,
        input.amz_date,
        hex_sha256(input.payload),
    );
    let date = &input.amz_date[..8];
    let scope = format!("{date}/{}/{}/aws4_request", input.region, input.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        hex_sha256(canonical_request.as_bytes())
    );
    let mac = |key: &[u8], data: &str| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
            .as_ref()
            .to_vec()
    };
    let key = mac(format!("AWS4{}", input.secret_access_key).as_bytes(), date);
    let key = mac(&key, input.region);
    let key = mac(&key, input.service);
    let key = mac(&key, "aws4_request");
    let signature = hex::encode(mac(&key, &string_to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-date, \
         Signature={signature}",
        input.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Stub, text};
    use super::*;

    const SECRET: &str = "r53-sentinel-secret";
    const NAME: &str = "_acme-challenge.example.com.";

    fn config() -> Route53Config {
        Route53Config {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: SECRET.to_string(),
            secret_access_key_file: String::new(),
            hosted_zone_id: "/hostedzone/Z0123456789ABC".to_string(),
            zone: "example.com.".to_string(),
        }
    }

    fn settle() -> Settle {
        Settle {
            interval: Duration::from_millis(1),
            timeout: Duration::from_secs(5),
        }
    }

    fn updater(stub: &Stub) -> Route53Updater {
        Route53Updater::at_base(&config(), settle(), &stub.base("/2013-04-01")).unwrap()
    }

    fn xml(status: u16, body: &str) -> super::super::stub::Canned {
        text(status, "text/xml", body)
    }

    /// A listing answer holding one TXT set.
    fn listing(name: &str, ttl: u32, values: &[&str]) -> super::super::stub::Canned {
        let records: String = values
            .iter()
            .map(|value| format!("<ResourceRecord><Value>{value}</Value></ResourceRecord>"))
            .collect();
        xml(
            200,
            &format!(
                "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>\
                 <ResourceRecordSet><Name>{name}</Name><Type>TXT</Type><TTL>{ttl}</TTL>\
                 <ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>\
                 </ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>\
                 </ListResourceRecordSetsResponse>"
            ),
        )
    }

    fn empty_listing() -> super::super::stub::Canned {
        xml(
            200,
            &format!(
                "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets/>\
                 <IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>"
            ),
        )
    }

    fn accepted(id: &str) -> super::super::stub::Canned {
        xml(
            200,
            &format!(
                "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/{id}</Id>\
                 <Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>"
            ),
        )
    }

    fn change_status(status: &str) -> super::super::stub::Canned {
        xml(
            200,
            &format!(
                "<GetChangeResponse><ChangeInfo><Id>/change/C1</Id><Status>{status}</Status></ChangeInfo></GetChangeResponse>"
            ),
        )
    }

    fn conflict() -> super::super::stub::Canned {
        xml(
            400,
            "<InvalidChangeBatch xmlns=\"x\"><Messages><Message>Tried to delete resource \
             record set [name='_acme-challenge.example.com.', type='TXT'] but the values \
             provided do not match the current values</Message></Messages></InvalidChangeBatch>",
        )
    }

    /// Every secret can come from its `*_file` alone, trimmed of its newline,
    /// and lands in the field it names.
    #[test]
    fn the_secrets_can_come_from_files() {
        let dir = acme_proxy_core::testutil::TempDir::new("route53-files");
        let mut cfg = config();
        cfg.secret_access_key.clear();
        cfg.secret_access_key_file = super::super::stub::secret_file(&dir, "secret", "from-file");
        let updater =
            Route53Updater::from_config(&cfg, super::super::stub::outbound(), settle()).unwrap();
        assert_eq!(updater.secret_access_key.expose(), "from-file");
    }

    /// AWS's published SigV4 test suite (`aws-sig-v4-test-suite`), whose
    /// fixed credentials, date, region and service these are.
    #[test]
    fn the_signature_matches_aws_test_vectors() {
        let sign = |method, query: &[(&str, &str)]| {
            sigv4(&Signing {
                method,
                path: "/",
                query,
                host: "example.amazonaws.com",
                amz_date: "20150830T123600Z",
                payload: b"",
                region: "us-east-1",
                service: "service",
                access_key_id: "AKIDEXAMPLE",
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            })
        };
        let prefix = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/\
                      aws4_request, SignedHeaders=host;x-amz-date, Signature=";
        // get-vanilla
        assert_eq!(
            sign("GET", &[]),
            format!("{prefix}5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")
        );
        // post-vanilla
        assert_eq!(
            sign("POST", &[]),
            format!("{prefix}5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b")
        );
        // get-vanilla-query-order-key-case: the query is sorted before signing.
        assert_eq!(
            sign("GET", &[("Param2", "value2"), ("Param1", "value1")]),
            format!("{prefix}b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500")
        );
    }

    #[test]
    fn the_query_is_encoded_and_sorted_once_for_both_uses() {
        assert_eq!(
            canonical_query(&[("type", "TXT"), ("name", "_a.b.c."), ("x", "a b/~")]),
            "name=_a.b.c.&type=TXT&x=a%20b%2F~"
        );
        let date = time::OffsetDateTime::from_unix_timestamp(1_767_323_045).unwrap();
        assert_eq!(amz_date(date), "20260102T030405Z");
    }

    #[test]
    fn every_unusable_field_is_a_startup_error() {
        type Breaker = fn(&mut Route53Config);
        let cases: Vec<(&str, Breaker)> = vec![
            ("access_key_id is not set", |c| c.access_key_id.clear()),
            ("access_key_id (AK/ID) is not", |c| {
                c.access_key_id = "AK/ID".into();
            }),
            ("secret_access_key is not set", |c| {
                c.secret_access_key.clear()
            }),
            ("hosted_zone_id is not set", |c| c.hosted_zone_id.clear()),
            ("hosted_zone_id (Z1/../x) is not", |c| {
                c.hosted_zone_id = "Z1/../x".into();
            }),
            ("zone is not set", |c| c.zone.clear()),
        ];
        for (expected, break_it) in cases {
            let mut cfg = config();
            break_it(&mut cfg);
            let error = Route53Updater::from_config(&cfg, super::super::stub::outbound(), settle())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("signer.relay.dns01.route53.{expected}")),
                "expected {expected:?} in: {error}"
            );
        }
    }

    #[test]
    fn the_hosted_zone_id_takes_either_spelling_and_the_secret_never_renders() {
        let mut cfg = config();
        cfg.hosted_zone_id = "Z0123456789ABC".into();
        let updater =
            Route53Updater::from_config(&cfg, super::super::stub::outbound(), settle()).unwrap();
        assert_eq!(updater.hosted_zone_id, "Z0123456789ABC");
        assert!(!format!("{updater:?}").contains(SECRET));
    }

    /// No set yet: one listing, one `CREATE` of a quoted value, signed.
    #[tokio::test]
    async fn a_first_value_is_created_quoted_and_signed() {
        let stub = Stub::start(vec![empty_listing(), accepted("C1")]).await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let seen = stub.requests();
        assert_eq!(
            seen[0].target(),
            "GET /2013-04-01/hostedzone/Z0123456789ABC/rrset?maxitems=1&\
             name=_acme-challenge.example.com.&type=TXT"
        );
        assert_eq!(
            seen[1].target(),
            "POST /2013-04-01/hostedzone/Z0123456789ABC/rrset/"
        );
        let body = &seen[1].body;
        assert!(body.contains("<Action>CREATE</Action>"), "{body}");
        assert!(!body.contains("DELETE"), "{body}");
        assert!(body.contains("<Value>&quot;digest&quot;</Value>"), "{body}");
        assert!(body.contains("<TTL>60</TTL>"), "{body}");
        for request in &seen {
            let authorization = request.header("authorization").unwrap();
            assert!(
                authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"),
                "{authorization}"
            );
            assert!(authorization.contains("/us-east-1/route53/aws4_request"));
            assert!(request.header("x-amz-date").is_some());
            assert!(!request.raw().contains(SECRET));
            assert_signed_as_sent(request);
        }
    }

    /// The signature recomputed from the request as the stub received it:
    /// its method, path and query as on the request line, its `Host`, its
    /// `x-amz-date` and its body. The test vectors prove `sigv4`; this proves
    /// it was fed what was sent (a path spelled differently on the wire, such
    /// as the `rrset/` trailing slash, would fail here).
    fn assert_signed_as_sent(request: &super::super::stub::Seen) {
        let target = request.target();
        let (method, rest) = target.split_once(' ').unwrap();
        let (path, raw_query) = rest.split_once('?').unwrap_or((rest, ""));
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(raw_query.as_bytes())
            .into_owned()
            .collect();
        let query: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let expected = sigv4(&Signing {
            method,
            path,
            query: &query,
            host: request.header("host").unwrap(),
            amz_date: request.header("x-amz-date").unwrap(),
            payload: request.body.as_bytes(),
            region: REGION,
            service: SERVICE,
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: SECRET,
        });
        assert_eq!(
            request.header("authorization").unwrap(),
            expected,
            "{target}"
        );
    }

    /// A change retracted before it was awaited is forgotten with its record:
    /// the map holds nothing for the life of the process.
    #[tokio::test]
    async fn a_retracted_change_is_forgotten() {
        let stub = Stub::start(vec![
            empty_listing(),
            accepted("C1"),
            listing("_acme-challenge.example.com.", 60, &["\"digest\""]),
            accepted("C2"),
        ])
        .await;
        let updater = updater(&stub);
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.delete_txt(NAME, "digest").await.unwrap();
        assert!(updater.changes.is_empty());
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 4, "nothing left to await");
    }

    /// Another value at the name: the batch swaps the exact set that was read
    /// for one holding both, so a value added in between fails the batch
    /// rather than being overwritten.
    #[tokio::test]
    async fn a_value_beside_another_is_a_compare_and_swap() {
        let stub = Stub::start(vec![
            listing("_acme-challenge.example.com.", 300, &["\"theirs\""]),
            accepted("C1"),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let body = &stub.requests()[1].body;
        let delete = body.find("<Action>DELETE</Action>").expect("a DELETE");
        let create = body.find("<Action>CREATE</Action>").expect("a CREATE");
        assert!(delete < create, "{body}");
        assert!(
            body.contains("<TTL>300</TTL>"),
            "the old set as read: {body}"
        );
        assert_eq!(body.matches("&quot;theirs&quot;").count(), 2, "{body}");
        assert_eq!(body.matches("&quot;digest&quot;").count(), 1, "{body}");
    }

    /// The listing starts *at* the name: a set for the next name is not ours.
    #[tokio::test]
    async fn the_next_names_set_is_not_mistaken_for_ours() {
        let stub = Stub::start(vec![
            listing("_acme-challenge.www.example.com.", 300, &["\"other\""]),
            accepted("C1"),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let body = &stub.requests()[1].body;
        assert!(!body.contains("DELETE"), "{body}");
        assert!(!body.contains("other"), "{body}");
    }

    #[tokio::test]
    async fn a_value_already_there_needs_no_change() {
        let stub = Stub::start(vec![listing(
            "_acme-challenge.example.com.",
            60,
            &["\"digest\""],
        )])
        .await;
        let updater = updater(&stub);
        updater.upsert_txt(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 1);
        // No change of ours to wait for.
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 1);
    }

    /// A lost compare-and-swap is read again and retried; the second round
    /// carries the set as it now is.
    #[tokio::test]
    async fn a_lost_race_is_read_again_and_retried() {
        let stub = Stub::start(vec![
            empty_listing(),
            conflict(),
            listing("_acme-challenge.example.com.", 60, &["\"theirs\""]),
            accepted("C2"),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        let seen = stub.requests();
        assert_eq!(seen.len(), 4);
        assert!(
            seen[3].body.contains("&quot;theirs&quot;"),
            "{}",
            seen[3].body
        );
    }

    /// Throttling is a refusal a later try can fix: the set is read again and
    /// the change resubmitted.
    #[tokio::test]
    async fn a_throttled_change_is_read_again_and_retried() {
        let stub = Stub::start(vec![
            empty_listing(),
            xml(
                400,
                "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code>\
                 <Message>Rate exceeded</Message></Error></ErrorResponse>",
            ),
            empty_listing(),
            accepted("C2"),
        ])
        .await;
        updater(&stub).upsert_txt(NAME, "digest").await.unwrap();
        stub.assert_spent();
    }

    /// A submit whose answer never arrives whole is an error, not retried: the
    /// change may have been applied, and the relay retracts by value anyway.
    #[tokio::test]
    async fn a_submit_lost_in_transport_is_an_error() {
        let stub = Stub::start(vec![empty_listing(), super::super::stub::broken()]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("POST"), "{error}");
        stub.assert_spent();
    }

    #[tokio::test]
    async fn a_race_lost_every_time_is_given_up_with_route53s_words() {
        let script = (0..MAX_ATTEMPTS)
            .flat_map(|_| [empty_listing(), conflict()])
            .collect();
        let stub = Stub::start(script).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(
            error.contains("InvalidChangeBatch: Tried to delete"),
            "{error}"
        );
        assert_eq!(stub.requests().len(), 2 * MAX_ATTEMPTS as usize);
    }

    /// A refusal no read can fix is reported at once.
    /// The codes Route 53 documents as "try again" are retried; the rest are
    /// reported at once.
    #[test]
    fn only_the_transient_refusals_are_retried() {
        let answer = |code: &str| Response {
            status: hyper::StatusCode::BAD_REQUEST,
            body: format!(
                "<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>\
                 <Message>m</Message></Error></ErrorResponse>"
            )
            .into(),
        };
        for code in [
            "ThrottlingException",
            "Throttling",
            "PriorRequestNotComplete",
        ] {
            assert!(refusal(&answer(code)).retry, "{code}");
        }
        for code in ["InvalidInput", "NoSuchHostedZone", "AccessDenied"] {
            assert!(!refusal(&answer(code)).retry, "{code}");
        }

        // `InvalidChangeBatch` only when it says the set moved underneath.
        let batch = |message: &str| Response {
            status: hyper::StatusCode::BAD_REQUEST,
            body: format!(
                "<InvalidChangeBatch xmlns=\"x\"><Messages><Message>{message}</Message>\
                 </Messages></InvalidChangeBatch>"
            )
            .into(),
        };
        for raced in [
            "Tried to delete resource record set [name='a.', type='TXT'] but it was not found",
            "Tried to delete resource record set [name='a.', type='TXT'] but the values \
             provided do not match the current values",
            "Tried to create resource record set [name='a.', type='TXT'] but it already exists",
        ] {
            assert!(refusal(&batch(raced)).retry, "{raced}");
        }
        for permanent in [
            "RRSet with DNS name a. is not permitted in zone example.com.",
            "Invalid Resource Record: FATAL problem: TXTRDATATooLong",
        ] {
            assert!(!refusal(&batch(permanent)).retry, "{permanent}");
        }
    }

    #[tokio::test]
    async fn an_access_refusal_is_not_retried() {
        let stub = Stub::start(vec![
            empty_listing(),
            xml(
                403,
                "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>\
                 <Message>not authorized</Message></Error></ErrorResponse>",
            ),
        ])
        .await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(error.contains("AccessDenied: not authorized"), "{error}");
        assert_eq!(stub.requests().len(), 2);
    }

    #[tokio::test]
    async fn a_failed_listing_is_named() {
        let stub = Stub::start(vec![xml(
            400,
            "<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>gone</Message>\
             </Error></ErrorResponse>",
        )])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("NoSuchHostedZone: gone"), "{error}");
    }

    /// Retraction keeps every other value, at the TTL it had.
    #[tokio::test]
    async fn a_retraction_keeps_the_other_values() {
        let stub = Stub::start(vec![
            listing(
                "_acme-challenge.example.com.",
                300,
                &["\"digest\"", "\"theirs\""],
            ),
            accepted("C1"),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        let body = &stub.requests()[1].body;
        let create = &body[body.find("<Action>CREATE</Action>").expect("a CREATE")..];
        assert!(create.contains("&quot;theirs&quot;"), "{body}");
        assert!(!create.contains("digest"), "{body}");
        assert!(create.contains("<TTL>300</TTL>"), "{body}");
    }

    #[tokio::test]
    async fn retracting_the_last_value_deletes_the_set() {
        let stub = Stub::start(vec![
            listing("_acme-challenge.example.com.", 60, &["\"digest\""]),
            accepted("C1"),
        ])
        .await;
        updater(&stub).delete_txt(NAME, "digest").await.unwrap();
        let body = &stub.requests()[1].body;
        assert!(body.contains("<Action>DELETE</Action>"), "{body}");
        assert!(!body.contains("CREATE"), "{body}");
    }

    #[tokio::test]
    async fn retracting_what_is_absent_writes_nothing() {
        for answer in [
            empty_listing(),
            listing("_acme-challenge.example.com.", 60, &["\"theirs\""]),
        ] {
            let stub = Stub::start(vec![answer]).await;
            updater(&stub).delete_txt(NAME, "digest").await.unwrap();
            assert_eq!(stub.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn a_name_outside_the_zone_costs_no_request() {
        let stub = Stub::start(vec![]).await;
        super::super::stub::assert_refused_outside_the_zone(&updater(&stub), &stub, true).await;
    }

    /// The change that published a value is polled until `INSYNC`.
    #[tokio::test]
    async fn a_change_is_awaited_until_insync() {
        let stub = Stub::start(vec![
            empty_listing(),
            accepted("C9"),
            change_status("PENDING"),
            change_status("INSYNC"),
        ])
        .await;
        let updater = updater(&stub);
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.await_applied(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(targets[2], "GET /2013-04-01/change/C9");
        assert_eq!(targets.len(), 4);
        // Awaited once: the change is forgotten after it applied.
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 4);
    }

    #[tokio::test]
    async fn a_change_that_never_applies_runs_out_of_time() {
        // A zero budget: polled exactly once, then given up — no clock to race.
        let stub = Stub::start(vec![
            empty_listing(),
            accepted("C1"),
            change_status("PENDING"),
        ])
        .await;
        let mut updater = updater(&stub);
        updater.settle.timeout = Duration::ZERO;
        updater.upsert_txt(NAME, "digest").await.unwrap();
        let error = updater.await_applied(NAME, "digest").await.unwrap_err();
        assert!(error.contains("still PENDING"), "{error}");
        stub.assert_spent();
    }

    #[tokio::test]
    async fn an_unreadable_change_status_is_named() {
        for (answer, expected) in [
            (change_status("WEIRD"), "Some(\"WEIRD\")"),
            (
                xml(
                    404,
                    "<ErrorResponse><Error><Code>NoSuchChange</Code></Error></ErrorResponse>",
                ),
                "NoSuchChange",
            ),
        ] {
            let stub = Stub::start(vec![empty_listing(), accepted("C1"), answer]).await;
            let updater = updater(&stub);
            updater.upsert_txt(NAME, "digest").await.unwrap();
            let error = updater.await_applied(NAME, "digest").await.unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[tokio::test]
    async fn an_accepted_change_without_an_id_or_ttl_is_named() {
        let stub = Stub::start(vec![empty_listing(), xml(200, "<ChangeInfo/>")]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("named no usable change id"), "{error}");

        // An id that would climb out of `/change/` is refused, not followed.
        let stub = Stub::start(vec![empty_listing(), accepted("../hostedzone/Z1")]).await;
        let error = updater(&stub).upsert_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("named no usable change id"), "{error}");

        let stub = Stub::start(vec![xml(
            200,
            "<ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type>\
             </ResourceRecordSet>",
        )])
        .await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("no readable TTL"), "{error}");
    }

    /// Something that is not Route 53's XML at all is quoted as it came.
    #[tokio::test]
    async fn a_foreign_refusal_is_quoted() {
        let stub = Stub::start(vec![xml(502, "<html>Bad gateway</html>")]).await;
        let error = updater(&stub).delete_txt(NAME, "digest").await.unwrap_err();
        assert!(error.contains("Bad gateway"), "{error}");
    }

    #[test]
    fn xml_text_round_trips() {
        let text = "a<b>&\"c'";
        assert_eq!(unescape(&escape(text)), text);
        assert_eq!(elements("<V>1</V><x/><V>2</V>", "V"), vec!["1", "2"]);
        assert_eq!(element("<V>1</V>", "W"), None);
    }
}
