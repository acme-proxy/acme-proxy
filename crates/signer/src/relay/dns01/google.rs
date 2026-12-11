//! Google Cloud DNS, authenticated as a service account.
//!
//! ## The credential
//!
//! The service account's JSON key, as the console downloads it. Its private
//! key signs a short JWT assertion (RS256, on `ring`), which Google's token
//! endpoint exchanges for an access token; the token is cached until a minute
//! before it expires and refreshed by one caller at a time. The key file is
//! read and the key parsed at startup, so a broken file stops the server
//! rather than the first issuance — but nothing is contacted until a record is
//! first published.
//!
//! **The token endpoint is fixed** (`oauth2.googleapis.com`), and the key
//! file's own `token_uri` is ignored: the assertion is a bearer credential for
//! the account, and a file pointing it elsewhere would hand it to whoever
//! runs that host.
//!
//! ## The unit is the record *set*
//!
//! As with Route 53, a change replaces the TXT set at a name, so a publish is
//! read-modify-write and the change names the exact set it replaces in its
//! `deletions`. Cloud DNS applies a change atomically and refuses a deletion
//! that does not match (`409`/`412`), which makes it a compare-and-swap: a
//! value another worker added in between is never lost, the change is read
//! again and retried, a bounded number of times. Values are stored quoted.
//!
//! A change is `pending` until Cloud DNS has sent it to its nameservers;
//! [`DnsUpdater::await_applied`] polls it until `done`. Google documents
//! `done` as sent, not yet necessarily served, so the propagation delay still
//! has work to do after it.
//!
//! Application Default Credentials (the metadata server, workload identity)
//! are not supported: a key file is the one credential this reads.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::prelude::*;
use hickory_proto::rr::Name;
use hyper::{Method, StatusCode};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::debug;
use url::Url;

use acme_proxy_core::config::GoogleDnsConfig;
use acme_proxy_net::http_client::Outbound;

use super::api::{self, ApiClient, RECORD_TTL, Response, Secret};
use super::{
    DnsUpdater, PendingChanges, SetChange, Settle, TxtSet, await_change, check_in_zone, plan_add,
    plan_remove, zone_name,
};

const API_BASE: &str = "https://dns.googleapis.com/dns/v1";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";

/// Lifetime asked of an assertion: Google's maximum.
const ASSERTION_LIFETIME_SECS: u64 = 3600;

/// How long before its expiry a cached access token is replaced, so a token
/// does not lapse between being read and being used.
const TOKEN_MARGIN: Duration = Duration::from_secs(60);

/// Read-modify-write rounds before a contended change is given up on.
const MAX_ATTEMPTS: u32 = 3;

/// The members of a service-account key file this reads.
#[derive(Deserialize)]
struct KeyFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: String,
}

/// The service account's signing key. Its `Debug` names the account only.
struct ServiceAccount {
    client_email: String,
    private_key_id: String,
    key: RsaKeyPair,
}

impl std::fmt::Debug for ServiceAccount {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServiceAccount")
            .field("client_email", &self.client_email)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Token {
    value: Secret,
    expires: Instant,
}

#[derive(Debug)]
pub(crate) struct GoogleUpdater {
    /// `…/projects/<project>/managedZones/<zone>`.
    base: String,
    token_url: String,
    zone: Name,
    account: ServiceAccount,
    client: ApiClient,
    settle: Settle,
    backoff: Duration,
    token: tokio::sync::Mutex<Option<Token>>,
    /// The change that published each `(name, value)`, for `await_applied`.
    changes: PendingChanges,
}

impl GoogleUpdater {
    pub(crate) fn from_config(
        cfg: &GoogleDnsConfig,
        outbound: Outbound,
        settle: Settle,
    ) -> anyhow::Result<Self> {
        Self::build(cfg, outbound, settle, API_BASE, TOKEN_URL)
    }

    #[cfg(test)]
    fn at_base(cfg: &GoogleDnsConfig, settle: Settle, base: &str) -> anyhow::Result<Self> {
        let mut updater = Self::build(
            cfg,
            super::stub::outbound(),
            settle,
            &format!("{base}/dns/v1"),
            &format!("{base}/token"),
        )?;
        updater.backoff = Duration::ZERO;
        Ok(updater)
    }

    fn build(
        cfg: &GoogleDnsConfig,
        outbound: Outbound,
        settle: Settle,
        api_base: &str,
        token_url: &str,
    ) -> anyhow::Result<Self> {
        // A domain-scoped project id carries `:` and `.`; neither can leave
        // the path segment it is put in.
        let project = api::path_segment(
            &cfg.project,
            "signer.relay.dns01.google.project",
            |c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | ':' | '.'),
            "a Google Cloud project id",
        )?;
        let managed_zone = api::path_segment(
            &cfg.managed_zone,
            "signer.relay.dns01.google.managed_zone",
            |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-',
            "a Cloud DNS managed zone name",
        )?;
        let zone = zone_name(&cfg.zone, "signer.relay.dns01.google.zone")?;
        let account = read_key_file(&cfg.credentials_file)?;
        Ok(Self {
            base: format!(
                "{}/projects/{project}/managedZones/{managed_zone}",
                api_base.trim_end_matches('/')
            ),
            token_url: token_url.to_string(),
            zone,
            account,
            client: ApiClient::new(outbound),
            settle,
            backoff: Duration::from_millis(500),
            token: tokio::sync::Mutex::new(None),
            changes: PendingChanges::default(),
        })
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.zone
    }

    /// The signed assertion the token endpoint exchanges, valid from `now`.
    fn assertion(&self, now: u64) -> Result<String, String> {
        let encode = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": self.account.private_key_id});
        let claims = json!({
            "iss": self.account.client_email,
            "scope": SCOPE,
            "aud": self.token_url,
            "iat": now,
            "exp": now + ASSERTION_LIFETIME_SECS,
        });
        let signing_input = format!("{}.{}", encode(&header), encode(&claims));
        let mut signature = vec![0u8; self.account.key.public().modulus_len()];
        self.account
            .key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| "signing the service-account assertion failed".to_string())?;
        Ok(format!(
            "{signing_input}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(signature)
        ))
    }

    /// A current access token: the cached one, or a fresh exchange. The lock
    /// is held across the exchange, so concurrent callers make one.
    async fn access_token(&self) -> Result<Secret, String> {
        let mut cached = self.token.lock().await;
        if let Some(token) = cached.as_ref()
            && token.expires > Instant::now()
        {
            return Ok(token.value.clone());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let assertion = self.assertion(now)?;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        let url = Url::parse(&self.token_url).map_err(|error| error.to_string())?;
        let answer = self
            .client
            .send(
                Method::POST,
                &url,
                &[],
                Some(("application/x-www-form-urlencoded", form.into_bytes())),
            )
            .await?;
        if !answer.status.is_success() {
            // OAuth's own error members, never the assertion; the body's start
            // when the answer is not OAuth's JSON at all.
            let document = answer.json(&url).unwrap_or_default();
            let mut reason = [&document["error"], &document["error_description"]]
                .iter()
                .filter_map(|member| member.as_str())
                .collect::<Vec<_>>()
                .join(": ");
            reason = if reason.is_empty() {
                answer.excerpt()
            } else {
                api::quoted(&reason)
            };
            return Err(format!(
                "{url} refused the service account {} ({}): {reason}",
                self.account.client_email, answer.status
            ));
        }
        let document = answer.json(&url)?;
        let value = document["access_token"]
            .as_str()
            .filter(|token| !token.is_empty())
            .ok_or_else(|| format!("{url} answered with no access_token"))?;
        api::refuse_unsendable(value, "the access token Google issued")
            .map_err(|error| error.to_string())?;
        let lifetime = Duration::from_secs(document["expires_in"].as_u64().unwrap_or(0));
        let token = Secret::minted(value.to_string());
        *cached = Some(Token {
            value: token.clone(),
            expires: Instant::now() + lifetime.saturating_sub(TOKEN_MARGIN),
        });
        Ok(token)
    }

    /// One authenticated request to the managed zone; the answer, whatever its
    /// status.
    ///
    /// A `401` drops the cached token and asks once more with a fresh one: a
    /// token revoked or a key rotated would otherwise fail every call until
    /// the cached token expired, up to an hour later.
    async fn call(
        &self,
        method: Method,
        url: &Url,
        body: Option<Value>,
    ) -> Result<(Response, Value), String> {
        let mut answer = self.send_once(method.clone(), url, body.as_ref()).await?;
        if answer.status == StatusCode::UNAUTHORIZED {
            *self.token.lock().await = None;
            answer = self.send_once(method, url, body.as_ref()).await?;
        }
        let document = if answer.status.is_success() {
            answer.json(url)?
        } else {
            Value::Null
        };
        Ok((answer, document))
    }

    /// One request under the current access token.
    async fn send_once(
        &self,
        method: Method,
        url: &Url,
        body: Option<&Value>,
    ) -> Result<Response, String> {
        let token = self.access_token().await?;
        let authorization = format!("Bearer {}", token.expose());
        self.client
            .send(
                method,
                url,
                &[("authorization", &authorization)],
                body.map(|document| ("application/json", document.to_string().into_bytes())),
            )
            .await
    }

    /// `path` under the managed zone, with `query` — and no stray `?` when
    /// there is none.
    fn url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, String> {
        let mut url = Url::parse(&format!("{}{path}", self.base))
            .map_err(|error| format!("{}{path}: {error}", self.base))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    /// The TXT set at `fqdn` (absolute), if there is one.
    async fn read(&self, fqdn: &str) -> Result<Option<TxtSet>, String> {
        let url = self.url("/rrsets", &[("name", fqdn), ("type", "TXT")])?;
        let (answer, document) = self.call(Method::GET, &url, None).await?;
        if !answer.status.is_success() {
            return Err(format!(
                "{url} answered {}: {}",
                answer.status,
                refusal_detail(&answer)
            ));
        }
        let Some(set) = document["rrsets"].as_array().and_then(|sets| {
            sets.iter().find(|set| {
                set["type"] == "TXT"
                    && set["name"]
                        .as_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case(fqdn))
            })
        }) else {
            return Ok(None);
        };
        let ttl = set["ttl"]
            .as_u64()
            .and_then(|ttl| u32::try_from(ttl).ok())
            .ok_or_else(|| format!("{url} listed {fqdn} with no readable ttl"))?;
        let values = set["rrdatas"]
            .as_array()
            .ok_or_else(|| format!("{url} listed {fqdn} with no rrdatas"))?
            .iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect();
        Ok(Some(TxtSet { ttl, values }))
    }

    /// Reads, plans and submits, again from the read when the set moved
    /// underneath; the change id, or `None` when there was nothing to do.
    async fn read_modify_write(
        &self,
        fqdn: &str,
        plan: impl Fn(Option<TxtSet>) -> Option<SetChange>,
    ) -> Result<Option<String>, String> {
        let url = self.url("/changes", &[])?;
        let mut attempt = 1;
        loop {
            let Some((old, new)) = plan(self.read(fqdn).await?) else {
                return Ok(None);
            };
            let as_json = |set: &TxtSet| json!({"name": fqdn, "type": "TXT", "ttl": set.ttl, "rrdatas": set.values});
            let change = json!({
                "deletions": old.iter().map(as_json).collect::<Vec<_>>(),
                "additions": new.iter().map(as_json).collect::<Vec<_>>(),
            });
            let (answer, document) = self.call(Method::POST, &url, Some(change)).await?;
            if answer.status.is_success() {
                return document["id"]
                    .as_str()
                    .map(|id| Some(id.to_string()))
                    .ok_or_else(|| format!("{url} accepted the change but named no id"));
            }
            let refusal = format!(
                "{url} answered {}: {}",
                answer.status,
                refusal_detail(&answer)
            );
            let contended = matches!(
                answer.status,
                StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED
            );
            if !contended || attempt >= MAX_ATTEMPTS {
                return Err(refusal);
            }
            debug!(
                event = "signer_relay_dns_01_change_retried",
                outcome = "progress",
                provider = "google",
                name = %fqdn,
                attempt,
                refusal = %refusal,
            );
            tokio::time::sleep(self.backoff * attempt).await;
            attempt += 1;
        }
    }
}

#[async_trait]
impl DnsUpdater for GoogleUpdater {
    fn provider(&self) -> &'static str {
        "google"
    }

    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String> {
        let fqdn = check_in_zone(&self.zone, name)?
            .to_ascii()
            .to_ascii_lowercase();
        if let Some(id) = self
            .read_modify_write(&fqdn, |current| plan_add(current, value, RECORD_TTL))
            .await?
        {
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
        let mut url = self.url("/changes", &[])?;
        url.path_segments_mut()
            .map_err(|()| format!("{} cannot take a change id", self.base))?
            .push(&id);
        await_change(
            self.settle,
            submitted,
            "google",
            &fqdn,
            &id,
            "pending",
            || async {
                let (answer, document) = self.call(Method::GET, &url, None).await?;
                if !answer.status.is_success() {
                    return Err(format!(
                        "{url} answered {}: {}",
                        answer.status,
                        refusal_detail(&answer)
                    ));
                }
                match document["status"].as_str() {
                    Some("done") => Ok(true),
                    Some("pending") => Ok(false),
                    other => Err(format!("{url} reported the change as {other:?}")),
                }
            },
        )
        .await
    }
}

/// Reads `path` as a service-account key file and parses its key.
fn read_key_file(path: &str) -> anyhow::Result<ServiceAccount> {
    const KEY: &str = "signer.relay.dns01.google.credentials_file";
    let path = api::required(path, KEY)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|error| anyhow::anyhow!("{KEY}: cannot read {path}: {error}"))?;
    acme_proxy_core::pemfile::warn_if_key_is_readable(
        "signer_relay_dns_01_key_permissive",
        std::path::Path::new(&path),
    );
    // serde's message quotes no value it was given, so it cannot leak the key.
    let file: KeyFile = serde_json::from_str(&text)
        .map_err(|error| anyhow::anyhow!("{KEY} ({path}) is not a service-account key: {error}"))?;
    if file.kind != "service_account" {
        anyhow::bail!(
            "{KEY} ({path}) holds a {:?} credential; only a service-account key is supported",
            file.kind
        );
    }
    let der = x509_parser::pem::Pem::iter_from_buffer(file.private_key.as_bytes())
        .filter_map(Result::ok)
        .find(|block| block.label == "PRIVATE KEY")
        .ok_or_else(|| anyhow::anyhow!("{KEY} ({path}): private_key holds no PRIVATE KEY block"))?
        .contents;
    let key = RsaKeyPair::from_pkcs8(&der).map_err(|error| {
        anyhow::anyhow!("{KEY} ({path}): private_key is not an RSA PKCS#8 key: {error}")
    })?;
    Ok(ServiceAccount {
        client_email: api::required(&file.client_email, &format!("{KEY} client_email"))?,
        private_key_id: file.private_key_id,
        key,
    })
}

/// Google's own words about a refusal: `error.message`, with its status name.
fn refusal_detail(answer: &Response) -> String {
    let Ok(document) = serde_json::from_slice::<Value>(&answer.body) else {
        return answer.excerpt();
    };
    match (
        document["error"]["status"].as_str(),
        document["error"]["message"].as_str(),
    ) {
        (Some(status), Some(message)) => api::quoted(&format!("{status}: {message}")),
        (None, Some(message)) => api::quoted(message),
        _ => answer.excerpt(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::stub::{Canned, Stub, json as canned, text};
    use super::*;
    use acme_proxy_core::testutil::TempDir;

    const NAME: &str = "_acme-challenge.example.com.";
    const ACCESS_TOKEN: &str = "ya29.sentinel-access-token";
    const KEY_DER: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/rsa_test_key.pk8"
    ));

    fn key_pem() -> String {
        let body = BASE64_STANDARD.encode(KEY_DER);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect();
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        )
    }

    /// Writes a key file of `kind` and returns the config reading it.
    fn config(dir: &TempDir, document: Value) -> GoogleDnsConfig {
        let path = dir.path().join("key.json");
        std::fs::write(&path, document.to_string()).unwrap();
        GoogleDnsConfig {
            credentials_file: path.to_str().unwrap().to_string(),
            project: "my-project".to_string(),
            managed_zone: "example-com".to_string(),
            zone: "example.com".to_string(),
        }
    }

    fn key_file() -> Value {
        json!({
            "type": "service_account",
            "client_email": "dns@my-project.iam.gserviceaccount.com",
            "private_key_id": "kid-1",
            "private_key": key_pem(),
            // Ignored on purpose: the endpoint is fixed.
            "token_uri": "https://attacker.example/token",
        })
    }

    fn settle() -> Settle {
        Settle {
            interval: Duration::from_millis(1),
            timeout: Duration::from_secs(5),
        }
    }

    fn token() -> Canned {
        canned(
            200,
            json!({"access_token": ACCESS_TOKEN, "expires_in": 3599, "token_type": "Bearer"}),
        )
    }

    fn rrsets(ttl: u32, values: &[&str]) -> Canned {
        canned(
            200,
            json!({"rrsets": [{"name": NAME, "type": "TXT", "ttl": ttl, "rrdatas": values}]}),
        )
    }

    fn no_rrsets() -> Canned {
        canned(200, json!({"rrsets": []}))
    }

    fn change(id: &str, status: &str) -> Canned {
        canned(200, json!({"id": id, "status": status}))
    }

    fn refused(code: u16, status: &str, message: &str) -> Canned {
        canned(
            code,
            json!({"error": {"code": code, "status": status, "message": message}}),
        )
    }

    async fn updater(stub: &Stub, dir: &TempDir) -> GoogleUpdater {
        GoogleUpdater::at_base(&config(dir, key_file()), settle(), &stub.base("")).unwrap()
    }

    #[test]
    fn every_unusable_field_is_a_startup_error() {
        let dir = TempDir::new("google-config");
        type Case = (Value, fn(&mut GoogleDnsConfig), &'static str);
        let cases: Vec<Case> = vec![
            (
                key_file(),
                |c| c.project.clear(),
                "google.project is not set",
            ),
            (
                key_file(),
                |c| c.project = "a/b".into(),
                "google.project (a/b) is not",
            ),
            (
                key_file(),
                |c| c.managed_zone.clear(),
                "managed_zone is not set",
            ),
            (
                key_file(),
                |c| c.managed_zone = "a.b".into(),
                "managed_zone (a.b) is not",
            ),
            (key_file(), |c| c.zone.clear(), "google.zone is not set"),
            (
                key_file(),
                |c| c.credentials_file.clear(),
                "credentials_file is not set",
            ),
            (
                key_file(),
                |c| c.credentials_file = "/nonexistent/key.json".into(),
                "credentials_file: cannot read",
            ),
            (
                json!({"type": "authorized_user"}),
                |_| {},
                "is not a service-account key",
            ),
            (
                json!({"type": "authorized_user", "client_email": "a", "private_key": "b"}),
                |_| {},
                "only a service-account key",
            ),
            (
                json!({"type": "service_account", "client_email": "a", "private_key": "junk"}),
                |_| {},
                "no PRIVATE KEY block",
            ),
            (
                json!({"type": "service_account", "client_email": "a",
                       "private_key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}),
                |_| {},
                "not an RSA PKCS#8 key",
            ),
        ];
        for (document, break_it, expected) in cases {
            let mut cfg = config(&dir, document);
            break_it(&mut cfg);
            let error = GoogleUpdater::from_config(&cfg, super::super::stub::outbound(), settle())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(expected),
                "expected {expected:?} in: {error}"
            );
            assert!(!error.contains("BEGIN PRIVATE KEY"), "{error}");
        }
    }

    /// The assertion is an RS256 JWT for the account, verifiable with its
    /// public key, scoped to Cloud DNS and addressed to the token endpoint.
    #[test]
    fn the_assertion_is_a_verifiable_rs256_jwt() {
        let dir = TempDir::new("google-jwt");
        let updater = GoogleUpdater::from_config(
            &config(&dir, key_file()),
            super::super::stub::outbound(),
            settle(),
        )
        .unwrap();
        let jwt = updater.assertion(1_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let decode = |part: &str| -> Value {
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
        };
        assert_eq!(
            decode(parts[0]),
            json!({"alg": "RS256", "typ": "JWT", "kid": "kid-1"})
        );
        assert_eq!(
            decode(parts[1]),
            json!({"iss": "dns@my-project.iam.gserviceaccount.com", "scope": SCOPE,
                   "aud": TOKEN_URL, "iat": 1_000, "exp": 4_600})
        );
        let public = RsaKeyPair::from_pkcs8(KEY_DER).unwrap();
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            ring::signature::KeyPair::public_key(&public).as_ref(),
        )
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &BASE64_URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
        )
        .expect("the signature verifies");
        assert!(!format!("{updater:?}").contains("PRIVATE KEY"));
    }

    /// The first call exchanges an assertion at the fixed endpoint — never the
    /// key file's `token_uri` — and the token is reused after.
    #[tokio::test]
    async fn one_token_serves_many_calls() {
        let dir = TempDir::new("google-token");
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            change("7", "pending"),
            rrsets(60, &["\"digest\""]),
            change("8", "done"),
        ])
        .await;
        let updater = updater(&stub, &dir).await;
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.delete_txt(NAME, "digest").await.unwrap();

        let seen = stub.requests();
        assert_eq!(seen[0].target(), "POST /token");
        assert!(
            seen[0]
                .body
                .contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer")
        );
        assert!(seen[0].body.contains("assertion="));
        assert_eq!(
            seen.iter().filter(|r| r.target() == "POST /token").count(),
            1
        );
        for request in &seen[1..] {
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {ACCESS_TOKEN}").as_str())
            );
        }
        assert!(!format!("{updater:?}").contains(ACCESS_TOKEN));
    }

    /// Callers needing a token at once share one exchange: the cache's lock
    /// is held across it. A second exchange finds no route and fails a call.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_callers_share_one_exchange() {
        let dir = TempDir::new("google-token-race");
        let zone = "/dns/v1/projects/my-project/managedZones/example-com";
        let rrsets_route = format!("GET {zone}/rrsets");
        let changes_route = format!("POST {zone}/changes");
        let stub = Stub::start_routed(vec![
            ("POST /token".to_string(), token()),
            (rrsets_route.clone(), no_rrsets()),
            (rrsets_route, no_rrsets()),
            (changes_route.clone(), change("1", "done")),
            (changes_route, change("2", "done")),
        ])
        .await;
        let updater = updater(&stub, &dir).await;
        let (first, second) = tokio::join!(
            updater.upsert_txt(NAME, "one"),
            updater.upsert_txt("_acme-challenge.www.example.com.", "two"),
        );
        first.unwrap();
        second.unwrap();
        stub.assert_spent();
        let exchanges = stub
            .targets()
            .iter()
            .filter(|t| *t == "POST /token")
            .count();
        assert_eq!(exchanges, 1);
    }

    #[tokio::test]
    async fn an_expired_token_is_replaced() {
        let dir = TempDir::new("google-token-expiry");
        let short = canned(200, json!({"access_token": "t1", "expires_in": 0}));
        let stub = Stub::start(vec![short, no_rrsets(), token(), no_rrsets()]).await;
        let updater = updater(&stub, &dir).await;
        updater.delete_txt(NAME, "digest").await.unwrap();
        updater.delete_txt(NAME, "digest").await.unwrap();
        let targets = stub.targets();
        assert_eq!(targets[0], "POST /token");
        assert_eq!(targets[2], "POST /token");
    }

    /// A cached token refused with a `401` (revoked, or the key rotated) is
    /// dropped and the call made once more with a fresh one, rather than
    /// failing every call until it expires. Once: a second `401` is an error.
    #[tokio::test]
    async fn a_token_refused_mid_life_is_replaced_once() {
        let dir = TempDir::new("google-token-revoked");
        let unauthorized = || refused(401, "UNAUTHENTICATED", "token revoked");
        let stub = Stub::start(vec![token(), unauthorized(), token(), no_rrsets()]).await;
        updater(&stub, &dir)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap();
        let targets = stub.targets();
        assert_eq!(targets.len(), 4);
        assert_eq!(targets[2], "POST /token");

        let stub = Stub::start(vec![token(), unauthorized(), token(), unauthorized()]).await;
        let error = updater(&stub, &dir)
            .await
            .delete_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("token revoked"), "{error}");
        assert_eq!(stub.targets().len(), 4);
    }

    #[tokio::test]
    async fn a_refused_exchange_names_the_account_and_oauths_reason() {
        let dir = TempDir::new("google-token-refused");
        for (answer, expected) in [
            (
                canned(
                    400,
                    json!({"error": "invalid_grant", "error_description": "Invalid JWT"}),
                ),
                "invalid_grant: Invalid JWT",
            ),
            (
                canned(200, json!({"token_type": "Bearer"})),
                "no access_token",
            ),
            (
                text(503, "text/html", "<html>down</html>"),
                "<html>down</html>",
            ),
            (
                canned(200, json!({"access_token": "bad token", "expires_in": 10})),
                "whitespace",
            ),
        ] {
            let stub = Stub::start(vec![answer]).await;
            let error = updater(&stub, &dir)
                .await
                .upsert_txt(NAME, "digest")
                .await
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("eyJ"), "the assertion leaked: {error}");
        }
    }

    /// A first value: one listing of the exact name, one change adding it
    /// quoted and deleting nothing.
    #[tokio::test]
    async fn a_first_value_is_added_quoted() {
        let dir = TempDir::new("google-add");
        let stub = Stub::start(vec![token(), no_rrsets(), change("1", "pending")]).await;
        updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap();
        let seen = stub.requests();
        assert_eq!(
            seen[1].target(),
            "GET /dns/v1/projects/my-project/managedZones/example-com/rrsets?\
             name=_acme-challenge.example.com.&type=TXT"
        );
        assert_eq!(
            seen[2].target(),
            "POST /dns/v1/projects/my-project/managedZones/example-com/changes"
        );
        assert_eq!(
            seen[2].json(),
            json!({"deletions": [], "additions": [
                {"name": NAME, "type": "TXT", "ttl": 60, "rrdatas": ["\"digest\""]}]})
        );
    }

    /// Beside another value: the change deletes the exact set read and adds
    /// both, so a concurrent writer fails it rather than losing its value.
    #[tokio::test]
    async fn a_value_beside_another_is_a_compare_and_swap() {
        let dir = TempDir::new("google-cas");
        let stub = Stub::start(vec![
            token(),
            rrsets(300, &["\"theirs\""]),
            refused(412, "FAILED_PRECONDITION", "conditionNotMet"),
            rrsets(300, &["\"theirs\"", "\"another\""]),
            change("2", "pending"),
        ])
        .await;
        updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap();
        let seen = stub.requests();
        assert_eq!(
            seen[2].json()["deletions"],
            json!([{"name": NAME, "type": "TXT", "ttl": 300, "rrdatas": ["\"theirs\""]}])
        );
        assert_eq!(
            seen[4].json()["additions"][0]["rrdatas"],
            json!(["\"theirs\"", "\"another\"", "\"digest\""])
        );
    }

    #[tokio::test]
    async fn a_race_lost_every_time_is_given_up_with_googles_words() {
        let dir = TempDir::new("google-cas-lost");
        let mut script = vec![token()];
        for _ in 0..MAX_ATTEMPTS {
            script.push(no_rrsets());
            script.push(refused(
                409,
                "ALREADY_EXISTS",
                "The resource already exists",
            ));
        }
        let stub = Stub::start(script).await;
        let error = updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(
            error.contains("ALREADY_EXISTS: The resource already exists"),
            "{error}"
        );
        assert_eq!(stub.requests().len(), 1 + 2 * MAX_ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn a_refusal_no_read_can_fix_is_reported_at_once() {
        let dir = TempDir::new("google-forbidden");
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            refused(403, "PERMISSION_DENIED", "Forbidden"),
        ])
        .await;
        let error = updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("PERMISSION_DENIED: Forbidden"), "{error}");
        assert_eq!(stub.requests().len(), 3);
    }

    /// A refusal carrying a message but no `status` is quoted as it stands.
    #[tokio::test]
    async fn a_refusal_without_a_status_quotes_its_message() {
        let dir = TempDir::new("google-no-status");
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            canned(
                400,
                json!({"error": {"code": 400, "message": "Invalid value for rrdatas"}}),
            ),
        ])
        .await;
        let error = updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap_err();
        assert!(error.contains("400"), "{error}");
        assert!(error.contains(": Invalid value for rrdatas"), "{error}");
        stub.assert_spent();
    }

    /// An error document without a message (or no JSON at all) is quoted
    /// from the body itself, never reported as an empty reason.
    #[tokio::test]
    async fn a_refusal_without_a_message_quotes_the_body() {
        let dir = TempDir::new("google-no-message");
        for (answer, expected) in [
            (
                canned(
                    400,
                    json!({"error": {"code": 400, "status": "INVALID_ARGUMENT"}}),
                ),
                "INVALID_ARGUMENT",
            ),
            (
                text(502, "text/html", "<html>bad gateway</html>"),
                "bad gateway",
            ),
        ] {
            let stub = Stub::start(vec![token(), no_rrsets(), answer]).await;
            let error = updater(&stub, &dir)
                .await
                .upsert_txt(NAME, "digest")
                .await
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
            stub.assert_spent();
        }
    }

    /// The key file's `token_uri` is never contacted, even when it points
    /// somewhere reachable: a key file cannot send the signed assertion away.
    #[tokio::test]
    async fn the_key_files_token_uri_is_never_used() {
        let dir = TempDir::new("google-token-uri");
        let decoy = Stub::start(vec![token()]).await;
        let stub = Stub::start(vec![token(), no_rrsets(), change("1", "done")]).await;
        let mut document = key_file();
        document["token_uri"] = json!(decoy.base("/token"));
        let updater =
            GoogleUpdater::at_base(&config(&dir, document), settle(), &stub.base("")).unwrap();
        updater.upsert_txt(NAME, "digest").await.unwrap();
        stub.assert_spent();
        assert!(decoy.requests().is_empty(), "{:?}", decoy.targets());
    }

    #[tokio::test]
    async fn a_retraction_keeps_the_others_and_absence_writes_nothing() {
        let dir = TempDir::new("google-remove");
        let stub = Stub::start(vec![
            token(),
            rrsets(300, &["\"digest\"", "\"theirs\""]),
            change("3", "done"),
            rrsets(300, &["\"theirs\""]),
        ])
        .await;
        let updater = updater(&stub, &dir).await;
        updater.delete_txt(NAME, "digest").await.unwrap();
        updater.delete_txt(NAME, "digest").await.unwrap();
        let seen = stub.requests();
        assert_eq!(
            seen[2].json()["additions"],
            json!([{"name": NAME, "type": "TXT", "ttl": 300, "rrdatas": ["\"theirs\""]}])
        );
        assert_eq!(
            seen.len(),
            4,
            "the second retraction found nothing to change"
        );
    }

    #[tokio::test]
    async fn a_change_is_awaited_until_done() {
        let dir = TempDir::new("google-await");
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            change("42", "pending"),
            change("42", "pending"),
            change("42", "done"),
        ])
        .await;
        let updater = updater(&stub, &dir).await;
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(
            stub.targets()[3],
            "GET /dns/v1/projects/my-project/managedZones/example-com/changes/42"
        );
        assert_eq!(stub.requests().len(), 5);
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 5, "an applied change is forgotten");
    }

    /// A change retracted before it was awaited is forgotten with its record:
    /// the map holds nothing for the life of the process.
    #[tokio::test]
    async fn a_retracted_change_is_forgotten() {
        let dir = TempDir::new("google-forget");
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            change("7", "pending"),
            rrsets(300, &["\"digest\""]),
            change("8", "pending"),
        ])
        .await;
        let updater = updater(&stub, &dir).await;
        updater.upsert_txt(NAME, "digest").await.unwrap();
        updater.delete_txt(NAME, "digest").await.unwrap();
        assert!(updater.changes.is_empty());
        updater.await_applied(NAME, "digest").await.unwrap();
        assert_eq!(stub.requests().len(), 5, "nothing left to await");
    }

    #[tokio::test]
    async fn a_change_that_does_not_apply_is_named() {
        let dir = TempDir::new("google-await-fail");
        for (answer, expected) in [
            (change("1", "failed"), "Some(\"failed\")"),
            (refused(404, "NOT_FOUND", "no such change"), "NOT_FOUND"),
        ] {
            let stub =
                Stub::start(vec![token(), no_rrsets(), change("1", "pending"), answer]).await;
            let updater = updater(&stub, &dir).await;
            updater.upsert_txt(NAME, "digest").await.unwrap();
            let error = updater.await_applied(NAME, "digest").await.unwrap_err();
            assert!(error.contains(expected), "{error}");
        }

        // A zero budget: polled exactly once, then given up — no clock to race.
        let stub = Stub::start(vec![
            token(),
            no_rrsets(),
            change("1", "pending"),
            change("1", "pending"),
        ])
        .await;
        let mut updater = updater(&stub, &dir).await;
        updater.settle.timeout = Duration::ZERO;
        updater.upsert_txt(NAME, "digest").await.unwrap();
        let error = updater.await_applied(NAME, "digest").await.unwrap_err();
        assert!(error.contains("still pending"), "{error}");
        stub.assert_spent();
    }

    #[tokio::test]
    async fn an_unreadable_answer_is_named() {
        let dir = TempDir::new("google-unreadable");
        for (answers, expected) in [
            (
                vec![canned(
                    200,
                    json!({"rrsets": [{"name": NAME, "type": "TXT"}]}),
                )],
                "no readable ttl",
            ),
            (
                vec![canned(
                    200,
                    json!({"rrsets": [{"name": NAME, "type": "TXT", "ttl": 5}]}),
                )],
                "no rrdatas",
            ),
            (vec![no_rrsets(), canned(200, json!({}))], "named no id"),
            (
                vec![text(502, "text/html", "<html>gateway</html>")],
                "gateway",
            ),
        ] {
            let mut script = vec![token()];
            script.extend(answers);
            let stub = Stub::start(script).await;
            let error = updater(&stub, &dir)
                .await
                .upsert_txt(NAME, "digest")
                .await
                .unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    /// A set for another name or type in the answer is not ours.
    #[tokio::test]
    async fn only_this_names_txt_set_is_believed() {
        let dir = TempDir::new("google-other");
        let stub = Stub::start(vec![
            token(),
            canned(
                200,
                json!({"rrsets": [
                    {"name": "_acme-challenge.www.example.com.", "type": "TXT", "ttl": 1, "rrdatas": ["\"x\""]},
                    {"name": NAME, "type": "CNAME", "ttl": 1, "rrdatas": ["y."]}]}),
            ),
            change("1", "pending"),
        ])
        .await;
        updater(&stub, &dir)
            .await
            .upsert_txt(NAME, "digest")
            .await
            .unwrap();
        assert_eq!(stub.requests()[2].json()["deletions"], json!([]));
    }

    #[tokio::test]
    async fn a_name_outside_the_zone_costs_no_request() {
        let dir = TempDir::new("google-outside");
        let stub = Stub::start(vec![]).await;
        let updater = updater(&stub, &dir).await;
        super::super::stub::assert_refused_outside_the_zone(&updater, &stub, true).await;
    }
}
