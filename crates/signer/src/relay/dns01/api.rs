//! The HTTP plumbing every API provider shares, and the credential type they
//! hold.
//!
//! What is common is *transport*: connect through the generation's
//! [`Outbound`] (so `[dns]` and `[proxy]` apply, as they do to the upstream CA,
//! the IPAM inventories and the webhooks), verify the API against the public
//! roots, cap the answer at [`MAX_RESPONSE_BYTES`], and give the whole exchange
//! one deadline. What differs — the authentication header, the envelope an
//! error comes in, what "the record is already there" looks like — stays with
//! each provider, which is why this hands back the status and the raw body
//! rather than a parsed verdict.
//!
//! ## The rules a provider keeps by building on this
//!
//! - **The certificate is the only thing saying which API a credential reaches**,
//!   so there is no `insecure_skip_verify` and no private CA: these are public
//!   SaaS endpoints. An operator who needs an egress proxy has `[proxy]`.
//! - **A credential is a [`Secret`]**: it renders as `***`, and it goes into a
//!   header, never into a URL — every error message quotes the URL.
//! - **The base URL is a constant of the provider.** A test points elsewhere
//!   through a `#[cfg(test)]` constructor; an operator cannot, which keeps a
//!   typo from sending a token to the wrong host.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{Method, Request, StatusCode};
use serde_json::Value;
use url::Url;

use acme_proxy_core::config::read_secret;
use acme_proxy_net::http_client::{
    Destination, MAX_RESPONSE_BYTES, Outbound, error_excerpt, webpki_tls_config,
};

/// Budget for one API exchange, connection included. The relay's
/// `poll_timeout` bounds the whole attempt; this bounds one hop, so a
/// black-holed API surfaces as a retryable failure rather than a stalled job.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Pages a listing is walked before it is refused. A name with more TXT records
/// than this is not a challenge name this server wrote, and walking an
/// unbounded listing with a credential in hand is not what a best-effort
/// cleanup is for.
pub(crate) const MAX_PAGES: u32 = 10;

/// TTL on a published record. Deliberately short: a challenge record is wanted
/// for seconds, and a long TTL keeps a stale value cached past the point the
/// CA reads it. A provider with a higher floor (Linode) uses its own.
pub(crate) const RECORD_TTL: u32 = 60;

/// A credential: its `Debug` is `***`, and the only way to the value is
/// [`expose`](Self::expose), at the one place a header is built.
#[derive(Clone)]
pub(crate) struct Secret(String);

impl Secret {
    /// The secret configured as `key` (inline) or `key_file`, refused when
    /// empty or unsendable. The file wins, as for every `*_file` key.
    pub(crate) fn from_config(inline: &str, file: &str, key: &str) -> anyhow::Result<Self> {
        let value = read_secret(inline, file, &format!("{key}_file"))?;
        let value = value.trim();
        if value.is_empty() {
            anyhow::bail!("{key} is not set (nor {key}_file)");
        }
        refuse_unsendable(value, key)?;
        Ok(Self(value.to_string()))
    }

    /// A secret that did not come from a key of its own (the Google access
    /// token, minted at run time).
    pub(crate) fn minted(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("***")
    }
}

/// `raw`, trimmed, refused when empty.
pub(crate) fn required(raw: &str, key: &str) -> anyhow::Result<String> {
    let value = raw.trim();
    if value.is_empty() {
        anyhow::bail!("{key} is not set");
    }
    Ok(value.to_string())
}

/// `raw`, trimmed and refused unless every character passes `allowed` — for an
/// id that is concatenated into a URL path, where a `/` or `..` would address
/// another resource with the same credential.
pub(crate) fn path_segment(
    raw: &str,
    key: &str,
    allowed: fn(char) -> bool,
    shape: &str,
) -> anyhow::Result<String> {
    let value = required(raw, key)?;
    if !value.chars().all(allowed) {
        anyhow::bail!("{key} ({value}) is not {shape}");
    }
    Ok(value)
}

/// Refuses a credential that could not be sent as it stands.
///
/// It ends up in a header, so a stray newline from a secrets-manager template
/// would otherwise be a request error at the first issuance — and hyper's
/// refusal of it would not say which key was at fault.
pub(crate) fn refuse_unsendable(value: &str, key: &str) -> anyhow::Result<()> {
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!(
            "{key} contains whitespace or a control character, which cannot be sent as it stands"
        );
    }
    Ok(())
}

/// One answer: the status and the body, whatever they were.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) status: StatusCode,
    pub(crate) body: Bytes,
}

impl Response {
    /// The body as JSON; an empty body (a `204`) is `null`.
    pub(crate) fn json(&self, url: &Url) -> Result<Value, String> {
        if self.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&self.body)
            .map_err(|error| format!("{url} returned unreadable JSON: {error}"))
    }

    /// The body, quoted for an error message.
    pub(crate) fn excerpt(&self) -> String {
        error_excerpt(&self.body)
    }
}

/// The answer as JSON when it is a success; otherwise an error quoting the
/// provider's own words, found at the first of `pointers` (JSON pointers, e.g.
/// `/message`) the refusal carries, or the body's start.
pub(crate) fn checked(url: &Url, answer: &Response, pointers: &[&str]) -> Result<Value, String> {
    if !answer.status.is_success() {
        return Err(format!(
            "{url} answered {}: {}",
            answer.status,
            detail(answer, pointers)
        ));
    }
    answer.json(url)
}

/// The provider's own words about a refusal; see [`checked`].
pub(crate) fn detail(answer: &Response, pointers: &[&str]) -> String {
    serde_json::from_slice::<Value>(&answer.body)
        .ok()
        .and_then(|document| {
            pointers.iter().find_map(|pointer| {
                document
                    .pointer(pointer)
                    .and_then(Value::as_str)
                    .map(quoted)
            })
        })
        .unwrap_or_else(|| answer.excerpt())
}

/// A provider's own words, made fit for an error message: cut to the length
/// [`Response::excerpt`] keeps, line breaks and other controls flattened to
/// spaces. What a refusal says comes off the wire, and it ends up in the job
/// row and a log line.
pub(crate) fn quoted(text: &str) -> String {
    error_excerpt(text.as_bytes())
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `base` followed by `segments`, each escaped as one path segment — so an id
/// from configuration or from a listing can never climb out of the collection
/// it names.
pub(crate) fn url_with(base: &str, segments: &[&str]) -> Result<Url, String> {
    let mut url = Url::parse(base).map_err(|error| format!("{base}: {error}"))?;
    url.path_segments_mut()
        .map_err(|()| format!("{base} cannot take a path"))?
        .extend(segments);
    Ok(url)
}

/// A client for one provider's API: TLS against the public roots, through the
/// generation's resolver and proxy policy.
pub(crate) struct ApiClient {
    outbound: Outbound,
    tls: Arc<rustls::ClientConfig>,
    pub(crate) timeout: Duration,
}

/// Renders the budget only: the TLS configuration has nothing to say, and a
/// provider deriving `Debug` should not have to work around it.
impl std::fmt::Debug for ApiClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiClient")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    pub(crate) fn new(outbound: Outbound) -> Self {
        Self {
            outbound,
            tls: Arc::new(webpki_tls_config()),
            timeout: REQUEST_TIMEOUT,
        }
    }

    /// One JSON exchange authenticated by a bearer `token`, checked as
    /// [`checked`] does — what DigitalOcean, Linode and DNSimple each speak.
    ///
    /// A `DELETE` answered `404` is a success: the record went between the
    /// listing and the call, and retracting a value that is not there is not
    /// an error ([`super::DnsUpdater::delete_txt`]).
    pub(crate) async fn bearer_json(
        &self,
        token: &Secret,
        method: Method,
        url: &Url,
        body: Option<Value>,
        pointers: &[&str],
    ) -> Result<Value, String> {
        let deleting = method == Method::DELETE;
        let authorization = format!("Bearer {}", token.expose());
        let answer = self
            .send(
                method,
                url,
                &[("authorization", &authorization)],
                body.map(|document| ("application/json", document.to_string().into_bytes())),
            )
            .await?;
        if deleting && answer.status == StatusCode::NOT_FOUND {
            return Ok(Value::Null);
        }
        checked(url, &answer, pointers)
    }

    /// Sends one request and returns the answer, whatever its status.
    ///
    /// `headers` are the provider's own (authentication first among them);
    /// `body` is a content type and the bytes. A transport failure, a timeout
    /// and an answer over [`MAX_RESPONSE_BYTES`] are errors here; a refusal is
    /// the caller's to read.
    pub(crate) async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<(&str, Vec<u8>)>,
    ) -> Result<Response, String> {
        let verb = method.to_string();
        tokio::time::timeout(self.timeout, self.exchange(method, url, headers, body))
            .await
            .map_err(|_| format!("{verb} {url} timed out after {:?}", self.timeout))?
    }

    async fn exchange(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<(&str, Vec<u8>)>,
    ) -> Result<Response, String> {
        let verb = method.to_string();
        let destination = Destination::from_url(url)
            .map_err(|error| format!("{url} is not a usable endpoint: {error}"))?;
        let mut connection = self
            .outbound
            .connect(&destination, &self.tls)
            .await
            .map_err(|error| format!("{verb} {url} failed: {error}"))?;

        let mut builder = Request::builder()
            .method(method)
            .uri(connection.request_target(url))
            .header(HOST, destination.authority())
            .header(
                USER_AGENT,
                concat!("acme-proxy/", env!("CARGO_PKG_VERSION")),
            )
            .header(ACCEPT, "application/json")
            .header(CONNECTION, "close");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let payload = match body {
            Some((content_type, bytes)) => {
                builder = builder.header(CONTENT_TYPE, content_type);
                Bytes::from(bytes)
            }
            None => Bytes::new(),
        };
        // `http`'s own error names neither the header nor its value, so it
        // cannot leak a credential into this message.
        let request = builder
            .body(Full::new(payload))
            .map_err(|error| format!("building {verb} {url}: {error}"))?;

        let response = connection
            .send_request(request)
            .await
            .map_err(|error| format!("{verb} {url} failed: {error}"))?;
        let status = response.status();
        // Capped like every other outbound client here: a remote API's choice
        // of how much to send is not this process's memory to spend.
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| format!("the response from {url} exceeds {MAX_RESPONSE_BYTES} bytes"))?
            .to_bytes();
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal's own words, found through a pointer, are cut like a raw body
    /// and cannot break a log line.
    #[test]
    fn a_providers_words_are_cut_and_flattened() {
        let long = format!("first\r\nsecond {}", "x".repeat(10_000));
        let answer = Response {
            status: StatusCode::BAD_REQUEST,
            body: Bytes::from(serde_json::to_vec(&serde_json::json!({"message": long})).unwrap()),
        };
        let shown = detail(&answer, &["/message"]);
        assert!(shown.starts_with("first  second x"), "{shown}");
        assert!(shown.chars().count() <= 200, "{}", shown.len());
        assert!(!shown.contains(['\r', '\n']));
    }

    #[test]
    fn a_secret_never_renders() {
        let secret = Secret::from_config("s3cr3t-value", "", "k").unwrap();
        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(secret.expose(), "s3cr3t-value");
        assert_eq!(format!("{:?}", Secret::minted("x".into())), "***");
    }

    #[test]
    fn a_secret_is_read_from_its_file_and_refused_by_key() {
        let dir = acme_proxy_core::testutil::TempDir::new("dns01-secret");
        let path = dir.path().join("token");
        std::fs::write(&path, "from-file\n").unwrap();
        let secret = Secret::from_config("inline", path.to_str().unwrap(), "a.token").unwrap();
        assert_eq!(secret.expose(), "from-file");

        for (inline, file, expected) in [
            ("", "", "a.token is not set (nor a.token_file)"),
            ("  \n", "", "a.token is not set"),
            ("two words", "", "whitespace"),
            ("x", "/nonexistent/token", "a.token_file: cannot read"),
        ] {
            let error = Secret::from_config(inline, file, "a.token")
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{inline:?}/{file:?}: {error}");
            assert!(!error.contains("two words"), "the value leaked: {error}");
        }
    }

    #[test]
    fn a_path_segment_keeps_to_its_shape() {
        let digits = |c: char| c.is_ascii_digit();
        assert_eq!(path_segment(" 42 ", "k", digits, "a number").unwrap(), "42");
        for raw in ["", "4/2", "../1", "1?x"] {
            assert!(path_segment(raw, "k", digits, "a number").is_err(), "{raw}");
        }
        assert!(
            path_segment("x", "a.id", digits, "a number")
                .unwrap_err()
                .to_string()
                .contains("a.id (x) is not a number")
        );
    }

    #[test]
    fn a_refusal_is_quoted_from_the_first_pointer_it_has() {
        let url = Url::parse("http://127.0.0.1/x").unwrap();
        let refused = |body: &'static str| Response {
            status: StatusCode::BAD_REQUEST,
            body: Bytes::from_static(body.as_bytes()),
        };
        let pointers = ["/message", "/errors/0/reason"];
        for (body, expected) in [
            (r#"{"message":"m"}"#, "m"),
            (r#"{"errors":[{"reason":"r"}]}"#, "r"),
            (r#"{"other":1}"#, r#"{"other":1}"#),
            ("<html>", "<html>"),
        ] {
            assert_eq!(detail(&refused(body), &pointers), expected);
            let error = checked(&url, &refused(body), &pointers).unwrap_err();
            assert!(
                error.starts_with("http://127.0.0.1/x answered 400"),
                "{error}"
            );
        }
        let ok = Response {
            status: StatusCode::OK,
            body: Bytes::from_static(br#"{"a":1}"#),
        };
        assert_eq!(checked(&url, &ok, &pointers).unwrap()["a"], 1);
    }

    #[test]
    fn a_segment_cannot_leave_its_collection() {
        let url = url_with("http://h/v2/records", &["../../x", "a?b"]).unwrap();
        assert_eq!(url.as_str(), "http://h/v2/records/..%2F..%2Fx/a%3Fb");
        assert!(url_with("not a url", &["x"]).is_err());
        assert!(url_with("mailto:a@b", &["x"]).is_err());
    }

    #[test]
    fn an_empty_body_is_null_and_a_bad_one_is_named() {
        let url = Url::parse("http://127.0.0.1/x").unwrap();
        let empty = Response {
            status: StatusCode::NO_CONTENT,
            body: Bytes::new(),
        };
        assert_eq!(empty.json(&url).unwrap(), Value::Null);
        let bad = Response {
            status: StatusCode::OK,
            body: Bytes::from_static(b"<html>"),
        };
        assert!(bad.json(&url).unwrap_err().contains("unreadable JSON"));
        assert_eq!(bad.excerpt(), "<html>");
    }
}
