//! A scripted HTTP API on a loopback port, shared by every API provider's
//! tests, and the transport tests that hold for all of them at once.
//!
//! Answers are served in order, one per connection — the shape every provider
//! has, since [`super::api::ApiClient`] opens a connection per request and
//! closes it. Once the script is spent the stub keeps answering `599`, so a
//! request a test did not predict fails with what was asked for rather than by
//! hanging the client.

use std::sync::{Arc, Mutex};

use hyper::StatusCode;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use acme_proxy_net::dns::HickoryResolver;
use acme_proxy_net::http_client::Outbound;

/// The outbound a provider under test dials with: the stub is reached by IP
/// literal, which `dns::connect` short-circuits without a lookup.
pub(crate) fn outbound() -> Outbound {
    Outbound::new(
        Arc::new(HickoryResolver::from_system_uncached().unwrap()),
        acme_proxy_net::testutil::no_proxies(),
    )
}

/// Writes `value` with a trailing newline, as an editor or `echo` leaves it,
/// to a file under `dir`, and returns its path for a `*_file` key.
pub(crate) fn secret_file(
    dir: &acme_proxy_core::testutil::TempDir,
    name: &str,
    value: &str,
) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path.to_str().unwrap().to_string()
}

/// A name outside the updater's zone — or no DNS name at all — is refused by
/// every call before any request reaches `stub`. `awaits` also checks
/// `await_applied`, for the providers that override it.
pub(crate) async fn assert_refused_outside_the_zone(
    updater: &dyn super::DnsUpdater,
    stub: &Stub,
    awaits: bool,
) {
    for name in ["_acme-challenge.example.net.", "not a dns name"] {
        assert!(updater.upsert_txt(name, "v").await.is_err(), "{name}");
        assert!(updater.delete_txt(name, "v").await.is_err(), "{name}");
        if awaits {
            assert!(updater.await_applied(name, "v").await.is_err(), "{name}");
        }
    }
    assert!(stub.requests().is_empty(), "{:?}", stub.targets());
}

/// One canned answer.
#[derive(Debug, Clone)]
pub(crate) struct Canned {
    status: u16,
    content_type: &'static str,
    body: String,
}

pub(crate) fn json(status: u16, body: Value) -> Canned {
    Canned {
        status,
        content_type: "application/json",
        body: if body.is_null() {
            String::new()
        } else {
            body.to_string()
        },
    }
}

/// Bytes that are not an HTTP answer at all: the transport fails reading it,
/// as it would on a connection reset mid-answer.
pub(crate) fn broken() -> Canned {
    Canned {
        status: 0,
        content_type: "",
        body: "this is not HTTP\r\n\r\n".to_string(),
    }
}

pub(crate) fn text(status: u16, content_type: &'static str, body: &str) -> Canned {
    Canned {
        status,
        content_type,
        body: body.to_string(),
    }
}

/// One request as the stub received it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    /// The request line, e.g. `POST /v2/domains/example.com/records HTTP/1.1`.
    pub(crate) line: String,
    /// Header names lowercased, values as sent.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    /// The method and the path with its query: `GET /x?y=1`.
    pub(crate) fn target(&self) -> String {
        self.line
            .rsplit_once(' ')
            .map_or(self.line.clone(), |(start, _)| start.to_string())
    }

    /// The whole request, as a test asserting that a secret is absent wants it.
    pub(crate) fn raw(&self) -> String {
        format!("{} {:?} {}", self.line, self.headers, self.body)
    }
}

pub(crate) struct Stub {
    port: u16,
    /// How many answers were scripted, for [`Stub::assert_spent`].
    scripted: usize,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Stub {
    pub(crate) async fn start(script: Vec<Canned>) -> Self {
        let mut script = script.into_iter();
        Self::serve(script.len(), move |_| script.next()).await
    }

    /// Answers by request rather than by turn: each request takes the first
    /// unused route whose `"METHOD /path"` prefix its target starts with. For
    /// callers running concurrently, whose requests arrive in no set order.
    pub(crate) async fn start_routed(routes: Vec<(String, Canned)>) -> Self {
        let mut routes: Vec<Option<(String, Canned)>> = routes.into_iter().map(Some).collect();
        Self::serve(routes.len(), move |seen: &Seen| {
            let target = seen.target();
            routes
                .iter_mut()
                .find(|route| {
                    route
                        .as_ref()
                        .is_some_and(|(prefix, _)| target.starts_with(prefix))
                })
                .and_then(Option::take)
                .map(|(_, canned)| canned)
        })
        .await
    }

    async fn serve(
        scripted: usize,
        mut answer: impl FnMut(&Seen) -> Option<Canned> + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let shared = seen.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = read_request(&mut stream).await;
                let canned = answer(&request)
                    .unwrap_or_else(|| text(599, "text/plain", "unscripted request"));
                shared.lock().unwrap().push(request);
                let _ = stream.write_all(render(&canned).as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        Self {
            port,
            scripted,
            seen,
            task,
        }
    }

    /// `http://127.0.0.1:<port>` followed by `path`.
    pub(crate) fn base(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub(crate) fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// Every scripted answer was asked for, and nothing beyond: a request the
    /// code was meant to make and did not fails here rather than passing.
    pub(crate) fn assert_spent(&self) {
        let targets = self.targets();
        assert_eq!(targets.len(), self.scripted, "{targets:?}");
    }

    /// The method and target of every request, in order.
    pub(crate) fn targets(&self) -> Vec<String> {
        self.requests().iter().map(Seen::target).collect()
    }
}

/// Reads one request in full: the head, then exactly `Content-Length` more
/// bytes. Asserting on a body means waiting for it — a head-only read would
/// race the client's write and record a request with no body.
async fn read_request(stream: &mut TcpStream) -> Seen {
    let mut head: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default().to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    let mut filled = 0;
    while filled < length {
        let read = stream.read(&mut body[filled..]).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        filled += read;
    }
    Seen {
        line,
        headers,
        body: String::from_utf8_lossy(&body[..filled]).into_owned(),
    }
}

/// A canned answer on the wire. `Content-Length` is computed, never guessed: a
/// wrong one leaves hyper waiting for bytes that never arrive.
fn render(canned: &Canned) -> String {
    if canned.status == 0 {
        return canned.body.clone();
    }
    let reason = StatusCode::from_u16(canned.status)
        .ok()
        .and_then(|code| code.canonical_reason())
        .unwrap_or("Status");
    format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        canned.status,
        canned.content_type,
        canned.body.len(),
        canned.body
    )
}

/// The transport, once for every provider: they all go through
/// [`super::api::ApiClient`], so these hold for each of them.
mod transport {
    use std::time::Duration;

    use hyper::Method;
    use url::Url;

    use super::*;
    use crate::relay::dns01::api::ApiClient;
    use acme_proxy_net::http_client::MAX_RESPONSE_BYTES;

    /// What arrives is what was asked for: method, target, the provider's
    /// headers, the body with its type, and this client's own fixed headers.
    #[tokio::test]
    async fn a_request_carries_its_headers_and_body() {
        let stub = Stub::start(vec![json(200, serde_json::json!({"ok": true}))]).await;
        let url = Url::parse(&stub.base("/v1/x?y=1")).unwrap();
        let answer = ApiClient::new(outbound())
            .send(
                Method::POST,
                &url,
                &[("authorization", "Bearer t")],
                Some(("application/json", b"{\"a\":1}".to_vec())),
            )
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.json(&url).unwrap()["ok"], true);

        let seen = &stub.requests()[0];
        assert_eq!(seen.target(), "POST /v1/x?y=1");
        assert_eq!(seen.header("authorization"), Some("Bearer t"));
        assert_eq!(seen.header("content-type"), Some("application/json"));
        assert_eq!(seen.header("accept"), Some("application/json"));
        assert!(
            seen.header("user-agent")
                .unwrap()
                .starts_with("acme-proxy/")
        );
        assert_eq!(seen.body, "{\"a\":1}");
    }

    /// A refusal is handed back for the provider to read, not turned into a
    /// transport error that would lose the body.
    #[tokio::test]
    async fn a_refusal_is_an_answer() {
        let stub = Stub::start(vec![text(403, "text/plain", "nope")]).await;
        let url = Url::parse(&stub.base("/")).unwrap();
        let answer = ApiClient::new(outbound())
            .send(Method::GET, &url, &[], None)
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.excerpt(), "nope");
    }

    #[tokio::test]
    async fn an_oversized_answer_is_refused() {
        let filler = "x".repeat(MAX_RESPONSE_BYTES + 1024);
        let stub = Stub::start(vec![text(200, "text/plain", &filler)]).await;
        let url = Url::parse(&stub.base("/")).unwrap();
        let error = ApiClient::new(outbound())
            .send(Method::GET, &url, &[], None)
            .await
            .unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    /// A body cut short (a connection reset mid-answer) is a transport
    /// failure, not reported as an oversized answer.
    #[tokio::test]
    async fn a_body_cut_short_is_a_transport_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nonly ten b")
                .await
                .unwrap();
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let error = ApiClient::new(outbound())
            .send(Method::GET, &url, &[], None)
            .await
            .unwrap_err();
        assert!(
            error.contains("failed while reading the response"),
            "{error}"
        );
        assert!(!error.contains("exceeds"), "{error}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_unreachable_api_is_a_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let error = ApiClient::new(outbound())
            .send(Method::GET, &url, &[], None)
            .await
            .unwrap_err();
        assert!(error.starts_with("GET http://127.0.0.1"), "{error}");
    }

    /// An API that accepts the connection and then says nothing is given up
    /// on: the relay's budget is finite and its job holds an order.
    #[tokio::test]
    async fn a_silent_api_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let held = listener.accept().await.unwrap().0;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(held);
        });
        let mut client = ApiClient::new(outbound());
        client.timeout = Duration::from_millis(200);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let error = client.send(Method::GET, &url, &[], None).await.unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        task.abort();
    }

    /// The URL is checked before anything is dialled.
    #[tokio::test]
    async fn an_unusable_url_is_named() {
        let url = Url::parse("mailto:x@example.com").unwrap();
        let error = ApiClient::new(outbound())
            .send(Method::GET, &url, &[], None)
            .await
            .unwrap_err();
        assert!(error.contains("not a usable endpoint"), "{error}");
    }
}
