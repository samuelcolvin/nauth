//! The spans of the requests nauth sends, as an OpenTelemetry exporter gets them.

use crate::common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use common::{client, nauth_with, upstream};
use nauth::outbound::{BODY_MAX, Http};
use nauth::store::Store;
use opentelemetry::trace::{SpanId, SpanKind, Status, TracerProvider as _};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// The client for other services names itself and does not follow a redirect, which could lead to another host.
#[tokio::test]
async fn redirects_are_not_followed() {
    let answer = |h: HeaderMap| async move {
        (StatusCode::FOUND, [("location", "/x")], h["user-agent"].to_str().unwrap().to_string())
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route("/", get(answer));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let r = nauth::tls::http_client().unwrap().get(url).send().await.unwrap();
    assert_eq!(r.status(), 302);
    assert!(r.text().await.unwrap().starts_with("nauth/"));
}

/// Every span that has ended.
#[derive(Clone, Debug, Default)]
struct Exported(Arc<Mutex<Vec<SpanData>>>);

impl SpanExporter for Exported {
    fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> {
        self.0.lock().unwrap().extend(batch);
        std::future::ready(Ok(()))
    }
}

/// One span: its name, kind, status and attributes.
#[derive(Debug, Clone)]
struct Seen {
    name: String,
    kind: SpanKind,
    error: bool,
    id: SpanId,
    parent: SpanId,
    attributes: BTreeMap<String, String>,
}

impl Seen {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    /// The text and the note of the request body, then of the response body.
    fn bodies(&self) -> [Option<&str>; 4] {
        ["http.request.body.text", "http.request.body.note", "http.response.body.text", "http.response.body.note"]
            .map(|name| self.get(name))
    }
}

/// Starts to collect the spans of this process, once.
fn exported() -> &'static Exported {
    static EXPORTED: OnceLock<Exported> = OnceLock::new();
    EXPORTED.get_or_init(|| {
        let exported = Exported::default();
        let provider = SdkTracerProvider::builder().with_simple_exporter(exported.clone()).build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
        tracing_subscriber::registry().with(tracing_subscriber::EnvFilter::new("nauth=info")).with(layer).init();
        exported
    })
}

/// The spans of the requests to `addr`, in the order they ended, once there are at least `count`.
async fn requests_to(addr: SocketAddr, count: usize) -> Vec<Seen> {
    let port = addr.port().to_string();
    for _ in 0..200 {
        let found: Vec<Seen> = all().into_iter().filter(|s| s.get("server.port") == Some(&port)).collect();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("fewer than {count} spans for {addr}: {:#?}", all());
}

fn all() -> Vec<Seen> {
    let spans = exported().0.lock().unwrap().clone();
    let seen = |s: SpanData| Seen {
        name: s.name.to_string(),
        kind: s.span_kind,
        error: matches!(s.status, Status::Error { .. }),
        id: s.span_context.span_id(),
        parent: s.parent_span_id,
        attributes: s.attributes.iter().map(|a| (a.key.to_string(), a.value.to_string())).collect(),
    };
    spans.into_iter().map(seen).collect()
}

async fn serve(app: axum::Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

fn http(record_http_bodies: bool) -> Http {
    let client = reqwest::Client::builder().timeout(Duration::from_millis(500)).build().unwrap();
    Http::new(client, record_http_bodies)
}

/// A provider's token endpoint and pages that answer with other things.
async fn provider() -> SocketAddr {
    serve(
        axum::Router::new()
            .route("/token", post(|| async { axum::Json(serde_json::json!({"access_token": "zzqq-access", "n": 1})) }))
            .route("/gzip", get(|| async { ([("content-encoding", "gzip")], "zzqq") }))
            .route("/html", get(|| async { (StatusCode::BAD_GATEWAY, "<p>zzqq</p>") }))
            .route("/long", get(|| async { "z".repeat(BODY_MAX + 1) }))
            .route("/missing", get(|| async { StatusCode::NOT_FOUND }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "slow"
                }),
            ),
    )
    .await
}

/// A span has the method, the server, the path and the status, and never the query. The bodies are there only when
/// they are asked for, without the secrets, and the caller gets the response as it was sent.
#[tokio::test]
async fn requests_of_nauth_itself() {
    exported();
    for record in [false, true] {
        let addr = provider().await;
        let http = http(record);
        let url = |path: &str| format!("http://{addr}{path}");
        let form = [("client_secret", "zzqq-client"), ("code", "zzqq-code"), ("client_id", "abc")];
        let r = http.send(http.post(&url("/token?key=zzqq")).form(&form), None).await.unwrap();
        assert_eq!((r.status().as_u16(), r.url().path()), (200, "/token"));
        assert_eq!(r.headers()["content-type"], "application/json");
        assert_eq!(r.json::<serde_json::Value>().await.unwrap()["access_token"], "zzqq-access");
        let s = &requests_to(addr, 1).await[0];
        assert_eq!((s.name.as_str(), &s.kind, s.error), ("POST 127.0.0.1/token", &SpanKind::Client, false));
        assert_eq!(s.get("http.request.method"), Some("POST"));
        assert_eq!(s.get("server.address"), Some("127.0.0.1"));
        assert_eq!(s.get("url.path"), Some("/token"));
        assert_eq!(s.get("http.response.status_code"), Some("200"));
        let want =
            [Some("client_secret=***&code=***&client_id=abc"), None, Some("{\"access_token\":\"***\",\"n\":1}"), None];
        assert_eq!(s.bodies(), if record { want } else { [None; 4] });

        // a 5xx is an error and a 404 is not; a path that names a person is replaced
        for (path, shown, status, error, note) in [
            ("/html", None, "502", true, Some("not recorded: neither JSON nor a form")),
            ("/missing", Some("/{person}"), "404", false, None),
            ("/gzip", None, "200", false, Some("not recorded: compressed")),
            ("/long", None, "200", false, Some("not recorded: longer than 256 KiB")),
        ] {
            let before = requests_to(addr, 1).await.len();
            let r = http.send(http.get(&url(path)), shown).await.unwrap();
            assert_eq!(r.status().as_str(), status);
            let length = r.bytes().await.unwrap().len();
            assert_eq!(
                length,
                [("/html", 11), ("/missing", 0), ("/gzip", 4), ("/long", BODY_MAX + 1)]
                    .iter()
                    .find(|p| p.0 == path)
                    .unwrap()
                    .1
            );
            let s = requests_to(addr, before + 1).await.pop().unwrap();
            assert_eq!(s.get("url.path"), Some(shown.unwrap_or(path)));
            assert_eq!((s.get("http.response.status_code"), s.error), (Some(status), error), "{path}");
            assert_eq!(s.bodies(), [None, None, None, note.filter(|_| record)], "{path}");
        }
        // a body that is dropped before its end
        let before = requests_to(addr, 1).await.len();
        let mut r = http.send(http.get(&url("/long")), None).await.unwrap();
        r.chunk().await.unwrap();
        drop(r);
        let s = requests_to(addr, before + 1).await.pop().unwrap();
        assert_eq!(s.bodies()[3], record.then_some("not recorded: it was not read to the end"));

        // one that nobody reads, and an empty one, of which there is nothing to read
        drop(http.send(http.get(&url("/html")), None).await.unwrap());
        drop(http.send(http.get(&url("/missing")), None).await.unwrap());
        let s = requests_to(addr, before + 3).await;
        assert_eq!(s[before + 1].bodies()[3], record.then_some("not recorded: it was not read to the end"));
        assert_eq!(s[before + 2].bodies(), [None; 4]);
        let before = before + 2;

        // no answer
        assert!(http.send(http.get(&url("/slow?key=zzqq")), None).await.is_err());
        let s = requests_to(addr, before + 2).await.pop().unwrap();
        assert_eq!((s.get("error.type"), s.error, s.get("http.response.status_code")), (Some("timeout"), true, None));
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        assert!(http.send(http.get(&format!("http://{free}/x")), None).await.is_err());
        let s = &requests_to(free, 1).await[0];
        assert_eq!((s.get("error.type"), s.error), (Some("connect"), true));
    }
    assert!(!format!("{:?}", all()).contains("zzqq"), "{:#?}", all());
}

/// A request to the upstream has no span, and its bodies are not recorded. The `traceparent` it carries names the
/// span of the request nauth was sent.
#[tokio::test]
async fn requests_to_the_upstream_have_no_span() {
    exported();
    let up = upstream().await;
    let extra = "[otel]\nrecord_http_bodies = true\n";
    let n = nauth_with(&format!("url = \"http://{up}\""), &["open:/*"], extra, BTreeMap::new()).await;
    let body = serde_json::json!({"text": "zzqq"}).to_string();
    let r = client().post(n.url("/a")).header("content-type", "application/json").body(body).send().await.unwrap();
    let echo: serde_json::Value = r.json().await.unwrap();
    assert_eq!(echo["body"], "{\"text\":\"zzqq\"}");
    let traceparent = echo["headers"]["traceparent"][0].as_str().unwrap();
    let id = traceparent.split('-').nth(2).unwrap();
    n.shutdown().await;
    for _ in 0..200 {
        if all().iter().any(|s| s.id.to_string() == id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let spans = all();
    let request = spans.iter().find(|s| s.id.to_string() == id).expect("the request span");
    assert_eq!(request.name, "POST /a");
    let port = up.port().to_string();
    assert!(!spans.iter().any(|s| s.parent == request.id || s.get("server.port") == Some(&port)), "{spans:#?}");
    assert!(!format!("{spans:?}").contains("zzqq"), "{spans:#?}");
}

/// The requests of a cloud store: S3's here, from a server that holds one object at a time.
#[tokio::test]
async fn requests_to_the_store() {
    exported();
    for record in [false, true] {
        let object: Arc<Mutex<Option<bytes::Bytes>>> = Arc::default();
        let handler = move |method: axum::http::Method, _: HeaderMap, body: bytes::Bytes| {
            let object = object.clone();
            async move {
                let mut object = object.lock().unwrap();
                match (method.as_str(), object.clone()) {
                    ("PUT", _) => {
                        *object = Some(body);
                        ([("etag", "\"1\"")], "").into_response()
                    }
                    ("GET", Some(found)) => {
                        let modified = "Mon, 28 Dec 2026 12:00:00 GMT";
                        ([("etag", "\"1\""), ("last-modified", modified)], found).into_response()
                    }
                    _ => (StatusCode::NOT_FOUND, "<Error><Key>zzqq</Key></Error>").into_response(),
                }
            }
        };
        let addr = serve(axum::Router::new().fallback(any(handler))).await;
        let options = [
            ("endpoint", format!("http://{addr}")),
            ("allow_http", "true".into()),
            ("access_key_id", "AK".into()),
            ("SECRET_ACCESS_KEY", "zzqq-key".into()),
            ("region", "us-east-1".into()),
            ("no_such_option", "x".into()),
        ]
        .map(|(k, v)| (k.to_string(), v));
        let store = Store::open_recording("s3://bucket/some/prefix", &options, Duration::ZERO, record).unwrap();
        let record_json = serde_json::json!({"email": "ada@example.com", "hash": "zzqq-hash"});
        assert!(store.get::<serde_json::Value>("users/a.json").await.unwrap().is_none());
        store.create("users/a.json", &record_json).await.unwrap();
        assert_eq!(store.get::<serde_json::Value>("users/a.json").await.unwrap().as_ref(), Some(&record_json));
        let spans = requests_to(addr, 3).await;
        let path = "/bucket/some/prefix/users/a.json";
        for (s, (method, status)) in spans.iter().zip([("GET", "404"), ("PUT", "200"), ("GET", "200")]) {
            assert_eq!(s.name, format!("{method} 127.0.0.1{path}"));
            assert_eq!((s.get("url.path"), s.get("http.response.status_code")), (Some(path), Some(status)));
            assert!(!s.error && s.kind == SpanKind::Client);
        }
        let masked = record.then_some("{\"email\":\"ada@example.com\",\"hash\":\"***\"}");
        assert_eq!(spans[1].bodies(), [masked, None, None, None]);
        assert_eq!(spans[2].bodies(), [None, None, masked, None]);
        assert_eq!(spans[0].bodies()[2], None);

        // no answer: object_store tries again, and each attempt has a span
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut options = options.to_vec();
        options[0].1 = format!("http://{free}");
        let store = Store::open_recording("s3://bucket", &options, Duration::ZERO, record).unwrap();
        let get = store.get::<serde_json::Value>("x");
        let _ = tokio::time::timeout(Duration::from_millis(500), get).await;
        let s = &requests_to(free, 1).await[0];
        assert_eq!((s.get("error.type"), s.error, s.get("url.path")), (Some("connect"), true, Some("/bucket/x")));
    }
    assert!(!format!("{:?}", all()).contains("zzqq"), "{:#?}", all());
}

/// Google's and Azure's stores send their requests in spans too, and a request that is not answered in time says so.
#[tokio::test]
async fn requests_to_each_kind_of_store() {
    exported();
    let account = |addr: SocketAddr| {
        serde_json::json!({
            "gcs_base_url": format!("http://{addr}"), "disable_oauth": true, "client_email": "", "private_key": "",
            "private_key_id": "",
        })
        .to_string()
    };
    for (url, path) in
        [("gs://bucket", "/bucket/users"), ("az://bucket", "/bucket/users"), ("s3://bucket", "/bucket/users")]
    {
        let addr = serve(axum::Router::new().fallback(any(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
        })))
        .await;
        let own = match &url[..2] {
            "gs" => vec![("service_account_key", account(addr))],
            "az" => vec![
                ("account_name", "acct".into()),
                ("access_key", "enpxcQ==".into()),
                ("endpoint", format!("http://{addr}")),
            ],
            _ => vec![
                ("endpoint", format!("http://{addr}")),
                ("access_key_id", "AK".into()),
                ("secret_access_key", "zzqq".into()),
            ],
        };
        let options: Vec<(String, String)> = own
            .into_iter()
            .chain([("allow_http", "true".into()), ("timeout", "200ms".into())])
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let store = Store::open(url, &options, Duration::ZERO).unwrap();
        let get = store.get::<serde_json::Value>("users");
        let _ = tokio::time::timeout(Duration::from_millis(600), get).await;
        let s = &requests_to(addr, 1).await[0];
        assert!(s.get("url.path").unwrap().ends_with(path), "{url}: {s:?}");
        assert_eq!((s.get("error.type"), s.error), (Some("timeout"), true), "{url}");
    }
    assert!(!format!("{:?}", all()).contains("zzqq"), "{:#?}", all());
}

/// A write without a condition is sent once to each kind of store, also when the store answers with a 503 or not in
/// time. The store may have applied it, and the same bytes sent again later would undo what was written in between:
/// a deletion of a user would come back over the next deletion of the same person. `object_store` sends a read again
/// in both cases, so this server would see a second write.
#[tokio::test]
async fn an_overwrite_is_sent_once() {
    let account = |addr: SocketAddr| {
        serde_json::json!({
            "gcs_base_url": format!("http://{addr}"), "disable_oauth": true, "client_email": "", "private_key": "",
            "private_key_id": "",
        })
        .to_string()
    };
    let cases = ["gs://bucket", "az://bucket", "s3://bucket"].map(|url| [(url, false), (url, true)]);
    // opening a store blocks the thread, which would use up the time limit of a write that another case has sent
    let opened = tokio::sync::Barrier::new(cases.as_flattened().len());
    let sent_once = async |url: &str, late: bool| {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let requests = seen.clone();
        let handler = move |method: axum::http::Method| {
            requests.lock().unwrap().push(method.to_string());
            async move {
                if late {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                StatusCode::SERVICE_UNAVAILABLE
            }
        };
        let addr = serve(axum::Router::new().fallback(any(handler))).await;
        let own = match &url[..2] {
            "gs" => vec![("service_account_key", account(addr))],
            "az" => vec![
                ("account_name", "acct".into()),
                ("access_key", "enpxcQ==".into()),
                ("endpoint", format!("http://{addr}")),
            ],
            _ => vec![
                ("endpoint", format!("http://{addr}")),
                ("access_key_id", "AK".into()),
                ("secret_access_key", "zzqq".into()),
            ],
        };
        let options: Vec<(String, String)> = own
            .into_iter()
            .chain([("allow_http", "true".into()), ("timeout", "200ms".into())])
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let store = Store::open(url, &options, Duration::ZERO).unwrap();
        opened.wait().await;
        let written = tokio::time::timeout(Duration::from_secs(3), store.overwrite("users/a.json", &1)).await;
        assert!(matches!(written, Ok(Err(_))), "{url} {late}: {written:?}");
        let _ = tokio::time::timeout(Duration::from_secs(1), store.get::<serde_json::Value>("users/a.json")).await;
        let seen = seen.lock().unwrap();
        let reads = seen.iter().filter(|method| *method == "GET").count();
        assert!(reads > 1 && seen.len() - reads == 1, "{url} {late}: {seen:?}");
    };
    // at the same time, because each waits for its timeouts
    futures_util::future::join_all(cases.as_flattened().iter().map(|(url, late)| sent_once(url, *late))).await;
}
