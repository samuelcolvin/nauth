//! Shared by the integration tests: a test upstream, and a real nauth started in front of it on a loopback
//! port with a `file://` store in a temporary directory.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{any, get};
use futures_util::StreamExt;
use nauth::config::{Config, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

pub const SECRET: &str = "NAUTH_SECRET_a-test-secret-that-is-long-enough-to-be-used";

/// The test upstream: `/echo` answers with what it received, `/sse` streams, `/ws` echoes WebSocket messages, and
/// `/cacheable` and `/public/cacheable` answer with `Cache-Control: public`.
pub async fn upstream() -> SocketAddr {
    async fn echo(
        method: axum::http::Method,
        uri: axum::http::Uri,
        headers: HeaderMap,
        body: String,
    ) -> impl IntoResponse {
        let h: BTreeMap<String, Vec<String>> = headers
            .keys()
            .map(|k| {
                (k.to_string(), headers.get_all(k).iter().map(|v| v.to_str().unwrap_or("?").to_string()).collect())
            })
            .collect();
        axum::Json(serde_json::json!({"method": method.as_str(), "uri": uri.to_string(), "headers": h, "body": body}))
    }
    async fn sse() -> impl IntoResponse {
        let s = futures_util::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((Ok::<_, std::io::Error>(format!("data: {i}\n\n")), i + 1))
        });
        ([("content-type", "text/event-stream")], axum::body::Body::from_stream(s))
    }
    async fn ws(up: WebSocketUpgrade) -> impl IntoResponse {
        up.on_upgrade(|mut socket| async move {
            while let Some(Ok(msg)) = socket.next().await {
                if let Message::Text(t) = msg
                    && socket.send(Message::Text(format!("echo: {t}").into())).await.is_err()
                {
                    return;
                }
            }
        })
    }
    async fn set_cookie() -> impl IntoResponse {
        ([("set-cookie", "__Host-nauth=fixated; Path=/; Secure"), ("set-cookie", "app=1")], "ok")
    }
    async fn cacheable() -> impl IntoResponse {
        ([("cache-control", "public, max-age=3600")], "cacheable")
    }
    async fn slow() -> impl IntoResponse {
        tokio::time::sleep(Duration::from_secs(5)).await;
        "slow"
    }
    let app = Router::new()
        .route("/sse", get(sse))
        .route("/ws", get(ws))
        .route("/set-cookie", get(set_cookie))
        .route("/slow", get(slow))
        .route("/cacheable", get(cacheable))
        .route("/public/cacheable", get(cacheable))
        .fallback(any(echo));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

pub struct Nauth {
    pub addr: SocketAddr,
    pub origin: String,
    pub stop: CancellationToken,
    pub done: tokio::task::JoinHandle<()>,
    pub dir: tempfile::TempDir,
    pub env_secret: String,
}

impl Nauth {
    /// The absolute URL of `path` on this nauth.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    /// The operations on this nauth's store, as the CLI does them (no cache).
    pub fn ops(&self) -> nauth::gateway::manage::Ops {
        let url = format!("file://{}", self.dir.path().join("store").display());
        let store = nauth::store::Store::open(&url, &[], Duration::ZERO).unwrap();
        nauth::gateway::manage::Ops::new(
            store,
            std::sync::Arc::new(nauth::crypto::Secrets::new(&self.env_secret).unwrap()),
        )
    }

    /// Cancels the server and waits up to 40 seconds for it to stop, which covers the 30 second drain.
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(40), self.done).await;
    }
}

/// nauth with every path open, for tests of the proxy itself.
/// `upstream` is the body of the `[upstream]` table, and `extra` is TOML appended to the config.
pub async fn nauth(upstream: &str, extra: &str) -> Nauth {
    nauth_with(upstream, &["open:/*"], extra, BTreeMap::new()).await
}

/// nauth with everything under `/public/` and the path `/healthz` open, the rest private.
pub async fn nauth_private(upstream_addr: SocketAddr, extra: &str) -> Nauth {
    nauth_with(
        &format!("url = \"http://{upstream_addr}\""),
        &["open:/public/*", "open:/healthz"],
        extra,
        BTreeMap::new(),
    )
    .await
}

/// Sends nauth's log to the test's captured output, which nextest prints when the test fails.
fn log_to_test_output() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "nauth=info".into()))
        .with_test_writer()
        .try_init();
}

/// Starts nauth on a free loopback port, with that address as its site, and waits until it serves its JWKS.
///
/// # Arguments
/// * `upstream` - the body of the `[upstream]` table, such as `url = "http://127.0.0.1:9000"`
/// * `access` - `site.access`
/// * `extra` - TOML appended to the config
/// * `env` - the `NAUTH_*` variables; `NAUTH_SECRET` is set to [`SECRET`] unless given
pub async fn nauth_with(upstream: &str, access: &[&str], extra: &str, mut env: BTreeMap<String, String>) -> Nauth {
    log_to_test_output();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    // the test upstream has a WebSocket route, so the upgrade is on unless the test sets it
    let upstream =
        if upstream.contains("websockets") { upstream.to_string() } else { format!("{upstream}\nwebsockets = true") };
    let text = format!(
        "[site]\nurl = \"{origin}\"\nlisten = \"{addr}\"\naccess = {access:?}\n\
         [upstream]\n{upstream}\n[store]\nurl = \"file://{}\"\n{extra}\n",
        dir.path().join("store").display()
    );
    std::fs::create_dir_all(dir.path().join("store")).unwrap();
    env.entry("NAUTH_SECRET".into()).or_insert_with(|| SECRET.into());
    let env_secret = env["NAUTH_SECRET"].clone();
    let config = Config::parse(&text, Path::new("nauth.toml"), &Env::from_map(env)).unwrap();
    let stop = CancellationToken::new();
    let s = stop.clone();
    let done = tokio::spawn(async move {
        nauth::cli::run_server(config, listener, s).await.unwrap();
    });
    // wait until it serves: the first start generates a signing key
    for _ in 0..200 {
        if client().get(format!("{origin}/.well-known/jwks.json")).send().await.is_ok_and(|r| r.status() == 200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Nauth { addr, origin, stop, done, dir, env_secret }
}

/// nauth with every path open in front of an upstream at `upstream_addr`.
pub async fn nauth_for(upstream_addr: SocketAddr) -> Nauth {
    nauth(&format!("url = \"http://{upstream_addr}\""), "").await
}

/// An HTTP client that does not follow redirects, so a test sees nauth's own 302.
pub fn client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap()
}

/// Sends raw bytes and returns the raw response (for what HTTP clients refuse to send).
pub async fn raw(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// The first line of a raw HTTP response, such as `HTTP/1.1 400 Bad Request`.
pub fn status_line(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}

/// The `client_id` of a new admin with this name, and its private key.
pub async fn admin(n: &Nauth, name: &str) -> (String, nauth::admin::assertion::PrivateKey) {
    let key = nauth::admin::assertion::PrivateKey::generate().unwrap();
    let ops = n.ops();
    let c = ops.create_key_client(nauth::gateway::model::ClientKind::Admin, name, vec![], key.public()).await.unwrap();
    (c.client_id, key)
}

/// A token for the admin API, for the admin or `nauth:links` client with this private key.
pub async fn token_with_key(n: &Nauth, client_id: &str, key: &nauth::admin::assertion::PrivateKey) -> String {
    let signed = key.sign(client_id, &n.origin, nauth::gateway::model::now()).unwrap();
    let form = [
        ("grant_type", "client_credentials"),
        ("client_assertion_type", nauth::admin::assertion::TYPE),
        ("client_assertion", &signed),
    ];
    let r = client().post(n.url("/auth/admin/token")).form(&form).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    v["access_token"].as_str().unwrap().to_string()
}
