//! A real nauth in front of a test upstream.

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

pub const SECRET: &str = "a test secret that is long enough to be used";

/// The test upstream: `/echo` answers with what it received, `/sse` streams, `/ws` echoes WebSocket messages.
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
    async fn slow() -> impl IntoResponse {
        tokio::time::sleep(Duration::from_secs(5)).await;
        "slow"
    }
    let app = Router::new()
        .route("/sse", get(sse))
        .route("/ws", get(ws))
        .route("/set-cookie", get(set_cookie))
        .route("/slow", get(slow))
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
}

impl Nauth {
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(40), self.done).await;
    }
}

/// Starts nauth with `extra` TOML appended to a config whose site is its own loopback address.
/// `upstream` is the `[upstream]` table's body.
pub async fn nauth(upstream: &str, extra: &str) -> Nauth {
    nauth_env(upstream, extra, BTreeMap::new()).await
}

pub async fn nauth_env(upstream: &str, extra: &str, mut env: BTreeMap<String, String>) -> Nauth {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let text = format!(
        "[site]\nurl = \"{origin}\"\nlisten = \"{addr}\"\npublic_paths = [\"/public/\", \"/healthz\"]\n\
         [upstream]\n{upstream}\n[store]\nurl = \"file://{}\"\n{extra}\n",
        dir.path().join("store").display()
    );
    std::fs::create_dir_all(dir.path().join("store")).unwrap();
    env.entry("NAUTH_SECRET".into()).or_insert_with(|| SECRET.into());
    let config = Config::parse(&text, Path::new("nauth.toml"), &Env::from_map(env)).unwrap();
    let stop = CancellationToken::new();
    let s = stop.clone();
    let done = tokio::spawn(async move {
        nauth::cli::run_server(config, listener, s).await.unwrap();
    });
    Nauth { addr, origin, stop, done, dir }
}

pub async fn nauth_for(upstream_addr: SocketAddr) -> Nauth {
    nauth(&format!("url = \"http://{upstream_addr}\""), "").await
}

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

pub fn status_line(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}
