//! The proxy with no authentication. Paths, headers, streaming, WebSockets, subprocesses, limits.

mod common;

use std::time::{Duration, Instant};

use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn echo(n: &Nauth, path: &str, headers: &[(&str, &str)]) -> Value {
    let mut req = client().get(n.url(path));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let r = req.send().await.unwrap();
    assert_eq!(r.status(), 200, "{path}");
    r.json().await.unwrap()
}

#[tokio::test]
async fn forwards_and_rewrites_headers() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let v = echo(
        &n,
        "/public/x?a=1",
        &[
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-host", "evil.example"),
            ("forwarded", "for=6.6.6.6"),
            ("nauth-jwt-assertion", "forged"),
            ("cookie", "app=1; __Host-nauth=nauth_session_x; other=2"),
            ("traceparent", "00-11111111111111111111111111111111-2222222222222222-01"),
        ],
    )
    .await;
    let h = &v["headers"];
    assert_eq!(v["uri"], "/public/x?a=1");
    assert_eq!(h["x-forwarded-for"][0], "127.0.0.1");
    assert_eq!(h["x-forwarded-host"][0], format!("127.0.0.1:{}", n.addr.port()));
    assert_eq!(h["x-forwarded-proto"][0], "http");
    assert!(h.get("forwarded").is_none());
    assert!(h.get("nauth-jwt-assertion").is_none());
    assert_eq!(h["cookie"][0], "app=1; other=2");
    assert_ne!(
        h.get("traceparent").and_then(|t| t[0].as_str()),
        Some("00-11111111111111111111111111111111-2222222222222222-01"),
        "an incoming traceparent is ignored by default"
    );
    n.shutdown().await;
}

#[tokio::test]
async fn wrong_host_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let r = raw(n.addr, b"GET /public/x HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n").await;
    assert!(status_line(&r).contains("400"), "{r}");
    let r = raw(n.addr, b"GET /public/x HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    assert!(status_line(&r).contains("400"), "no Host: {r}");
    n.shutdown().await;
}

#[tokio::test]
async fn bad_paths_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    for p in [
        "/public/../x",
        "/public//x",
        "/public/%2e%2e/x",
        "/public/a%2fb",
        "/public/./x",
        "/public/a%5cb",
        "/public/..;/x",
    ] {
        let req = format!("GET {p} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let r = raw(n.addr, req.as_bytes()).await;
        assert!(status_line(&r).contains("400"), "{p}: {r}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn reserved_paths_not_proxied() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    for p in ["/auth/static/anything", "/auth/login/oauth/anything", "/.well-known/oauth-protected-resource/x"] {
        let r = client().get(n.url(p)).send().await.unwrap();
        let body = r.text().await.unwrap();
        assert!(!body.contains("\"uri\""), "{p} reached the upstream: {body}");
    }
    // other well-known paths belong to the upstream, and so does /.nauth, where nauth serves nothing
    for p in ["/.well-known/security.txt", "/.nauth", "/.nauth/jwks.json", "/.nauth/static/nauth.css"] {
        let v = echo(&n, p, &[]).await;
        assert_eq!(v["uri"], p);
    }
    n.shutdown().await;
}

#[tokio::test]
async fn upstream_cannot_set_session_cookie() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let r = client().get(n.url("/set-cookie")).send().await.unwrap();
    let cookies: Vec<_> = r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect();
    assert_eq!(cookies, vec!["app=1"]);
    n.shutdown().await;
}

#[tokio::test]
async fn server_sent_events_stream() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let start = Instant::now();
    let r = client().get(n.url("/sse")).send().await.unwrap();
    let mut s = r.bytes_stream();
    let first = s.next().await.unwrap().unwrap();
    let first_at = start.elapsed();
    assert_eq!(&first[..], b"data: 0\n\n");
    let mut rest = Vec::new();
    while let Some(c) = s.next().await {
        rest.extend_from_slice(&c.unwrap());
    }
    assert_eq!(rest, b"data: 1\n\ndata: 2\n\n");
    assert!(first_at < Duration::from_millis(250), "the first event was buffered: {first_at:?}");
    n.shutdown().await;
}

#[tokio::test]
async fn websocket_proxied() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let url = format!("ws://127.0.0.1:{}/ws", n.addr.port());
    let (mut ws, resp) = tokio_tungstenite::connect_async(url).await.unwrap();
    assert_eq!(resp.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into())).await.unwrap();
    let m = ws.next().await.unwrap().unwrap();
    assert_eq!(m.into_text().unwrap().as_str(), "echo: hi");
    n.shutdown().await;
}

/// Only WebSocket is upgraded: after a 101 nauth only copies bytes, so an `h2c` upgrade on a public path would let
/// any number of requests through to the upstream unseen. Other upgrades go as plain requests.
#[tokio::test]
async fn only_websocket_upgrades() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    for (upgrade, connection) in [("h2c", "Upgrade, HTTP2-Settings"), ("websocket, h2c", "Upgrade"), ("foo", "Upgrade")]
    {
        let c = format!(
            "GET /echo HTTP/1.1\r\nHost: {host}\r\nConnection: {connection}\r\nUpgrade: {upgrade}\r\n\
             HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n"
        );
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(status_line(&r).contains("200"), "{upgrade}: {r}");
        let lower = r.to_ascii_lowercase();
        assert!(!lower.contains("\"upgrade\""), "{upgrade} reached the upstream: {r}");
    }
    n.shutdown().await;
}

/// Request targets that are not a plain path are refused, so nauth and the upstream cannot read a different path.
#[tokio::test]
async fn odd_request_targets_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    for target in ["http:http://x/admin", "*", "x/y", "http://evil.com/x", "//x"] {
        let c = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(!status_line(&r).contains("200"), "{target}: {r}");
    }
    // a fragment is dropped by the parser; what is forwarded is the path nauth checked, never the raw target
    let c = format!("GET /public/x#/../admin HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let r = raw(n.addr, c.as_bytes()).await;
    assert!(r.contains("\"/public/x\"") && !r.contains("admin"), "{r}");
    // two Host headers: a proxy in front could have routed by the other one
    let c = format!("GET /public/x HTTP/1.1\r\nHost: {host}\r\nHost: evil.com\r\nConnection: close\r\n\r\n");
    assert!(status_line(&raw(n.addr, c.as_bytes()).await).contains("400"));
    let c = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    assert!(!status_line(&raw(n.addr, c.as_bytes()).await).contains("200"));
    // absolute form naming the site is the same request as the plain path
    let c = format!("GET http://{host}/echo HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    assert!(status_line(&raw(n.addr, c.as_bytes()).await).contains("200"));
    n.shutdown().await;
}

#[tokio::test]
async fn request_smuggling_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    // ambiguous or broken framing is refused outright
    let refused = [
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde"),
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"),
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: gzip\r\n\r\nabc"),
        format!("POST /public/x HTTP/1.0\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ];
    for c in refused {
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(!status_line(&r).contains("200"), "accepted: {c:?} -> {r}");
    }
    // Content-Length with Transfer-Encoding: RFC 9112 6.3 lets chunked win if the connection then closes,
    // which is what hyper does. Whatever follows the chunked body must never be read as a second request.
    let c = format!(
        "POST /public/x HTTP/1.1\r\nHost: {host}\r\nContent-Length: 40\r\nTransfer-Encoding: chunked\r\n\r\n\
         0\r\n\r\nGET /public/smuggled HTTP/1.1\r\nHost: {host}\r\n\r\n"
    );
    let r = raw(n.addr, c.as_bytes()).await;
    assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "{r}");
    assert!(!r.contains("smuggled"), "{r}");
    assert!(r.to_ascii_lowercase().contains("connection: close"), "{r}");
    n.shutdown().await;
}

#[tokio::test]
async fn slow_upstream_times_out() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nupstream_timeout = \"1s\"\n").await;
    let r = client().get(n.url("/slow")).send().await.unwrap();
    assert_eq!(r.status(), 504);
    n.shutdown().await;
}

#[tokio::test]
async fn slow_client_times_out() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nheader_timeout = \"1s\"\n").await;
    let start = Instant::now();
    let mut s = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    s.write_all(b"GET /public/x HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    assert!(start.elapsed() < Duration::from_secs(4), "connection held open");
    n.shutdown().await;
}

#[tokio::test]
async fn slow_request_body_times_out() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nidle_timeout = \"1s\"\n").await;
    let start = Instant::now();
    let mut s = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let head = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 100\r\n\r\nab", n.addr.port());
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf)).await;
    assert!(start.elapsed() < Duration::from_secs(5), "a stalled body held the request open");
    assert!(!String::from_utf8_lossy(&buf).contains("200 OK"), "{}", String::from_utf8_lossy(&buf));
    n.shutdown().await;
}

#[tokio::test]
async fn oversized_headers_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let big = "x".repeat(40 * 1024);
    let r = client().get(n.url("/public/x")).header("x-big", big).send().await;
    // an error means the connection was closed, also a refusal
    if let Ok(r) = r {
        assert_eq!(r.status(), 431);
    }
    n.shutdown().await;
}

#[tokio::test]
async fn graceful_shutdown_finishes_requests() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let url = n.url("/slow");
    let slow = tokio::spawn(async move { client().get(url).send().await.unwrap().text().await.unwrap() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let addr = n.addr;
    n.stop.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "still accepting after shutdown");
    assert_eq!(slow.await.unwrap(), "slow");
    let _ = n.done.await;
}

fn child_command() -> String {
    format!("command = [\"python3\", \"{}/tests/fixtures/child.py\"]", env!("CARGO_MANIFEST_DIR"))
}

async fn get_json(url: &str) -> Result<Value, String> {
    let r = client().get(url).send().await.map_err(|e| e.to_string())?;
    if r.status() != 200 {
        return Err(format!("status {}", r.status()));
    }
    r.json().await.map_err(|e| e.to_string())
}

/// Waits up to 30s: a cold `python3` start on a busy CI runner can take several seconds.
async fn wait_json(url: &str) -> Value {
    let mut last = String::new();
    for _ in 0..600 {
        match get_json(url).await {
            Ok(v) => return v,
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{url} never answered; last: {last}");
}

#[tokio::test]
async fn subprocesses_run_round_robin_and_restart() {
    let n = nauth(&format!("{}\nprocesses = 2", child_command()), "").await;
    let first = wait_json(&n.url("/public/x")).await;
    let env = &first["env"];
    assert!(env["PORT"].as_str().unwrap().parse::<u16>().is_ok());
    assert_eq!(env["NAUTH_ISSUER"], n.origin);
    assert_eq!(env["NAUTH_JWKS_URL"], format!("http://127.0.0.1:{}/.well-known/jwks.json", n.addr.port()));
    let allowed = ["PORT", "NAUTH_ISSUER", "NAUTH_JWKS_URL"];
    for k in env.as_object().unwrap().keys() {
        assert!(allowed.contains(&k.as_str()), "{k} reached the child");
    }

    // Both children answer. A child gets no request until it accepts a connection, and the second one can take
    // seconds longer than the first to do that, so this waits up to 30s as `wait_json` does.
    let mut pids = std::collections::BTreeSet::new();
    for _ in 0..600 {
        if let Ok(v) = get_json(&n.url("/public/x")).await {
            pids.insert(v["pid"].as_u64().unwrap());
        }
        if pids.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(pids.len(), 2, "round robin over two children");

    // a child that exits is restarted
    let _ = client().get(n.url("/public/exit")).send().await;
    let _ = client().get(n.url("/public/exit")).send().await;
    let mut new_pids = std::collections::BTreeSet::new();
    for _ in 0..200 {
        if let Ok(v) = get_json(&n.url("/public/x")).await {
            let pid = v["pid"].as_u64().unwrap();
            if !pids.contains(&pid) {
                new_pids.insert(pid);
            }
        }
        if !new_pids.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!new_pids.is_empty(), "no restarted child answered");
    n.shutdown().await;
}

#[tokio::test]
async fn children_stopped_on_shutdown() {
    let n = nauth(&child_command(), "").await;
    let v = wait_json(&n.url("/public/x")).await;
    let pid = v["pid"].as_u64().unwrap();
    n.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let alive = std::process::Command::new("kill").args(["-0", &pid.to_string()]).status().unwrap().success();
    assert!(!alive, "child {pid} outlived nauth");
}
