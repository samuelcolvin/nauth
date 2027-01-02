//! The proxy with no authentication. Paths, headers, streaming, WebSockets, subprocesses, limits.

use crate::common;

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

/// The headers of other proxies and frameworks are removed unless `block_known_headers` is false, and
/// `block_headers` removes the names it lists with either setting.
#[tokio::test]
async fn blocked_headers() {
    let up = upstream().await;
    let known = ["remote-user", "x-auth-request-email", "cf-access-jwt-assertion", "x-astro-path", "x-script-name"];
    let sent: Vec<(&str, &str)> =
        known.into_iter().chain(["x-tenant", "x-kept", "x-real-ip"]).map(|n| (n, "1")).collect();
    for (settings, known_forwarded, tenant_forwarded) in [
        ("", false, true),
        ("block_known_headers = true", false, true),
        ("block_known_headers = false", true, true),
        ("block_headers = [\"X-Tenant\"]", false, false),
        ("block_headers = [\"x-ten*\"]", false, false),
        ("block_known_headers = false\nblock_headers = [\"x-tenant\"]", true, false),
        ("block_known_headers = false\nallow_headers = [\"remote-user\"]", true, true),
    ] {
        let n = nauth(&format!("url = \"http://{up}\"\n{settings}"), "").await;
        let v = echo(&n, "/public/x", &sent).await;
        let has = |name: &str| v["headers"].get(name).is_some();
        for name in known {
            assert_eq!(has(name), known_forwarded, "{name} with {settings:?}");
        }
        assert_eq!(has("x-tenant"), tenant_forwarded, "{settings:?}");
        assert!(has("x-kept") && !has("x-real-ip"), "{settings:?}");
        n.shutdown().await;
    }
}

/// PHP reads `Remote.User` and `Remote_User` as `Remote-User`, so a name with either is removed with any settings,
/// and `allow_headers` for the header itself does not let them through.
#[tokio::test]
async fn aliases_of_header_names() {
    let up = upstream().await;
    let aliases = ["remote.user", "remote_user", "x.forwarded.for", "nauth.jwt.assertion", "x.tenant"];
    let sent: Vec<(&str, &str)> = aliases.into_iter().chain(["x-tenant"]).map(|n| (n, "1")).collect();
    for settings in ["", "block_known_headers = false", "allow_headers = [\"remote-user\"]"] {
        let n = nauth(&format!("url = \"http://{up}\"\n{settings}"), "").await;
        let v = echo(&n, "/public/x", &sent).await;
        for name in aliases {
            assert!(v["headers"].get(name).is_none(), "{name} with {settings:?}");
        }
        assert!(v["headers"].get("x-tenant").is_some(), "{settings:?}");
        n.shutdown().await;
    }
}

/// `allow_headers` forwards the known headers it names, and the others are still removed.
#[tokio::test]
async fn allowed_headers() {
    let up = upstream().await;
    let settings = "allow_headers = [\"CF-Connecting-IP\", \"cf-access-*\"]\nblock_headers = [\"cf-access-client-id\"]";
    let n = nauth(&format!("url = \"http://{up}\"\n{settings}"), "").await;
    let kept = ["cf-connecting-ip", "cf-access-jwt-assertion"];
    let gone = ["true-client-ip", "cf-access-client-id", "remote-user", "x-real-ip", "x-forwarded-port"];
    let sent: Vec<(&str, &str)> = kept.into_iter().chain(gone).map(|n| (n, "1")).collect();
    let v = echo(&n, "/public/x", &sent).await;
    for name in kept {
        assert_eq!(v["headers"][name], serde_json::json!(["1"]), "{name}");
    }
    for name in gone {
        assert!(v["headers"].get(name).is_none(), "{name}");
    }
    n.shutdown().await;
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

/// `path::check` tests that a path is UTF-8 only once an escape is decoded, because the `http` crate refuses a
/// request target whose raw bytes are not UTF-8. This fails if a later version of it lets them through: an
/// upstream that accepts overlong UTF-8 reads `\xc0\xae` as `.`.
#[tokio::test]
async fn raw_paths_that_are_not_utf8_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    let paths: [&[u8]; 4] = [b"/public/\xc0\xae\xc0\xae/x", b"/public/a\xc0\xafb", b"/public/\xff", b"/public/jos\xe9"];
    for p in paths {
        let mut req = b"GET ".to_vec();
        req.extend_from_slice(p);
        req.extend_from_slice(format!(" HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes());
        let r = raw(n.addr, &req).await;
        assert!(status_line(&r).contains("400"), "{:?}: {r}", String::from_utf8_lossy(p));
    }
    // the same name in UTF-8 is not refused
    let req = format!("GET /public/jos\u{e9} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let r = raw(n.addr, req.as_bytes()).await;
    assert!(status_line(&r).contains("200"), "{r}");
    n.shutdown().await;
}

/// The frames of an HTTP/2 connection that sends one request with no body: the client preface, an empty SETTINGS
/// frame, and a HEADERS frame with END_STREAM and END_HEADERS on stream 1. `extra` is HPACK appended to the header
/// block, after `:method: GET`, `:scheme: http`, `:path` and `:authority`.
fn http2_request(path: &str, authority: &str, extra: &[u8]) -> Vec<u8> {
    // a literal header field without indexing, its name from the static table: `index` is below 15
    let literal = |index: u8, value: &str| [&[index, u8::try_from(value.len()).unwrap()], value.as_bytes()].concat();
    // 0x82 and 0x86 are `:method: GET` and `:scheme: http` in the static table; 4 and 1 are `:path` and `:authority`
    let block = [&[0x82, 0x86][..], &literal(4, path), &literal(1, authority), extra].concat();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    // type 1 is HEADERS, flags 0x05 are END_STREAM and END_HEADERS
    out.extend_from_slice(&[0, 0, u8::try_from(block.len()).unwrap(), 1, 0x05, 0, 0, 0, 1]);
    out.extend_from_slice(&block);
    out
}

/// Sends `request` and reads frames until one on stream 1 or a GOAWAY arrives. Returns that frame's type: 1 is
/// HEADERS (a response), 3 is RST_STREAM and 7 is GOAWAY.
async fn http2_answer(addr: std::net::SocketAddr, request: &[u8]) -> u8 {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    let read = async {
        loop {
            let mut head = [0u8; 9];
            s.read_exact(&mut head).await.unwrap();
            let len = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).await.unwrap();
            let stream = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
            if stream == 1 || head[3] == 7 {
                return head[3];
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), read).await.expect("no answer on stream 1")
}

/// An HTTP/2 request that ends with its headers and still has a `content-length` above zero is refused by the `h2`
/// crate, before nauth sees it. Forwarded as HTTP/1.1, the upstream would wait for a body that never comes, or
/// read the next request on the connection as that body. This fails if a later version of `h2` lets it through.
#[tokio::test]
async fn http2_length_with_no_body_refused() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    // the same request with no content-length is answered, so the frames are well formed
    assert_eq!(http2_answer(n.addr, &http2_request("/public/x", &host, &[])).await, 1);
    // `content-length` is entry 28 of the static table: 0x0f, then 28 - 15
    let length = [0x0f, 0x0d, 2, b'1', b'0'];
    let answer = http2_answer(n.addr, &http2_request("/public/x", &host, &length)).await;
    assert!(matches!(answer, 3 | 7), "frame type {answer}: the request was answered");
    n.shutdown().await;
}

/// The `h2` crate reads an empty `content-length` as 0. Forwarded as HTTP/1.1, it is no valid length, and each upstream
/// decides for itself what that means.
#[tokio::test]
async fn http2_empty_length_refused() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    let stream = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake::<_, _, String>(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    for (length, status, by_nauth) in [("0", 200, false), ("", 400, true)] {
        let post = http::Request::post(format!("http://{host}/public/x")).header("content-length", length);
        let r = send.send_request(post.body(String::new()).unwrap()).await.unwrap();
        assert_eq!(r.status(), status, "content-length {length:?}");
        // the test upstream refuses it too, with an empty answer
        let body = axum::body::to_bytes(axum::body::Body::new(r.into_body()), 10_000).await.unwrap();
        assert_eq!(body.starts_with(b"bad request: Content-Length is not a plain number"), by_nauth, "{body:?}");
    }
    n.shutdown().await;
}

/// A `limits.idle_timeout` longer than the clock can count does not end a request with a body: the deadline after
/// each part of the body cannot be computed, and the timer stays where it is.
#[tokio::test]
async fn an_endless_idle_timeout_takes_a_body() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nidle_timeout = \"9000000000000000000s\"\n").await;
    let r = client().post(n.url("/echo")).body("abc").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["body"], "abc");
    n.shutdown().await;
}

/// An upstream that records the bytes of each request and answers 200 once nothing has arrived for 300 ms.
async fn recording_upstream() -> (std::net::SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let all = received.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let all = all.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(Ok(n @ 1..)) =
                    tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await
                {
                    all.lock().unwrap().extend_from_slice(&buf[..n]);
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    (addr, received)
}

/// The trailer fields of a chunked request are not forwarded, whatever `Trailer` names. hyper's client writes only the
/// trailers that the request's `Trailer` header lists, and nauth removes that header. An upstream that merges
/// trailers into the headers would otherwise read the client's `nauth-jwt-assertion` as the identity.
#[tokio::test]
async fn request_trailers_are_not_forwarded() {
    let (up, received) = recording_upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    let request = format!(
        "POST /public/x HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\
         Trailer: nauth-jwt-assertion, x-forwarded-for, x-kept\r\n\r\n1\r\na\r\n0\r\n\
         nauth-jwt-assertion: forged\r\nx-forwarded-for: 6.6.6.6\r\nx-kept: 1\r\n\r\n"
    );
    assert!(status_line(&raw(n.addr, request.as_bytes()).await).contains("200"));
    let received = String::from_utf8(received.lock().unwrap().clone()).unwrap().to_ascii_lowercase();
    assert!(received.starts_with("post /public/x http/1.1\r\n"), "{received}");
    assert!(received.ends_with("\r\n\r\n1\r\na\r\n0\r\n\r\n"), "the body ends with no trailer: {received}");
    for never in ["forged", "6.6.6.6", "x-kept", "trailer"] {
        assert!(!received.contains(never), "{never} reached the upstream: {received}");
    }
    n.shutdown().await;
}

/// HTTP/1.0 has no upgrade: a handshake in that version is forwarded as a plain `GET`, with no `Upgrade` header for
/// the upstream to answer with a 101 that the client could not use.
#[tokio::test]
async fn an_http10_request_is_no_websocket_handshake() {
    let (up, received) = recording_upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    for (version, upgraded) in [("1.1", true), ("1.0", false)] {
        received.lock().unwrap().clear();
        let request = format!(
            "GET /public/ws HTTP/{version}\r\nHost: {host}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        raw(n.addr, request.as_bytes()).await;
        let received = String::from_utf8(received.lock().unwrap().clone()).unwrap().to_ascii_lowercase();
        assert!(received.starts_with("get /public/ws http/1.1\r\n"), "{version}: {received}");
        assert_eq!(received.contains("upgrade: websocket"), upgraded, "{version}: {received}");
    }
    n.shutdown().await;
}

/// Two `content-length` fields over HTTP/2 do not reach the upstream, equal or not. The `h2` crate resets the stream
/// when they differ, and nauth refuses two that are equal: the upstream would get both in an HTTP/1.1 request.
#[tokio::test]
async fn http2_two_lengths_refused() {
    let (up, received) = recording_upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    // `content-length` is entry 28 of the static table: 0x0f, then 28 - 15
    let length = |value: u8| [0x0f, 0x0d, 1, value];
    for second in *b"03" {
        let twice = [length(b'0'), length(second)].concat();
        http2_answer(n.addr, &http2_request("/public/x", &host, &twice)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(received.lock().unwrap().is_empty(), "{:?}", String::from_utf8_lossy(&received.lock().unwrap()));
    // one is forwarded, so the frames are well formed
    assert_eq!(http2_answer(n.addr, &http2_request("/public/x", &host, &length(b'0'))).await, 1);
    assert!(!received.lock().unwrap().is_empty());
    n.shutdown().await;
}

/// nauth asks for the body of a request with `Expect: 100-continue` itself, and the upstream gets the body without the
/// header. `Proxy` would become the `HTTP_PROXY` variable of a CGI application.
#[tokio::test]
async fn expect_and_proxy_are_not_forwarded() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let mut s = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let head = format!(
        "POST /public/x HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\
         Proxy: http://evil.example\r\nX-Kept: 1\r\nConnection: close\r\n\r\n",
        n.addr
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut asked = [0; 25];
    s.read_exact(&mut asked).await.unwrap();
    assert_eq!(&asked, b"HTTP/1.1 100 Continue\r\n\r\n");
    s.write_all(b"hello").await.unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).await.unwrap();
    let v: Value = serde_json::from_str(answer.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["body"], "hello");
    assert!(v["headers"].get("x-kept").is_some());
    assert!(v["headers"].get("expect").is_none() && v["headers"].get("proxy").is_none(), "{v}");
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

/// Without `upstream.websockets` an upgrade is refused and the upstream is not asked: nauth does not read what a
/// WebSocket carries, so an application gets one only when its operator says it has them.
#[tokio::test]
async fn websocket_refused_unless_enabled() {
    let up = upstream().await;
    // the helper turns websockets on when a test does not set it; `websockets_off_unless_set` in src/config.rs
    // checks that leaving the key out is the same as false
    for (setting, allowed) in [("websockets = false", false), ("websockets = true", true)] {
        let n = nauth(&format!("url = \"http://{up}\"\n{setting}"), "").await;
        let host = format!("127.0.0.1:{}", n.addr.port());
        let c = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        let r = raw_response(n.addr, c.as_bytes()).await;
        let expected = if allowed { "101" } else { "403" };
        assert!(status_line(&r).contains(expected), "{setting:?}: {r}");
        // a request that asks for no upgrade is not affected
        let plain = format!("GET /echo HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        assert!(status_line(&raw(n.addr, plain.as_bytes()).await).contains("200"));
        n.shutdown().await;
    }
}

/// CONNECT over HTTP/2. A plain CONNECT has an authority and no path, and is refused like the HTTP/1.1 one. The
/// extended CONNECT of RFC 8441, which carries a path and is how a WebSocket starts on HTTP/2, is not offered:
/// nauth does not send the setting that lets a client use it.
#[tokio::test]
async fn connect_refused_over_http2() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let up = upstream().await;
    let n = nauth_for(up).await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    let stream = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake::<_, _, String>(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);

    let get = http::Request::get(format!("http://{host}/echo")).body(String::new()).unwrap();
    assert_eq!(send.send_request(get).await.unwrap().status(), 200, "the connection speaks HTTP/2");

    let plain = http::Request::connect(host.as_str()).body(String::new()).unwrap();
    let r = send.send_request(plain).await;
    assert_eq!(r.as_ref().map(http::Response::status).ok(), Some(http::StatusCode::METHOD_NOT_ALLOWED), "{r:?}");

    let mut extended = http::Request::connect(format!("http://{host}/ws")).body(String::new()).unwrap();
    extended.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
    let r = send.send_request(extended).await;
    assert!(r.is_err(), "nauth took an extended CONNECT: {r:?}");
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
        let r = raw_response(n.addr, c.as_bytes()).await;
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
    // CONNECT with a path: an HTTP client sends CONNECT with the upstream's address as the target, so the upstream
    // would get a request with no path, whatever path nauth checked
    for target in ["/public/x", "/echo", host.as_str()] {
        let c = format!("CONNECT {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(status_line(&r).contains("405"), "CONNECT {target}: {r}");
    }
    // TRACE: the test upstream answers every method with the headers it received, as a TRACE handler would
    for target in ["/public/x", "/echo"] {
        let c = format!("TRACE {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(status_line(&r).contains("405"), "TRACE {target}: {r}");
        assert!(!r.contains("x-forwarded-for"), "TRACE {target} reached the upstream: {r}");
    }
    // TRACK is what IIS called the same method, and a method in another letter case is the same one to an upstream
    // that changes it to upper case before it routes
    for (method, status) in [("TRACK", "405"), ("trace", "400"), ("Trace", "400"), ("connect", "400"), ("get", "400")] {
        let c = format!("{method} /echo HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(status_line(&r).contains(status), "{method}: {r}");
        assert!(!r.contains("x-forwarded-for"), "{method} reached the upstream: {r}");
    }
    // a control character encoded twice: an upstream that decodes twice ends the path there, or drops it
    for target in ["/public/x%2500/y", "/echo%2509", "/echo%250a"] {
        let c = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        assert!(status_line(&raw(n.addr, c.as_bytes()).await).contains("400"), "{target}");
    }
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
        // a zero before another digit, which the upstream would get as the client wrote it
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nContent-Length: 05\r\n\r\nabcde"),
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nContent-Length: 010\r\n\r\n0123456789"),
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"),
        format!("POST /public/x HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: gzip\r\n\r\nabc"),
        format!("POST /public/x HTTP/1.0\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ];
    for c in refused {
        let r = raw(n.addr, c.as_bytes()).await;
        assert!(!status_line(&r).contains("200"), "accepted: {c:?} -> {r}");
    }
    // hyper reads two equal Content-Lengths over HTTP/1 as one, and the upstream gets one
    let c = format!("POST /echo HTTP/1.1\r\nHost: {host}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde");
    let r = raw(n.addr, c.as_bytes()).await;
    assert!(r.contains("\"content-length\":[\"5\"]"), "{r}");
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
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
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
    let upstream =
        format!("{}\nprocesses = 2\nremove_env = [\"CARGO_PKG_NAME\", \"CARGO_PKG_VERSION_*\"]", child_command());
    // as if from the env file: only variables that are not nauth's, not removed, and not in the environment are used
    let file = [
        ("NAUTH_LOGFIRE_TOKEN", ""),
        ("CARGO_PKG_ZZ", "from-file"),
        ("CARGO_PKG_VERSION_ZZ", "from-file"),
        ("CARGO_PKG_VERSION", "from-file"),
    ];
    let file = file.map(|(k, v)| (k.to_string(), v.to_string())).into();
    let n = nauth_with(&upstream, &["open:/*"], "", file).await;
    let first = wait_json(&n.url("/public/x")).await;
    // cargo sets these for this process
    for name in ["CARGO_PKG_NAME", "CARGO_PKG_VERSION", "CARGO_PKG_VERSION_MAJOR"] {
        assert!(std::env::var_os(name).is_some(), "{name}");
    }
    let cargo = first["cargo"].as_object().unwrap();
    assert_eq!(cargo["CARGO_PKG_VERSION"], std::env::var("CARGO_PKG_VERSION").unwrap());
    assert_eq!(cargo["CARGO_PKG_ZZ"], "from-file");
    assert!(!cargo.contains_key("CARGO_PKG_NAME"), "{cargo:?}");
    assert!(!cargo.keys().any(|k| k.starts_with("CARGO_PKG_VERSION_")), "{cargo:?}");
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

/// An upstream that answers every request with three `Set-Cookie` lines: two for nauth's cookie, one of them with a
/// byte that is not ASCII, and one for a cookie of its own with such a byte.
async fn cookie_upstream() -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n".to_vec();
                resp.extend_from_slice(b"Set-Cookie: __Host-nauth=fixated; Path=/; Secure; x=\xff\r\n");
                resp.extend_from_slice(b"Set-Cookie: __Host-nauth=plain; Path=/; Secure\r\n");
                resp.extend_from_slice(b"Set-Cookie: app=1; x=\xff\r\n\r\nok");
                let _ = s.write_all(&resp).await;
            });
        }
    });
    addr
}

/// `HeaderValue::to_str` fails on a byte that is not ASCII, and the filter once kept a line it could not read.
#[tokio::test]
async fn upstream_cannot_set_session_cookie_with_other_bytes() {
    let n = nauth_for(cookie_upstream().await).await;
    let req = format!("GET /x HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", n.addr);
    let r = raw(n.addr, req.as_bytes()).await.to_lowercase();
    assert!(r.contains("200 ok"), "{r}");
    assert!(!r.contains("__host-nauth"), "{r}");
    assert!(r.contains("set-cookie: app=1"), "{r}");
    n.shutdown().await;
}

/// A cookie with a byte that is not ASCII, beside nauth's, reaches the upstream with the application's other
/// cookies, and nauth's does not.
#[tokio::test]
async fn cookies_with_other_bytes_are_forwarded_without_nauths() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let mut req = format!("GET /echo HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n", n.addr).into_bytes();
    req.extend_from_slice(b"Cookie: a=1; lang=\xc3\xa9; __Host-nauth=nauth_session_x; b=2\r\n\r\n");
    let r = raw(n.addr, &req).await;
    assert!(r.contains("200 OK"), "{r}");
    // nauth read the session cookie, which is not a valid one, and clears it
    assert!(r.contains("set-cookie: __Host-nauth=; Max-Age=0"), "{r}");
    assert!(!r.contains("nauth_session_x"), "{r}");
    // the test upstream prints a value it cannot read as text as "?": the whole header arrived, as one value
    assert!(r.contains("\"cookie\":[\"?\"]"), "{r}");
    n.shutdown().await;
}

/// `limits.idle_timeout` allows a byte a minute for ever. A body for one of nauth's own endpoints must arrive
/// within `limits.header_timeout`, or a client with no credential could hold every place in `limits.concurrency`.
#[tokio::test]
async fn trickled_body_to_nauths_endpoints_frees_its_place() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nconcurrency = 1\nheader_timeout = \"1s\"\n").await;
    let mut s = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let head = format!(
        "POST /auth/login/oauth/token HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 1000\r\n\r\n",
        n.addr
    );
    s.write_all(head.as_bytes()).await.unwrap();
    // a byte every 200 ms is well inside the idle timeout of 60 s
    for _ in 0..10 {
        let _ = s.write_all(b"a").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let r = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap();
    assert_eq!(r.status(), 200, "the trickled request still holds the only place");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await;
    assert!(!String::from_utf8_lossy(&buf).contains("200 OK"), "{}", String::from_utf8_lossy(&buf));
    n.shutdown().await;
}

#[tokio::test]
async fn nauths_endpoints_refuse_large_bodies() {
    let up = upstream().await;
    let n = nauth_for(up).await;
    let big = "a".repeat(nauth::endpoints::BODY_LIMIT + 1);
    let post = |path: &str, kind: &'static str, body: String| {
        client().post(n.url(path)).header("content-type", kind).body(body).send()
    };
    let form = "application/x-www-form-urlencoded";
    for path in ["/auth/login/oauth/token", "/auth/login/oauth/revoke", "/auth/login/oauth/authorize"] {
        assert_eq!(post(path, form, big.clone()).await.unwrap().status(), 413, "{path}");
    }
    assert_eq!(post("/auth/login/oauth/register", "application/json", big.clone()).await.unwrap().status(), 413);
    // a body of exactly the limit is read, and refused for what it holds
    let at_limit = "a".repeat(nauth::endpoints::BODY_LIMIT);
    assert_eq!(post("/auth/login/oauth/token", form, at_limit).await.unwrap().status(), 401);
    // the application's own paths take any size
    assert_eq!(post("/echo", "text/plain", big).await.unwrap().status(), 200);
    n.shutdown().await;
}

/// An upstream that answers a request once it has the head. It then reads the rest and counts it, or with `read` false
/// leaves it unread and keeps the connection open.
async fn early_upstream(read: bool) -> (std::net::SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let got = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = got.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    if s.read_buf(&mut head).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let upload = head.starts_with(b"POST");
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                if upload && read {
                    let mut rest = [0; 4096];
                    while let Ok(n @ 1..) = s.read(&mut rest).await {
                        // the next request on the connection may come with the end of the upload
                        let next = rest[..n].windows(5).position(|w| w == b"GET /" || w == b"POST ");
                        count.fetch_add(next.unwrap_or(n), std::sync::atomic::Ordering::Relaxed);
                        if next.is_some() {
                            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                        }
                    }
                } else if upload {
                    std::future::pending::<()>().await;
                }
            });
        }
    });
    (addr, got)
}

/// Starts a chunked upload, and returns the connection once the client has the whole response.
async fn answered_upload(n: &Nauth) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let head = format!("POST /up HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n", n.addr);
    s.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\nok") {
        assert!(s.read_buf(&mut answer).await.unwrap() > 0, "{}", String::from_utf8_lossy(&answer));
    }
    s
}

/// How long it takes until a request finds a free place. At most 5 seconds.
async fn until_free(n: &Nauth) -> Duration {
    let began = Instant::now();
    while client().get(n.url("/x")).send().await.unwrap().status() == 503 {
        assert!(began.elapsed() < Duration::from_secs(5), "the place is not free");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    began.elapsed()
}

/// The application may answer before it has read an upload. The upload goes on, and the request keeps its place until
/// it is done, also when that takes longer than the idle timeout.
#[tokio::test]
async fn an_upload_counts_after_its_response() {
    let (up, got) = early_upstream(true).await;
    let limits = "[limits]\nconcurrency = 1\nidle_timeout = \"1s\"\n";
    let n = nauth(&format!("url = \"http://{up}\""), limits).await;
    let mut s = answered_upload(&n).await;
    let before = got.load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..7 {
        assert_eq!(client().get(n.url("/x")).send().await.unwrap().status(), 503, "the upload has lost its place");
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.write_all(b"4\r\nmore\r\n").await.unwrap();
    }
    s.write_all(b"0\r\n\r\n").await.unwrap();
    assert!(until_free(&n).await < Duration::from_millis(900), "the place is not free when the upload ends");
    assert_eq!(got.load(std::sync::atomic::Ordering::Relaxed) - before, 7 * 9 + 5, "every part reached the upstream");
    // an upload that is whole when the response comes leaves nothing behind
    let r = client().post(n.url("/up")).body("whole").send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "ok");
    assert!(until_free(&n).await < Duration::from_millis(900));
    n.shutdown().await;
}

/// An upload that goes no further after the response loses its place at the idle timeout: when the client stops, and
/// when the application has stopped reading, so that nauth takes nothing more from the client.
#[tokio::test]
async fn a_stalled_upload_loses_its_place() {
    for reads in [true, false] {
        let (up, _) = early_upstream(reads).await;
        let limits = "[limits]\nconcurrency = 1\nidle_timeout = \"1s\"\n";
        let n = nauth(&format!("url = \"http://{up}\""), limits).await;
        let mut s = answered_upload(&n).await;
        let body = if reads { Vec::new() } else { [b"10000\r\n".as_slice(), &vec![b'a'; 0x10000], b"\r\n"].concat() };
        tokio::spawn(async move {
            // more than the buffers of both connections hold, or nothing; the connection stays open
            while !body.is_empty() && s.write_all(&body).await.is_ok() {}
            std::future::pending::<()>().await;
        });
        let took = until_free(&n).await;
        assert!(took > Duration::from_millis(500), "the place was free after {took:?}, with reads {reads}");
        n.shutdown().await;
    }
}

/// The 101's body is empty, so the request's place would be free as soon as the tunnel opened.
#[tokio::test]
async fn open_websockets_count_against_the_concurrency_limit() {
    let up = upstream().await;
    let n = nauth(&format!("url = \"http://{up}\""), "[limits]\nconcurrency = 1\n").await;
    let url = format!("ws://127.0.0.1:{}/ws", n.addr.port());
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    assert_eq!(client().get(n.url("/echo")).send().await.unwrap().status(), 503);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().into_text().unwrap().as_str(), "echo: hi");
    assert_eq!(client().get(n.url("/echo")).send().await.unwrap().status(), 503);
    drop(ws);
    // the place is free once the tunnel's task has seen the connection close
    let mut status = 0;
    for _ in 0..100 {
        status = client().get(n.url("/echo")).send().await.unwrap().status().as_u16();
        if status == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, 200);
    n.shutdown().await;
}

#[tokio::test]
async fn nauths_error_responses_are_not_stored() {
    // nothing listens on the upstream's port
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let n = nauth_for(dead).await;
    let r = client().get(n.url("/x")).send().await.unwrap();
    assert_eq!(r.status(), 502);
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    n.shutdown().await;
}

/// An upstream that answers the first request on each connection, and closes the connection without an answer when a
/// second one arrives. That is what nauth sees when an application closes an idle connection as a request is sent on it.
async fn upstream_answering_once() -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    let _ = s.read(&mut buf).await;
                }
            });
        }
    });
    addr
}

/// A connection to the upstream is used again only within `limits.upstream_idle_timeout`, whose default is shorter than
/// the 2 seconds after which gunicorn closes one.
#[tokio::test]
async fn an_idle_upstream_connection_is_not_used_again() {
    let up = format!("url = \"http://{}\"", upstream_answering_once().await);
    for (limits, second) in [("", 200), ("[limits]\nupstream_idle_timeout = \"30s\"\n", 502)] {
        let n = nauth(&up, limits).await;
        let get = || async { client().get(n.url("/x")).send().await.unwrap().status() };
        assert_eq!(get().await, 200);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(get().await, second, "{limits:?}");
        n.shutdown().await;
    }
}

/// nauth closes an idle connection to the upstream itself, with no later request to make it do so.
#[tokio::test]
async fn an_idle_upstream_connection_is_closed() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let n = nauth_for(l.local_addr().unwrap()).await;
    let get = tokio::spawn(client().get(n.url("/x")).send());
    let (mut s, _) = l.accept().await.unwrap();
    let mut buf = [0u8; 4096];
    assert!(s.read(&mut buf).await.unwrap() > 0);
    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
    assert_eq!(get.await.unwrap().unwrap().status(), 200);
    // the pool looks for idle connections once in each timeout, so one is closed within twice the default of 1 s
    let end = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("still open");
    assert_eq!(end.unwrap(), 0);
    n.shutdown().await;
}

/// A shutdown waits for a response that is still being sent, which the client gets whole.
#[tokio::test]
async fn a_shutdown_waits_for_requests_in_flight() {
    let n = nauth_for(upstream().await).await;
    // the upstream sends the three events over 300ms, after the headers
    let r = client().get(n.url("/sse")).send().await.unwrap();
    let body = tokio::spawn(r.text());
    let started = Instant::now();
    n.shutdown().await;
    assert!(started.elapsed() > Duration::from_millis(150), "{:?}", started.elapsed());
    assert_eq!(body.await.unwrap().unwrap(), "data: 0\n\ndata: 1\n\ndata: 2\n\n");
}
