//! `upstream.behind_proxy`: which connections nauth answers, whose address the upstream gets, and reading
//! Cloudflare's ranges at the start.

use crate::common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use common::*;
use nauth::config::{Config, Env};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// The headers the upstream got for a request with `headers`, or the status when it was not 200.
async fn sent(n: &Nauth, path: &str, headers: &[(&str, &str)]) -> Result<Value, u16> {
    let request = headers.iter().fold(client().get(n.url(path)), |r, (k, v)| r.header(*k, *v));
    let r = request.send().await.unwrap();
    match r.status().as_u16() {
        200 => Ok(r.json::<Value>().await.unwrap()["headers"].clone()),
        other => Err(other),
    }
}

#[tokio::test]
async fn cloudflare_headers_reach_the_upstream() {
    let up = upstream().await;
    let front = "behind_proxy = \"cloudflare\"\nproxy_addresses = [\"127.0.0.1\"]";
    let all = [
        ("cf-connecting-ip", "203.0.113.7"),
        ("cf-visitor", "{\"scheme\":\"https\"}"),
        ("x-forwarded-for", "6.6.6.6, 203.0.113.7"),
        ("x-forwarded-proto", "ftp"),
        ("cf-ipcountry", "GB"),
        ("cf-connecting-ipv6", "::6"),
        ("cf-pseudo-ipv4", "6.6.6.6"),
        ("true-client-ip", "6.6.6.6"),
        ("cf-access-jwt-assertion", "forged"),
        ("cf-worker", "example.com"),
    ];
    let n = nauth(&format!("url = \"http://{up}\"\n{front}"), "").await;
    let h = sent(&n, "/x", &all).await.unwrap();
    assert_eq!(h["x-forwarded-for"], serde_json::json!(["203.0.113.7"]));
    assert_eq!(h["x-forwarded-proto"], serde_json::json!(["http"]));
    assert_eq!(h["cf-connecting-ip"], serde_json::json!(["203.0.113.7"]));
    assert!(h.get("cf-visitor").is_some());
    for (name, _) in &all[4..] {
        assert!(h.get(name).is_none(), "{name}");
    }
    // no address, or two: the connection's, and no header that says otherwise
    for headers in [&[][..], &[("cf-connecting-ip", "x")], &[("cf-connecting-ip", "1.1.1.1"), all[0]]] {
        let h = sent(&n, "/x", headers).await.unwrap();
        assert_eq!(h["x-forwarded-for"], serde_json::json!(["127.0.0.1"]), "{headers:?}");
        assert!(h.get("cf-connecting-ip").is_none(), "{headers:?}");
    }
    n.shutdown().await;

    // block_headers wins, and nauth still reads the address
    let settings = format!("{front}\nallow_headers = [\"cf-ipcountry\"]\nblock_headers = [\"cf-connecting-ip\"]");
    let n = nauth(&format!("url = \"http://{up}\"\n{settings}"), "").await;
    let h = sent(&n, "/x", &all).await.unwrap();
    assert_eq!(h["x-forwarded-for"], serde_json::json!(["203.0.113.7"]));
    assert!(h.get("cf-connecting-ip").is_none() && h.get("cf-ipcountry").is_some());
    n.shutdown().await;
}

#[tokio::test]
async fn x_forwarded_for_is_the_last_address() {
    let up = upstream().await;
    let front = "behind_proxy = \"x-forwarded-for\"\nproxy_addresses = [\"10.0.0.0/8\", \"127.0.0.0/8\"]";
    let n = nauth(&format!("url = \"http://{up}\"\n{front}"), "").await;
    for (headers, want) in [
        (&[("x-forwarded-for", "6.6.6.6, 203.0.113.7")][..], "203.0.113.7"),
        (&[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7")], "203.0.113.7"),
        (&[("x-forwarded-for", "6.6.6.6, unknown")], "127.0.0.1"),
        (&[("cf-connecting-ip", "6.6.6.6"), ("x-real-ip", "6.6.6.6")], "127.0.0.1"),
    ] {
        let h = sent(&n, "/x", headers).await.unwrap();
        assert_eq!(h["x-forwarded-for"], serde_json::json!([want]), "{headers:?}");
        assert!(h.get("cf-connecting-ip").is_none() && h.get("x-real-ip").is_none(), "{headers:?}");
    }
    n.shutdown().await;
}

/// Google's load balancer adds the client's address and then its own, so the last address is not the client's.
#[tokio::test]
async fn gcp_client_address_is_before_the_load_balancers() {
    let up = upstream().await;
    let front = "behind_proxy = \"gcp-application-lb\"\nproxy_addresses = [\"127.0.0.0/8\"]";
    let n = nauth(&format!("url = \"http://{up}\"\n{front}"), "").await;
    for (headers, want) in [
        (&[("x-forwarded-for", "203.0.113.7,34.1.2.3")][..], "203.0.113.7"),
        (&[("x-forwarded-for", "6.6.6.6,203.0.113.7,34.1.2.3")], "203.0.113.7"),
        (&[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7,34.1.2.3")], "203.0.113.7"),
        (&[("x-forwarded-for", "203.0.113.7")], "127.0.0.1"),
        (&[("x-forwarded-for", "6.6.6.6,203.0.113.7,x")], "127.0.0.1"),
        (&[], "127.0.0.1"),
    ] {
        let h = sent(&n, "/x", headers).await.unwrap();
        assert_eq!(h["x-forwarded-for"], serde_json::json!([want]), "{headers:?}");
    }
    n.shutdown().await;
}

/// Another address gets a 403 on every path, whatever its headers say. Only the JWKS is served to this machine.
#[tokio::test]
async fn other_addresses_are_refused() {
    let up = upstream().await;
    for kind in ["cloudflare", "gcp-application-lb", "x-forwarded-for"] {
        let front = format!("behind_proxy = \"{kind}\"\nproxy_addresses = [\"10.0.0.0/8\"]");
        let n = nauth(&format!("url = \"http://{up}\"\n{front}"), "").await;
        let forged = [("cf-connecting-ip", "10.0.0.1"), ("x-forwarded-for", "10.0.0.1")];
        for path in ["/", "/x", "/auth/login", "/auth/admin/users", "/.well-known/oauth-authorization-server", "/a//b"]
        {
            assert_eq!(sent(&n, path, &forged).await, Err(403), "{path}");
        }
        let jwks = n.url("/.well-known/jwks.json");
        assert_eq!(client().get(&jwks).send().await.unwrap().status(), 200);
        assert_eq!(client().post(&jwks).send().await.unwrap().status(), 403);
        n.shutdown().await;
    }
}

/// A server that answers `/v4` and `/v6` with these bodies, `/full` and `/over` with a list of
/// the most bytes that are read and of one more, `/moved` with a redirect, and anything else with a 404.
async fn lists(v4: &'static str, v6: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .route("/v4", axum::routing::get(move || async move { v4 }))
        .route("/v6", axum::routing::get(move || async move { v6 }))
        .route("/full", axum::routing::get(|| async { format!("127.0.0.0/8{}", "\n".repeat(65536 - 11)) }))
        .route("/over", axum::routing::get(|| async { format!("127.0.0.0/8{}", "\n".repeat(65537 - 11)) }))
        .route("/moved", axum::routing::get(|| async { axum::response::Redirect::temporary("/v4") }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// Runs nauth behind Cloudflare with the lists at `urls`. The error of the start, or the status of one request.
async fn start(urls: Vec<String>) -> Result<u16, String> {
    let up = upstream().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "secret = \"{SECRET}\"\n[site]\nurl = \"http://{addr}\"\nlisten = \"{addr}\"\naccess = [\"open:/*\"]\n\
         [upstream]\nurl = \"http://{up}\"\nbehind_proxy = \"cloudflare\"\n[store]\nurl = \"file://{}\"\n",
        dir.path().display()
    );
    let mut config = Config::parse(&text, Path::new("nauth.toml"), &Env::default()).unwrap();
    config.front.as_mut().unwrap().lists = urls;
    let stop = CancellationToken::new();
    let mut run = tokio::spawn(nauth::cli::run_server(config, listener, stop.clone()));
    // the listener is bound, so the request waits until nauth accepts it, or fails when the start has
    let request = client().get(format!("http://{addr}/x")).timeout(Duration::from_secs(30)).send();
    tokio::select! {
        ended = &mut run => Err(ended.unwrap().unwrap_err().to_string()),
        r = request => {
            // a start that failed closes the socket, which the request can see first
            match r {
                Ok(r) => { stop.cancel(); run.await.unwrap().unwrap(); Ok(r.status().as_u16()) }
                Err(_) => Err(run.await.unwrap().unwrap_err().to_string()),
            }
        }
    }
}

/// With no `proxy_addresses` the ranges are read at the start, both lists count, and a start without either fails.
#[tokio::test]
async fn cloudflare_ranges_are_read_at_the_start() {
    let good = lists("173.245.48.0/20\n127.0.0.0/8", "2400:cb00::/32\n").await;
    let bad = lists("", "<html>\n</html>").await;
    let url = |addr: SocketAddr, path: &str| format!("http://{addr}/{path}");
    assert_eq!(start(vec![url(good, "v4"), url(good, "v6")]).await, Ok(200));
    assert_eq!(start(vec![url(good, "v6"), url(good, "v4")]).await, Ok(200));
    assert_eq!(start(vec![url(good, "v6")]).await, Ok(403));
    assert_eq!(start(vec![url(good, "full")]).await, Ok(200));
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    for (second, why) in [
        (url(bad, "v4"), "the list is empty"),
        (url(bad, "v6"), "line 1 is not an IP address"),
        (url(good, "missing"), "it answered 404"),
        (url(good, "over"), "larger than 65536 bytes"),
        (url(good, "moved"), "it answered 307"),
        (url(closed, "v4"), "could not connect"),
    ] {
        let e = start(vec![url(good, "v4"), second.clone()]).await.unwrap_err();
        assert!(e.contains(why) && e.contains(&second) && e.contains("upstream.proxy_addresses"), "{second}: {e}");
    }
}
