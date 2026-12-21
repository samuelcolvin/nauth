#![no_main]
//! Raw HTTP bytes sent to a running nauth with a recording upstream behind it. Whatever reaches the upstream:
//! a request with no identity JWT is for a public path however the upstream reads it, no key presented as a
//! credential gets through (no Authorization, nauth cookie or `auth` parameter, by any common parser), and the
//! JWT, when there is one, was made by nauth.
//!
//! `@T@`, `@S@` and `@L@` in the input are replaced by a valid token, session and link (for `/doc`). A key the
//! client puts anywhere else (another header, cookie or parameter) is its own data and is forwarded like any.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use libfuzzer_sys::fuzz_target;
use nauth::keys::Kind;
use nauth::model::Cred;
use nauth_fuzz::{has_auth_param, has_nauth_cookie, nauth_public, upstream_views};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "a fuzzing secret that is long enough to use";

/// What the upstream was sent: the request target and the headers.
type Seen = Arc<Mutex<Vec<(String, Vec<(String, Vec<u8>)>)>>>;

struct World {
    rt: tokio::runtime::Runtime,
    addr: std::net::SocketAddr,
    seen: Seen,
    keys: [(&'static [u8], String); 3],
    _dir: tempfile::TempDir,
}

/// The upstream's handler: records the request target and headers in `seen`.
async fn record(State(seen): State<Seen>, req: Request) -> &'static str {
    let headers = req.headers().iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect();
    seen.lock().unwrap().push((req.uri().to_string(), headers));
    "ok"
}

static WORLD: LazyLock<World> = LazyLock::new(|| {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let seen = Seen::default();
    let (addr, keys) = rt.block_on(async {
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let app = axum::Router::new().fallback(record).with_state(seen.clone());
        tokio::spawn(async move { axum::serve(up, app).await.unwrap() });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = format!("file://{}", dir.path().display());
        let text = format!(
            "[site]\nurl = \"http://fuzz.example\"\nlisten = \"{addr}\"\npublic_paths = {:?}\n\
             [upstream]\nurl = \"http://{up_addr}\"\n[store]\nurl = \"{store}\"\n",
            nauth_fuzz::PUBLIC
        );
        let env = nauth::config::Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), SECRET.into())]));
        let config = nauth::config::Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap();
        tokio::spawn(nauth::cli::run_server(config, listener, tokio_util::sync::CancellationToken::new()));
        for _ in 0..500 {
            if exchange(addr, b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: fuzz.example\r\n\r\n")
                .await
                .starts_with(b"HTTP/1.1 200")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let store = nauth::store::Store::open(&store, &[], Duration::ZERO).unwrap();
        let ops = nauth::ops::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()));
        let u = ops
            .create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: true, ..Default::default() })
            .await
            .unwrap();
        let token = ops.create_token("ada@example.com", "fuzz", None).await.unwrap().key;
        let cred = Cred { user_id: Some(u.id.clone()), ..Cred::default() };
        let session = ops.issue(Kind::Session, cred, None).await.unwrap().reveal().to_string();
        let day = Duration::from_secs(86_400);
        let link = ops
            .create_link(&u.id, "/doc", false, vec![], day, day, &nauth::config::Paths::default(), None)
            .await
            .unwrap()
            .key;
        (addr, [(&b"@T@"[..], token), (&b"@S@"[..], session), (&b"@L@"[..], link)])
    });
    World { rt, addr, seen, keys, _dir: dir }
});

/// Sends the bytes, closes the write side and reads until nauth closes the connection.
async fn exchange(addr: std::net::SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else { return out };
    let _ = s.write_all(data).await;
    let _ = s.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out
}

/// Replaces every occurrence of each marker in `data` with its key.
fn substitute(data: &[u8], keys: &[(&[u8], String)]) -> Vec<u8> {
    let mut out = data.to_vec();
    for (mark, key) in keys {
        while let Some(i) = out.windows(mark.len()).position(|w| w == *mark) {
            out.splice(i..i + mark.len(), key.bytes());
        }
    }
    out
}

/// Whether `needle` is non-empty and occurs in `hay`.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|data: &[u8]| {
    let w = &*WORLD;
    let input = substitute(data, &w.keys);
    w.seen.lock().unwrap().clear();
    w.rt.block_on(exchange(w.addr, &input));
    for (target, headers) in w.seen.lock().unwrap().iter() {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        assert!(!has_auth_param(query), "an auth parameter reached the upstream: {target:?}");
        let mut jwt = None;
        for (name, value) in headers {
            assert_ne!(name, "authorization", "Authorization reached the upstream");
            if name == "cookie" {
                assert!(!has_nauth_cookie(&String::from_utf8_lossy(value)), "a nauth cookie reached the upstream");
            }
            if name == "nauth-jwt-assertion" {
                assert!(jwt.is_none(), "two identity headers");
                assert!(!contains(&input, value), "the client's own identity header reached the upstream");
                jwt = Some(value);
            }
        }
        if jwt.is_none() {
            for (how, seen) in upstream_views(path) {
                assert!(
                    nauth_public(&seen),
                    "{target:?} reached the upstream with no identity; {how} routes it to {seen:?}"
                );
            }
        }
    }
});
