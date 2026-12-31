//! A running nauth with a recording upstream behind it, and the checks on one exchange of raw bytes with it.
//!
//! Whatever the client sends, [`check`] holds nauth to this:
//! - a request reaches the upstream with no identity JWT only for a path that is public however the upstream
//!   reads it;
//! - no credential, header that only a proxy sets, or secret reaches the upstream;
//! - an identity JWT names the user whose key the client sent, and a link's or a limited token's only for its paths;
//! - the client gets none of nauth's cookies from the upstream, no response a shared cache would keep for a link,
//!   and no secret;
//! - nauth answers no 500, and the request's place in `limits.concurrency` is free afterwards.
//!
//! `@T@`, `@S@` and `@L@` in the request are replaced by a valid token, session and link (for `/doc`), and `@P@` by a
//! token that is only for `/doc` and `/docs/*`. `@I@` is replaced by an invitation, which is a credential for nothing:
//! an identity JWT for a request with no other key fails the check above. A key the client puts anywhere but where
//! nauth reads credentials is its own data and is forwarded like any.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use base64::Engine as _;
use http::{HeaderName, HeaderValue, Response, StatusCode};
use nauth::gateway::manage::{NewToken, TokenLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    LIMITED_PATHS, NEVER_FORWARDED, has_auth_param, has_nauth_cookie, in_limited, kept_from_shared_caches,
    known_blocked, meant_open, sets_nauth_cookie, upstream_views,
};

const SECRET: &str = "NAUTH_SECRET_a-fuzzing-secret-that-is-long-enough-to-use";
const HOST: &str = "fuzz.example";
const SITE: &str = "http://fuzz.example";
const PROBE: &[u8] = b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: fuzz.example\r\nConnection: close\r\n\r\n";

/// A request as the upstream received it.
struct Sent {
    method: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
}

impl Sent {
    /// The first value of the header `name`.
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice())
    }
}

/// What the upstream answers every request of one exchange with. The body is always `ok`.
#[derive(Clone, Default)]
struct Reply {
    status: StatusCode,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl Reply {
    /// Reads a reply from the input: an optional first line with a status, then lines of `name: value`.
    /// The status is one of a few that are not 500, so a 500 the client gets is nauth's own. Headers that say how
    /// the body is framed are left to the upstream's HTTP library.
    fn parse(spec: &[u8]) -> Self {
        const STATUS: [u16; 12] = [200, 201, 204, 206, 301, 302, 304, 400, 401, 403, 404, 503];
        const FRAMING: [&str; 6] = ["content-length", "transfer-encoding", "connection", "upgrade", "trailer", "te"];
        let mut reply = Self::default();
        for (i, line) in spec.split(|b| *b == b'\n').enumerate() {
            let line = line.trim_ascii();
            let number = std::str::from_utf8(line).ok().and_then(|l| l.parse::<u16>().ok());
            if let (0, Some(n)) = (i, number) {
                reply.status = StatusCode::from_u16(STATUS[usize::from(n) % STATUS.len()]).unwrap_or_default();
                continue;
            }
            let Some(colon) = line.iter().position(|b| *b == b':') else { continue };
            let name = HeaderName::from_bytes(line[..colon].trim_ascii());
            let value = HeaderValue::from_bytes(line[colon + 1..].trim_ascii());
            if let (Ok(n), Ok(v)) = (name, value)
                && !FRAMING.contains(&n.as_str())
                && reply.headers.len() < 32
            {
                reply.headers.push((n, v));
            }
        }
        reply
    }

    /// The values of the header `name`.
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.headers.iter().filter(move |(n, _)| n.as_str() == name).map(|(_, v)| v.as_bytes())
    }
}

#[derive(Default)]
struct Upstream {
    reply: Mutex<Reply>,
    seen: Mutex<Vec<Sent>>,
}

/// The upstream's handler: records the request and answers with the exchange's reply.
async fn record(State(up): State<Arc<Upstream>>, req: Request) -> Response<Body> {
    let headers = req.headers().iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect();
    up.seen.lock().unwrap().push(Sent { method: req.method().to_string(), target: req.uri().to_string(), headers });
    let reply = up.reply.lock().unwrap().clone();
    let mut r = Response::new(Body::from("ok"));
    *r.status_mut() = reply.status;
    for (n, v) in reply.headers {
        r.headers_mut().append(n, v);
    }
    r
}

struct World {
    rt: tokio::runtime::Runtime,
    addr: std::net::SocketAddr,
    up: Arc<Upstream>,
    /// the markers in the input and the keys that replace them: a token, a session and a link of `user`, a limited
    /// token of `limited`, and an invitation
    keys: [(&'static [u8], String); 5],
    /// the id of the user the other keys belong to
    user: String,
    /// the id of the limited token's user, by which the upstream's JWT tells the two tokens apart
    limited: String,
    /// a token of another user, which the client is never given
    hidden: String,
    _dir: tempfile::TempDir,
}

impl World {
    /// The secrets, among them the invitation, that the client did not send. libFuzzer copies what an input is
    /// compared with into later inputs, so a secret can be in one, and nauth forwarding it then says nothing.
    fn withheld<'a>(&'a self, input: &'a [u8]) -> impl Iterator<Item = &'a str> {
        [SECRET, self.hidden.as_str(), self.keys[4].1.as_str()]
            .into_iter()
            .filter(move |s| !contains(input, s.as_bytes()))
    }
}

static WORLD: LazyLock<World> = LazyLock::new(|| {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let up = Arc::new(Upstream::default());
    let (addr, keys, user, limited, hidden) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(record).with_state(up.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = format!("file://{}", dir.path().display());
        // one place in the concurrency limit: a request that keeps its place makes the next one a 503
        let text = format!(
            "[site]\nurl = \"{SITE}\"\nlisten = \"{addr}\"\naccess = {:?}\n\
             [upstream]\nurl = \"http://{up_addr}\"\n[store]\nurl = \"{store}\"\n[limits]\nconcurrency = 1\n",
            crate::ACCESS
        );
        let env = nauth::config::Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), SECRET.into())]));
        let config = nauth::config::Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap();
        tokio::spawn(nauth::cli::run_server(config, listener, tokio_util::sync::CancellationToken::new()));
        assert!(free(addr, 500).await, "nauth did not start");

        let store = nauth::store::Store::open(&store, &[], Duration::ZERO).unwrap();
        let ops = nauth::gateway::manage::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()));
        let new = |id: &str| nauth::gateway::manage::NewUser { id: id.into(), ..Default::default() };
        let u = ops.create_user(new("github:1")).await.unwrap();
        ops.create_user(new("google:1")).await.unwrap();
        let limited_user = ops.create_user(new("github:2")).await.unwrap().id;
        let paths = nauth::config::Paths::default();
        let limits = TokenLimits { link_max: Duration::from_secs(86_400), own_paths: &paths };
        let create = async |user: &str, new: NewToken<'_>| ops.create_token(user, new, &limits).await.unwrap().key;
        let named = || NewToken { name: Some("fuzz"), ..NewToken::default() };
        let hidden = create("google:1", named()).await;
        let token = create(&u.id, named()).await;
        let some = LIMITED_PATHS.map(String::from).to_vec();
        let limited = create(&limited_user, NewToken { paths: Some(some), ..named() }).await;
        let link = NewToken { link: Some("/doc"), ttl: Some(limits.link_max), ..NewToken::default() };
        let link = create(&u.id, link).await;
        let (session, held) = nauth::gateway::credentials::new_session(&ops, &u.id, None, Default::default()).unwrap();
        ops.update_user_retrying(&u.id, |u| u.add_session(session.own_id(), held.clone())).await.unwrap();
        let session = session.reveal().to_string();
        let by = nauth::gateway::manage::CreatedBy { id: "0".into(), name: "fuzz".into() };
        let invitation = ops.create_invitation(None, None, by).await.unwrap().key;
        (
            addr,
            [
                (&b"@T@"[..], token),
                (&b"@S@"[..], session),
                (&b"@L@"[..], link),
                (&b"@P@"[..], limited),
                (&b"@I@"[..], invitation),
            ],
            u.id,
            limited_user,
            hidden,
        )
    });
    World { rt, addr, up, keys, user, limited, hidden, _dir: dir }
});

/// What nauth answered, and whether its one place in the concurrency limit was free afterwards.
struct Answer {
    out: Vec<u8>,
    free: bool,
}

/// Sends the bytes and returns what nauth answers before it closes the connection.
///
/// nauth, as hyper does by default, drops a request in flight when the client closes its write side. So the write
/// side stays open until nauth is idle: its one place in the concurrency limit is free and it has sent nothing
/// more, twice in a row. That takes two probes for one request, and more when requests follow each other.
/// A request that waits for a body the input does not hold keeps its place, so after 20 probes the write side
/// is closed anyway, which ends that request, and the place must be free within 3 seconds of that.
async fn exchange(addr: std::net::SocketAddr, data: &[u8]) -> Answer {
    let mut out = Vec::new();
    let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else { return Answer { out, free: false } };
    let _ = s.write_all(data).await;
    // a request that gets an answer gets it within a millisecond or two, and the first probe then finds nauth idle
    let _ = tokio::time::timeout(Duration::from_millis(3), s.readable()).await;
    let (mut idle, mut free) = (0, false);
    for _ in 0..20 {
        let before = out.len();
        free = probe(addr).await;
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = s.try_read(&mut buf) {
            out.extend_from_slice(&buf[..n]);
        }
        if free && out.len() == before {
            idle += 1;
            if idle == 2 {
                break;
            }
        } else {
            idle = 0;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    let _ = s.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    Answer { out, free: (free && idle == 2) || self::free(addr, 300).await }
}

/// Whether nauth answers a request for its JWKS with a 200. With one place in the concurrency limit, it does when
/// no other request holds the place.
async fn probe(addr: std::net::SocketAddr) -> bool {
    let mut out = Vec::new();
    let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else { return false };
    let _ = s.write_all(PROBE).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out.starts_with(b"HTTP/1.1 200")
}

/// Whether [`probe`] succeeds within `tries` attempts 10 ms apart.
async fn free(addr: std::net::SocketAddr, tries: usize) -> bool {
    for _ in 0..tries {
        if probe(addr).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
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

/// The lines of `buf`, which end in CR LF.
fn lines(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    buf.split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// Whether `buf` has the header line `name: value`.
fn has_line(buf: &[u8], name: &str, value: &[u8]) -> bool {
    lines(buf).any(|line| {
        line.iter().position(|b| *b == b':').is_some_and(|i| {
            line[..i].eq_ignore_ascii_case(name.as_bytes()) && line[i + 1..].trim_ascii() == value.trim_ascii()
        })
    })
}

/// The values of the header `name` in a response's head.
fn values<'a>(head: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    lines(head)
        .filter_map(|line| {
            let i = line.iter().position(|b| *b == b':')?;
            line[..i].eq_ignore_ascii_case(name.as_bytes()).then(|| line[i + 1..].trim_ascii())
        })
        .collect()
}

/// The status line and headers of the last response in `out` that is not a 1xx, when `out` holds one response.
fn head(mut out: &[u8]) -> &[u8] {
    loop {
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(out.len());
        let block = &out[..end];
        if !block.starts_with(b"HTTP/1.1 1") || end == out.len() {
            return block;
        }
        out = &out[end + 4..];
    }
}

/// Bytes as text, for a failure's message.
fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// The claims of an identity JWT.
fn claims(jwt: &[u8]) -> serde_json::Value {
    let payload = jwt.split(|b| *b == b'.').nth(1).expect("the identity JWT has three parts");
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).expect("the payload is base64url");
    serde_json::from_slice(&json).expect("the payload is JSON")
}

/// Sends `request` to nauth, with the upstream answering as `reply` says, and checks what the upstream received
/// and what the client got back.
pub fn check(request: &[u8], reply: &[u8]) {
    let w = &*WORLD;
    let input = substitute(request, &w.keys);
    // what the client sent and what the upstream answers with: a secret in either is one nauth may relay
    let known = [&input, reply].concat();
    let reply = Reply::parse(reply);
    *w.up.reply.lock().unwrap() = reply.clone();
    w.up.seen.lock().unwrap().clear();
    let Answer { out, free } = w.rt.block_on(exchange(w.addr, &input));
    // the place is free once every request of the exchange is over, so nothing more reaches the upstream after
    assert!(free, "a request holds its place in limits.concurrency 3 seconds after its connection closed");
    let seen = std::mem::take(&mut *w.up.seen.lock().unwrap());

    let mut via = None;
    for sent in &seen {
        via = upstream_received(w, &input, sent);
    }

    assert!(!out.starts_with(b"HTTP/1.1 500"), "nauth answered 500");
    for secret in w.withheld(&known) {
        assert!(!contains(&out, secret.as_bytes()), "a secret the client never had is in the response");
    }
    if !seen.is_empty() {
        for value in reply.values("set-cookie") {
            // nauth's own Set-Cookie, which clears a stale session, is the one line it may send for its cookie
            if sets_nauth_cookie(value) && value != nauth::gateway::auth::CLEAR_COOKIE.as_bytes() {
                assert!(!has_line(&out, "set-cookie", value), "the upstream set nauth's cookie: {value:?}");
            }
        }
    }

    // with one request and no body, the response is the one to that request, if nauth got as far as sending it.
    // hyper ends a line at a bare LF too, so an empty line is LF then LF or CR LF.
    let ends =
        input.windows(2).filter(|w| *w == b"\n\n").count() + input.windows(3).filter(|w| *w == b"\n\r\n").count();
    let head = head(&out);
    if ends == 1 && input.ends_with(b"\n") && seen.len() == 1 && head.starts_with(b"HTTP/1.1 ") {
        let sent = values(head, "cache-control");
        let kept_out = kept_from_shared_caches(sent.iter().copied());
        // nauth leaves the upstream's Cache-Control as it is, except for a link, whose URL anyone can be sent
        if via.is_some() && reply.values("cache-control").next().is_none() {
            assert!(kept_out, "a response for one person is not private:\n{}", text(head));
        }
        if via.as_deref() == Some("link") {
            assert!(kept_out, "a shared cache may keep a link's response:\n{}", text(head));
        }
        if has_line(head, "set-cookie", nauth::gateway::auth::CLEAR_COOKIE.as_bytes()) {
            assert!(has_line(head, "cache-control", b"no-store"), "clearing the cookie may be cached:\n{}", text(head));
        }
    }
}

/// Checks one request the upstream received. Returns the `nauth_via` of its identity JWT, if it has one.
fn upstream_received(w: &World, input: &[u8], sent: &Sent) -> Option<String> {
    let target = &sent.target;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    assert_ne!(sent.method, "CONNECT", "a CONNECT reached the upstream, which gets it with no path: {target:?}");
    assert_ne!(sent.method, "TRACE", "a TRACE reached the upstream, which may answer with the headers it got");
    assert!(nauth::path::check(path).is_ok(), "a path nauth refuses reached the upstream: {target:?}");
    assert!(!has_auth_param(query), "an auth parameter reached the upstream: {target:?}");
    for secret in w.withheld(input) {
        assert!(!contains(target.as_bytes(), secret.as_bytes()), "a secret reached the upstream");
    }

    let mut jwt = None;
    for (name, value) in &sent.headers {
        assert!(!NEVER_FORWARDED.contains(&name.as_str()), "{name} reached the upstream");
        assert!(!name.contains(|c: char| c != '-' && !c.is_ascii_alphanumeric()), "{name} reached the upstream");
        assert!(!known_blocked(name), "{name} reached the upstream");
        for secret in w.withheld(input) {
            assert!(!contains(value, secret.as_bytes()), "a secret reached the upstream in {name}");
        }
        match name.as_str() {
            "cookie" => {
                assert!(!has_nauth_cookie(&String::from_utf8_lossy(value)), "a nauth cookie reached the upstream");
            }
            "nauth-jwt-assertion" => {
                assert!(jwt.is_none(), "two identity headers");
                assert!(!contains(input, value), "the client's own identity header reached the upstream");
                jwt = Some(value);
            }
            // upstream.websockets is not set, so no request may ask the upstream to switch protocol
            "upgrade" => panic!("Upgrade reached the upstream with upstream.websockets off: {value:?}"),
            "host" | "x-forwarded-host" => assert_eq!(value, HOST.as_bytes(), "{name}"),
            "x-forwarded-for" => assert_eq!(value, b"127.0.0.1", "{name}"),
            "x-forwarded-proto" => assert_eq!(value, b"http", "{name}"),
            n => assert!(!n.starts_with("x-forwarded-"), "{n} reached the upstream"),
        }
    }
    for ours in ["host", "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto"] {
        assert_eq!(sent.headers.iter().filter(|(n, _)| n == ours).count(), 1, "{ours} is sent once");
    }

    let Some(jwt) = jwt else {
        for (how, seen) in upstream_views(path) {
            assert!(meant_open(&seen), "{target:?} reached the upstream with no identity; {how}: {seen:?}");
        }
        return None;
    };
    let claims = claims(jwt);
    assert_eq!(claims["iss"], SITE);
    assert_eq!(claims["aud"], SITE);
    let via = claims["nauth_via"].as_str().expect("nauth_via is a string").to_string();
    let limited = via == "token" && claims["sub"] == w.limited.as_str();
    assert!(limited || claims["sub"] == w.user.as_str(), "the identity is not a user whose keys the client has");
    let read = ["GET", "HEAD"].contains(&sent.method.as_str());
    let key = |mark: &[u8]| w.keys.iter().find(|(m, _)| *m == mark).map_or("", |(_, k)| k.as_str());
    match via.as_str() {
        "token" if !limited => {
            assert!(contains(input, key(b"@T@").as_bytes()), "a token's identity with no token sent");
        }
        "token" => {
            assert!(contains(input, key(b"@P@").as_bytes()), "a limited token's identity with no such token sent");
            for (how, seen) in upstream_views(path) {
                assert!(in_limited(&seen), "a token for {LIMITED_PATHS:?} was used for {target:?}; {how}: {seen:?}");
            }
        }
        "session" => {
            assert!(contains(input, key(b"@S@").as_bytes()), "a session's identity with no session sent");
            // a browser on another origin says so in one of these, and may not change anything with the cookie
            let site = sent.header("sec-fetch-site");
            let origin = sent.header("origin");
            let changes = !(read || sent.method == "OPTIONS");
            if changes && (site.is_some() || origin.is_some()) {
                assert!(
                    site == Some(b"same-origin") || origin == Some(SITE.as_bytes()),
                    "a {} from another origin was forwarded with the session",
                    sent.method
                );
            }
        }
        "link" => {
            assert!(contains(input, key(b"@L@").as_bytes()), "a link's identity with no link sent");
            assert!(read, "a link for GET and HEAD was used for {}", sent.method);
            for (how, seen) in upstream_views(path) {
                assert_eq!(seen, "/doc", "the link for /doc was used for {target:?}, which {how} routes elsewhere");
            }
        }
        other => panic!("an identity via {other:?}, which no key the client has gives"),
    }
    Some(via)
}
