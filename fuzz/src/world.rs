//! A running nauth with the recording upstream of [`crate::wire`] behind it, and the checks on one exchange with it.
//!
//! Whatever the client sends, [`check`] holds nauth to this:
//! - a request reaches the upstream with no identity JWT only for a path that is public however the upstream
//!   reads it;
//! - no credential, header that only a proxy sets, or secret reaches the upstream;
//! - an identity JWT names the user whose key the client sent, and a link's or a limited token's only for its paths;
//! - the client gets none of nauth's cookies from the upstream, no response a shared cache would keep for a link,
//!   and no secret;
//! - what the upstream receives is well-formed HTTP/1.1, with nothing after the end of a request;
//! - a WebSocket is passed on only when that is on, and never for a link or from another origin with the session;
//! - nauth answers no 500, and the request's place in `limits.concurrency` is free afterwards.
//!
//! `@T@`, `@S@` and `@L@` in the request are replaced by a valid token, session and link (for `/doc`), and `@P@` by a
//! token that is only for `/doc` and `/docs/*`. `@I@` is replaced by an invitation, which is a credential for nothing:
//! an identity JWT for a request with no other key fails the check above. A key the client puts anywhere but where
//! nauth reads credentials is its own data and is forwarded like any.
//!
//! There are two of them, one with `upstream.websockets`. An input is sent as it is over HTTP/1, or is the lines of a
//! request that a client sends over HTTP/2 ([`check_h2`]).

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use base64::Engine as _;
use http::{HeaderName, HeaderValue, StatusCode};
use nauth::gateway::manage::{NewToken, TokenLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::wire::{Reply, Sent, Upstream};
use crate::{
    LIMITED_PATHS, NEVER_FORWARDED, has_auth_param, has_nauth_cookie, in_limited, kept_from_shared_caches,
    known_blocked, meant_open, sets_nauth_cookie, upstream_views,
};

const SECRET: &str = "NAUTH_SECRET_a-fuzzing-secret-that-is-long-enough-to-use";
const HOST: &str = "fuzz.example";
const SITE: &str = "http://fuzz.example";
const PROBE: &[u8] = b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: fuzz.example\r\nConnection: close\r\n\r\n";

impl Reply {
    /// Reads a reply from the input: an optional first line with a status, then lines of `name: value`.
    /// The status is one of a few that are not 500, so a 500 the client gets is nauth's own. Headers that say how
    /// the body is framed are left to the upstream's HTTP library.
    pub(crate) fn parse(spec: &[u8]) -> Self {
        const STATUS: [u16; 13] = [200, 201, 204, 206, 301, 302, 304, 400, 401, 403, 404, 413, 503];
        const FRAMING: [&str; 6] = ["content-length", "transfer-encoding", "connection", "upgrade", "trailer", "te"];
        let mut reply = Self::default();
        for (i, line) in spec.split(|b| *b == b'\n').enumerate() {
            let line = line.trim_ascii();
            let number = std::str::from_utf8(line).ok().and_then(|l| l.parse::<u16>().ok());
            if let (0, Some(n)) = (i, number) {
                let status = if STATUS.contains(&n) { n } else { STATUS[usize::from(n) % STATUS.len()] };
                reply.status = StatusCode::from_u16(status).unwrap_or_default();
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

struct World {
    /// `upstream.websockets`
    websockets: bool,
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

static PLAIN: LazyLock<World> = LazyLock::new(|| world(false));
static WEBSOCKETS: LazyLock<World> = LazyLock::new(|| world(true));

/// Starts a nauth and its upstream, and makes the credentials.
fn world(websockets: bool) -> World {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let up = Arc::new(Upstream::default());
    let (addr, keys, user, limited, hidden) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        tokio::spawn(crate::wire::serve(up.clone(), listener));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = format!("file://{}", dir.path().display());
        // one place in the concurrency limit: a request that keeps its place makes the next one a 503
        let text = format!(
            "[site]\nurl = \"{SITE}\"\nlisten = \"{addr}\"\naccess = {:?}\n\
             [upstream]\nurl = \"http://{up_addr}\"\nwebsockets = {websockets}\n\
             [store]\nurl = \"{store}\"\n[limits]\nconcurrency = 1\n",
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
    World { websockets, rt, addr, up, keys, user, limited, hidden, _dir: dir }
}

/// What nauth answered, and whether its one place in the concurrency limit was free afterwards.
struct Answer {
    out: Vec<u8>,
    free: bool,
}

/// Connects to nauth. Each closed connection keeps a port of the machine for up to a minute, so a fast run can use all
/// of them up; it then waits for some to come back, because that says nothing about nauth.
async fn connect(addr: std::net::SocketAddr) -> Option<tokio::net::TcpStream> {
    for _ in 0..120 {
        match tokio::net::TcpStream::connect(addr).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            connected => return connected.ok(),
        }
    }
    None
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
    let Some(mut s) = connect(addr).await else { return Answer { out, free: false } };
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
    let Some(mut s) = connect(addr).await else { return false };
    // closing it then resets the connection, which gives its port back at once
    let _ = s.set_zero_linger();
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

/// Sends `request` to nauth as it is, with the upstream answering as `reply` says, and checks what the upstream
/// received and what the client got back. With `websockets` the nauth has `upstream.websockets` on.
pub fn check(request: &[u8], reply: &[u8], websockets: bool) {
    let w: &World = if websockets { &WEBSOCKETS } else { &PLAIN };
    let input = substitute(request, &w.keys);
    // with one request and no body, the response is the one to that request, if nauth got as far as sending it.
    // hyper ends a line at a bare LF too, so an empty line is LF then LF or CR LF.
    let ends =
        input.windows(2).filter(|w| *w == b"\n\n").count() + input.windows(3).filter(|w| *w == b"\n\r\n").count();
    let one = ends == 1 && input.ends_with(b"\n");
    checked(w, &input, reply, one, exchange(w.addr, &input));
}

/// Sends one request over HTTP/2. The first line of `request` is the method, the target and the `:authority`, with a
/// space between them, and the next lines are headers up to an empty line. The rest is the body.
pub fn check_h2(request: &[u8], reply: &[u8]) {
    let w = &*PLAIN;
    let input = substitute(request, &w.keys);
    if let Some((request, body)) = parse_h2(&input) {
        let end = body.is_empty();
        checked(w, &input, reply, end, exchange_h2(w.addr, request, body));
    }
}

/// The request that the input of [`check_h2`] stands for. `None` when the `http` crate cannot hold it.
fn parse_h2(input: &[u8]) -> Option<(http::Request<()>, Vec<u8>)> {
    let mut lines = input.split(|b| *b == b'\n');
    let first = std::str::from_utf8(lines.next()?).ok()?;
    let mut parts = first.trim_end().split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let authority = parts.next().unwrap_or(HOST);
    let uri = format!("http://{authority}{target}");
    let mut request = http::Request::builder().method(method).uri(uri).version(http::Version::HTTP_2);
    let mut body = Vec::new();
    while let Some(line) = lines.next() {
        let line = line.trim_ascii();
        if line.is_empty() {
            body = lines.collect::<Vec<_>>().join(&b'\n');
            break;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else { continue };
        let name = HeaderName::from_bytes(line[..colon].trim_ascii());
        let value = HeaderValue::from_bytes(line[colon + 1..].trim_ascii());
        if let (Ok(name), Ok(value)) = (name, value) {
            request = request.header(name, value);
        }
    }
    request.body(()).ok().map(|request| (request, body))
}

/// Sends a request over HTTP/2 and returns the response as HTTP/1 would have it, or nothing when nauth resets the
/// stream or the connection.
async fn exchange_h2(addr: std::net::SocketAddr, request: http::Request<()>, body: Vec<u8>) -> Answer {
    let answered = async {
        let stream = connect(addr).await?;
        let _ = stream.set_zero_linger();
        let (client, connection) = h2::client::handshake(stream).await.ok()?;
        let connection = tokio::spawn(connection);
        let answered = async {
            let mut client = client.ready().await.ok()?;
            let (response, mut sending) = client.send_request(request, body.is_empty()).ok()?;
            if !body.is_empty() {
                let _ = sending.send_data(body.into(), true);
            }
            let mut response = response.await.ok()?;
            let mut out = format!("HTTP/1.1 {}\r\n", response.status().as_u16()).into_bytes();
            for (name, value) in response.headers() {
                out.extend_from_slice(&[name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"].concat());
            }
            out.extend_from_slice(b"\r\n");
            while let Some(Ok(data)) = response.body_mut().data().await {
                out.extend_from_slice(&data);
            }
            Some(out)
        };
        let out = answered.await;
        connection.abort();
        out
    };
    let out = tokio::time::timeout(Duration::from_secs(5), answered).await.ok().flatten().unwrap_or_default();
    Answer { out, free: free(addr, 300).await }
}

/// Carries out an exchange with `input`, in which the markers are replaced, and checks both ends of it.
///
/// # Arguments
/// * `one` - whether the input is one request with no body, so that the response is the one to it
fn checked(w: &World, input: &[u8], reply: &[u8], one: bool, exchange: impl Future<Output = Answer>) {
    // what the client sent and what the upstream answers with: a secret in either is one nauth may relay
    let known = [input, reply].concat();
    let reply = Reply::parse(reply);
    *w.up.reply.lock().unwrap() = reply.clone();
    w.up.seen.lock().unwrap().clear();
    w.up.faults.lock().unwrap().clear();
    let Answer { out, free } = w.rt.block_on(exchange);
    // the place is free once every request of the exchange is over, so nothing more reaches the upstream after
    assert!(free, "a request holds its place in limits.concurrency 3 seconds after its connection closed");
    let seen = std::mem::take(&mut *w.up.seen.lock().unwrap());
    let faults = std::mem::take(&mut *w.up.faults.lock().unwrap());
    assert!(faults.is_empty(), "nauth sent the upstream what no client should: {faults:?}");

    let mut via = None;
    for sent in &seen {
        via = upstream_received(w, input, sent);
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

    let head = head(&out);
    if one && seen.len() == 1 && head.starts_with(b"HTTP/1.1 ") {
        let sent = values(head, "cache-control");
        let kept_out = kept_from_shared_caches(sent.iter().copied());
        // nauth leaves the upstream's Cache-Control as it is, except for a link, whose URL anyone can be sent
        if via.is_some() && reply.values("cache-control").next().is_none() {
            assert!(kept_out, "a response for one person is not private:\n{}", text(head));
        }
        if via.as_deref() == Some("link") {
            assert!(kept_out, "a shared cache may keep a link's response:\n{}", text(head));
            let names = head.split(|b| *b == b'\n').filter_map(|line| line.split(|b| *b == b':').next());
            for name in names.map(|name| text(name.trim_ascii()).to_ascii_lowercase()) {
                let one = crate::for_one_shared_cache(&name);
                assert!(!one, "{name} lets a shared cache keep a link's response");
            }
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
    assert_ne!(sent.method, "TRACK", "a TRACK reached the upstream, which may answer with the headers it got");
    let plain = sent.method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
    assert!(plain, "the method {:?} reached the upstream, which may read it as another", sent.method);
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
            // the only protocol a request may ask the upstream to switch to
            "upgrade" => {
                assert!(w.websockets, "Upgrade reached the upstream with upstream.websockets off: {value:?}");
                assert_eq!(value, b"websocket", "another protocol than WebSocket");
                assert_eq!(sent.method, "GET", "a WebSocket handshake is a GET");
            }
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
            let changes = !(read || sent.method == "OPTIONS") || sent.header("upgrade").is_some();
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
            assert!(sent.header("upgrade").is_none(), "a link was used for a WebSocket");
            for (how, seen) in upstream_views(path) {
                assert_eq!(seen, "/doc", "the link for /doc was used for {target:?}, which {how} routes elsewhere");
            }
        }
        other => panic!("an identity via {other:?}, which no key the client has gives"),
    }
    Some(via)
}
