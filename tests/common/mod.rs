//! Shared by the integration tests: a test upstream, and a real nauth started in front of it on a loopback
//! port with a `file://` store in a temporary directory.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{any, get};
use futures_util::StreamExt;
use nauth::admin::admins::{Access, Admins};
use nauth::admin::signing::PrivateKey;
use nauth::clock::now;
use nauth::config::{Config, Env, Paths};
use nauth::gateway::credentials;
use nauth::gateway::keys::{Key, Kind};
use nauth::gateway::manage::{
    CreatedBy, CreatedInvitation, CreatedToken, Listing, NewToken, NewUser, Ops, SentIn, TokenInfo, TokenLimits,
};
use nauth::gateway::model::{
    APP_KIND, APP_PREFIX, App, Code, GRANT_KIND, Grant, SignIn, TOKEN_KIND, Token, index_path,
};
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

/// In `extra` of [`nauth_with`]: sets `site.redirect_to_login` to false.
pub const NO_SIGN_IN_PAGE: &str = "site.redirect_to_login = false\n";

/// Starts nauth on a free loopback port, with that address as its site, and waits until it serves its JWKS.
///
/// # Arguments
/// * `upstream` - the body of the `[upstream]` table, such as `url = "http://127.0.0.1:9000"`
/// * `access` - `site.access`
/// * `extra` - TOML appended to the config; a line that is [`NO_SIGN_IN_PAGE`] goes to `[site]`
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
    let site = if extra.contains(NO_SIGN_IN_PAGE) { "redirect_to_login = false\n" } else { "" };
    let extra = extra.replace(NO_SIGN_IN_PAGE, "");
    let text = format!(
        "[site]\nurl = \"{origin}\"\nlisten = \"{addr}\"\naccess = {access:?}\n{site}\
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

/// Sends raw bytes and returns the first response, without waiting for nauth to close the connection as [`raw`] does,
/// and without what follows the response. The response must be a `101` or have a `content-length`.
pub async fn raw_response(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let read = async {
        loop {
            if let Some(end) = response_end(&out) {
                break end;
            }
            assert!(s.read_buf(&mut out).await.unwrap() > 0, "closed before the end of the response");
        }
    };
    let end = tokio::time::timeout(Duration::from_secs(5), read).await.expect("no whole response in 5 s");
    String::from_utf8_lossy(&out[..end]).into_owned()
}

/// Where the first response in `bytes` ends, once all of it is there: after the headers of a `101`, and after the
/// `content-length` of any other.
fn response_end(bytes: &[u8]) -> Option<usize> {
    let body = bytes.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&bytes[..body]).to_ascii_lowercase();
    let length = if status_line(&head).contains(" 101 ") {
        0
    } else {
        let value = head.lines().find_map(|l| l.strip_prefix("content-length:"));
        value.expect("the response has no content-length: use `raw`").trim().parse().unwrap()
    };
    (bytes.len() >= body + length).then_some(body + length)
}

/// The end is counted in bytes, also of a body that is not UTF-8, and leaves out what follows the response.
#[test]
fn response_ends() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\xff\xfe\xfd\xfc";
    assert_eq!(response_end(response), Some(response.len()));
    for cut in 0..response.len() {
        assert_eq!(response_end(&response[..cut]), None, "{cut} bytes");
    }
    assert_eq!(response_end(&[response.as_slice(), b"more"].concat()), Some(response.len()));
    let upgraded = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
    assert_eq!(response_end(&[upgraded.as_slice(), b"\x81\x02hi"].concat()), Some(upgraded.len()));
}

/// The first line of a raw HTTP response, such as `HTTP/1.1 400 Bad Request`.
pub fn status_line(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}

/// A new admin of a running nauth, and the key that it signs its requests with.
pub struct TestAdmin {
    pub id: String,
    pub key: PrivateKey,
    /// the URL of the admin API
    pub api: String,
}

impl TestAdmin {
    /// A JWT that nauth accepts for the next minute.
    pub fn jwt(&self) -> String {
        self.key.sign(&self.id, &self.api, now()).unwrap()
    }
}

/// Creates an admin as `nauth admins add` does.
pub async fn admin(n: &Nauth, name: &str, access: Access) -> TestAdmin {
    let key = PrivateKey::generate().unwrap();
    let id = admins(&n.ops()).add(name, access, key.public()).await.unwrap().id;
    TestAdmin { id, key, api: n.url("/auth/admin") }
}

/// The admins in the store of `ops`.
pub fn admins(ops: &Ops) -> Admins {
    Admins::new(ops.store.clone(), ops.secrets.clone())
}

/// Calls the admin API with this JWT, and returns the status and the JSON body, or null when it is not JSON.
pub async fn call_api(
    n: &Nauth,
    jwt: &str,
    method: reqwest::Method,
    path: &str,
    query: &[(&str, &str)],
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let mut url = url::Url::parse(&n.url(&format!("/auth/admin{path}"))).unwrap();
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    let mut request = client().request(method, url).bearer_auth(jwt);
    if !body.is_null() {
        request = request.json(&body);
    }
    let r = request.send().await.unwrap();
    (r.status().as_u16(), serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or_default())
}

/// An app that registered itself, as its record.
pub async fn new_app(ops: &Ops, name: &str) -> App {
    let client_id = format!("{APP_PREFIX}{}", ops.secrets.new_id(APP_KIND).unwrap());
    let app = App { client_id, name: name.into(), created: now(), ..App::default() };
    ops.store.create(&App::path(&app.client_id).unwrap(), &app).await.unwrap();
    app
}

/// The configured limits on tokens, by default.
pub fn limits() -> TokenLimits<'static> {
    static PATHS: std::sync::LazyLock<Paths> = std::sync::LazyLock::new(Paths::default);
    TokenLimits { link_max: Duration::from_hours(24), own_paths: &PATHS }
}

/// The id of the Google user that the tests give this address: the address with a `.` for the `@`.
pub fn id_of(email: &str) -> String {
    format!("google:{}", email.replace('@', "."))
}

/// The id of the GitHub user that the tests give this address: a number that depends only on it.
pub fn github_id_of(email: &str) -> String {
    format!("github:{}", email.bytes().fold(7u64, |n, b| (n * 31 + u64::from(b)) % 1_000_000_007))
}

/// A Google user whom an invitation admitted, so that no rule of `signup.mode` is asked about them.
pub fn new_user(email: &str) -> NewUser {
    NewUser { id: id_of(email), email: email.into(), invitation: Some("gone".into()), ..NewUser::default() }
}

/// [`new_user`] at GitHub.
pub fn new_github_user(email: &str) -> NewUser {
    NewUser { id: github_id_of(email), ..new_user(email) }
}

/// A new header token of a user for every path.
pub async fn new_token(ops: &Ops, user: &str) -> CreatedToken {
    let new = NewToken { name: Some("test"), ..NewToken::default() };
    ops.create_token(user, new, &limits()).await.unwrap()
}

/// A new link of a user to this page.
pub async fn new_link(ops: &Ops, user: &str, page: &str) -> CreatedToken {
    ops.create_token(user, NewToken { link: Some(page), ..NewToken::default() }, &limits()).await.unwrap()
}

/// Every token and link, or those of one user.
pub async fn tokens_of(ops: &Ops, user: Option<&str>) -> Vec<TokenInfo> {
    ops.list_tokens(user, &Listing::default()).await.unwrap().items
}

/// A new invitation, which works for an hour.
pub async fn new_invitation(ops: &Ops, uses: u32) -> CreatedInvitation {
    let by = CreatedBy { id: "0".into(), name: "ops".into() };
    ops.create_invitation(Some(uses), Some(Duration::from_hours(1)), by).await.unwrap()
}

/// Creates a user in place of one with the same id who was deleted, as a sign-in does.
pub async fn create_again(ops: &Ops, new: nauth::gateway::manage::NewUser) -> nauth::gateway::model::User {
    let path = nauth::gateway::model::User::path(&new.id);
    let (old, version) = ops.store.get_fresh::<nauth::gateway::model::User>(&path).await.unwrap().unwrap();
    assert!(old.deleted);
    ops.create_user(nauth::gateway::manage::NewUser { replaces: Some(version), ..new }).await.unwrap()
}

/// `User::record` and `User::revocations` of a user, which are empty for one who does not exist.
async fn user_now(ops: &Ops, user: &str) -> (String, u64) {
    match ops.current_user(user).await {
        Ok(u) => (u.record, u.revocations),
        Err(nauth::gateway::manage::OpError::NotFound(_) | nauth::gateway::manage::OpError::Invalid(_)) => {
            Default::default()
        }
        Err(e) => panic!("{e}"),
    }
}

/// Stores a key of any kind for a user as nauth stores it, with any lifetime, and with no check of the user or the app.
///
/// # Arguments
/// * `app` - the `client_id` of the app that an OAuth key is for
pub async fn issue(ops: &Ops, kind: Kind, user: &str, app: &str, ttl: Option<Duration>) -> Key {
    match kind {
        Kind::Session => {
            let from = SignIn { method: "google".into(), ..SignIn::default() };
            let (key, held) = credentials::new_session(ops, user, ttl, from).unwrap();
            ops.update_user_retrying(user, |u| u.add_session(key.own_id(), held.clone())).await.unwrap();
            key
        }
        Kind::Token | Kind::Link => {
            let key = Key::generate(kind, &ops.secrets).unwrap();
            let held = credentials::held(ops, &key, ttl);
            // empty for a user who does not exist, which some tests need no more than
            let user_record = user_now(ops, user).await.0;
            let token = Token {
                send: if kind == Kind::Link { SentIn::Url } else { SentIn::Header },
                hash: held.hash,
                user_id: user.into(),
                user_record,
                paths: vec!["/*".into()],
                name: None,
                data: None,
                created_by: None,
                created: held.created,
                expires: held.expires,
            };
            ops.store.create(&key.path(), &token).await.unwrap();
            ops.store.create_marker(&index_path(user, TOKEN_KIND, &key.id)).await.unwrap();
            key
        }
        Kind::Code | Kind::Access | Kind::Refresh => {
            let id = ops.secrets.new_id(GRANT_KIND).unwrap();
            let key = Key::generate_for(kind, &id, &ops.secrets).unwrap();
            let held = credentials::held(ops, &key, ttl);
            let (user_record, revocations) = user_now(ops, user).await;
            let mut grant = Grant {
                id,
                client_id: app.into(),
                user_id: user.into(),
                user_record,
                revocations,
                created: held.created,
                ..Grant::default()
            };
            let own_id = key.own_id().to_string();
            match kind {
                Kind::Code => {
                    grant.code = Some(Code { id: own_id, key: held, redirect_uri: None, challenge: None, used: false });
                }
                Kind::Refresh => grant.refresh = Some((own_id, held)),
                _ => grant.add_access(&own_id, held),
            }
            ops.store.create(&Grant::path(&grant.id), &grant).await.unwrap();
            ops.store.create_marker(&index_path(user, GRANT_KIND, &grant.id)).await.unwrap();
            key
        }
        // for nobody in particular
        Kind::Invitation => Key::parse(&new_invitation(ops, 1).await.key).unwrap(),
    }
}

/// A request that [`TwoInstances::hold`] stopped, until the test lets it go on.
#[derive(Debug, Default)]
pub struct Stopped {
    reached: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

impl Stopped {
    /// Waits until the request has arrived.
    pub async fn reached(&self) {
        let arrived = tokio::time::timeout(Duration::from_secs(10), self.reached.notified()).await;
        arrived.expect("no request was held");
    }

    /// Lets the request go on.
    pub fn release(&self) {
        self.go.notify_one();
    }
}

/// What [`Slowed`] does with requests.
#[derive(Debug, Default)]
struct Rules {
    /// the kind of the request to hold, part of its path, and where it waits
    hold: Option<(&'static str, &'static str, Arc<Stopped>)>,
    fail_deletes: bool,
}

/// An in-memory backend that waits before each request, holds one that a test chooses, and can refuse to delete.
#[derive(Debug)]
struct Slowed {
    inner: Arc<object_store::memory::InMemory>,
    rules: Arc<Mutex<Rules>>,
    delay: Duration,
}

impl std::fmt::Display for Slowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slowed")
    }
}

impl Slowed {
    /// What a request of this kind for `path` waits for before it is sent on.
    fn pass(&self, kind: &'static str, path: &str) -> futures_util::future::BoxFuture<'static, ()> {
        let mut rules = self.rules.lock().unwrap();
        let chosen = rules.hold.as_ref().is_some_and(|(held, part, _)| *held == kind && path.contains(part));
        let held = if chosen { rules.hold.take().map(|(_, _, held)| held) } else { None };
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            if let Some(held) = held {
                held.reached.notify_one();
                held.go.notified().await;
            }
        })
    }
}

type Stored<T> = object_store::Result<T>;
type PathStream<'a> = futures_util::stream::BoxStream<'a, Stored<object_store::path::Path>>;

// what `async_trait` makes of the trait's `async fn`s, which is how it declares them
impl object_store::ObjectStore for Slowed {
    fn put_opts<'a, 'b, 't>(
        &'a self,
        path: &'b object_store::path::Path,
        payload: object_store::PutPayload,
        options: object_store::PutOptions,
    ) -> futures_util::future::BoxFuture<'t, Stored<object_store::PutResult>>
    where
        'a: 't,
        'b: 't,
        Self: 't,
    {
        let pass = self.pass("put", path.as_ref());
        Box::pin(async move {
            pass.await;
            self.inner.put_opts(path, payload, options).await
        })
    }

    fn put_multipart_opts<'a, 'b, 't>(
        &'a self,
        path: &'b object_store::path::Path,
        options: object_store::PutMultipartOptions,
    ) -> futures_util::future::BoxFuture<'t, Stored<Box<dyn object_store::MultipartUpload>>>
    where
        'a: 't,
        'b: 't,
        Self: 't,
    {
        self.inner.put_multipart_opts(path, options)
    }

    fn get_opts<'a, 'b, 't>(
        &'a self,
        path: &'b object_store::path::Path,
        options: object_store::GetOptions,
    ) -> futures_util::future::BoxFuture<'t, Stored<object_store::GetResult>>
    where
        'a: 't,
        'b: 't,
        Self: 't,
    {
        let pass = self.pass("get", path.as_ref());
        Box::pin(async move {
            pass.await;
            self.inner.get_opts(path, options).await
        })
    }

    fn delete_stream(&self, paths: PathStream<'static>) -> PathStream<'static> {
        let (pass, inner) = (self.pass("delete", ""), self.inner.clone());
        let fail = self.rules.lock().unwrap().fail_deletes;
        let deleted = async move {
            pass.await;
            if fail {
                let refuse = |_| Err(object_store::Error::Generic { store: "Slowed", source: "kept".into() });
                paths.map(refuse).boxed()
            } else {
                inner.delete_stream(paths)
            }
        };
        futures_util::stream::once(deleted).flatten().boxed()
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures_util::stream::BoxStream<'static, Stored<object_store::ObjectMeta>> {
        let pass = self.pass("list", prefix.map_or("", |prefix| prefix.as_ref()));
        let (inner, prefix) = (self.inner.clone(), prefix.cloned());
        let listed = async move {
            pass.await;
            inner.list(prefix.as_ref())
        };
        futures_util::stream::once(listed).flatten().boxed()
    }

    fn list_with_delimiter<'a, 'b, 't>(
        &'a self,
        prefix: Option<&'b object_store::path::Path>,
    ) -> futures_util::future::BoxFuture<'t, Stored<object_store::ListResult>>
    where
        'a: 't,
        'b: 't,
        Self: 't,
    {
        self.inner.list_with_delimiter(prefix)
    }

    fn copy_opts<'a, 'b, 'c, 't>(
        &'a self,
        from: &'b object_store::path::Path,
        to: &'c object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> futures_util::future::BoxFuture<'t, Stored<()>>
    where
        'a: 't,
        'b: 't,
        'c: 't,
        Self: 't,
    {
        self.inner.copy_opts(from, to, options)
    }
}

/// Two instances on one in-memory store, each with a cache of its own, for tests of two requests at once.
pub struct TwoInstances {
    /// its requests to the store wait for the delay, and for [`TwoInstances::hold`]
    pub slow: Ops,
    pub fast: Ops,
    rules: Arc<Mutex<Rules>>,
}

impl TwoInstances {
    /// # Arguments
    /// * `delay` - how long each request of `slow` to the store takes
    pub fn new(delay: Duration) -> Self {
        let (inner, rules) = (Arc::new(object_store::memory::InMemory::new()), Arc::<Mutex<Rules>>::default());
        let secrets = Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap());
        let slowed = Slowed { inner: inner.clone(), rules: rules.clone(), delay };
        let cache = Duration::from_secs(30);
        let slow = Ops::new(nauth::store::Store::on(Arc::new(slowed), cache), secrets.clone());
        Self { slow, fast: Ops::new(nauth::store::Store::on(inner, cache), secrets), rules }
    }

    /// Holds the next request of `slow` to the store that is of this kind and whose path contains `path`.
    ///
    /// # Arguments
    /// * `kind` - `get`, `put`, `list` or `delete`
    pub fn hold(&self, kind: &'static str, path: &'static str) -> Arc<Stopped> {
        let held = Arc::<Stopped>::default();
        self.rules.lock().unwrap().hold = Some((kind, path, held.clone()));
        held
    }

    /// Makes every request of `slow` to delete fail from now on.
    pub fn fail_deletes(&self) {
        self.rules.lock().unwrap().fail_deletes = true;
    }
}
