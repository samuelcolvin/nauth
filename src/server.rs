//! The HTTP listener and the steps every request goes through.
//!
//! [`accept`] accepts HTTP/1 and HTTP/2 connections until shutdown, then [`drain`] waits up to [`DRAIN`] for
//! requests in flight. [`handle`] applies the concurrency limit, the header size limit and the body idle timeout,
//! and checks the path and the host. A reserved path then goes to nauth's own router, and any other path to
//! [`crate::gateway::auth::Auth::proxy`].

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use tracing::Instrument as _;

use crate::config::{Config, IncomingTraceparent};
use crate::gateway::proxy::{Outgoing, Proxy};

/// How long in-flight requests get to finish after SIGTERM.
pub const DRAIN: Duration = Duration::from_secs(30);

pub struct App {
    pub config: Config,
    pub proxy: Proxy,
    /// nauth's own endpoints: the paths in `[paths]` and the two discovery documents
    pub router: axum::Router,
    pub auth: Arc<crate::gateway::auth::Auth>,
    pub pages: Arc<crate::pages::Pages>,
    limit: Arc<Semaphore>,
}

impl App {
    /// Builds the app. `limits.concurrency` in `config` sets how many requests may be in flight at once.
    pub fn new(
        config: Config,
        proxy: Proxy,
        router: axum::Router,
        auth: Arc<crate::gateway::auth::Auth>,
        pages: Arc<crate::pages::Pages>,
    ) -> Self {
        let limit = Arc::new(Semaphore::new(config.limits.concurrency));
        Self { config, proxy, router, auth, pages, limit }
    }
}

/// A plain-text response from nauth with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, so a
/// browser does not read the text as HTML or a script. A newline is appended to `msg`.
pub fn plain(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(Body::from(format!("{msg}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

/// The authority the client asked for: `:authority` on HTTP/2, `Host` on HTTP/1.
fn requested_host<B>(req: &Request<B>) -> Option<&str> {
    req.uri().authority().map(http::uri::Authority::as_str).or_else(|| req.headers().get(header::HOST)?.to_str().ok())
}

/// Holds a share of a request's concurrency permit. The response body (`Held`) takes it out when the body ends, and a
/// WebSocket tunnel takes it for as long as the tunnel is open. The request body has a slot of its own (`Upload`).
/// Whoever takes a share drops it, and dropping the last one frees the place.
#[derive(Clone)]
pub struct PermitSlot(Arc<std::sync::Mutex<Option<Arc<OwnedSemaphorePermit>>>>);

impl PermitSlot {
    /// A slot holding `permit`.
    pub fn new(permit: Arc<OwnedSemaphorePermit>) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(permit))))
    }

    /// Takes the share out, if it is still there.
    pub fn take(&self) -> Option<Arc<OwnedSemaphorePermit>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
    }

    /// Whether the share was taken out.
    fn is_empty(&self) -> bool {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_none()
    }
}

/// The address of the connection.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// Handles one request from `peer`; every connection calls this for each request.
/// Returns 503 when `limits.concurrency` requests are already in flight. Opens the `request` span, unless
/// `otel.exclude_paths` has the path, and continues the caller's trace when `otel.incoming_traceparent = "respect"`.
pub async fn handle(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    let Ok(permit) = app.limit.clone().try_acquire_owned() else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "too many concurrent requests");
    };
    if let Some(refused) = check_framing(&req, app.config.limits.header_bytes) {
        return refused;
    }
    let idle = app.config.limits.idle_timeout;
    let permit = Arc::new(permit);
    let mut upload = None;
    let mut req = req.map(|b| {
        let body = Body::new(Idle { inner: Body::new(b), limit: idle, timer: Box::pin(tokio::time::sleep(idle)) });
        if http_body::Body::is_end_stream(&body) {
            body
        } else {
            let (body, state) = Upload::new(body, permit.clone(), idle);
            upload = Some(state);
            Body::new(body)
        }
    });
    req.extensions_mut().insert(Peer(peer));
    let slot = PermitSlot::new(permit);
    req.extensions_mut().insert(slot.clone());

    let span = request_span(&app.config, &req);
    let incoming_tp = req.headers().get("traceparent").and_then(|v| v.to_str().ok()).map(str::to_string);
    if app.config.incoming_traceparent == IncomingTraceparent::Respect
        && let Some(tp) = incoming_tp
    {
        crate::telemetry::continue_trace(&span, &tp);
    }
    let resp = route(&app, req, peer).instrument(span.clone()).await;
    span.record("http.response.status_code", resp.status().as_u16());
    // the permit is held until the last frame of the body, so streaming responses count as in flight
    resp.map(|b| Body::new(Held { inner: b, slot, upload }))
}

/// The `request` span, or a disabled one when `otel.exclude_paths` has the path.
fn request_span<B>(config: &Config, req: &Request<B>) -> tracing::Span {
    let path = req.uri().path();
    if config.exclude_paths.iter().any(|p| p.matches_as_written(path)) {
        tracing::Span::none()
    } else {
        tracing::info_span!(
            "request",
            otel.name = %format!("{} {}", req.method(), path),
            http.request.method = %req.method(),
            url.path = %path,
            http.response.status_code = tracing::field::Empty,
            nauth.via = tracing::field::Empty,
            enduser.id = tracing::field::Empty,
            session.id = tracing::field::Empty,
            nauth.credential.id = tracing::field::Empty,
            nauth.admin.id = tracing::field::Empty,
        )
    }
}

/// Refuses a request that still has both `Content-Length` and `Transfer-Encoding`, with an empty `Content-Length`, with
/// more than one `Host` header, or whose headers and target are larger than `header_bytes` (hyper's own buffer limit
/// is not exact, and HTTP/2 counts differently). `None` means the request passes.
fn check_framing<B>(req: &Request<B>, header_bytes: usize) -> Option<Response<Body>> {
    // hyper itself refuses conflicting Content-Lengths and bad chunking. Given Content-Length with
    // Transfer-Encoding it does what RFC 9112 6.3 allows: it removes Content-Length, reads the body as chunked and
    // closes the connection. HTTP/2 refuses Transfer-Encoding. So hyper 1 never passes the pair on, and this
    // refusal is for a version that does.
    let h = req.headers();
    let size: usize = h.iter().map(|(k, v)| k.as_str().len() + v.len() + 4).sum::<usize>()
        + req.uri().path_and_query().map_or(0, |p| p.as_str().len());
    if h.contains_key(header::TRANSFER_ENCODING) && h.contains_key(header::CONTENT_LENGTH) {
        Some(plain(StatusCode::BAD_REQUEST, "bad request: both Content-Length and Transfer-Encoding"))
    } else if h.get_all(header::CONTENT_LENGTH).iter().any(HeaderValue::is_empty) {
        // hyper refuses it over HTTP/1, but over HTTP/2 the h2 crate reads it as 0 and it would be passed on
        Some(plain(StatusCode::BAD_REQUEST, "bad request: an empty Content-Length"))
    } else if h.get_all(header::HOST).iter().nth(1).is_some() {
        // RFC 9112 section 3.2: a proxy in front could route by the other one
        Some(plain(StatusCode::BAD_REQUEST, "bad request: more than one Host header"))
    } else if size > header_bytes {
        Some(plain(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large"))
    } else {
        None
    }
}

/// Whether the request may be answered: any request without `upstream.behind_proxy`, and with it one that the proxy in
/// front of nauth sent. The JWKS is also for this machine, where the application that nauth runs fetches it from the
/// address nauth listens on, which is loopback unless `site.listen` names another.
fn from_the_proxy<B>(config: &Config, req: &Request<B>, peer: SocketAddr) -> bool {
    let ip = peer.ip().to_canonical();
    let local = ip.is_loopback() || ip == config.listen.ip().to_canonical();
    let jwks = req.method() == Method::GET && req.uri().path() == crate::path::JWKS;
    config.front.as_ref().is_none_or(|front| front.admits(ip) || (local && jwks))
}

/// Refuses a request that did not come through the proxy in front of nauth, and checks the path and the host. Then
/// sends a reserved path to nauth's router and any other path to [`crate::gateway::auth::Auth::proxy`]. The JWKS is
/// served whatever the host, because a subprocess fetches it from nauth's loopback address.
async fn route(app: &Arc<App>, req: Request<Body>, peer: SocketAddr) -> Response<Body> {
    if !from_the_proxy(&app.config, &req, peer) {
        // the address is in the trace and not in the answer, which a misconfigured proxy would pass to its clients
        tracing::warn!(peer = %peer.ip(), "refused a request that is not from the upstream.behind_proxy proxy");
        return plain(StatusCode::FORBIDDEN, "forbidden: this server is reached through its proxy");
    }
    // a client sends CONNECT with the server's address as the target, so the upstream would get no path at all,
    // whatever path was checked here. nauth has no tunnel to offer, on any version of HTTP.
    //
    // An upstream that implements TRACE answers with the request it received, which holds the identity JWT and
    // the application's HttpOnly cookies. If you need this, let us know and we can add a switch.
    if req.method() == Method::CONNECT || req.method() == Method::TRACE {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let path = req.uri().path();
    if let Err(e) = crate::path::check(path) {
        return plain(StatusCode::BAD_REQUEST, &format!("bad request: {e}"));
    }
    let host_ok = requested_host(&req).is_some_and(|h| h.eq_ignore_ascii_case(&app.config.site.host));
    // the JWKS is public, and a subprocess fetches it from nauth's loopback address
    let jwks = req.method() == Method::GET && path == crate::path::JWKS;
    if !host_ok && !jwks {
        return plain(StatusCode::BAD_REQUEST, "bad request: unknown host");
    }
    if app.config.paths.is_reserved(path) {
        // nauth's own endpoints take small bodies (`endpoints::BODY_LIMIT`), most of them from callers with no
        // credential, so the whole body must arrive within the header timeout
        let deadline = Box::pin(tokio::time::sleep(app.config.limits.header_timeout));
        let req = req.map(|b| Body::new(Deadline { inner: b, timer: deadline }));
        match app.router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => match e {},
        }
    } else {
        app.auth.clone().proxy(app, req, peer).await
    }
}

/// Forwards a request that has passed the checks, with the site's scheme and host and the current span's
/// `traceparent`.
///
/// # Arguments
/// * `peer` - the address of the connection, sent as `X-Forwarded-For` unless `upstream.behind_proxy` gives another
/// * `path_and_query` - the target to send, with any `auth` parameter already removed
/// * `jwt` - the identity JWT, or `None` for an anonymous request to an open path
/// * `recheck` - called every minute while the response is open; the response ends when it returns false
pub async fn forward(
    app: &App,
    req: Request<Body>,
    peer: SocketAddr,
    path_and_query: &str,
    jwt: Option<String>,
    recheck: Option<crate::gateway::proxy::Recheck>,
) -> Response<Body> {
    let site = &app.config.site;
    let traceparent = crate::telemetry::traceparent(&tracing::Span::current());
    let out = Outgoing {
        peer,
        proto: if site.https { "https" } else { "http" },
        host: &site.host,
        path_and_query,
        jwt,
        traceparent,
        recheck,
    };
    app.proxy.forward(req, out).await
}

/// A response body that gives up its share of the request's concurrency permit when it yields its last frame, fails or
/// is dropped. If the request's body has not ended by then, it is watched from then on ([`UploadState::watch`]).
///
/// The permit goes with the last frame, not when the client has read it: an HTTP/2 client that advertises a zero
/// window never reads, and would otherwise hold a permit with each request for one of nauth's short answers.
struct Held {
    inner: Body,
    slot: PermitSlot,
    /// the request's body, until the response has ended
    upload: Option<UploadState>,
}

impl Held {
    /// The response has ended.
    fn end(&mut self) {
        drop(self.slot.take());
        if let Some(upload) = self.upload.take() {
            upload.watch();
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.end();
    }
}

/// What an [`Upload`] shares with the response to it.
#[derive(Clone)]
struct UploadState {
    /// the body's share of the permit: empty once the body has ended, or was given up
    slot: PermitSlot,
    /// when the wait for the next part began: when a part last arrived, or when the response ended if that was later
    last: Arc<std::sync::Mutex<tokio::time::Instant>>,
    limit: Duration,
}

impl UploadState {
    /// When the wait for the next part of the body began.
    fn last(&self) -> std::sync::MutexGuard<'_, tokio::time::Instant> {
        self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Gives the body up once nothing of it has arrived for `limits.idle_timeout`. [`Idle`] does so only while the
    /// upstream reads the body, and one that has answered may never read the rest.
    fn watch(self) {
        if !self.slot.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // the wait is from the end of the response: before that, the upstream may have left the body unread
            *self.last() = tokio::time::Instant::now();
            runtime.spawn(async move {
                loop {
                    let last = *self.last();
                    tokio::time::sleep_until(last + self.limit).await;
                    if self.slot.is_empty() || *self.last() == last {
                        drop(self.slot.take());
                        break;
                    }
                }
            });
        }
    }
}

/// A request body that holds a share of the request's concurrency permit until it ends, fails or is dropped. An
/// upstream can answer before it has read the body, and the client then goes on sending after the response has ended.
struct Upload {
    inner: Body,
    state: UploadState,
}

impl Upload {
    /// Wraps `inner`, and returns with it what the response needs. `limit` is `limits.idle_timeout`.
    fn new(inner: Body, permit: Arc<OwnedSemaphorePermit>, limit: Duration) -> (Self, UploadState) {
        let last = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
        let state = UploadState { slot: PermitSlot::new(permit), last, limit };
        (Self { inner, state: state.clone() }, state)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        drop(self.state.slot.take());
    }
}

impl http_body::Body for Upload {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.inner.is_end_stream() {
            drop(self.state.slot.take());
            Poll::Ready(None)
        } else if self.state.slot.is_empty() {
            Poll::Ready(Some(Err(axum::Error::new("the request body was given up"))))
        } else {
            let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
            *self.state.last() = tokio::time::Instant::now();
            if !matches!(frame, Some(Ok(_))) || self.inner.is_end_stream() {
                drop(self.state.slot.take());
            }
            Poll::Ready(frame)
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if !matches!(frame, Some(Ok(_))) || self.inner.is_end_stream() {
            self.end();
        }
        Poll::Ready(frame)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A request body that fails when `timer` ends, however steadily the client is sending. [`Idle`] alone lets a
/// client hold a permit for as long as it sends a byte within each idle timeout.
struct Deadline {
    inner: Body,
    timer: Pin<Box<Sleep>>,
}

impl http_body::Body for Deadline {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        // the timer is polled first: a body that always has a frame ready must still meet it
        if self.timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Some(Err(axum::Error::new("the request body took too long to arrive"))))
        } else {
            Pin::new(&mut self.inner).poll_frame(cx)
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A request body that fails once the client has sent nothing for `limit` (`limits.idle_timeout`). Without it a
/// client could hold every concurrency permit by sending request bodies a byte a minute.
struct Idle {
    inner: Body,
    limit: Duration,
    timer: Pin<Box<Sleep>>,
}

impl http_body::Body for Idle {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                let deadline = tokio::time::Instant::now() + self.limit;
                self.timer.as_mut().reset(deadline);
                Poll::Ready(frame)
            }
            Poll::Pending => self
                .timer
                .as_mut()
                .poll(cx)
                .map(|()| Some(Err(axum::Error::new("the client stopped sending the request body")))),
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The HTTP/1 and HTTP/2 settings of a listener: the header limits and the timeouts of `limits`.
fn connection_builder(limits: &crate::config::Limits) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_buf_size((limits.header_bytes + 8192).max(8192))
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(u32::try_from(limits.header_bytes).unwrap_or(u32::MAX))
        .keep_alive_interval(Some(limits.idle_timeout))
        .keep_alive_timeout(Duration::from_secs(20));
    builder
}

/// The next connection of `listener`, or `None` once `shutdown` is canceled. A failed accept is logged and
/// tried again.
async fn next_connection(
    listener: &TcpListener,
    shutdown: &CancellationToken,
) -> Option<(tokio::net::TcpStream, SocketAddr)> {
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    return Some((stream, peer));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            () = shutdown.cancelled() => return None,
        }
    }
}

/// Accepts connections until `shutdown`. Returns the connections that are still open, for [`drain`].
///
/// With `tls`, each connection starts with a TLS handshake, which must finish within `limits.header_timeout`.
pub async fn accept(
    app: Arc<App>,
    listener: TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: CancellationToken,
) -> GracefulShutdown {
    let limits = app.config.limits.clone();
    let builder = connection_builder(&limits);
    let graceful = GracefulShutdown::new();

    while let Some((stream, peer)) = next_connection(&listener, &shutdown).await {
        let app = app.clone();
        let svc = hyper::service::service_fn(move |req| {
            let app = app.clone();
            async move { Ok::<_, Infallible>(handle(app, req, peer).await) }
        });
        let (builder, watcher, tls) = (builder.clone(), graceful.watcher(), tls.clone());
        let handshake = limits.header_timeout;
        tokio::spawn(async move {
            let served = match tls {
                Some(tls) => match tokio::time::timeout(handshake, tls.accept(stream)).await {
                    Ok(Ok(stream)) => {
                        watcher.watch(builder.serve_connection_with_upgrades(TokioIo::new(stream), svc)).await
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "the TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("the TLS handshake took too long");
                        return;
                    }
                },
                None => watcher.watch(builder.serve_connection_with_upgrades(TokioIo::new(stream), svc)).await,
            };
            if let Err(e) = served {
                tracing::debug!(error = %e, "connection ended with an error");
            }
        });
    }
    graceful
}

/// Lets the requests in flight on `connections` finish, for up to [`DRAIN`].
pub async fn drain(connections: GracefulShutdown) {
    if tokio::time::timeout(DRAIN, connections.shutdown()).await.is_err() {
        tracing::warn!("requests were still in flight after {DRAIN:?}");
    }
}

/// The prefix of the path at which a certificate authority asks for the answer to an `http-01` challenge.
const ACME_CHALLENGE: &str = "/.well-known/acme-challenge/";

/// Where the plain HTTP listener sends a request: the same path and query on the site, whatever `Host` the
/// request named.
pub fn https_location(origin: &str, uri: &http::Uri) -> HeaderValue {
    let target = uri.path_and_query().map_or("/", http::uri::PathAndQuery::as_str);
    // a target that is not a path, as in `OPTIONS *`, goes to the site's front page
    let target = if target.starts_with('/') { target } else { "/" };
    HeaderValue::from_str(&format!("{origin}{target}"))
        .unwrap_or_else(|_| HeaderValue::from_str(origin).unwrap_or(HeaderValue::from_static("/")))
}

/// One request to the plain HTTP listener of a site with `tls.acme`.
///
/// It answers a certificate authority's `http-01` request, and serves the JWKS to a caller on loopback, which is
/// the application nauth runs. Everything else gets a 308 to the same path on the HTTPS site.
async fn plain_request<B>(app: &App, acme: &crate::acme::Acme, req: Request<B>, peer: SocketAddr) -> Response<Body> {
    let path = req.uri().path();
    let read = req.method() == Method::GET || req.method() == Method::HEAD;
    if read && let Some(token) = path.strip_prefix(ACME_CHALLENGE) {
        match acme.challenge(token).await {
            // the answer and nothing after it, as the authority compares the body
            Some(answer) => {
                let mut r = Response::new(Body::from(answer));
                r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
                r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                // never a page: a browser sent to this URL must not render the answer
                r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
                r
            }
            None => plain(StatusCode::NOT_FOUND, "not found"),
        }
    } else if req.method() == Method::GET && path == crate::path::JWKS && peer.ip().is_loopback() {
        let jwks = Request::builder().uri(crate::path::JWKS).body(Body::empty()).unwrap_or_default();
        match app.router.clone().oneshot(jwks).await {
            Ok(r) => r,
            Err(never) => match never {},
        }
    } else {
        let mut r = plain(StatusCode::PERMANENT_REDIRECT, "this site is served over HTTPS");
        r.headers_mut().insert(header::LOCATION, https_location(&app.config.site.origin, req.uri()));
        r
    }
}

/// Serves plain HTTP on `listener` for a site with `tls.acme`, until `shutdown`. It answers ACME challenges, serves
/// the JWKS to loopback and redirects every other request to the site.
/// At most `limits.concurrency` requests are answered at once, and no request body is read.
pub async fn serve_plain(
    app: Arc<App>,
    acme: Arc<crate::acme::Acme>,
    listener: TcpListener,
    shutdown: CancellationToken,
) {
    let builder = connection_builder(&app.config.limits);
    while let Some((stream, peer)) = next_connection(&listener, &shutdown).await {
        let (app, acme, builder) = (app.clone(), acme.clone(), builder.clone());
        let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
            let (app, acme) = (app.clone(), acme.clone());
            async move {
                let answer = match app.limit.clone().try_acquire_owned() {
                    Ok(_permit) => plain_request(&app, &acme, req, peer).await,
                    Err(_) => plain(StatusCode::SERVICE_UNAVAILABLE, "too many requests in flight"),
                };
                Ok::<_, Infallible>(answer)
            }
        });
        tokio::spawn(async move {
            if let Err(e) = builder.serve_connection(TokioIo::new(stream), svc).await {
                tracing::debug!(error = %e, "connection ended with an error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(limit: &Arc<Semaphore>, inner: Body) -> Held {
        let permit = Arc::new(limit.clone().try_acquire_owned().unwrap());
        Held { inner, slot: PermitSlot::new(permit), upload: None }
    }

    fn poll(body: &mut Held) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        http_body::Body::poll_frame(Pin::new(body), &mut Context::from_waker(std::task::Waker::noop()))
    }

    /// Only the proxy is answered, except that this machine can read the JWKS, from loopback or from the address nauth
    /// listens on.
    #[test]
    fn who_is_answered() {
        let config = |front: &str| {
            let text = format!(
                "[site]\nurl = \"https://a.example\"\nlisten = \"10.0.0.5:80\"\n\
                 [upstream]\n{front}\n[store]\nurl = \"memory://\"\n"
            );
            Config::parse(&text, std::path::Path::new("nauth.toml"), &crate::config::Env::default()).unwrap()
        };
        let behind = config("behind_proxy = \"x-forwarded-for\"\nproxy_addresses = [\"192.0.2.0/24\"]");
        let (get, post) = (Method::GET, Method::POST);
        for (ip, method, path, answered) in [
            ("192.0.2.7", &post, "/x", true),
            ("::ffff:192.0.2.7", &get, "/x", true),
            ("127.0.0.1", &get, crate::path::JWKS, true),
            ("::1", &get, crate::path::JWKS, true),
            ("::ffff:127.0.0.1", &get, crate::path::JWKS, true),
            ("10.0.0.5", &get, crate::path::JWKS, true),
            ("10.0.0.6", &get, crate::path::JWKS, false),
            ("127.0.0.1", &post, crate::path::JWKS, false),
            ("127.0.0.1", &get, "/x", false),
            ("10.0.0.5", &get, "/x", false),
        ] {
            let req = Request::builder().method(method).uri(path).body(()).unwrap();
            let peer = SocketAddr::new(ip.parse().unwrap(), 1);
            assert_eq!(from_the_proxy(&behind, &req, peer), answered, "{method} {path} from {ip}");
            assert!(from_the_proxy(&config(""), &req, peer), "{method} {path} from {ip} with no setting");
        }
    }

    /// An upload frees its place with its last frame or an error, and not only when it is dropped.
    #[test]
    fn an_upload_frees_its_place_when_it_ends() {
        let limit = Arc::new(Semaphore::new(1));
        let upload = |inner| {
            let permit = Arc::new(limit.clone().try_acquire_owned().unwrap());
            Upload::new(inner, permit, Duration::from_secs(1)).0
        };
        let poll = |body: &mut Upload| {
            http_body::Body::poll_frame(Pin::new(body), &mut Context::from_waker(std::task::Waker::noop()))
        };
        let mut whole = upload(Body::from("abc"));
        assert_eq!((http_body::Body::size_hint(&whole).exact(), limit.available_permits()), (Some(3), 0));
        assert!(!http_body::Body::is_end_stream(&whole));
        assert!(matches!(poll(&mut whole), Poll::Ready(Some(Ok(_)))));
        assert_eq!(limit.available_permits(), 1);
        assert!(http_body::Body::is_end_stream(&whole));
        assert!(matches!(poll(&mut whole), Poll::Ready(None)));

        let error = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("cut off"))]);
        let mut cut = upload(Body::from_stream(error));
        assert_eq!(limit.available_permits(), 0);
        assert!(matches!(poll(&mut cut), Poll::Ready(Some(Err(_)))));
        assert_eq!(limit.available_permits(), 1);
    }

    /// An upload that goes on after the response is given up once nothing arrives for the limit, which starts when the
    /// response ends. What arrives later is not passed on.
    #[tokio::test(start_paused = true)]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn an_idle_upload_is_given_up() {
        let places = Arc::new(Semaphore::new(1));
        let permit = Arc::new(places.clone().try_acquire_owned().unwrap());
        let (send, receive) = tokio::sync::mpsc::unbounded_channel::<&str>();
        let parts = futures_util::stream::unfold(receive, |mut receive| async {
            receive.recv().await.map(|part| (Ok::<_, std::io::Error>(part), receive))
        });
        let limit = Duration::from_secs(10);
        let (upload, state) = Upload::new(Body::from_stream(parts), permit, limit);
        let mut body = Body::new(upload);
        // the response takes longer than the limit, and the upstream has not read the body
        tokio::time::sleep(3 * limit).await;
        state.watch();
        for _ in 0..3 {
            tokio::time::sleep(limit * 9 / 10).await;
            assert_eq!(places.available_permits(), 0);
            send.send("part").unwrap();
            assert!(
                futures_util::StreamExt::next(&mut http_body_util::BodyStream::new(&mut body)).await.unwrap().is_ok()
            );
        }
        tokio::time::sleep(limit * 11 / 10).await;
        assert_eq!(places.available_permits(), 1);
        send.send("late").unwrap();
        drop(send);
        axum::body::to_bytes(body, 100).await.unwrap_err();
    }

    #[test]
    fn permit_freed_with_the_last_frame() {
        let limit = Arc::new(Semaphore::new(1));
        let mut body = held(&limit, Body::from("unauthorized\n"));
        assert_eq!(limit.available_permits(), 0);
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Ok(_)))));
        // the frame is hyper's to send: a client that never reads it holds no place
        assert_eq!(limit.available_permits(), 1);
        drop(body);
        assert_eq!(limit.available_permits(), 1);
    }

    #[test]
    fn permit_freed_by_an_empty_body_and_by_a_drop() {
        let limit = Arc::new(Semaphore::new(1));
        let mut body = held(&limit, Body::empty());
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
        assert_eq!(limit.available_permits(), 1);
        drop(body);

        let body = held(&limit, Body::from("never polled"));
        assert_eq!(limit.available_permits(), 0);
        drop(body);
        assert_eq!(limit.available_permits(), 1);
    }

    #[test]
    fn permit_taken_from_the_slot_outlives_the_body() {
        // what a WebSocket tunnel does: the 101's body is dropped at once, and the tunnel keeps the place
        let limit = Arc::new(Semaphore::new(1));
        let body = held(&limit, Body::empty());
        let permit = body.slot.take();
        drop(body);
        assert_eq!(limit.available_permits(), 0);
        drop(permit);
        assert_eq!(limit.available_permits(), 1);
    }

    /// A body that yields what it is given, one item a poll, and never says it is at its end.
    struct Scripted(std::collections::VecDeque<Result<&'static str, &'static str>>);

    impl http_body::Body for Scripted {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
            Poll::Ready(
                self.0
                    .pop_front()
                    .map(|item| item.map(|data| Frame::data(Bytes::from(data))).map_err(axum::Error::new)),
            )
        }
    }

    #[test]
    fn permit_kept_between_the_frames_of_a_stream() {
        let limit = Arc::new(Semaphore::new(1));
        let mut body = held(&limit, Body::new(Scripted([Ok("a"), Ok("b")].into())));
        for _ in 0..2 {
            assert!(matches!(poll(&mut body), Poll::Ready(Some(Ok(_)))));
            assert_eq!(limit.available_permits(), 0, "a stream that may send more is still in flight");
        }
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
        assert_eq!(limit.available_permits(), 1);
    }

    #[test]
    fn permit_freed_when_the_body_fails() {
        let limit = Arc::new(Semaphore::new(1));
        let mut body = held(&limit, Body::new(Scripted([Ok("a"), Err("the upstream went away")].into())));
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Ok(_)))));
        assert_eq!(limit.available_permits(), 0);
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Err(_)))));
        assert_eq!(limit.available_permits(), 1);
    }

    #[test]
    fn permit_freed_by_a_drop_while_the_slot_is_held_elsewhere() {
        // the request's extensions hold a clone of the slot, which can outlive the response body
        let limit = Arc::new(Semaphore::new(1));
        let body = held(&limit, Body::from("never polled"));
        let elsewhere = body.slot.clone();
        drop(body);
        assert_eq!(limit.available_permits(), 1);
        assert!(elsewhere.take().is_none());
    }

    /// hyper reads these to send `Content-Length` and to end an HTTP/2 stream with its headers.
    #[test]
    fn end_and_size_are_the_inner_bodys() {
        let limit = Arc::new(Semaphore::new(2));
        let empty = held(&limit, Body::empty());
        assert!(http_body::Body::is_end_stream(&empty));
        let full = held(&limit, Body::from("unauthorized\n"));
        assert!(!http_body::Body::is_end_stream(&full));
        assert_eq!(http_body::Body::size_hint(&full).exact(), Some(13));
    }

    /// The size is each header's name and value plus 4 bytes, plus the path and query, and a request of exactly
    /// `header_bytes` passes.
    #[test]
    fn header_size_limit_is_exact() {
        let req = Request::builder().uri("/a?b=1").header("host", "x").header("x-pad", "abc").body(()).unwrap();
        // host: 4 + 1 + 4, x-pad: 5 + 3 + 4, target: 6
        assert!(check_framing(&req, 27).is_none());
        let refused = check_framing(&req, 26).unwrap();
        assert_eq!(refused.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }

    #[test]
    fn empty_length_refused() {
        for (length, ok) in [("0", true), ("3", true), ("", false)] {
            let req = Request::builder().uri("/").header("content-length", length).body(()).unwrap();
            assert_eq!(check_framing(&req, 1000).map(|r| r.status()), (!ok).then_some(StatusCode::BAD_REQUEST));
        }
    }

    /// The redirect of the plain HTTP listener keeps the path and query, and takes nothing else from the target.
    #[test]
    fn https_locations() {
        let to = |target: &str| https_location("https://app.example.com", &target.parse().unwrap());
        assert_eq!(to("/"), "https://app.example.com/");
        assert_eq!(to("/a/b?c=d&e=%2F"), "https://app.example.com/a/b?c=d&e=%2F");
        assert_eq!(to("//evil.example/x"), "https://app.example.com//evil.example/x");
        // an absolute target, as a client sends to a proxy: its scheme and host are dropped
        assert_eq!(to("http://evil.example/x?y"), "https://app.example.com/x?y");
        // a target with no path
        assert_eq!(to("evil.example:443"), "https://app.example.com/");
        assert_eq!(to("*"), "https://app.example.com/");
    }
}
