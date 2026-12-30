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
    limit: Arc<Semaphore>,
}

impl App {
    /// Builds the app. `limits.concurrency` in `config` sets how many requests may be in flight at once.
    pub fn new(config: Config, proxy: Proxy, router: axum::Router, auth: Arc<crate::gateway::auth::Auth>) -> Self {
        let limit = Arc::new(Semaphore::new(config.limits.concurrency));
        Self { config, proxy, router, auth, limit }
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

/// Holds a request's concurrency permit. The response body (`Held`) takes it out when the body ends, and a WebSocket
/// tunnel takes it for as long as the tunnel is open. Whoever takes it drops it, which frees the place.
#[derive(Clone)]
pub struct PermitSlot(Arc<std::sync::Mutex<Option<OwnedSemaphorePermit>>>);

impl PermitSlot {
    /// A slot holding `permit`.
    pub fn new(permit: OwnedSemaphorePermit) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(permit))))
    }

    /// Takes the permit out, if it is still there.
    pub fn take(&self) -> Option<OwnedSemaphorePermit> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
    }
}

/// The address of the connection.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// Handles one request from `peer`; every connection calls this for each request.
/// Returns 503 when `limits.concurrency` requests are already in flight. Opens the `request` span, and continues
/// the caller's trace when `otel.incoming_traceparent = "respect"`.
pub async fn handle(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    let Ok(permit) = app.limit.clone().try_acquire_owned() else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "too many concurrent requests");
    };
    if let Some(refused) = check_framing(&req, app.config.limits.header_bytes) {
        return refused;
    }
    let idle = app.config.limits.idle_timeout;
    let mut req =
        req.map(|b| Body::new(Idle { inner: Body::new(b), limit: idle, timer: Box::pin(tokio::time::sleep(idle)) }));
    req.extensions_mut().insert(Peer(peer));
    let slot = PermitSlot::new(permit);
    req.extensions_mut().insert(slot.clone());

    let span = tracing::info_span!(
        "request",
        otel.name = %format!("{} {}", req.method(), req.uri().path()),
        http.request.method = %req.method(),
        url.path = %req.uri().path(),
        http.response.status_code = tracing::field::Empty,
        nauth.via = tracing::field::Empty,
        enduser.id = tracing::field::Empty,
        session.id = tracing::field::Empty,
        nauth.credential.id = tracing::field::Empty,
        nauth.admin.id = tracing::field::Empty,
    );
    let incoming_tp = req.headers().get("traceparent").and_then(|v| v.to_str().ok()).map(str::to_string);
    if app.config.incoming_traceparent == IncomingTraceparent::Respect
        && let Some(tp) = incoming_tp
    {
        crate::telemetry::continue_trace(&span, &tp);
    }
    let resp = route(&app, req, peer).instrument(span.clone()).await;
    span.record("http.response.status_code", resp.status().as_u16());
    // the permit is held until the last frame of the body, so streaming responses count as in flight
    resp.map(|b| Body::new(Held { inner: b, slot }))
}

/// Refuses a request that still has both `Content-Length` and `Transfer-Encoding`, with more than one `Host` header, or
/// whose headers and target are larger than `header_bytes` (hyper's own buffer limit is not exact, and HTTP/2
/// counts differently). `None` means the request passes.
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

/// A response body that frees the request's concurrency permit when it yields its last frame, fails or is dropped.
///
/// The permit goes with the last frame, not when the client has read it: an HTTP/2 client that advertises a zero
/// window never reads, and would otherwise hold a permit with each request for one of nauth's short answers.
struct Held {
    inner: Body,
    slot: PermitSlot,
}

impl Drop for Held {
    fn drop(&mut self) {
        drop(self.slot.take());
    }
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if !matches!(frame, Some(Ok(_))) || self.inner.is_end_stream() {
            drop(self.slot.take());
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

/// Accepts connections until `shutdown`. Returns the connections that are still open, for [`drain`].
pub async fn accept(app: Arc<App>, listener: TcpListener, shutdown: CancellationToken) -> GracefulShutdown {
    let limits = app.config.limits.clone();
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
    let graceful = GracefulShutdown::new();

    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = shutdown.cancelled() => break,
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let svc = hyper::service::service_fn(move |req| {
            let app = app.clone();
            async move { Ok::<_, Infallible>(handle(app, req, peer).await) }
        });
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc).into_owned();
        let conn = graceful.watch(conn);
        let idle = limits.idle_timeout;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, ?idle, "connection ended with an error");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn held(limit: &Arc<Semaphore>, inner: Body) -> Held {
        Held { inner, slot: PermitSlot::new(limit.clone().try_acquire_owned().unwrap()) }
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
}
