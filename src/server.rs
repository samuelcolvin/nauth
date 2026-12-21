//! The HTTP listener and the steps every request goes through.
//!
//! [`serve`] accepts HTTP/1 and HTTP/2 connections until shutdown, then waits up to [`DRAIN`] for requests in
//! flight. [`handle`] applies the concurrency limit, the header size limit and the body idle timeout, and checks
//! the path and the host. A reserved path then goes to nauth's own router, and any other path to
//! [`crate::auth::Auth::proxy`].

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
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use tracing::Instrument as _;

use crate::config::{Config, IncomingTraceparent};
use crate::proxy::{Outgoing, Proxy};

/// How long in-flight requests get to finish after SIGTERM.
pub const DRAIN: Duration = Duration::from_secs(30);

pub struct App {
    pub config: Config,
    pub proxy: Proxy,
    /// nauth's own endpoints: `/.nauth/`, the paths in `[paths]` and the two discovery documents
    pub router: axum::Router,
    pub auth: Arc<crate::auth::Auth>,
    limit: Arc<Semaphore>,
}

impl App {
    /// Builds the app. `limits.concurrency` in `config` sets how many requests may be in flight at once.
    pub fn new(config: Config, proxy: Proxy, router: axum::Router, auth: Arc<crate::auth::Auth>) -> Self {
        let limit = Arc::new(Semaphore::new(config.limits.concurrency));
        Self { config, proxy, router, auth, limit }
    }
}

/// A plain-text response from nauth with `Cache-Control: no-store`. A newline is appended to `msg`.
pub fn plain(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(Body::from(format!("{msg}\n")));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The authority the client asked for: `:authority` on HTTP/2, `Host` on HTTP/1.
fn requested_host<B>(req: &Request<B>) -> Option<&str> {
    req.uri().authority().map(http::uri::Authority::as_str).or_else(|| req.headers().get(header::HOST)?.to_str().ok())
}

/// The peer address, for `X-Forwarded-For`.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// Handles one request from `peer`; every connection calls this for each request.
/// Returns 503 when `limits.concurrency` requests are already in flight. Opens the `request` span, and continues
/// the caller's trace when `tracing.incoming_traceparent = "respect"`.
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

    let span = tracing::info_span!(
        "request",
        otel.name = %format!("{} {}", req.method(), req.uri().path()),
        http.request.method = %req.method(),
        url.path = %req.uri().path(),
        http.response.status_code = tracing::field::Empty,
        nauth.via = tracing::field::Empty,
        enduser.id = tracing::field::Empty,
    );
    let incoming_tp = req.headers().get("traceparent").and_then(|v| v.to_str().ok()).map(str::to_string);
    if app.config.incoming_traceparent == IncomingTraceparent::Respect
        && let Some(tp) = incoming_tp
    {
        crate::telemetry::continue_trace(&span, &tp);
    }
    let resp = route(&app, req, peer).instrument(span.clone()).await;
    span.record("http.response.status_code", resp.status().as_u16());
    // the permit is held until the body is finished, so streaming responses count as in flight
    resp.map(|b| Body::new(Held { inner: b, _permit: permit }))
}

/// Refuses a request with both `Content-Length` and `Transfer-Encoding`, with more than one `Host` header, or
/// whose headers and target are larger than `header_bytes` (hyper's own buffer limit is not exact, and HTTP/2
/// counts differently). `None` means the request passes.
fn check_framing<B>(req: &Request<B>, header_bytes: usize) -> Option<Response<Body>> {
    // hyper itself refuses conflicting Content-Lengths and bad chunking, and resolves Content-Length with
    // Transfer-Encoding as RFC 9112 6.3 allows (chunked, then close); any pair it lets through is refused here
    let h = req.headers();
    if h.contains_key(header::TRANSFER_ENCODING) && h.contains_key(header::CONTENT_LENGTH) {
        return Some(plain(StatusCode::BAD_REQUEST, "bad request: both Content-Length and Transfer-Encoding"));
    }
    // RFC 9112 section 3.2: a proxy in front could route by the other one
    if h.get_all(header::HOST).iter().nth(1).is_some() {
        return Some(plain(StatusCode::BAD_REQUEST, "bad request: more than one Host header"));
    }
    let size: usize = h.iter().map(|(k, v)| k.as_str().len() + v.len() + 4).sum::<usize>()
        + req.uri().path_and_query().map_or(0, |p| p.as_str().len());
    if size > header_bytes {
        return Some(plain(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large"));
    }
    None
}

/// Checks the path and the host, then sends a reserved path to nauth's router and any other path to
/// [`crate::auth::Auth::proxy`]. The JWKS is served whatever the host, because a subprocess fetches it from
/// nauth's loopback address.
async fn route(app: &Arc<App>, req: Request<Body>, peer: SocketAddr) -> Response<Body> {
    let path = req.uri().path().to_string();
    if let Err(e) = crate::path::check(&path) {
        return plain(StatusCode::BAD_REQUEST, &format!("bad request: {e}"));
    }
    let host_ok = requested_host(&req).is_some_and(|h| h.eq_ignore_ascii_case(&app.config.site.host));
    // the JWKS is public, and a subprocess fetches it from nauth's loopback address
    let jwks = req.method() == Method::GET && path == "/.nauth/jwks.json";
    if !host_ok && !jwks {
        return plain(StatusCode::BAD_REQUEST, "bad request: unknown host");
    }
    if app.config.paths.is_reserved(&path) {
        return match app.router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => match e {},
        };
    }
    app.auth.clone().proxy(app, req, peer).await
}

/// Forwards a request that has passed the checks, with the site's scheme and host and the current span's
/// `traceparent`.
///
/// # Arguments
/// * `peer` - the client's address, sent as `X-Forwarded-For`
/// * `path_and_query` - the target to send, with any `auth` parameter already removed
/// * `jwt` - the identity JWT, or `None` for an anonymous request to a public path
/// * `recheck` - called every minute while the response is open; the response ends when it returns false
pub async fn forward(
    app: &App,
    req: Request<Body>,
    peer: SocketAddr,
    path_and_query: String,
    jwt: Option<String>,
    recheck: Option<crate::proxy::Recheck>,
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

/// A body that holds something (a concurrency permit) until it is dropped.
struct Held {
    inner: Body,
    _permit: OwnedSemaphorePermit,
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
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
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl http_body::Body for Idle {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            let deadline = tokio::time::Instant::now() + self.limit;
            self.timer.as_mut().reset(deadline);
            return Poll::Ready(frame);
        }
        match self.timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err(axum::Error::new("the client stopped sending the request body")))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Accepts connections until `shutdown`, then lets requests in flight finish (up to [`DRAIN`]).
pub async fn serve(app: Arc<App>, listener: TcpListener, shutdown: CancellationToken) {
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
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();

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
    drop(listener);
    tracing::info!("stopped accepting; waiting for requests in flight");
    if tokio::time::timeout(DRAIN, graceful.shutdown()).await.is_err() {
        tracing::warn!("requests were still in flight after {DRAIN:?}");
    }
}
