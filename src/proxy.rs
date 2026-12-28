//! Forwards a request to the upstream over HTTP/1.1 and returns the response.
//!
//! Request and response bodies are streamed, not buffered. With `otel.record_http_bodies`, up to 256 KiB of each is
//! also copied for the span. For a WebSocket upgrade the client gets the upstream's 101 and bytes are then copied
//! between the two connections. A streamed response or WebSocket is closed when its credential stops being valid,
//! which is checked every [`RECHECK_EVERY`].

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Uri, header};
use http_body::{Frame, SizeHint};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::headers::{self, Forwarding};
use crate::outbound::{self, Capture, Content, Recorded, Side};
use crate::upstream::Upstreams;

/// Something that says, every so often, whether a long-lived request may go on:
/// open connections are rechecked once a minute and closed when the credential is no longer valid.
pub type Recheck = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

pub const RECHECK_EVERY: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Proxy {
    client: Client<HttpConnector, Body>,
    upstreams: Arc<Upstreams>,
    timeout: Duration,
    /// `upstream.websockets`: whether a WebSocket upgrade is passed on
    websockets: bool,
    /// `otel.record_http_bodies`: whether the span of a request has its bodies
    record_http_bodies: bool,
}

pub struct Outgoing<'a> {
    pub peer: SocketAddr,
    pub proto: &'a str,
    pub host: &'a str,
    /// the path and query to send: normalised, `auth` removed
    pub path_and_query: &'a str,
    pub jwt: Option<String>,
    pub recheck: Option<Recheck>,
}

/// A plain-text error response from nauth itself, not from the upstream, with `Cache-Control: no-store`.
fn error(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut r = Response::new(Body::from(msg));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

impl Proxy {
    /// A proxy to `upstreams`.
    ///
    /// # Arguments
    /// * `timeout` - bounds the wait for the upstream's response headers, not for the body
    /// * `websockets` - whether a WebSocket upgrade is passed on; without it one gets a 403
    /// * `record_http_bodies` - whether the request and response bodies go on the span, except a WebSocket's
    pub fn new(upstreams: Arc<Upstreams>, timeout: Duration, websockets: bool, record_http_bodies: bool) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        let client = Client::builder(TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(30)).build(connector);
        Self { client, upstreams, timeout, websockets, record_http_bodies }
    }

    /// The targets this proxy forwards to.
    pub fn upstreams(&self) -> &Arc<Upstreams> {
        &self.upstreams
    }

    /// Sends `req` to the next healthy target and returns its response. [`headers::to_upstream`] rewrites the
    /// request headers and [`headers::to_client`] the response headers. The request has a span, which the
    /// `traceparent` sent to the upstream names.
    /// Returns 503 when no target is healthy, 504 when the upstream does not answer in time, 502 when the
    /// request fails, and 403 for a WebSocket upgrade when `upstream.websockets` is off.
    pub async fn forward(&self, mut req: Request<Body>, out: Outgoing<'_>) -> Response<Body> {
        let websocket = headers::is_websocket_upgrade(req.method(), req.headers());
        // refused, not sent on as a plain GET: the client asked for a socket and would get a page
        if websocket && !self.websockets {
            return error(StatusCode::FORBIDDEN, "WebSockets are not enabled\n");
        }
        let Some((host, port)) = self.upstreams.pick() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "no upstream is available\n");
        };
        let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));
        let slot = req.extensions().get::<crate::server::PermitSlot>().cloned();

        let uri: Uri = match format!("http://{host}:{port}{}", out.path_and_query).parse() {
            Ok(u) => u,
            Err(_) => return error(StatusCode::BAD_REQUEST, "bad request target\n"),
        };
        let span = outbound::span(req.method(), host, Some(port), uri.path());
        let traceparent = crate::telemetry::traceparent(&span);
        *req.uri_mut() = uri;
        // the upstream sees HTTP/1.1 whatever the client spoke
        *req.version_mut() = http::Version::HTTP_11;
        let f = Forwarding {
            proto: out.proto,
            host: out.host,
            peer: out.peer,
            jwt: out.jwt.as_deref(),
            traceparent: traceparent.as_deref(),
            websocket,
        };
        headers::to_upstream(req.headers_mut(), &f);
        if let Ok(v) = HeaderValue::from_str(out.host) {
            req.headers_mut().insert(header::HOST, v);
        }

        let record = self.record_http_bodies && !websocket;
        if record {
            let capture = Capture::new(&span, Side::Request, Content::Application, req.headers());
            req = req.map(|body| Body::new(Recorded::new(body, capture)));
        }
        let sent = self.client.request(req).instrument(span.clone());
        let resp = match tokio::time::timeout(self.timeout, sent).await {
            Err(_) => {
                outbound::failed(&span, "timeout");
                return error(StatusCode::GATEWAY_TIMEOUT, "the upstream did not answer in time\n");
            }
            Ok(Err(e)) => {
                outbound::failed(&span, if e.is_connect() { "connect" } else { "other" });
                tracing::warn!(error = %e, "the upstream request failed");
                return error(StatusCode::BAD_GATEWAY, "the upstream request failed\n");
            }
            Ok(Ok(r)) => r,
        };
        outbound::answered(&span, resp.status());

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(client_upgrade) = client_upgrade else {
                return error(StatusCode::BAD_GATEWAY, "the upstream switched protocols unasked\n");
            };
            let to_websocket =
                resp.headers().get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
            if !to_websocket {
                return error(StatusCode::BAD_GATEWAY, "the upstream switched to something other than WebSocket\n");
            }
            // the tunnel takes the request's concurrency permit, so open WebSockets count against the limit
            let permit = slot.and_then(|s| s.take());
            return splice(resp, client_upgrade, out.recheck, permit);
        }

        let (mut parts, body) = resp.into_parts();
        let body = if record {
            let capture = Capture::new(&span, Side::Response, Content::Application, &parts.headers);
            Body::new(Recorded::new(body, capture))
        } else {
            Body::new(body)
        };
        headers::to_client(&mut parts.headers, false);
        let body = match out.recheck {
            Some(recheck) => Body::new(Rechecked::new(body, recheck)),
            None => body,
        };
        Response::from_parts(parts, body)
    }
}

/// Hands the client the upstream's 101 and joins the two upgraded connections. `permit` is held until the tunnel
/// closes.
fn splice(
    mut resp: Response<hyper::body::Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
    recheck: Option<Recheck>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Body> {
    let upstream_upgrade = hyper::upgrade::on(&mut resp);
    let (mut parts, _body) = resp.into_parts();
    headers::to_client(&mut parts.headers, true);
    tokio::spawn(async move {
        let _permit = permit;
        let (client, upstream) = match tokio::join!(client_upgrade, upstream_upgrade) {
            (Ok(c), Ok(u)) => (c, u),
            (c, u) => {
                tracing::warn!(client = c.is_ok(), upstream = u.is_ok(), "an upgrade failed");
                return;
            }
        };
        let mut client = TokioIo::new(client);
        let mut upstream = TokioIo::new(upstream);
        let copy = tokio::io::copy_bidirectional(&mut client, &mut upstream);
        match recheck {
            None => {
                let _ = copy.await;
            }
            Some(recheck) => {
                tokio::pin!(copy);
                let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
                loop {
                    tokio::select! {
                        _ = &mut copy => break,
                        _ = tick.tick() => {
                            if !recheck().await {
                                tracing::info!("closing a WebSocket: its credential is no longer valid");
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
    // hyper takes over the connection once this 101 is sent; the body is unused
    Response::from_parts(parts, Body::empty())
}

/// A response body that fails once its credential stops being valid. It fails rather than ends, so the client and
/// any cache in between see a response that was cut short, not a complete one.
struct Rechecked {
    inner: Body,
    cancelled: Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
    _guard: tokio_util::sync::DropGuard,
}

impl Rechecked {
    /// Wraps `inner` and starts a task that calls `recheck` every [`RECHECK_EVERY`]. Dropping the body stops the task.
    fn new(inner: Body, recheck: Recheck) -> Self {
        let cancelled = CancellationToken::new();
        let done = CancellationToken::new();
        let c = cancelled.clone();
        let d = done.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
            loop {
                tokio::select! {
                    () = d.cancelled() => return,
                    _ = tick.tick() => {
                        if !recheck().await {
                            tracing::info!("ending a response: its credential is no longer valid");
                            c.cancel();
                            return;
                        }
                    }
                }
            }
        });
        Self { inner, cancelled: Box::pin(cancelled.cancelled_owned()), _guard: done.drop_guard() }
    }
}

impl http_body::Body for Rechecked {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        // polled first, so a cancellation wakes this body as well as data arriving does
        if self.cancelled.as_mut().poll(cx).is_ready() {
            Poll::Ready(Some(Err(axum::Error::new("the credential is no longer valid"))))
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
