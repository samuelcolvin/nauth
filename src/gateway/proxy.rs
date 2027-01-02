//! Forwards a request to the upstream over HTTP/1.1 and returns the response.
//!
//! Request and response bodies are streamed, not buffered. For a WebSocket upgrade the client gets the
//! upstream's 101 and bytes are then copied between the two connections. An upload, a streamed response or a WebSocket
//! is closed when its credential stops being valid, which is checked every [`RECHECK_EVERY`].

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
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio_util::sync::CancellationToken;

use crate::front::BehindProxy;
use crate::headers::{self, Blocked, Forwarding};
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
    /// `upstream.behind_proxy`: whose header has the client's address
    behind: Option<BehindProxy>,
    /// the request headers that the configuration removes
    blocked: Arc<Blocked>,
}

pub struct Outgoing<'a> {
    pub peer: SocketAddr,
    pub proto: &'a str,
    pub host: &'a str,
    /// the path and query to send: normalized, `auth` removed
    pub path_and_query: &'a str,
    pub jwt: Option<String>,
    pub traceparent: Option<String>,
    pub recheck: Option<Recheck>,
}

/// A plain-text error response from nauth itself, not from the upstream, with `Cache-Control: no-store` and
/// `X-Content-Type-Options: nosniff`.
fn error(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut r = Response::new(Body::from(msg));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

impl Proxy {
    /// A proxy to `upstreams`.
    ///
    /// # Arguments
    /// * `timeout` - bounds the wait for the upstream's response headers, not for the body
    /// * `idle_timeout` - how long an idle connection to the upstream is kept for another request
    /// * `websockets` - whether a WebSocket upgrade is passed on; without it one gets a 403
    /// * `behind` - the proxy whose header has the client's address, if there is one in front of nauth
    /// * `blocked` - the request headers that the configuration removes
    pub fn new(
        upstreams: Arc<Upstreams>,
        timeout: Duration,
        idle_timeout: Duration,
        websockets: bool,
        behind: Option<BehindProxy>,
        blocked: Blocked,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(idle_timeout)
            // without a timer an idle connection stays open until the next request
            .pool_timer(TokioTimer::new())
            .build(connector);
        Self { client, upstreams, timeout, websockets, behind, blocked: Arc::new(blocked) }
    }

    /// The targets this proxy forwards to.
    pub fn upstreams(&self) -> &Arc<Upstreams> {
        &self.upstreams
    }

    /// Sends `req` to the next healthy target and returns its response. [`headers::to_upstream`] rewrites the
    /// request headers and [`headers::to_client`] the response headers.
    /// Returns 503 when no target is healthy, 504 when the upstream does not answer in time, 502 when the
    /// request fails, and 403 for a WebSocket upgrade when `upstream.websockets` is off.
    pub async fn forward(&self, mut req: Request<Body>, out: Outgoing<'_>) -> Response<Body> {
        let websocket = headers::is_websocket_upgrade(req.method(), req.version(), req.headers());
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
        *req.uri_mut() = uri;
        // the upstream sees HTTP/1.1 whatever the client spoke
        *req.version_mut() = http::Version::HTTP_11;
        let f = Forwarding {
            proto: out.proto,
            host: out.host,
            peer: out.peer,
            behind: self.behind,
            jwt: out.jwt.as_deref(),
            traceparent: out.traceparent.as_deref(),
            websocket,
            blocked: &self.blocked,
        };
        headers::to_upstream(req.headers_mut(), &f);
        if let Ok(v) = HeaderValue::from_str(out.host) {
            req.headers_mut().insert(header::HOST, v);
        }

        // the client may go on sending after the response has ended, so the body is rechecked by itself
        let req = req.map(|body| rechecked(body, out.recheck.as_ref()));

        let resp = match tokio::time::timeout(self.timeout, self.client.request(req)).await {
            Err(_) => {
                return error(StatusCode::GATEWAY_TIMEOUT, "the upstream did not answer in time\n");
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "the upstream request failed");
                return error(StatusCode::BAD_GATEWAY, "the upstream request failed\n");
            }
            Ok(Ok(r)) => r,
        };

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
        headers::to_client(&mut parts.headers, false);
        Response::from_parts(parts, rechecked(Body::new(body), out.recheck.as_ref()))
    }
}

/// Hands the client the upstream's 101 and joins the two upgraded connections. `permit` is held until the tunnel
/// closes.
fn splice(
    mut resp: Response<hyper::body::Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
    recheck: Option<Recheck>,
    permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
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

/// `body`, failing once `recheck` says that its credential is no longer valid. An empty body is returned as it is.
fn rechecked(body: Body, recheck: Option<&Recheck>) -> Body {
    match recheck {
        Some(recheck) if !http_body::Body::is_end_stream(&body) => Body::new(Rechecked::new(body, recheck.clone())),
        _ => body,
    }
}

/// A request or response body that fails once its credential stops being valid. It fails rather than ends, so the
/// upstream, or the client and any cache in between, see a body that was cut short, not a complete one.
struct Rechecked {
    inner: Body,
    canceled: Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
    _guard: tokio_util::sync::DropGuard,
}

impl Rechecked {
    /// Wraps `inner` and starts a task that calls `recheck` every [`RECHECK_EVERY`]. Dropping the body stops the task.
    fn new(inner: Body, recheck: Recheck) -> Self {
        let canceled = CancellationToken::new();
        let done = CancellationToken::new();
        let c = canceled.clone();
        let d = done.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
            loop {
                tokio::select! {
                    () = d.cancelled() => return,
                    _ = tick.tick() => {
                        if !recheck().await {
                            tracing::info!("ending a body: its credential is no longer valid");
                            c.cancel();
                            return;
                        }
                    }
                }
            }
        });
        Self { inner, canceled: Box::pin(canceled.cancelled_owned()), _guard: done.drop_guard() }
    }
}

impl http_body::Body for Rechecked {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        // polled first, so a cancellation wakes this body as well as data arriving does
        if self.canceled.as_mut().poll(cx).is_ready() {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A body that is still open is cut off at the first recheck that fails, and one that is empty has no recheck.
    #[tokio::test(start_paused = true)]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn an_open_body_ends_with_its_credential() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        // valid once, and then not
        let recheck: Recheck = Arc::new(move || {
            let before = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move { before == 0 })
        });
        let open = || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let began = tokio::time::Instant::now();
        let read = axum::body::to_bytes(rechecked(open(), Some(&recheck)), 10);
        tokio::time::timeout(Duration::from_hours(1), read).await.expect("the body goes on").unwrap_err();
        assert_eq!(began.elapsed().as_secs(), 2 * RECHECK_EVERY.as_secs());

        let empty = rechecked(Body::empty(), Some(&recheck));
        assert!(http_body::Body::is_end_stream(&empty));
        tokio::time::sleep(2 * RECHECK_EVERY).await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 2, "nothing to recheck");
        let endless = tokio::time::timeout(Duration::from_hours(1), axum::body::to_bytes(rechecked(open(), None), 10));
        endless.await.expect_err("a request with no credential has nothing to recheck");
    }
}
