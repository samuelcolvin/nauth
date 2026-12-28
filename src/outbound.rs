//! Spans for the HTTP requests nauth sends: to Google and GitHub, to the upstream, to a cloud object store, and for
//! `pages.favicon`. The exports of the spans themselves have none.
//!
//! [`Http`] sends a request with `reqwest`, and [`Connector`] gives `object_store` a client that does the same.
//! `proxy::Proxy` sends its own requests and uses [`span`], [`answered`], [`failed`] and [`Recorded`].
//!
//! A span has the method, the server, the path and the status. It never has the query, a header or the text of an
//! error, which can hold a credential. With `otel.record_http_bodies` it also has the bodies, as `render` writes them:
//! the values of fields that hold a secret are masked (`sensitive`), and a body of nauth's own requests that cannot
//! be masked is left out.

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
use object_store::ClientOptions;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpResponseBody, HttpService,
    ReqwestConnector,
};
use reqwest::ResponseBuilderExt as _;
use tracing::{Instrument as _, Span};

/// The most of one body that is kept in memory and recorded.
pub const BODY_MAX: usize = 256 * 1024;

/// Whose bodies a request carries, which decides what happens to one that cannot be masked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// nauth's own requests, whose bodies hold client secrets, tokens and credentials: left out
    Own,
    /// a request passed on to the application: recorded when it is text
    Application,
}

/// Opens the span of one request, as a child of the current span.
///
/// # Arguments
/// * `path` - the path without the query, or a template of it when the path names a person
pub fn span(method: &Method, host: &str, port: Option<u16>, path: &str) -> Span {
    tracing::info_span!(
        "http request",
        otel.name = %format!("{method} {host}{path}"),
        otel.kind = "client",
        otel.status_code = tracing::field::Empty,
        http.request.method = %method,
        server.address = host,
        server.port = port,
        url.path = path,
        http.response.status_code = tracing::field::Empty,
        error.type = tracing::field::Empty,
        http.request.body.text = tracing::field::Empty,
        http.request.body.note = tracing::field::Empty,
        http.response.body.text = tracing::field::Empty,
        http.response.body.note = tracing::field::Empty,
    )
}

/// Records the status of the response. A 5xx marks the span as an error. A 4xx does not: a record that is not in the
/// store is a 404, and one that changed since it was read a 412.
pub fn answered(span: &Span, status: StatusCode) {
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
}

/// Records that no response came. `kind` is `timeout`, `connect` or `other`, and not the error's text, which can
/// have the URL with its query.
pub fn failed(span: &Span, kind: &'static str) {
    span.record("error.type", kind);
    span.record("otel.status_code", "ERROR");
}

/// The `reqwest` client for nauth's own requests, which sends each one in a span.
#[derive(Clone)]
pub struct Http {
    client: reqwest::Client,
    record_http_bodies: bool,
}

impl Http {
    /// Wraps `client`. `record_http_bodies` is `otel.record_http_bodies`.
    pub fn new(client: reqwest::Client, record_http_bodies: bool) -> Self {
        Self { client, record_http_bodies }
    }

    /// A GET request, to give to [`Http::send`].
    pub fn get(&self, url: &str) -> reqwest::RequestBuilder {
        self.client.get(url)
    }

    /// A POST request, to give to [`Http::send`].
    pub fn post(&self, url: &str) -> reqwest::RequestBuilder {
        self.client.post(url)
    }

    /// Sends `request` in a span, which has `path` in place of the URL's path when it is given.
    /// The span ends when the response's headers arrive, or with `record_http_bodies` when its body has been read.
    pub async fn send(
        &self,
        request: reqwest::RequestBuilder,
        path: Option<&str>,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let request = request.build()?;
        let url = request.url();
        let host = url.host_str().unwrap_or_default();
        let span = span(request.method(), host, url.port_or_known_default(), path.unwrap_or(url.path()));
        if self.record_http_bodies
            && let Some(body) = request.body().and_then(reqwest::Body::as_bytes)
        {
            Capture::new(&span, Side::Request, Content::Own, request.headers()).whole(body);
        }
        match self.client.execute(request).instrument(span.clone()).await {
            Ok(r) => {
                answered(&span, r.status());
                Ok(if self.record_http_bodies { recorded(r, &span) } else { r })
            }
            Err(e) => {
                failed(&span, reqwest_failure(&e));
                Err(e)
            }
        }
    }
}

/// The kind of a `reqwest` error, for [`failed`].
fn reqwest_failure(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else {
        "other"
    }
}

/// `r` with a body that is recorded on `span` as it is read. It keeps the status, the headers and the URL.
fn recorded(r: reqwest::Response, span: &Span) -> reqwest::Response {
    let url = r.url().clone();
    let (parts, body) = http::Response::from(r).into_parts();
    let capture = Capture::new(span, Side::Response, Content::Own, &parts.headers);
    let body = reqwest::Body::wrap(Recorded::new(body, capture));
    // the URL is an extension that only the builder can set
    let mut with_url = http::Response::new(());
    if let Ok(built) = http::Response::builder().url(url).body(()) {
        with_url = built;
    }
    let mut out = with_url.map(|()| body);
    *out.status_mut() = parts.status;
    *out.version_mut() = parts.version;
    *out.headers_mut() = parts.headers;
    out.into()
}

/// Makes the HTTP client of a cloud object store, which sends each request in a span. A request that
/// `object_store` retries has a span for each attempt.
#[derive(Debug)]
pub struct Connector {
    /// `otel.record_http_bodies`
    pub record_http_bodies: bool,
}

impl HttpConnector for Connector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let inner = ReqwestConnector::default().connect(options)?;
        Ok(HttpClient::new(StoreHttp { inner, record_http_bodies: self.record_http_bodies }))
    }
}

/// The client that [`Connector`] makes.
#[derive(Debug)]
struct StoreHttp {
    inner: HttpClient,
    record_http_bodies: bool,
}

impl StoreHttp {
    /// Sends `request` in a span.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let uri = request.uri();
        let span = span(request.method(), uri.host().unwrap_or_default(), uri.port_u16(), uri.path());
        if self.record_http_bodies {
            let mut capture = Capture::new(&span, Side::Request, Content::Own, request.headers());
            // a clone shares the bytes, and the body it is read from is in memory
            let mut body = request.body().clone();
            while let Some(Ok(frame)) = body.frame().await {
                frame.data_ref().into_iter().for_each(|data| capture.push(data));
            }
            capture.finish();
        }
        match self.inner.execute(request).instrument(span.clone()).await {
            Ok(r) => {
                answered(&span, r.status());
                Ok(if self.record_http_bodies {
                    let capture = Capture::new(&span, Side::Response, Content::Own, r.headers());
                    r.map(|body| HttpResponseBody::new(Recorded::new(body, capture)))
                } else {
                    r
                })
            }
            Err(e) => {
                failed(
                    &span,
                    match e.kind() {
                        HttpErrorKind::Timeout => "timeout",
                        HttpErrorKind::Connect => "connect",
                        _ => "other",
                    },
                );
                Err(e)
            }
        }
    }
}

impl HttpService for StoreHttp {
    // what `async_trait` makes of `async fn call`, which is how the trait declares it
    fn call<'a, 'b>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'b>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(self.send(request))
    }
}

/// Which of a request's two bodies a [`Capture`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Request,
    Response,
}

impl Side {
    /// The attributes for the body's text and for the note on it. `logfire` for Python uses the first for httpx.
    fn attributes(self) -> (&'static str, &'static str) {
        match self {
            Self::Request => ("http.request.body.text", "http.request.body.note"),
            Self::Response => ("http.response.body.text", "http.response.body.note"),
        }
    }
}

/// How much of a body a [`Capture`] has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Extent {
    Whole,
    /// the first [`BODY_MAX`] bytes of a longer one
    Start,
    /// what came before the body failed or was dropped
    CutShort,
}

/// Collects a body's bytes, up to [`BODY_MAX`], and records them on the span when dropped.
/// It keeps the span open until then.
pub struct Capture {
    span: Span,
    side: Side,
    content: Content,
    /// `Content-Type` is `application/x-www-form-urlencoded`
    form: bool,
    /// `Content-Encoding` is set, so the bytes are compressed
    encoded: bool,
    bytes: Vec<u8>,
    extent: Extent,
}

impl Capture {
    /// An empty capture for the body that `headers` describe.
    pub fn new(span: &Span, side: Side, content: Content, headers: &HeaderMap) -> Self {
        let kind = headers.get(header::CONTENT_TYPE).map_or(&[][..], |v| v.as_bytes());
        let kind = kind.split(|b| *b == b';').next().unwrap_or_default().trim_ascii();
        Self {
            span: span.clone(),
            side,
            content,
            form: kind.eq_ignore_ascii_case(b"application/x-www-form-urlencoded"),
            encoded: headers.contains_key(header::CONTENT_ENCODING),
            bytes: Vec::new(),
            extent: Extent::CutShort,
        }
    }

    /// Adds `data`, as far as it fits.
    fn push(&mut self, data: &[u8]) {
        let fits = data.len().min(BODY_MAX - self.bytes.len());
        self.bytes.extend_from_slice(&data[..fits]);
        if fits < data.len() {
            self.extent = Extent::Start;
        }
    }

    /// Records the body, which has ended.
    fn finish(mut self) {
        if self.extent == Extent::CutShort {
            self.extent = Extent::Whole;
        }
    }

    /// Records `body`, which is all of it.
    fn whole(mut self, body: &[u8]) {
        self.push(body);
        self.finish();
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let (text, note) = if self.encoded && !self.bytes.is_empty() {
            (None, Some("not recorded: compressed"))
        } else {
            render(self.content, self.form, &self.bytes, self.extent)
        };
        let (text_attribute, note_attribute) = self.side.attributes();
        if let Some(text) = text {
            self.span.record(text_attribute, &*text);
        }
        if let Some(note) = note {
            self.span.record(note_attribute, note);
        }
    }
}

/// What the span gets for a body: its text, and a note when that is not all of it. JSON and forms are recorded with
/// their secrets masked ([`mask`]), which needs the whole body. Any other body, or part of one, is recorded as it is
/// for [`Content::Application`], and left out for [`Content::Own`].
fn render(content: Content, form: bool, bytes: &[u8], extent: Extent) -> (Option<Cow<'_, str>>, Option<&'static str>) {
    let masked = if extent == Extent::Whole { mask(form, bytes) } else { None };
    if bytes.is_empty() {
        (None, (extent == Extent::CutShort).then_some("not recorded: it was not read to the end"))
    } else if let Some(masked) = masked {
        (Some(Cow::Owned(masked)), None)
    } else if content == Content::Own {
        let why = match extent {
            Extent::Whole => "not recorded: neither JSON nor a form",
            Extent::Start => "not recorded: longer than 256 KiB",
            Extent::CutShort => "not recorded: it was not read to the end",
        };
        (None, Some(why))
    } else {
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => Some(text),
            // the end of a part can be in the middle of a character
            Err(e) if extent != Extent::Whole && e.error_len().is_none() => {
                std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()
            }
            Err(_) => None,
        };
        let note = match (text, extent) {
            (None, _) => Some("not recorded: not text"),
            (_, Extent::Whole) => None,
            (_, Extent::Start) => Some("only the first 256 KiB"),
            (_, Extent::CutShort) => Some("only what was read"),
        };
        (text.map(Cow::Borrowed), note)
    }
}

/// A JSON object or array, or with `form` a URL-encoded form, written again with `***` for the value of every
/// [`sensitive`] field. `None` when `bytes` is neither. A JSON string alone is not enough: it can be a token.
fn mask(form: bool, bytes: &[u8]) -> Option<String> {
    if form {
        let mut out = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in url::form_urlencoded::parse(bytes) {
            out.append_pair(&name, if sensitive(&name) { "***" } else { &value });
        }
        Some(out.finish())
    } else {
        let mut value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        (value.is_object() || value.is_array()).then(|| {
            mask_json(&mut value);
            value.to_string()
        })
    }
}

/// Replaces the value of every [`sensitive`] field in `value`, at any depth.
fn mask_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, value) in fields {
                if sensitive(name) {
                    *value = "***".into();
                } else {
                    mask_json(value);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(mask_json),
        _ => {}
    }
}

/// Whether a field with this name can hold a secret, whatever the case. It covers the fields of the providers' token
/// endpoints (`client_secret`, `code`, `code_verifier`, `refresh_token`), of nauth's records (`hash`, `sealed`), of the
/// credentials a cloud gives its machines, and the usual names in an application, such as `password`.
fn sensitive(name: &str) -> bool {
    const PARTS: [&str; 17] = [
        "secret",
        "token",
        "password",
        "passwd",
        "credential",
        "assertion",
        "verifier",
        "private",
        "sealed",
        "hash",
        "signature",
        "authorization",
        "cookie",
        "session",
        "jwt",
        "apikey",
        "accesskey",
    ];
    // `api_key`, `api-key` and `apiKey` are one name
    let name: String = name.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
    matches!(name.as_str(), "code" | "key" | "pwd" | "otp") || PARTS.iter().any(|part| name.contains(part))
}

/// A body that is recorded as it is read. The bytes, the frames and the size hint are those of `inner`.
pub struct Recorded<B> {
    inner: B,
    /// `None` once the body has been recorded
    capture: Option<Capture>,
}

impl<B: Body> Recorded<B> {
    /// Records `inner` with `capture`.
    pub fn new(inner: B, capture: Capture) -> Self {
        // nobody has to read a body that is empty
        let capture = if inner.is_end_stream() {
            capture.finish();
            None
        } else {
            Some(capture)
        };
        Self { inner, capture }
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for Recorded<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(mut capture) = self.capture.take() {
            if let Some(Ok(frame)) = &frame
                && let Some(data) = frame.data_ref()
            {
                capture.push(data);
            }
            // a body that is longer is recorded now, so that a stream does not keep the span open
            if frame.is_none() || self.inner.is_end_stream() || capture.extent == Extent::Start {
                capture.finish();
            } else if !matches!(frame, Some(Err(_))) {
                self.capture = Some(capture);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The text and the note that a whole body gets.
    fn whole(content: Content, form: bool, body: &str) -> (Option<String>, Option<&'static str>) {
        let (text, note) = render(content, form, body.as_bytes(), Extent::Whole);
        (text.map(Cow::into_owned), note)
    }

    #[test]
    fn masks_the_fields_that_hold_secrets() {
        for name in [
            "client_secret",
            "code",
            "code_verifier",
            "refresh_token",
            "id_token",
            "hash",
            "secret_hash",
            "sealed",
            "private_sealed",
            "SecretAccessKey",
            "accessKeyId",
            "Password",
            "api-key",
            "key",
            "pwd",
            "otp",
            "sessionId",
            "client_assertion",
            "Set-Cookie",
            "passwd",
            "credentials",
            "x-signature",
            "Authorization",
            "jwt",
        ] {
            assert!(sensitive(name), "{name}");
        }
        for name in ["email", "login", "error", "grant_type", "code_challenge", "keys", "kid", "state", "name", ""] {
            assert!(!sensitive(name), "{name}");
        }
        for content in [Content::Own, Content::Application] {
            let json = r#"{"a":[{"access_token":"zzqq","n":1}],"code":{"x":"zzqq"},"email":"ada@example.com"}"#;
            let want = r#"{"a":[{"access_token":"***","n":1}],"code":"***","email":"ada@example.com"}"#;
            assert_eq!(whole(content, false, json), (Some(want.into()), None));
            let form = "grant_type=refresh_token&refresh_token=zz%71q&client_id=a%20b";
            let want = "grant_type=refresh_token&refresh_token=***&client_id=a+b";
            assert_eq!(whole(content, true, form), (Some(want.into()), None));
            // a name given twice in one object does not hide the first value
            let twice = whole(content, false, r#"{"a":{"token":"zzqq"},"a":1}"#).0.unwrap();
            assert!(!twice.contains("zzqq"), "{twice}");
        }
    }

    /// A body that cannot be masked is left out of nauth's own requests, and recorded for the application.
    #[test]
    fn bodies_that_cannot_be_masked() {
        use Content::{Application, Own};
        let neither = Some("not recorded: neither JSON nor a form");
        for body in ["<Secret>zzqq</Secret>", "\"zzqq\"", "code=zzqq"] {
            assert_eq!(whole(Own, false, body), (None, neither), "{body}");
            assert_eq!(whole(Application, false, body), (Some(body.into()), None));
        }
        let json = br#"{"token":"zzqq"}"#;
        for (extent, own, application) in [
            (Extent::Start, "not recorded: longer than 256 KiB", "only the first 256 KiB"),
            (Extent::CutShort, "not recorded: it was not read to the end", "only what was read"),
        ] {
            assert_eq!(render(Own, false, json, extent), (None, Some(own)));
            let (text, note) = render(Application, false, json, extent);
            assert_eq!((text.unwrap().as_bytes(), note), (&json[..], Some(application)));
        }
        assert_eq!(whole(Own, false, ""), (None, None));
        assert_eq!(whole(Application, true, ""), (None, None));
        // nothing was read of a body that is not empty
        let unread = (None, Some("not recorded: it was not read to the end"));
        assert_eq!(render(Own, false, b"", Extent::CutShort), unread);
        assert_eq!(render(Application, false, b"", Extent::CutShort), unread);
    }

    /// A part of a body can end in the middle of a character. Bytes that are not UTF-8 are left out.
    #[test]
    fn text_and_other_bytes() {
        let cut = &"é€".as_bytes()[..4];
        assert_eq!(render(Content::Application, false, cut, Extent::Start).0.as_deref(), Some("é"));
        let not_text = (None, Some("not recorded: not text"));
        assert_eq!(render(Content::Application, false, cut, Extent::Whole), not_text);
        assert_eq!(render(Content::Application, false, b"a\xffb", Extent::Start), not_text);
    }

    /// The wrapped body says how long it is and when it has ended, which hyper reads to send `Content-Length`.
    #[test]
    fn a_recorded_body_is_described_as_it_was() {
        let capture = Capture::new(&Span::none(), Side::Request, Content::Own, &HeaderMap::new());
        let mut body = Recorded::new(http_body_util::Full::new(Bytes::from_static(b"abc")), capture);
        assert_eq!((body.size_hint().exact(), body.is_end_stream()), (Some(3), false));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else { panic!("no frame") };
        assert_eq!(frame.into_data().unwrap(), "abc");
        assert_eq!((body.size_hint().exact(), body.is_end_stream()), (Some(0), true));
    }

    #[test]
    fn keeps_no_more_than_the_limit() {
        let mut c = Capture::new(&Span::none(), Side::Request, Content::Own, &HeaderMap::new());
        c.push(&vec![b'a'; BODY_MAX - 1]);
        c.push(b"b");
        assert_eq!((c.bytes.len(), c.extent), (BODY_MAX, Extent::CutShort));
        c.push(b"");
        assert_eq!(c.extent, Extent::CutShort);
        c.push(b"cd");
        assert_eq!((c.bytes.len(), c.extent, c.bytes.last()), (BODY_MAX, Extent::Start, Some(&b'b')));
    }
}
