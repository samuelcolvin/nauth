//! Authenticates a proxied request.
//!
//! [`Auth::proxy`] takes the credential from `Authorization: Bearer`, the `auth` query parameter or the session
//! cookie, and [`Auth::check`] validates it against its record in the store. A request with a valid credential
//! is forwarded with an identity JWT. Without one, an open path is forwarded anonymously, a browser navigation
//! is redirected to the login page, and anything else gets a 401.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};

use crate::headers;
use crate::identity::{Identity, Signer, Via};
use crate::keys::{Key, Kind};
use crate::model::{Cred, User, now};
use crate::ops::{Ops, Presented};
use crate::recheck::Inactive;
use crate::server::{App, plain};

/// Where a key was presented. Each place accepts only some kinds, so a link cannot be used as a bearer token,
/// nor a session key in a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Bearer,
    Query,
    Cookie,
}

impl Source {
    /// Whether a key of `kind` is accepted from this place: tokens and access tokens as a bearer, links in the query,
    /// sessions in the cookie.
    fn accepts(self, kind: Kind) -> bool {
        match self {
            Source::Bearer => matches!(kind, Kind::Token | Kind::Access),
            Source::Query => kind == Kind::Link,
            Source::Cookie => kind == Kind::Session,
        }
    }
}

pub struct Auth {
    pub ops: Ops,
    pub signer: Arc<Signer>,
    /// asks a user's sign-in providers about them again; `None` where nothing signs in, as in the CLI
    pub recheck: Option<Arc<crate::recheck::Rechecker>>,
}

/// The `Bearer` credential in `Authorization`, if that is the scheme used.
pub fn bearer(h: &HeaderMap) -> Option<&str> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Whether a token's or a link's record allows this request.
/// The path must equal the record's `path`, or be under it when `prefix` is set, and the method must be one of
/// `methods`, or GET or HEAD when it lists none. Only a token may have no `path`, and then every path is allowed, and
/// every method unless it lists some. A link with no `path` allows nothing.
pub fn covers(cred: &Cred, path: &str, method: &Method) -> bool {
    let anywhere = cred.path.is_none() && cred.kind == Kind::Token.as_str();
    let path_ok = cred.path.as_deref().map_or(anywhere, |p| {
        path == p
            || (cred.prefix && path.strip_prefix(p.trim_end_matches('/')).is_some_and(|rest| rest.starts_with('/')))
    });
    let method_ok = if cred.methods.is_empty() {
        anywhere || *method == Method::GET || *method == Method::HEAD
    } else {
        cred.methods.iter().any(|m| m.eq_ignore_ascii_case(method.as_str()))
    };
    path_ok && method_ok
}

impl Auth {
    /// Checks a presented key: its record, its hash, its expiry, its owner. `None` is invalid, whatever the
    /// reason, so a caller learns nothing about which part failed.
    ///
    /// # Arguments
    /// * `presented` - the key as the client sent it
    /// * `source` - where the client sent it, which limits the kinds accepted
    /// * `path`, `method` - the request's path and method, compared with the limits of a token or a link ([`covers`])
    pub async fn check(&self, presented: &str, source: Source, path: &str, method: &Method) -> Option<Identity> {
        self.check_with(presented, source, path, method, false).await
    }

    /// [`Auth::check`], reading the credential and its user from the store itself and not from the cache.
    /// For a step that issues a new credential: a session another instance revoked seconds ago must not count.
    pub async fn check_fresh(&self, presented: &str, source: Source, path: &str, method: &Method) -> Option<Identity> {
        self.check_with(presented, source, path, method, true).await
    }

    /// The check behind [`Auth::check`] and [`Auth::check_fresh`]. `fresh` reads past the cache.
    async fn check_with(
        &self,
        presented: &str,
        source: Source,
        path: &str,
        method: &Method,
        fresh: bool,
    ) -> Option<Identity> {
        let key = Key::parse(presented).filter(|key| source.accepts(key.kind))?;
        let Presented { cred, revocations, user } = match self.ops.presented(&key, fresh).await {
            Ok(found) => found?,
            Err(e) => {
                tracing::error!(error = %e, "reading a credential failed");
                return None;
            }
        };
        if cred.expired(now()) {
            return None;
        }
        let user = match (user, &cred.user_id) {
            (Some((user, _)), _) => Some(self.confirm(user).await.ok()?),
            (None, Some(id)) => Some(self.holder(id, revocations, fresh).await.ok()?),
            (None, None) => None,
        };
        match key.kind {
            Kind::Session => Some(Identity {
                user: Some(user?),
                client_id: "nauth-session".into(),
                via: Via::Session,
                link: None,
                scopes: vec![],
            }),
            Kind::Token | Kind::Link if covers(&cred, path, method) => {
                let (client_id, via, link) = if key.kind == Kind::Link {
                    ("nauth-link", Via::Link, cred.data)
                } else {
                    ("nauth-token", Via::Token, None)
                };
                Some(Identity { user: Some(user?), client_id: client_id.into(), via, link, scopes: vec![] })
            }
            Kind::Access => {
                let client_id = cred.client_id.clone()?;
                // the client must still exist: deleting it ends its tokens
                self.ops.client(&client_id).await.ok()??;
                Some(Identity {
                    user,
                    client_id: client_id.into(),
                    via: Via::Oauth,
                    link: None,
                    scopes: cred.scopes.clone(),
                })
            }
            _ => None,
        }
    }

    /// The user who holds a key, if [`Auth::confirmed_user`] gives them and the key still works for them.
    ///
    /// # Arguments
    /// * `revocations` - for a key of an OAuth grant, [`User::revocations`] when the grant was made. Another number in
    ///   the user's record means that the user's grants were ended since.
    pub async fn holder(&self, id: &str, revocations: Option<u64>, fresh: bool) -> Result<User, Inactive> {
        let user = self.confirmed_user(id, fresh).await?;
        let user = match revocations {
            // the grant was made after this instance read the user
            Some(made) if made > user.revocations && !fresh => self.confirmed_user(id, true).await?,
            _ => user,
        };
        if revocations.is_none_or(|made| made == user.revocations) { Ok(user) } else { Err(Inactive::Ended) }
    }

    /// The user with that id, if the record exists, is active, and a provider they signed in with still confirms
    /// them ([`crate::recheck::Rechecker::confirm`]); otherwise whether that is final. A store error is logged and
    /// gives [`Inactive::Unknown`].
    /// `fresh` reads the store itself, not the cache.
    pub async fn confirmed_user(&self, id: &str, fresh: bool) -> Result<User, Inactive> {
        let path = User::path(id);
        let read = if fresh {
            self.ops.store.get_fresh::<User>(&path).await.map(|found| found.map(|(u, _)| u))
        } else {
            self.ops.store.get(&path).await
        };
        match read {
            Ok(Some(user)) => self.confirm(user).await,
            Ok(None) => Err(Inactive::Ended),
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                Err(Inactive::Unknown)
            }
        }
    }

    /// What [`Auth::confirmed_user`] does with the user's record once it is read.
    async fn confirm(&self, user: User) -> Result<User, Inactive> {
        match &self.recheck {
            _ if !user.active => Err(Inactive::Ended),
            Some(recheck) => recheck.confirm(&self.ops, user).await,
            None => Ok(user),
        }
    }

    /// The proxied request flow: find the credential, check it, then forward, refuse or send to sign in.
    pub async fn proxy(self: Arc<Self>, app: &App, req: Request<Body>, peer: SocketAddr) -> Response<Body> {
        let path = req.uri().path().to_string();
        let (query, auth_params) = headers::split_auth_param(req.uri().query());
        let path_and_query = match &query {
            Some(q) => Cow::Owned(format!("{path}?{q}")),
            None => Cow::Borrowed(path.as_str()),
        };
        let bearer = bearer(req.headers()).map(str::to_string);
        if auth_params.len() > 1 {
            return plain(StatusCode::BAD_REQUEST, "bad request: more than one auth parameter");
        }
        if bearer.is_some() && !auth_params.is_empty() {
            // RFC 6750 section 2: one method per request
            return plain(StatusCode::BAD_REQUEST, "bad request: both an Authorization header and an auth parameter");
        }
        let cookie = headers::session_cookie(req.headers()).map(Cow::into_owned);
        let presented = match (bearer, auth_params.into_iter().next(), cookie) {
            (Some(b), _, _) => Some((b, Source::Bearer)),
            (None, Some(a), _) => Some((a, Source::Query)),
            (None, None, Some(c)) => Some((c, Source::Cookie)),
            (None, None, None) => None,
        };
        let method = req.method().clone();
        let mut clear_cookie = false;
        if let Some((key, source)) = presented {
            match self.check(&key, source, &path, &method).await {
                Some(id) if !id.scopes.is_empty() => {
                    // a scoped token is for nauth's own API, never for the upstream
                    tracing::info!(client = %id.client_id, "a scoped token was refused by the proxy");
                    return unauthorized(app, Some("invalid_token"));
                }
                Some(id) => return self.forward(app, req, peer, &path_and_query, &path, key, source, id).await,
                // a stale session is treated as no session (and cleared), so an old cookie does not break
                // open pages or stop a browser being sent to sign in
                None if source == Source::Cookie => clear_cookie = true,
                None => return unauthorized(app, Some("invalid_token")),
            }
        }
        let mut resp = if app.config.access.is_open(&path) {
            crate::server::forward(app, req, peer, &path_and_query, None, None).await
        } else if is_navigation(&req) {
            redirect_to_login(app, &path_and_query)
        } else {
            unauthorized(app, None)
        };
        if clear_cookie {
            resp.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_COOKIE));
            // the response may be cacheable, and a cache that kept this header with it would sign out
            // everyone it served the response to
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        resp
    }

    /// Forwards an authenticated request with a signed identity JWT. Sets `Cache-Control: private` on the response
    /// unless the upstream set `Cache-Control` itself, and on a link's response unless the upstream's value
    /// already keeps it out of shared caches.
    /// Returns 403 for a cookie-authenticated unsafe method or WebSocket upgrade that the browser says came from
    /// another origin.
    ///
    /// # Arguments
    /// * `path_and_query` - the target to send, with the `auth` parameter removed
    /// * `path` - the request path, kept to recheck a link
    /// * `key`, `source` - the presented key and where it was sent, kept to recheck the key every minute
    /// * `id` - the identity the key resolved to
    #[allow(clippy::too_many_arguments)]
    async fn forward(
        self: Arc<Self>,
        app: &App,
        req: Request<Body>,
        peer: SocketAddr,
        path_and_query: &str,
        path: &str,
        key: String,
        source: Source,
        id: Identity,
    ) -> Response<Body> {
        // SameSite=Lax still sends the cookie with a form post from a sibling subdomain, and a WebSocket is not
        // subject to CORS, so a page there could otherwise act on the application as the signed-in user
        let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
        if source == Source::Cookie
            && (unsafe_method || headers::is_websocket_upgrade(req.method(), req.headers()))
            && from_another_origin(req.headers(), &app.config.site.origin)
        {
            return plain(StatusCode::FORBIDDEN, "forbidden: a request from another origin");
        }
        let span = tracing::Span::current();
        span.record("enduser.id", id.sub());
        span.record("nauth.via", id.via.as_str());
        let jwt = match self.signer.sign(&id).await {
            Ok(j) => j,
            Err(e) => {
                tracing::error!(error = %e, "signing the identity JWT failed");
                return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };
        let auth = self.clone();
        let (p, m) = (path.to_string(), req.method().clone());
        let recheck: crate::proxy::Recheck = Arc::new(move || {
            let (auth, key, p, m) = (auth.clone(), key.clone(), p.clone(), m.clone());
            Box::pin(async move { auth.check(&key, source, &p, &m).await.is_some() })
        });
        let via = id.via;
        let mut resp = crate::server::forward(app, req, peer, path_and_query, Some(jwt), Some(recheck)).await;
        // a response for one person must not be kept by a shared cache in front of nauth and served to others,
        // unless the application says otherwise
        if !resp.headers().contains_key(header::CACHE_CONTROL) {
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
        }
        if via == Via::Link {
            // the key is in the URL, which is what a shared cache stores a response under: a cached copy would
            // be served to that URL after the link expires or is revoked
            if shared_cacheable(resp.headers()) {
                resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
            }
            // and do not let it leak to other sites through Referer
            resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        }
        resp
    }
}

/// Whether `Cache-Control` lets a shared cache store the response: it has neither `private` nor `no-store`.
fn shared_cacheable(h: &HeaderMap) -> bool {
    !h.get_all(header::CACHE_CONTROL).iter().flat_map(|v| v.as_bytes().split(|b| *b == b',')).any(|d| {
        let d = d.trim_ascii();
        d.eq_ignore_ascii_case(b"no-store")
            || d.eq_ignore_ascii_case(b"private")
            || d.get(..8).is_some_and(|start| start.eq_ignore_ascii_case(b"private="))
    })
}

pub const CLEAR_COOKIE: &str = "__Host-nauth=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax";

/// A browser loading a page in a tab or window: `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`.
/// A `fetch`, an XHR, a stylesheet, an image or a script sends another mode or destination, and so does an
/// `<iframe>`, which could not show the login page: that page refuses to be framed.
pub fn is_navigation<B>(req: &Request<B>) -> bool {
    let h = req.headers();
    req.method() == Method::GET
        && h.get("sec-fetch-mode").is_some_and(|v| v == "navigate")
        && h.get("sec-fetch-dest").is_some_and(|v| v == "document")
}

/// Whether a browser says the request came from a page on another origin. A request with neither `Sec-Fetch-Site`
/// nor `Origin` was not made by a web page, so another site cannot have sent it.
fn from_another_origin(h: &HeaderMap, origin: &str) -> bool {
    (h.contains_key("sec-fetch-site") || h.contains_key(header::ORIGIN)) && !crate::login::same_origin(h, origin)
}

/// A 302 to the login page, with `next` (a path and query) percent-encoded into its `next` parameter.
pub fn redirect_to_login(app: &App, next: &str) -> Response<Body> {
    let next = percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC);
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(&format!("{}?next={next}", app.config.paths.login)) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A plain text 401 with the pointer to the protected resource metadata (RFC 9728 section 5.1) that starts an OAuth
/// flow. The body is `pages.unauthorized_message`, the same text whatever the reason.
/// `error` is added to the challenge as its `error` parameter, such as `invalid_token`.
pub fn unauthorized(app: &App, error: Option<&str>) -> Response<Body> {
    let mut r = plain(StatusCode::UNAUTHORIZED, &app.config.pages.unauthorized_message);
    let metadata = app.config.site.url("/.well-known/oauth-protected-resource");
    let challenge = match error {
        Some(e) => format!("Bearer resource_metadata=\"{metadata}\", error=\"{e}\""),
        None => format!("Bearer resource_metadata=\"{metadata}\""),
    };
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn ids_nauth_did_not_issue_cost_no_store_read() {
        let store = crate::store::Store::memory();
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let signer = Signer::load(store.clone(), secrets.clone(), "https://a.example".into(), Duration::from_secs(60))
            .await
            .unwrap();
        let auth = Auth { ops: Ops::new(store.clone(), secrets.clone()), signer: Arc::new(signer), recheck: None };
        let other = crate::crypto::Secrets::new("another secret that is long enough to use").unwrap();
        let get = Method::GET;

        let before = store.reads();
        for kind in [Kind::Token, Kind::Session, Kind::Link] {
            let forged = Key::generate(kind, &other).unwrap();
            let source = match kind {
                Kind::Token => Source::Bearer,
                Kind::Session => Source::Cookie,
                _ => Source::Query,
            };
            assert!(auth.check(&forged.reveal(), source, "/", &get).await.is_none());
            assert!(!auth.ops.revoke(kind, &forged.id).await.unwrap());
        }
        let forged_client =
            format!("{}{}", crate::model::CLIENT_PREFIX, other.new_id(crate::model::CLIENT_KIND).unwrap());
        assert!(auth.ops.client(&forged_client).await.unwrap().is_none());
        assert_eq!(store.reads(), before, "nothing read for ids another secret made");

        // an id this secret made but that has no record is read once, then remembered as missing
        let unknown = Key::generate(Kind::Token, &secrets).unwrap().reveal();
        assert!(auth.check(&unknown, Source::Bearer, "/", &get).await.is_none());
        assert!(auth.check(&unknown, Source::Bearer, "/", &get).await.is_none());
        assert_eq!(store.reads(), before + 1);
    }

    #[test]
    fn limits_of_links_and_tokens() {
        let mut c = Cred { path: Some("/pages/report.md".into()), ..Cred::default() };
        assert!(covers(&c, "/pages/report.md", &Method::GET));
        assert!(covers(&c, "/pages/report.md", &Method::HEAD));
        assert!(!covers(&c, "/pages/report.md", &Method::POST));
        assert!(!covers(&c, "/pages/report.md/x", &Method::GET));
        assert!(!covers(&c, "/pages/report.mdx", &Method::GET));
        assert!(!covers(&c, "/pages", &Method::GET));
        c.prefix = true;
        c.path = Some("/pages/".into());
        assert!(covers(&c, "/pages/x", &Method::GET));
        assert!(covers(&c, "/pages/", &Method::GET));
        assert!(!covers(&c, "/pagesx", &Method::GET));
        c.path = Some("/pages".into());
        assert!(covers(&c, "/pages/x/y", &Method::GET));
        assert!(!covers(&c, "/pagesx", &Method::GET));
        c.methods = vec!["POST".into()];
        assert!(covers(&c, "/pages/x", &Method::POST));
        assert!(!covers(&c, "/pages/x", &Method::GET));

        // a record with no path: a token is for every path, and a link for none
        let token = Cred { kind: "token".into(), ..Cred::default() };
        assert!(covers(&token, "/", &Method::GET) && covers(&token, "/x/y", &Method::DELETE));
        for kind in ["link", ""] {
            let c = Cred { kind: kind.into(), ..Cred::default() };
            assert!(!covers(&c, "/", &Method::GET), "{kind:?}");
            let c = Cred { methods: vec!["GET".into()], ..c };
            assert!(!covers(&c, "/", &Method::GET), "{kind:?}");
        }
        // limits in a token's record are applied, not ignored
        let c = Cred { path: Some("/pages".into()), ..token.clone() };
        assert!(covers(&c, "/pages", &Method::GET));
        assert!(!covers(&c, "/pages", &Method::POST) && !covers(&c, "/x", &Method::GET));
        let c = Cred { methods: vec!["GET".into()], ..token };
        assert!(covers(&c, "/x", &Method::GET) && !covers(&c, "/x", &Method::POST));
    }

    #[test]
    fn sources() {
        assert!(Source::Bearer.accepts(Kind::Token));
        assert!(Source::Bearer.accepts(Kind::Access));
        for k in [Kind::Session, Kind::Link, Kind::Refresh, Kind::Code, Kind::Secret] {
            assert!(!Source::Bearer.accepts(k));
        }
        assert!(Source::Query.accepts(Kind::Link));
        assert!(!Source::Query.accepts(Kind::Token));
        assert!(Source::Cookie.accepts(Kind::Session));
        assert!(!Source::Cookie.accepts(Kind::Token));
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("bearer abc"));
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer(&h), None);
    }

    #[test]
    fn cache_control_for_shared_caches() {
        let h = |values: &[&'static str]| {
            let mut m = HeaderMap::new();
            for v in values {
                m.append(header::CACHE_CONTROL, HeaderValue::from_static(v));
            }
            m
        };
        let open: [&[&'static str]; 6] =
            [&[], &["public, max-age=60"], &["max-age=60"], &["s-maxage=60"], &["no-cache"], &["privateer, no-storey"]];
        for values in open {
            assert!(shared_cacheable(&h(values)), "{values:?}");
        }
        let closed: [&[&'static str]; 6] = [
            &["private"],
            &["Private, max-age=5"],
            &["max-age=5,no-store"],
            &["public", " NO-STORE "],
            &["private=\"set-cookie\""],
            &["public, max-age=60, private"],
        ];
        for values in closed {
            assert!(!shared_cacheable(&h(values)), "{values:?}");
        }
    }
}
