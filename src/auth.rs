//! Authenticates a proxied request.
//!
//! [`Auth::proxy`] takes the credential from `Authorization: Bearer`, the `auth` query parameter or the session
//! cookie, and [`Auth::check`] validates it against its record in the store. A request with a valid credential
//! is forwarded with an identity JWT. Without one, a public path is forwarded anonymously, a browser navigation
//! is redirected to the login page, and anything else gets a 401.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};

use crate::headers;
use crate::identity::{Identity, Signer, Via};
use crate::keys::{Key, Kind};
use crate::model::{Cred, User, now};
use crate::ops::Ops;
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
}

/// The `Bearer` credential in `Authorization`, if that is the scheme used.
pub fn bearer(h: &HeaderMap) -> Option<&str> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Whether a link covers this request. The path must equal the link's path, or be under it when `prefix` is set.
/// The method must be one of the link's `methods`, or GET or HEAD when the link lists none.
pub fn link_matches(cred: &Cred, path: &str, method: &Method) -> bool {
    let Some(p) = cred.path.as_deref() else { return false };
    let path_ok = path == p
        || (cred.prefix && {
            let base = p.trim_end_matches('/');
            path.strip_prefix(base).is_some_and(|rest| rest.starts_with('/'))
        });
    let method_ok = if cred.methods.is_empty() {
        *method == Method::GET || *method == Method::HEAD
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
    /// * `path`, `method` - the request's path and method, compared only with a link's path and methods
    pub async fn check(&self, presented: &str, source: Source, path: &str, method: &Method) -> Option<Identity> {
        let key = Key::parse(presented)?;
        // an id nauth did not issue is refused before the store is read
        if !source.accepts(key.kind) || !self.ops.secrets.id_issued(key.kind.as_str(), &key.id) {
            return None;
        }
        let cred: Cred = match self.ops.store.get(&key.path()).await {
            Ok(c) => c?,
            Err(e) => {
                tracing::error!(error = %e, "reading a credential failed");
                return None;
            }
        };
        if cred.kind != key.kind.as_str()
            || !self.ops.secrets.verify_secret(key.kind.as_str(), &key.id, &key.secret, &cred.hash)
            || cred.expired(now())
        {
            return None;
        }
        let user = match &cred.user_id {
            Some(id) => Some(self.active_user(id).await?),
            None => None,
        };
        match key.kind {
            Kind::Session => Some(Identity {
                user: Some(user?),
                client_id: "nauth-session".into(),
                via: Via::Session,
                link: None,
                scopes: vec![],
            }),
            Kind::Token => Some(Identity {
                user: Some(user?),
                client_id: "nauth-token".into(),
                via: Via::Token,
                link: None,
                scopes: vec![],
            }),
            Kind::Link => {
                if !link_matches(&cred, path, method) {
                    return None;
                }
                Some(Identity {
                    user: Some(user?),
                    client_id: "nauth-link".into(),
                    via: Via::Link,
                    link: cred.data.clone(),
                    scopes: vec![],
                })
            }
            Kind::Access => {
                let client_id = cred.client_id.clone()?;
                // the client must still exist: deleting it ends its tokens
                self.ops.client(&client_id).await.ok()??;
                Some(Identity { user, client_id, via: Via::Oauth, link: None, scopes: cred.scopes.clone() })
            }
            _ => None,
        }
    }

    /// The user with that id, if the record exists and is active. A store error is logged and gives `None`.
    async fn active_user(&self, id: &str) -> Option<User> {
        match self.ops.store.get::<User>(&User::path(id)).await {
            Ok(Some(u)) if u.active => Some(u),
            Ok(_) => None,
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                None
            }
        }
    }

    /// The proxied request flow: find the credential, check it, then forward, refuse or send to sign in.
    pub async fn proxy(self: Arc<Self>, app: &App, req: Request<Body>, peer: SocketAddr) -> Response<Body> {
        let path = req.uri().path().to_string();
        let (query, auth_params) = headers::split_auth_param(req.uri().query());
        let path_and_query = match &query {
            Some(q) => format!("{path}?{q}"),
            None => path.clone(),
        };
        let bearer = bearer(req.headers()).map(str::to_string);
        if auth_params.len() > 1 {
            return plain(StatusCode::BAD_REQUEST, "bad request: more than one auth parameter");
        }
        if bearer.is_some() && !auth_params.is_empty() {
            // RFC 6750 section 2: one method per request
            return plain(StatusCode::BAD_REQUEST, "bad request: both an Authorization header and an auth parameter");
        }
        let cookie = headers::session_cookie(req.headers());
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
                    return unauthorized(app, &path, Some("invalid_token"));
                }
                Some(id) => return self.forward(app, req, peer, path_and_query, &path, key, source, id).await,
                // a stale session is treated as no session (and cleared), so an old cookie does not break
                // public pages or stop a browser being sent to sign in
                None if source == Source::Cookie => clear_cookie = true,
                None => return unauthorized(app, &path, Some("invalid_token")),
            }
        }
        let mut resp = if app.config.is_public(&path) {
            crate::server::forward(app, req, peer, path_and_query, None, None).await
        } else if is_navigation(&req) {
            redirect_to_login(app, &path_and_query)
        } else {
            unauthorized(app, &path, None)
        };
        if clear_cookie {
            resp.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_COOKIE));
        }
        resp
    }

    /// Forwards an authenticated request with a signed identity JWT. Sets `Cache-Control: private` on the response
    /// unless the upstream set `Cache-Control` itself.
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
        path_and_query: String,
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
            // the key is in the URL: do not let it leak to other sites through Referer
            resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        }
        resp
    }
}

pub const CLEAR_COOKIE: &str = "__Host-nauth=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax";

/// A browser loading a page: `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`.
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

/// 401 with the pointer to the protected resource metadata (RFC 9728 section 5.1) that starts an OAuth flow.
/// `error` is added to the challenge as its `error` parameter, such as `invalid_token`.
pub fn unauthorized(app: &App, path: &str, error: Option<&str>) -> Response<Body> {
    let _ = path;
    let mut r = plain(StatusCode::UNAUTHORIZED, "unauthorized");
    let metadata = app.config.site.url("/.well-known/oauth-protected-resource");
    let mut challenge = format!("Bearer resource_metadata=\"{metadata}\"");
    if let Some(e) = error {
        challenge = format!("{challenge}, error=\"{e}\"");
    }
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
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc or open a socket")]
    async fn ids_nauth_did_not_issue_cost_no_store_read() {
        let store = crate::store::Store::memory();
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let signer = Signer::load(
            store.clone(),
            secrets.clone(),
            "https://a.example".into(),
            Duration::from_secs(60),
            Duration::ZERO,
        )
        .await
        .unwrap();
        let auth = Auth { ops: Ops::new(store.clone(), secrets.clone()), signer: Arc::new(signer) };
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
    fn link_paths() {
        let mut c = Cred { path: Some("/pages/report.md".into()), ..Cred::default() };
        assert!(link_matches(&c, "/pages/report.md", &Method::GET));
        assert!(link_matches(&c, "/pages/report.md", &Method::HEAD));
        assert!(!link_matches(&c, "/pages/report.md", &Method::POST));
        assert!(!link_matches(&c, "/pages/report.md/x", &Method::GET));
        assert!(!link_matches(&c, "/pages/report.mdx", &Method::GET));
        assert!(!link_matches(&c, "/pages", &Method::GET));
        c.prefix = true;
        c.path = Some("/pages/".into());
        assert!(link_matches(&c, "/pages/x", &Method::GET));
        assert!(link_matches(&c, "/pages/", &Method::GET));
        assert!(!link_matches(&c, "/pagesx", &Method::GET));
        c.path = Some("/pages".into());
        assert!(link_matches(&c, "/pages/x/y", &Method::GET));
        assert!(!link_matches(&c, "/pagesx", &Method::GET));
        c.methods = vec!["POST".into()];
        assert!(link_matches(&c, "/pages/x", &Method::POST));
        assert!(!link_matches(&c, "/pages/x", &Method::GET));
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
}
