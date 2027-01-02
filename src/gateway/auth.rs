//! Authenticates a proxied request.
//!
//! [`Auth::proxy`] takes the credential from `Authorization: Bearer`, the `auth` query parameter or the session
//! cookie, and [`Auth::check`] validates it against its record in the store. A request with a valid credential
//! is forwarded with an identity JWT. Without one, an open path is forwarded anonymously, a browser navigation
//! is redirected to the login page (or gets a page with the 401 if `site.login_page` is false), and anything
//! else gets a plain text 401. With `site.login_page` false the session cookie is ignored.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};

use crate::clock::now;
use crate::gateway::credentials;
use crate::gateway::identity::{Identity, Signer, Via};
use crate::gateway::keys::{Key, Kind};
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::model::User;
use crate::gateway::recheck::Inactive;
use crate::headers;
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
    pub recheck: Option<Arc<crate::gateway::recheck::Rechecker>>,
    /// `limits.store_timeout`: how long the reads of one check may take together
    pub store_timeout: Duration,
}

/// The `Bearer` credential in `Authorization`, if that is the scheme used.
pub fn bearer(h: &HeaderMap) -> Option<&str> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

impl Auth {
    /// Checks a presented key: its record, its hash, its expiry, its owner. `None` is invalid, whatever the
    /// reason, so a caller learns nothing about which part failed.
    ///
    /// # Arguments
    /// * `presented` - the key as the client sent it
    /// * `source` - where the client sent it, which limits the kinds accepted
    /// * `path`, `method` - the request's path and method, compared with the limits of a token or a link
    ///   ([`crate::gateway::model::Token::allows`])
    pub async fn check(&self, presented: &str, source: Source, path: &str, method: &Method) -> Option<Identity> {
        self.check_with(presented, source, path, method, false).await.ok()
    }

    /// [`Auth::check`], reading the credential and its user from the store itself and not from the cache.
    /// For a step that issues a new credential: a session another instance revoked seconds ago must not count.
    pub async fn check_fresh(&self, presented: &str, source: Source, path: &str, method: &Method) -> Option<Identity> {
        self.check_with(presented, source, path, method, true).await.ok()
    }

    /// The operations for one check, whose reads of the store may take `store_timeout` together.
    fn limited(&self) -> Ops {
        Ops { store: self.ops.store.reads_within(self.store_timeout), ..self.ops.clone() }
    }

    /// The check behind [`Auth::check`] and [`Auth::check_fresh`]: who the key makes a request from, or why it does
    /// not work for this request. `fresh` reads past the cache. A store error is logged and gives
    /// [`Inactive::Unknown`].
    async fn check_with(
        &self,
        presented: &str,
        source: Source,
        path: &str,
        method: &Method,
        fresh: bool,
    ) -> Result<Identity, Inactive> {
        let ops = &self.limited();
        let key = &Key::parse(presented).filter(|key| source.accepts(key.kind)).ok_or(Inactive::Ended)?;
        match key.kind {
            Kind::Session => {
                let read = credentials::session(ops, key, fresh).await.map_err(unreadable)?;
                let (user, _, held) = read.filter(|(.., held)| !held.expired(now())).ok_or(Inactive::Ended)?;
                // The provider's answer can come with a newer record, read after the sessions were ended. What is
                // issued from that record, such as an OAuth grant with its `revocations`, must not outlive them.
                let user = self.confirm(ops, user).await?;
                if user.sessions.get(key.own_id()).is_some_and(|kept| crate::crypto::eq(&kept.hash, &held.hash)) {
                    Ok(Identity {
                        user,
                        client_id: "nauth-session".into(),
                        via: Via::Session,
                        credential_id: key.id.clone(),
                        link: None,
                    })
                } else {
                    Err(Inactive::Ended)
                }
            }
            Kind::Token | Kind::Link => {
                let read = credentials::token(ops, key, fresh).await.map_err(unreadable)?;
                let token = read.filter(|t| !t.expired(now()) && t.allows(path, method)).ok_or(Inactive::Ended)?;
                let (client_id, via) =
                    if key.kind == Kind::Link { ("nauth-link", Via::Link) } else { ("nauth-token", Via::Token) };
                self.holder_with(ops, &token.user_id, &token.user_record, None, fresh).await.map(|user| Identity {
                    user,
                    client_id: client_id.into(),
                    via,
                    credential_id: key.id.clone(),
                    link: token.data,
                })
            }
            Kind::Access => {
                let read = credentials::access(ops, key, fresh).await.map_err(unreadable)?;
                let (grant, _) = read.filter(|(_, held)| !held.expired(now())).ok_or(Inactive::Ended)?;
                // the app must still exist: deleting it ends its grants
                let app = ops.app(&grant.client_id).await.map_err(unreadable)?.ok_or(Inactive::Ended)?;
                let (id, record, made) = (&grant.user_id, &grant.user_record, Some(grant.revocations));
                self.holder_with(ops, id, record, made, fresh).await.map(|user| Identity {
                    user,
                    client_id: app.client_id.into(),
                    via: Via::Oauth,
                    credential_id: grant.id,
                    link: None,
                })
            }
            Kind::Refresh | Kind::Code | Kind::Invitation => Err(Inactive::Ended),
        }
    }

    /// The user who holds a token or a grant, if the key still works for them, they are active, and their provider
    /// still confirms them ([`crate::gateway::recheck::Rechecker::confirm`]); otherwise whether that is final. A store
    /// error is logged and gives [`Inactive::Unknown`].
    ///
    /// A cached record that refuses the key is not believed: the store is read, at most once in 5 seconds for a user's
    /// `record` and `revocations` ([`crate::store::Store::get_holding`]), so for all the keys that one write ended.
    ///
    /// # Arguments
    /// * `record` - [`User::record`] when the key was made. Another value in the user's record means that the key was
    ///   ended since: the user was deleted, deactivated, or refused by their provider.
    /// * `revocations` - for a key of an OAuth grant, [`User::revocations`] when the grant was made. Another number in
    ///   the user's record means that the user's grants were ended since.
    /// * `fresh` - reads the store itself, not the cache
    pub async fn holder(
        &self,
        id: &str,
        record: &str,
        revocations: Option<u64>,
        fresh: bool,
    ) -> Result<User, Inactive> {
        self.holder_with(&self.limited(), id, record, revocations, fresh).await
    }

    /// [`Auth::holder`], with the operations that [`Auth::limited`] gave for the whole check.
    async fn holder_with(
        &self,
        ops: &Ops,
        id: &str,
        record: &str,
        revocations: Option<u64>,
        fresh: bool,
    ) -> Result<User, Inactive> {
        // What the cached record must say. If it does not, it may be older than the key, or than the activation or the
        // sign-in after which the key works again: neither of those two changes `record`.
        let holds = |u: &User| {
            u.record == record
                && revocations.is_none_or(|made| made <= u.revocations)
                && u.active
                && u.link.as_ref().is_none_or(|link| !link.refused)
        };
        let generation = format!("{id}/{record}/{}", revocations.unwrap_or_default());
        match credentials::holding(ops, &User::path(id), &generation, fresh, holds).await {
            Ok(Some((user, _))) => {
                // the provider's answer can come with a newer record
                let user = self.confirm(ops, user).await?;
                if user.record == record && revocations.is_none_or(|made| made == user.revocations) {
                    Ok(user)
                } else {
                    Err(Inactive::Ended)
                }
            }
            Ok(None) => Err(Inactive::Ended),
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                Err(Inactive::Unknown)
            }
        }
    }

    /// The user, if they are active and their provider still confirms them
    /// ([`crate::gateway::recheck::Rechecker::confirm`]); otherwise whether that is final. Every key that names a user
    /// passes through it.
    async fn confirm(&self, ops: &Ops, user: User) -> Result<User, Inactive> {
        match &self.recheck {
            _ if !user.active => Err(Inactive::Ended),
            Some(recheck) => recheck.confirm(ops, user).await,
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
        // without a sign-in page a session is only for the consent page, which reads the cookie itself
        let cookie =
            app.config.login_page.then(|| headers::session_cookie(req.headers()).map(Cow::into_owned)).flatten();
        let presented = match (bearer, auth_params.into_iter().next(), cookie) {
            (Some(b), _, _) => Some((b, Source::Bearer)),
            (None, Some(a), _) => Some((a, Source::Query)),
            (None, None, Some(c)) => Some((c, Source::Cookie)),
            (None, None, None) => None,
        };
        let method = req.method().clone();
        let navigation = is_navigation(&req);
        let mut clear_cookie = false;
        if let Some((key, source)) = presented {
            match self.check_with(&key, source, &path, &method, false).await {
                Ok(id) => {
                    trace(&id);
                    return self.forward(app, req, peer, &path_and_query, &path, key, source, id).await;
                }
                // a stale session is treated as no session (and cleared), so an old cookie does not break
                // open pages or stop a browser being sent to sign in. The browser keeps a session that only cannot be
                // checked now, because it works again once the store or the provider answers.
                Err(why) if source == Source::Cookie => clear_cookie = why == Inactive::Ended,
                Err(Inactive::Unknown) => return unavailable(),
                Err(Inactive::Ended) => return unauthorized(app, navigation, Some("invalid_token")),
            }
        }
        let mut resp = if app.config.access.is_open(&path) {
            crate::server::forward(app, req, peer, &path_and_query, None, None).await
        } else if navigation && app.config.login_page {
            redirect_to_login(app, &path_and_query)
        } else {
            unauthorized(app, navigation, None)
        };
        if clear_cookie {
            resp.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(CLEAR_COOKIE));
            // the response may be cacheable, and a cache that kept this header with it would sign out
            // everyone it served the response to
            set_cache_control(resp.headers_mut(), "no-store");
        }
        resp
    }

    /// Forwards an authenticated request with a signed identity JWT. Sets `Cache-Control: private` on the response
    /// unless the upstream set `Cache-Control` itself, and keeps a link's response out of shared caches
    /// ([`keep_from_shared_caches`]).
    /// Returns 403 for a cookie-authenticated unsafe method or WebSocket upgrade that the browser says came from
    /// another origin, and 401 for a link's WebSocket upgrade, as for a method that a link does not allow.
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
        let websocket = headers::is_websocket_upgrade(req.method(), req.version(), req.headers());
        if id.via == Via::Link && websocket {
            // the handshake is a GET, but the holder could then send the application anything
            return unauthorized(app, false, Some("invalid_token"));
        }
        if source == Source::Cookie
            && (unsafe_method || websocket)
            && from_another_origin(req.headers(), &app.config.site.origin)
        {
            return plain(StatusCode::FORBIDDEN, "forbidden: a request from another origin");
        }
        let jwt = match self.signer.sign(&id).await {
            Ok(j) => j,
            Err(e) => {
                tracing::error!(error = %e, "signing the identity JWT failed");
                return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };
        let auth = self.clone();
        let (p, m) = (path.to_string(), req.method().clone());
        let recheck: crate::gateway::proxy::Recheck = Arc::new(move || {
            let (auth, key, p, m) = (auth.clone(), key.clone(), p.clone(), m.clone());
            Box::pin(async move { auth.check(&key, source, &p, &m).await.is_some() })
        });
        let via = id.via;
        let mut resp = crate::server::forward(app, req, peer, path_and_query, Some(jwt), Some(recheck)).await;
        // a response for one person must not be kept by a shared cache in front of nauth and served to others,
        // unless the application says otherwise
        if !resp.headers().contains_key(header::CACHE_CONTROL) {
            set_cache_control(resp.headers_mut(), "private");
        }
        if via == Via::Link {
            // the key is in the URL, which is what a shared cache stores a response under: a cached copy would
            // be served to that URL after the link expires or is revoked
            keep_from_shared_caches(resp.headers_mut());
            // and do not let it leak to other sites through Referer
            resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        }
        resp
    }
}

/// Records on the span of a request who it is from, and the credential: a session or an OAuth grant as `session.id`,
/// and a token or a link as `nauth.credential.id`. An id is not a secret.
fn trace(id: &Identity) {
    let span = tracing::Span::current();
    span.record("enduser.id", id.user.id.as_str());
    span.record("nauth.via", id.via.as_str());
    let field = match id.via {
        Via::Session | Via::Oauth => "session.id",
        Via::Token | Via::Link => "nauth.credential.id",
    };
    span.record(field, id.credential_id.as_str());
}

/// Sets `Cache-Control` to `value`, and removes the headers that a CDN reads in place of it: `CDN-Cache-Control`
/// (RFC 9213), the same with a vendor's name in front, `Surrogate-Control` and `X-Accel-Expires`.
fn set_cache_control(h: &mut HeaderMap, value: &'static str) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
    remove_cdn_cache_headers(h);
}

/// Removes the headers that [`set_cache_control`] names.
fn remove_cdn_cache_headers(h: &mut HeaderMap) {
    let for_cdns =
        |name: &str| name.ends_with("cdn-cache-control") || matches!(name, "surrogate-control" | "x-accel-expires");
    let names: Vec<header::HeaderName> = h.keys().filter(|k| for_cdns(k.as_str())).cloned().collect();
    for name in names {
        h.remove(name);
    }
}

/// Keeps a response out of shared caches. The upstream's `Cache-Control` stays if it does that already, and is
/// otherwise replaced: with `no-store` if it has that word, and with `private` if not.
fn keep_from_shared_caches(h: &mut HeaderMap) {
    if shared_cacheable(h) {
        set_cache_control(h, if cache_control_mentions(h, "no-store") { "no-store" } else { "private" });
    } else {
        remove_cdn_cache_headers(h);
    }
}

/// Whether `Cache-Control` may let a shared cache store the response: it has no `private`, and no `no-store` that
/// counts. `private="set-cookie"` is only about that header. With `must-understand` a cache ignores `no-store`
/// (RFC 9111 section 5.2.2.3). What follows a `"` is not read, because a directive there may be part of a quoted text.
fn shared_cacheable(h: &HeaderMap) -> bool {
    let has = |name: &[u8]| {
        h.get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.as_bytes().split(|b| *b == b'"').next())
            .flat_map(|v| v.split(|b| *b == b','))
            .any(|d| d.trim_ascii().eq_ignore_ascii_case(name))
    };
    !(has(b"private") || (has(b"no-store") && !cache_control_mentions(h, "must-understand")))
}

/// Whether `word` is anywhere in `Cache-Control`, also within a quoted text.
fn cache_control_mentions(h: &HeaderMap, word: &str) -> bool {
    let word = word.as_bytes();
    let mut values = h.get_all(header::CACHE_CONTROL).iter();
    values.any(|v| v.as_bytes().windows(word.len()).any(|w| w.eq_ignore_ascii_case(word)))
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
    (h.contains_key("sec-fetch-site") || h.contains_key(header::ORIGIN))
        && !crate::gateway::login::same_origin(h, origin)
}

/// A 302 to the login page, with `next` (a path and query) percent-encoded into its `next` parameter.
pub fn redirect_to_login(app: &App, next: &str) -> Response<Body> {
    let next = percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC);
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(&format!("{}?next={next}", app.config.paths.login())) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A 401 with the pointer to the protected resource metadata (RFC 9728 section 5.1) that starts an OAuth flow.
/// It says `pages.unauthorized_message`, the same text whatever the reason: as plain text, or on a page for a
/// `navigation` when `site.login_page` is false.
/// `error` is added to the challenge as its `error` parameter, such as `invalid_token`.
pub fn unauthorized(app: &App, navigation: bool, error: Option<&str>) -> Response<Body> {
    let mut r = if navigation && !app.config.login_page {
        app.pages.unauthorized(StatusCode::UNAUTHORIZED)
    } else {
        plain(StatusCode::UNAUTHORIZED, &app.config.pages.unauthorized_message)
    };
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

/// Logs an error from reading the record of a key, and gives [`Inactive::Unknown`]: the key may be valid.
// by value, to be the argument of `map_err`
#[allow(clippy::needless_pass_by_value)]
fn unreadable(e: OpError) -> Inactive {
    tracing::error!(error = %e, "reading a credential failed");
    Inactive::Unknown
}

/// A plain text 503 for a key that cannot be checked now, because the store or the sign-in provider gives no answer. It
/// has no `invalid_token` challenge, at which a client would discard a key that may work again.
fn unavailable() -> Response<Body> {
    let mut r = plain(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An inactive user is refused also where no provider is asked, and though their record still has a session: this
    /// check does not depend on the write that deactivated them having ended it.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn an_inactive_user_is_not_confirmed() {
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let ops = Ops::new(crate::store::Store::memory(), secrets.clone());
        let signer = Signer::load(ops.store.clone(), secrets, "https://a.example".into(), Duration::from_secs(60));
        let signer = Arc::new(signer.await.unwrap());
        let auth = Auth { ops: ops.clone(), signer, recheck: None, store_timeout: Duration::from_secs(10) };
        let (key, held) =
            credentials::new_session(&ops, "github:1", None, crate::gateway::model::SignIn::default()).unwrap();
        for active in [true, false] {
            let record = serde_json::json!({
                "id": "github:1", "record": "r", "email": "a@b.com", "active": active, "created": 0, "updated": 0,
            });
            let mut user: User = serde_json::from_value(record).unwrap();
            user.add_session(key.own_id(), held.clone());
            ops.store.overwrite(&User::path("github:1"), &user).await.unwrap();
            let found = auth.check_with(&key.reveal(), Source::Cookie, "/", &Method::GET, false).await;
            assert_eq!(found.err(), (!active).then_some(Inactive::Ended), "active: {active}");
        }
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn ids_nauth_did_not_issue_cost_no_store_read() {
        let store = crate::store::Store::memory();
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let signer = Signer::load(store.clone(), secrets.clone(), "https://a.example".into(), Duration::from_secs(60))
            .await
            .unwrap();
        let auth = Auth {
            ops: Ops::new(store.clone(), secrets.clone()),
            signer: Arc::new(signer),
            recheck: None,
            store_timeout: Duration::from_secs(10),
        };
        let other = crate::crypto::Secrets::new("another secret that is long enough to use").unwrap();
        let get = Method::GET;

        let before = store.reads();
        for kind in [Kind::Token, Kind::Access, Kind::Session, Kind::Link] {
            let forged = Key::generate(kind, &other).unwrap();
            let source = match kind {
                Kind::Token | Kind::Access => Source::Bearer,
                Kind::Session => Source::Cookie,
                _ => Source::Query,
            };
            assert!(auth.check(&forged.reveal(), source, "/", &get).await.is_none());
            assert!(!auth.ops.revoke_token(&forged.id).await.unwrap());
            assert!(auth.ops.end_one(&forged.id).await.unwrap().is_none());
        }
        let forged_app =
            format!("{}{}", crate::gateway::model::APP_PREFIX, other.new_id(crate::gateway::model::APP_KIND).unwrap());
        assert!(auth.ops.app(&forged_app).await.unwrap().is_none());
        assert_eq!(store.reads(), before, "nothing read for ids another secret made");

        // an id this secret made but that has no record is read once, then remembered as missing
        let unknown = Key::generate(Kind::Token, &secrets).unwrap().reveal();
        assert!(auth.check(&unknown, Source::Bearer, "/", &get).await.is_none());
        assert!(auth.check(&unknown, Source::Bearer, "/", &get).await.is_none());
        assert_eq!(store.reads(), before + 1);
    }

    #[test]
    fn sources() {
        assert!(Source::Bearer.accepts(Kind::Token));
        assert!(Source::Bearer.accepts(Kind::Access));
        for k in [Kind::Session, Kind::Link, Kind::Refresh, Kind::Code, Kind::Invitation] {
            assert!(!Source::Bearer.accepts(k));
        }
        assert!(Source::Query.accepts(Kind::Link));
        assert!(!Source::Query.accepts(Kind::Token) && !Source::Query.accepts(Kind::Invitation));
        assert!(Source::Cookie.accepts(Kind::Session));
        assert!(!Source::Cookie.accepts(Kind::Token) && !Source::Cookie.accepts(Kind::Invitation));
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
        // each with what a link's response gets in its place
        let open: [(&[&'static str], &str); 13] = [
            (&[], "private"),
            (&["public, max-age=60"], "private"),
            (&["max-age=60"], "private"),
            (&["s-maxage=60"], "private"),
            (&["no-cache"], "private"),
            (&["privateer"], "private"),
            (&["public, private=\"set-cookie\""], "private"),
            (&["public, private=\"a, private, b\""], "private"),
            (&["public, no-cache=\"a, no-store, b\""], "no-store"),
            (&["no-cache=\"a\", No-Store"], "no-store"),
            (&["must-understand, no-store, max-age=60"], "no-store"),
            (&["no-store, max-age=60", "Must-Understand"], "no-store"),
            (&["no-store, a=\"b\", must-understand"], "no-store"),
        ];
        for (values, replaced) in open {
            let mut m = h(values);
            assert!(shared_cacheable(&m), "{values:?}");
            keep_from_shared_caches(&mut m);
            let now: Vec<_> = m.get_all(header::CACHE_CONTROL).iter().collect();
            assert_eq!(now, [replaced], "{values:?}");
        }
        let closed: [&[&'static str]; 6] = [
            &["private"],
            &["Private, max-age=5"],
            &["max-age=5,no-store"],
            &["public", " NO-STORE "],
            &["must-understand, no-store, private"],
            &["public, max-age=60, private"],
        ];
        for values in closed {
            let mut m = h(values);
            assert!(!shared_cacheable(&m), "{values:?}");
            keep_from_shared_caches(&mut m);
            assert_eq!(m, h(values), "a value that is enough stays");
        }
    }
}
