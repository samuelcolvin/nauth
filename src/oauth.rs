//! The OAuth 2.1 authorization server, which issues access tokens for this one site.
//!
//! An MCP client registers itself (RFC 7591) and uses the authorization code grant with PKCE: [`authorize`]
//! shows the consent page, [`decide`] issues the code, and [`token`] exchanges it for an access token and a
//! refresh token. All of them are kept in one record, the [`Grant`]: exchanging one is a conditional write to it, so a
//! code or a refresh token works once, and presenting a used one deletes the grant with every token in it.
//! A client created by an admin has a secret and uses the client credentials grant.
//! The discovery metadata (RFC 8414, RFC 9728) and revocation (RFC 7009) are here too.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use base64::Engine;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::assertion;
use crate::auth::Source;
use crate::crypto::{Purpose, pkce_challenge};
use crate::endpoints::Shared;
use crate::keys::{Key, Kind};
use crate::model::{Client, ClientKind, Cred, Grant, now, secs};
use crate::recheck::Inactive;
use crate::store::{StoreError, Version};

/// How long an authorization code lives.
const CODE_TTL: Duration = Duration::from_secs(60);
/// How long the consent page's form stays valid.
const CONSENT_TTL: i64 = 600;
/// The context the consent request is sealed under; public for the tests.
pub const CONSENT_CONTEXT: &str = "nauth consent";

/// How old the count of registered clients may be when registration checks it against the cap.
const CLIENT_COUNT_TTL: Duration = Duration::from_secs(60);

/// The number of registered clients, listed at most once a minute per instance rather than on every
/// registration. Between listings it counts this instance's own registrations, so the cap is exceeded only by
/// what other instances register within that minute.
#[derive(Default)]
pub struct Registrations {
    count: tokio::sync::Mutex<Option<(std::time::Instant, usize)>>,
}

impl Registrations {
    /// Reserves a place under `cap`: `Ok(false)` if the cap is reached. A failed registration is not given back,
    /// which only makes the count high until the next listing.
    async fn reserve(&self, store: &crate::store::Store, cap: usize) -> Result<bool, crate::store::StoreError> {
        self.reserve_at(store, cap, std::time::Instant::now()).await
    }

    /// [`Registrations::reserve`] with the current time as a parameter, so tests can move the clock.
    async fn reserve_at(
        &self,
        store: &crate::store::Store,
        cap: usize,
        now: std::time::Instant,
    ) -> Result<bool, crate::store::StoreError> {
        // held across the listing, so concurrent registrations wait for one LIST instead of each making one
        let mut count = self.count.lock().await;
        let (at, n) = match *count {
            Some((at, n)) if now.duration_since(at) < CLIENT_COUNT_TTL => (at, n),
            _ => (now, store.list("clients").await?.len()),
        };
        let ok = n < cap;
        *count = Some((at, n + usize::from(ok)));
        Ok(ok)
    }
}

/// A JSON response with `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 section 5.1).
fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

/// An OAuth error response: a JSON body with `error` and `error_description`.
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response<Body> {
    json_response(status, &json!({"error": error, "error_description": description}))
}

// ---- discovery ----

/// How a client may authenticate at the token and revocation endpoints. Only the method it was created with works.
const AUTH_METHODS: [&str; 4] = ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"];

/// The authorization server metadata (RFC 8414) for a site at `origin` with its endpoints at `paths`.
pub fn authorization_server_metadata(origin: &str, paths: &crate::config::Paths) -> Value {
    let (oauth, jwks) = (paths.oauth(), crate::path::JWKS);
    json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}{oauth}/authorize"),
        "token_endpoint": format!("{origin}{oauth}/token"),
        "registration_endpoint": format!("{origin}{oauth}/register"),
        "revocation_endpoint": format!("{origin}{oauth}/revoke"),
        "jwks_uri": format!("{origin}{jwks}"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": AUTH_METHODS,
        "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
        "revocation_endpoint_auth_methods_supported": AUTH_METHODS,
        "revocation_endpoint_auth_signing_alg_values_supported": ["RS256"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": crate::model::SCOPES,
    })
}

/// `GET /.well-known/oauth-authorization-server`: the metadata, cacheable for 5 minutes.
pub async fn authorization_server(State(s): State<Shared>) -> Response<Body> {
    let mut r = axum::Json(authorization_server_metadata(&s.config.site.origin, &s.config.paths)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

/// RFC 9728, served at the root and at every path suffix: Claude Code asks for the suffixed form, other
/// clients for the root. Every path is the same one resource, the site.
pub async fn protected_resource(State(s): State<Shared>) -> Response<Body> {
    let o = &s.config.site.origin;
    let mut r = axum::Json(json!({
        "resource": o,
        "authorization_servers": [o],
        "bearer_methods_supported": ["header"],
        "resource_name": s.config.pages.name,
    }))
    .into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

/// `resource` (RFC 8707) must be the site or a URL under it. An empty path counts as `/`.
pub fn resource_ok(origin: &str, resource: &str) -> bool {
    matches!(
        (url::Url::parse(origin), url::Url::parse(resource)),
        (Ok(site), Ok(r))
            if r.scheme() == site.scheme()
                && r.host_str() == site.host_str()
                && r.port_or_known_default() == site.port_or_known_default()
                && r.username().is_empty()
                && r.password().is_none()
                && r.fragment().is_none()
    )
}

// ---- registration (RFC 7591) ----

/// Schemes a redirect URI may not have, besides those [`redirect_uri_ok`] names: each is handled by the browser or
/// the operating system, not by the application that registered.
const OTHER_HANDLERS: [&str; 30] = [
    "search",
    "search-ms",
    "view-source",
    "shell",
    "intent",
    "jar",
    "smb",
    "nfs",
    "afp",
    "ssh",
    "sftp",
    "telnet",
    "vnc",
    "rdp",
    "ldap",
    "ldaps",
    "mailto",
    "tel",
    "sms",
    "facetime",
    "content",
    "shortcuts",
    "itms-services",
    "itms-apps",
    "market",
    "chrome",
    "chrome-extension",
    "moz-extension",
    "resource",
    "gopher",
];

/// Redirect URIs a client may register: https, loopback http (RFC 8252 section 7.3), or a private-use scheme
/// (section 7.1). Never one that runs or reads something in the browser, and never a host that ends with a dot.
pub fn redirect_uri_ok(u: &str) -> bool {
    let Ok(url) = url::Url::parse(u) else { return false };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() || u.len() > 2000 {
        return false;
    }
    // `app.example.com.` is the same host as `app.example.com` to DNS and a different one to `resource_ok`, so the
    // site itself with a dot added would pass as another site
    if url.host_str().is_some_and(|host| host.ends_with('.')) {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => {
            matches!(url.host(), Some(url::Host::Domain("localhost")))
                || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
                || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback())
        }
        "javascript" | "data" | "file" | "blob" | "about" | "vbscript" | "ftp" | "ws" | "wss" => false,
        // schemes that open something on the person's computer, or a connection to another machine, rather than
        // an application's callback
        s if s.starts_with("ms-") || OTHER_HANDLERS.contains(&s) => false,
        // private-use schemes are reverse domain names: com.example.app:/callback
        s => s.contains('.') || s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
    }
}

/// `POST {paths.login}/oauth/register`: registers a public client (RFC 7591). Only the name and 1 to 10 redirect URIs
/// are kept, and the client gets no secret and no scope. A redirect URI on this site is refused. 503 once
/// `limits.registered_clients` clients exist.
pub async fn register(State(s): State<Shared>, body: Bytes) -> Response<Body> {
    let Ok(Value::Object(req)) = serde_json::from_slice::<Value>(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "the body must be a JSON object");
    };
    let uris: Vec<String> = match req.get("redirect_uris") {
        Some(Value::Array(a)) if !a.is_empty() && a.len() <= 10 => {
            a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris must list 1 to 10 URIs",
            );
        }
    };
    // A redirect URI on this site would show the site's own host on the consent page, and send the code to a page
    // of the application, where a Referer or a redirect could pass it on.
    let origin = &s.config.site.origin;
    if uris.len() != req["redirect_uris"].as_array().map_or(0, Vec::len)
        || !uris.iter().all(|u| redirect_uri_ok(u) && !resource_ok(origin, u))
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "a redirect URI is not allowed");
    }
    if let Some(g) = req.get("grant_types").and_then(Value::as_array)
        && g.iter().any(|g| !matches!(g.as_str(), Some("authorization_code" | "refresh_token")))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only authorization_code and refresh_token",
        );
    }
    let name: String = req
        .get("client_name")
        .and_then(Value::as_str)
        .map(|n| n.chars().filter(|c| !c.is_control()).take(100).collect())
        .filter(|n: &String| !n.trim().is_empty())
        .unwrap_or_else(|| "An unnamed application".into());
    match s.registrations.reserve(&s.auth.ops.store, s.config.limits.registered_clients).await {
        Ok(false) => {
            tracing::warn!("the registered client limit was reached");
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many clients are registered",
            );
        }
        Ok(true) => {}
        Err(e) => {
            tracing::error!(error = %e, "listing clients failed");
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
        }
    }
    let Ok(id) = s.auth.ops.secrets.new_id(crate::model::CLIENT_KIND) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    };
    let client_id = format!("{}{id}", crate::model::CLIENT_PREFIX);
    // only the name and redirect URIs are kept: never a secret, a scope, or URLs nobody checks (logo_uri, client_uri)
    let created = now();
    let client = Client {
        client_id: client_id.clone(),
        kind: ClientKind::Dynamic,
        name: name.clone(),
        redirect_uris: uris.clone(),
        scopes: Vec::new(),
        secret_hash: None,
        public_key: None,
        created,
        last_token_expires: None,
    };
    if let Err(e) = s.auth.ops.store.create(&Client::path(&client_id), &client).await {
        tracing::error!(error = %e, "registering a client failed");
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    }
    tracing::info!(client = %client_id, name = %name, "registered a client");
    let out = json!({
        "client_id": client_id,
        "client_id_issued_at": created,
        "client_name": name,
        "redirect_uris": uris,
        // always public: a client that asked for client_secret_post is told none, and works with that
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    json_response(StatusCode::CREATED, &out)
}

// ---- authorization ----

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
}

/// What the consent form carries, encrypted, from the page to the Allow click.
#[derive(Debug, Serialize, Deserialize)]
struct ConsentRequest {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    resource: Option<String>,
    user_id: String,
    /// the session that saw the page; the click must come from it
    session_id: String,
    exp: i64,
}

/// `base` with `params` appended to its query.
fn with_params(base: &str, params: &[(&str, &str)]) -> String {
    let Ok(mut u) = url::Url::parse(base) else { return base.to_string() };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    u.to_string()
}

/// A 302 to `to` with `Cache-Control: no-store`.
fn found(to: &str) -> Response<Body> {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// An error sent back to the client's redirect URI (RFC 6749 section 4.1.2.1), with `iss` (RFC 9207).
fn redirect_error(s: &Shared, redirect_uri: &str, state: Option<&str>, error: &str) -> Response<Body> {
    let mut p = vec![("error", error), ("iss", s.config.site.origin.as_str())];
    if let Some(st) = state {
        p.push(("state", st));
    }
    found(&with_params(redirect_uri, &p))
}

/// Who is signed in in this browser: the user and the session's id. `fresh` reads the session and the user from
/// the store itself, not the cache.
async fn signed_in(s: &Shared, headers: &HeaderMap, fresh: bool) -> Option<(crate::identity::Identity, String)> {
    let k = crate::headers::session_cookie(headers)?;
    let id = if fresh {
        s.auth.check_fresh(&k, Source::Cookie, "/", &http::Method::GET).await?
    } else {
        s.auth.check(&k, Source::Cookie, "/", &http::Method::GET).await?
    };
    Some((id, Key::parse(&k)?.id))
}

/// `GET {paths.login}/oauth/authorize`: validates the request, sends a browser that is not signed in to the login
/// page, and otherwise shows the consent page.
/// An invalid request gets an error page here and is never redirected to the client.
/// 403 for a request the browser says is not a page load, such as a script's `fetch`.
pub async fn authorize(
    State(s): State<Shared>,
    Query(q): Query<AuthorizeParams>,
    headers: HeaderMap,
    uri: http::Uri,
) -> Response<Body> {
    // The application's pages have this page's origin, so a script in one of them could fetch this page, read
    // the form and submit it. A script cannot make its `fetch` look like a page load.
    if !crate::login::page_load(&headers) {
        return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", "This page must be opened in the browser.");
    }
    let page_error = |msg: &str| s.pages.error(StatusCode::BAD_REQUEST, "Cannot continue", msg);
    // until the client and redirect URI are known good, errors are shown here, never redirected
    let Some(client_id) = q.client_id.as_deref() else { return page_error("The request names no client.") };
    let client = match s.auth.ops.client(client_id).await {
        Ok(Some(c)) if c.kind == ClientKind::Dynamic => c,
        Ok(_) => {
            return page_error(
                "The application is not registered here. It may have been removed; try connecting again.",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "reading a client failed");
            return s.pages.error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again.");
        }
    };
    let Some(redirect_uri) = q.redirect_uri.as_deref().filter(|r| client.redirect_uris.iter().any(|u| u == r)) else {
        return page_error("The application asked to be sent somewhere it did not register.");
    };
    // A malformed request is answered here, not by redirecting: anyone can register a client, so redirecting
    // before the person has seen the Allow page would make nauth an open redirector (RFC 9700 section 4.11.2).
    if q.response_type.as_deref() != Some("code") {
        return page_error("The application asked for a response type nauth does not support.");
    }
    let challenge_ok = q
        .code_challenge
        .as_deref()
        .is_some_and(|c| c.len() == 43 && base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(c).is_ok());
    if q.code_challenge_method.as_deref() != Some("S256") || !challenge_ok {
        return page_error("The application did not send a valid PKCE S256 code challenge.");
    }
    if q.resource.as_deref().is_some_and(|r| !resource_ok(&s.config.site.origin, r)) {
        return page_error("The application asked for access to a resource that is not on this site.");
    }
    // a registered client never holds one of nauth's scopes; other scope names mean nothing here
    if q.scope.as_deref().is_some_and(|sc| sc.split(' ').any(|x| x.starts_with("nauth:"))) {
        return page_error("The application asked for a scope it cannot hold.");
    }
    let Some((id, session_id)) = signed_in(&s, &headers, false).await else {
        let authorize = format!("{}/authorize", s.config.paths.oauth());
        let next = uri.path_and_query().map_or(authorize.as_str(), |p| p.as_str());
        let enc = percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC);
        return found(&format!("{}?next={enc}", s.config.paths.login));
    };
    let Some(user) = id.user else { return page_error("Only a person can allow an application.") };
    let req = ConsentRequest {
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.to_string(),
        state: q.state.clone(),
        code_challenge: q.code_challenge.clone().unwrap_or_default(),
        resource: q.resource.clone(),
        user_id: user.id.clone(),
        session_id,
        exp: now() + CONSENT_TTL,
    };
    let Ok(sealed) = s.auth.ops.secrets.encrypt(
        Purpose::SignInState,
        CONSENT_CONTEXT,
        &serde_json::to_vec(&req).unwrap_or_default(),
    ) else {
        return s.pages.error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again.");
    };
    let redirect_host = url::Url::parse(redirect_uri).ok().map_or_else(String::new, |u| match u.host_str() {
        Some(h) => match u.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        },
        None => format!("{}:", u.scheme()),
    });
    let mut r = s.pages.page(
        StatusCode::OK,
        "consent.html",
        minijinja::context! { client_name => client.name, email => user.email, redirect_host, request => sealed },
    );
    // the page must never be framed: Allow is one click
    r.headers_mut().insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

#[derive(Deserialize)]
pub struct Decision {
    request: String,
    decision: String,
}

/// `POST {paths.login}/oauth/authorize`: the consent form's submission. On `allow` it issues an authorization code
/// valid for 60 seconds and redirects to the client with it; otherwise it redirects with `access_denied`.
/// The submission must come from this site, as a form submission and not a script's `fetch`, within 10 minutes,
/// in the session that was shown the page.
pub async fn decide(
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::Form(f): axum::Form<Decision>,
) -> Response<Body> {
    // `page_load` refuses a script on the application's pages, which is same-origin: see `authorize`
    if !crate::login::same_origin(&headers, &s.config.site.origin) || !crate::login::page_load(&headers) {
        return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", "This must come from this site's own page.");
    }
    let Some(req) = s
        .auth
        .ops
        .secrets
        .decrypt(Purpose::SignInState, CONSENT_CONTEXT, &f.request)
        .ok()
        .and_then(|b| serde_json::from_slice::<ConsentRequest>(&b).ok())
    else {
        return s.pages.error(
            StatusCode::BAD_REQUEST,
            "Cannot continue",
            "The request could not be read. Start again from the application.",
        );
    };
    if req.exp < now() {
        return s.pages.error(
            StatusCode::BAD_REQUEST,
            "Cannot continue",
            "That took too long. Start again from the application.",
        );
    }
    // read from the store itself: a code must not be issued in a session that was revoked a moment ago
    match signed_in(&s, &headers, true).await {
        Some((id, sid)) if sid == req.session_id && id.user.as_ref().is_some_and(|u| u.id == req.user_id) => {}
        _ => {
            return s.pages.error(
                StatusCode::FORBIDDEN,
                "Not allowed",
                "You are no longer signed in as the person who was asked.",
            );
        }
    }
    if f.decision != "allow" {
        return redirect_error(&s, &req.redirect_uri, req.state.as_deref(), "access_denied");
    }
    // the client may have been deleted since the page was shown
    if !matches!(s.auth.ops.client(&req.client_id).await, Ok(Some(_))) {
        return s.pages.error(StatusCode::BAD_REQUEST, "Cannot continue", "The application is no longer registered.");
    }
    let cred = Cred {
        user_id: Some(req.user_id.clone()),
        client_id: Some(req.client_id.clone()),
        redirect_uri: Some(req.redirect_uri.clone()),
        code_challenge: Some(req.code_challenge.clone()),
        resource: req.resource.clone(),
        ..Cred::default()
    };
    let code = match s.auth.ops.issue(Kind::Code, cred, Some(CODE_TTL)).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "issuing a code failed");
            return s.pages.error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again.");
        }
    };
    tracing::info!(user = %req.user_id, client = %req.client_id, "allowed a client");
    let code = code.reveal();
    let mut p = vec![("code", code.as_str()), ("iss", s.config.site.origin.as_str())];
    if let Some(st) = req.state.as_deref() {
        p.push(("state", st));
    }
    found(&with_params(&req.redirect_uri, &p))
}

// ---- token ----

/// How the caller identified itself at the token or revocation endpoint.
struct Caller {
    client: Client,
    authenticated: bool,
}

/// The client id and secret from `Authorization: Basic`, each percent-decoded (RFC 6749 section 2.3.1).
fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (id, secret) = s.split_once(':')?;
    let dec = |x: &str| percent_encoding::percent_decode_str(x).decode_utf8().ok().map(std::borrow::Cow::into_owned);
    Some((dec(id)?, dec(secret)?))
}

/// Finds the client. A client with a secret must present it, one with a key must sign an assertion, and a public one
/// only names itself. The id and secret come from `Authorization: Basic` or from the form, and the assertion from the form.
/// A request that has both a secret and an assertion is refused. The error is a 401 `invalid_client` response.
async fn caller(s: &Shared, headers: &HeaderMap, form: &BTreeMap<String, String>) -> Result<Caller, Response<Body>> {
    let invalid = || {
        let mut r = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed");
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"nauth\""));
        r
    };
    let basic = basic(headers);
    let assertion = match (form.get("client_assertion_type"), form.get("client_assertion")) {
        (None, None) => None,
        (Some(kind), Some(jwt))
            if kind == assertion::TYPE && basic.is_none() && !form.contains_key("client_secret") =>
        {
            Some(jwt)
        }
        _ => return Err(invalid()),
    };
    // the form may leave out the client's id when it has an assertion (RFC 7521 section 4.2)
    let signed_id = assertion.and_then(|jwt| assertion::claimed_client(jwt));
    let (client_id, secret) = match (basic, form.get("client_id").or(signed_id.as_ref())) {
        (Some((id, secret)), body_id) => {
            if body_id.is_some_and(|b| *b != id) {
                return Err(invalid());
            }
            (id, Some(secret))
        }
        (None, Some(id)) => (id.clone(), form.get("client_secret").cloned()),
        (None, None) => return Err(invalid()),
    };
    let Ok(Some(client)) = s.auth.ops.client(&client_id).await else { return Err(invalid()) };
    let authenticated = match (&client.secret_hash, secret) {
        _ if client.public_key.is_some() || assertion.is_some() => {
            let (origin, paths) = (&s.config.site.origin, &s.config.paths);
            // the issuer, also as a URL library writes it, or the token endpoint, which older clients name
            let audiences = [origin.as_str(), &format!("{origin}/"), &format!("{origin}{}/token", paths.oauth())];
            let signed = client.public_key.as_ref().zip(assertion).is_some_and(|(key, jwt)| {
                // the id in the form, if any, is then the one that is signed
                assertion::verify(jwt, &client.client_id, key, &audiences, now())
            });
            if !signed {
                return Err(invalid());
            }
            true
        }
        // an admin's record from before admins had keys
        (Some(_), _) if client.kind == ClientKind::Admin => return Err(invalid()),
        (Some(_), Some(sec)) => {
            if !s.auth.ops.client_secret_ok(&client, &sec) {
                return Err(invalid());
            }
            true
        }
        // a confidential client that sent no secret
        (Some(_), None) => return Err(invalid()),
        // a public client has no secret (claude.ai, which asks for client_secret_post, sends none), so one
        // that sends a secret is refused rather than pretended to be checked
        (None, Some(sec)) if !sec.is_empty() => return Err(invalid()),
        (None, _) => false,
    };
    Ok(Caller { client, authenticated })
}

/// What a grant's record says about a code or refresh token that nauth issued for it.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// the one that can be exchanged now
    Current,
    Expired,
    /// it was exchanged before
    Used,
    /// its secret is wrong
    Unknown,
}

/// The [`Standing`] of a code or a refresh token whose id nauth issued for this grant.
///
/// The record holds only the refresh token that works, so another one that nauth issued was used before. Its secret was
/// checked with its id, by [`Key::issued`].
fn standing(s: &Shared, grant: &Grant, key: &Key) -> Standing {
    let (held, used) = match (key.kind, &grant.code, &grant.refresh) {
        // mutants-equivalent: `code.id == key.own_id() with true` the secret of another code is then refused below
        (Kind::Code, Some(code), _) if code.id == key.own_id() => (&code.key, code.used),
        (Kind::Refresh, _, Some((id, held))) if id == key.own_id() => (held, false),
        (Kind::Refresh, ..) => return Standing::Used,
        _ => return Standing::Unknown,
    };
    if !s.auth.ops.is_secret_of(key, &held.hash) {
        Standing::Unknown
    } else if used {
        Standing::Used
    } else if held.expired(now()) {
        Standing::Expired
    } else {
        Standing::Current
    }
}

/// The OAuth error `invalid_grant`.
fn invalid_grant(description: &str) -> Response<Body> {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

/// Why a code cannot be exchanged by this request, if it cannot. The code is then used up all the same.
fn code_refused(s: &Shared, grant: &Grant, caller: &Caller, form: &BTreeMap<String, String>) -> Option<Response<Body>> {
    let verifier = form.get("code_verifier").map_or("", String::as_str);
    let matches = grant.client_id == caller.client.client_id
        && grant.code.as_ref().is_some_and(|code| {
            form.get("redirect_uri") == code.redirect_uri.as_ref()
                && (43..=128).contains(&verifier.len())
                && code.challenge.as_deref().is_some_and(|c| crate::crypto::eq(&pkce_challenge(verifier), c))
        });
    if !matches {
        Some(invalid_grant("the code does not match this request"))
    } else if form.get("resource").is_some_and(|r| !resource_ok(&s.config.site.origin, r)) {
        Some(oauth_error(StatusCode::BAD_REQUEST, "invalid_target", "resource must be this site"))
    } else {
        None
    }
}

/// Exchanges a code or a refresh token (`kind`) for an access token and a refresh token.
///
/// The grant's record may come from the cache. The write succeeds only if the record is unchanged in the store, so of
/// two exchanges of one token, here or on two instances, one succeeds. The other then reads the record again and finds
/// the token used, which deletes the grant: someone else may have the token.
async fn exchange(s: &Shared, caller: &Caller, form: &BTreeMap<String, String>, kind: Kind) -> Response<Body> {
    let (field, name) = if kind == Kind::Code { ("code", "code") } else { ("refresh_token", "refresh token") };
    let (ops, lifetimes) = (&s.auth.ops, &s.config.lifetimes);
    let unknown = || invalid_grant(&format!("unknown {name}"));
    let failed = |e: &dyn std::fmt::Display| {
        tracing::error!(error = %e, "exchanging a {name} failed");
        oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error")
    };
    let presented = Key::parse(form.get(field).map_or("", String::as_str));
    let Some(key) = presented.filter(|k| k.kind == kind && k.issued(&ops.secrets)) else { return unknown() };
    let path = key.path();
    let mut fresh = false;
    for _ in 0..4 {
        let read = if fresh { ops.store.get_fresh(&path).await } else { ops.store.get_versioned(&path).await };
        let (grant, version): (Grant, Version) = match read {
            Ok(Some(read)) => read,
            Ok(None) => return unknown(),
            Err(e) => return failed(&e),
        };
        if kind == Kind::Refresh && grant.client_id != caller.client.client_id {
            return invalid_grant("the refresh token was not issued to this client");
        }
        match standing(s, &grant, &key) {
            Standing::Current => {}
            Standing::Unknown => return unknown(),
            Standing::Expired => return invalid_grant(&format!("the {name} has expired")),
            // another instance may have issued it since this one read the grant
            Standing::Used if !fresh => {
                fresh = true;
                continue;
            }
            Standing::Used => {
                if let Err(e) = ops.delete_grant(&grant).await {
                    return failed(&e);
                }
                tracing::warn!(client = %grant.client_id, "a used {name} was presented again; deleted its grant");
                return invalid_grant(&format!("the {name} was already used"));
            }
        }
        // Asked before the token is used: when nothing can be said about the user now, the client keeps it. The user is
        // read from the store, so that one who was deactivated or signed out elsewhere gets no new tokens.
        let user = match grant.user_id.as_deref() {
            Some(id) => s.auth.holder(id, Some(grant.revocations), true).await,
            None => Err(Inactive::Ended),
        };
        if matches!(user, Err(Inactive::Unknown)) {
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again later");
        }
        let refused = if kind == Kind::Code { code_refused(s, &grant, caller, form) } else { None };
        let refused = refused.or_else(|| user.is_err().then(|| invalid_grant("the user can no longer sign in")));
        let new = |kind| Key::generate_for(kind, &grant.id, &ops.secrets);
        let (access, refresh) = match (new(Kind::Access), new(Kind::Refresh)) {
            (Ok(access), Ok(refresh)) => (access, refresh),
            (Err(e), _) | (_, Err(e)) => return failed(&e),
        };
        let mut next = grant.clone();
        if let Some(code) = &mut next.code {
            code.used = true;
        }
        if refused.is_none() {
            next.add_access(access.own_id(), ops.held(&access, Some(lifetimes.access_token)));
            next.refresh = Some((refresh.own_id().to_string(), ops.held(&refresh, Some(lifetimes.refresh_token))));
        }
        match ops.store.update(&path, &next, version).await {
            Ok(()) => {}
            Err(StoreError::Precondition) => {
                fresh = true;
                continue;
            }
            Err(e) => return failed(&e),
        }
        if let Some(refused) = refused {
            return refused;
        }
        note_token(s, &caller.client, now().saturating_add(secs(lifetimes.refresh_token))).await;
        return json_response(
            StatusCode::OK,
            &json!({
                "access_token": access.reveal().as_str(),
                "token_type": "Bearer",
                "expires_in": secs(lifetimes.access_token),
                "refresh_token": refresh.reveal().as_str(),
            }),
        );
    }
    oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again later")
}

/// How far, in seconds, the expiry in a client's record may be behind. A registration is kept for 30 days after it.
const NOTE_EVERY: i64 = 24 * 3600;

/// Records when the client's newest token expires, which decides when an unused registration is removed. A record that
/// is less than a day behind is left as it is.
async fn note_token(s: &Shared, client: &Client, expires: i64) {
    let behind = |c: &Client| c.last_token_expires.is_none_or(|e| e.saturating_add(NOTE_EVERY) <= expires);
    let path = Client::path(&client.client_id);
    if behind(client)
        && let Ok(Some((mut c, v))) = s.auth.ops.store.get_fresh::<Client>(&path).await
        && behind(&c)
    {
        c.last_token_expires = Some(expires);
        let _ = s.auth.ops.store.update(&path, &c, v).await;
    }
}

/// Parses a form-encoded body. A parameter sent twice is a 400 `invalid_request`.
fn parse_form(body: &[u8]) -> Result<BTreeMap<String, String>, Response<Body>> {
    let mut out = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        // a parameter sent twice is an error (RFC 6749 section 3.2)
        if out.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "a parameter was sent more than once"));
        }
    }
    Ok(out)
}

/// `POST {paths.login}/oauth/token`: the `authorization_code`, `refresh_token` and `client_credentials` grants.
/// A code or a refresh token is used once, and presenting a used one deletes its grant.
pub async fn token(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response<Body> {
    let form = match parse_form(&body) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let caller = match caller(&s, &headers, &form).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") if caller.client.kind != ClientKind::Dynamic => {
            oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client", "this client uses client_credentials")
        }
        Some("authorization_code") => exchange(&s, &caller, &form, Kind::Code).await,
        Some("refresh_token") => exchange(&s, &caller, &form, Kind::Refresh).await,
        Some("client_credentials") => {
            if !caller.authenticated || caller.client.kind == ClientKind::Dynamic {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "unauthorized_client",
                    "only a client with a secret or a key may use this grant",
                );
            }
            let scopes: Vec<String> = match form.get("scope") {
                Some(sc) => {
                    let asked: Vec<String> = sc.split(' ').filter(|x| !x.is_empty()).map(str::to_string).collect();
                    // an empty scope would be a token with none, which the proxy accepts as a service identity: a
                    // client that holds scopes only ever gets tokens limited to them
                    if asked.iter().any(|a| !caller.client.scopes.contains(a))
                        || (asked.is_empty() && !caller.client.scopes.is_empty())
                    {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_scope",
                            "the client does not hold that scope",
                        );
                    }
                    asked
                }
                None => caller.client.scopes.clone(),
            };
            let ttl = s.config.lifetimes.access_token;
            let cred =
                Cred { client_id: Some(caller.client.client_id.clone()), scopes: scopes.clone(), ..Cred::default() };
            let Ok(access) = s.auth.ops.issue(Kind::Access, cred, Some(ttl)).await else {
                return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
            };
            let mut out =
                json!({"access_token": access.reveal().as_str(), "token_type": "Bearer", "expires_in": secs(ttl)});
            if !scopes.is_empty() {
                out["scope"] = json!(scopes.join(" "));
            }
            json_response(StatusCode::OK, &out)
        }
        Some(_) => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "not a grant nauth supports"),
        None => oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "grant_type is required"),
    }
}

// ---- revocation (RFC 7009) ----

/// `POST {paths.login}/oauth/revoke` (RFC 7009): revokes an access or refresh token of the calling client. Revoking a
/// refresh token deletes its grant. Answers 200 whether or not the token existed.
pub async fn revoke(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response<Body> {
    let form = match parse_form(&body) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let caller = match caller(&s, &headers, &form).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let presented = form.get("token").map_or("", String::as_str);
    let key = Key::parse(presented)
        .filter(|k| matches!(k.kind, Kind::Access | Kind::Refresh) && k.issued(&s.auth.ops.secrets));
    if let Some(key) = key
        && let Err(e) = end_token(&s, &caller.client, &key).await
    {
        tracing::error!(error = %e, "revoking a token failed");
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again");
    }
    json_response(StatusCode::OK, &json!({}))
}

/// Ends a token of `client` whose id nauth issued: a refresh token with its whole grant, an access token by itself. A
/// client can end only its own tokens; any other is ignored.
async fn end_token(s: &Shared, client: &Client, key: &Key) -> Result<(), crate::ops::OpError> {
    let ops = &s.auth.ops;
    for _ in 0..3 {
        let Some((mut grant, version)) = ops.store.get_fresh::<Grant>(&key.path()).await? else { return Ok(()) };
        if grant.client_id != client.client_id {
            return Ok(());
        }
        if key.kind == Kind::Refresh {
            return if standing(s, &grant, key) == Standing::Unknown { Ok(()) } else { ops.delete_grant(&grant).await };
        }
        if !grant.access.get(key.own_id()).is_some_and(|held| ops.is_secret_of(key, &held.hash)) {
            return Ok(());
        }
        grant.access.remove(key.own_id());
        if grant.refresh.is_none() {
            // the client credentials grant, whose record holds this one token
            return ops.delete_grant(&grant).await;
        }
        match ops.store.update(&key.path(), &grant, version).await {
            Err(StoreError::Precondition) => {}
            other => return Ok(other?),
        }
    }
    Err(StoreError::Precondition.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn client_count_is_listed_once_a_minute() {
        let store = crate::store::Store::memory();
        for name in ["a", "b"] {
            store.create(&format!("clients/{name}.json"), &json!({})).await.unwrap();
        }
        let r = Registrations::default();
        let t = std::time::Instant::now();
        assert!(r.reserve_at(&store, 3, t).await.unwrap(), "2 listed, so a third fits");
        for name in ["a", "b"] {
            store.delete(&format!("clients/{name}.json")).await.unwrap();
        }
        let reads = store.reads();
        assert!(!r.reserve_at(&store, 3, t + Duration::from_secs(59)).await.unwrap(), "still counted as 3");
        assert_eq!(store.reads(), reads, "not listed again within the minute");
        assert!(r.reserve_at(&store, 3, t + CLIENT_COUNT_TTL).await.unwrap(), "listed again: 0");
        assert_eq!(store.reads(), reads + 1);
    }

    #[test]
    fn resources() {
        let o = "https://app.example.com";
        for ok in [
            "https://app.example.com",
            "https://app.example.com/",
            "https://app.example.com/mcp",
            "https://app.example.com:443/x",
        ] {
            assert!(resource_ok(o, ok), "{ok}");
        }
        for bad in [
            "http://app.example.com",
            "https://evil.com",
            "https://app.example.com.evil.com",
            "https://u@app.example.com/",
            "https://app.example.com:8443/",
            "https://app.example.com/#x",
            "mcp",
            "",
        ] {
            assert!(!resource_ok(o, bad), "{bad}");
        }
    }

    #[test]
    fn redirect_uris() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "http://localhost:33418/callback",
            "http://127.0.0.1:5000/cb",
            "http://[::1]:5000/cb",
            "com.example.app:/oauth",
            "cursor://anysphere.cursor-retrieval/oauth/callback",
            "my-app2:/cb",
        ] {
            assert!(redirect_uri_ok(ok), "{ok}");
        }
        let long = |n: usize| format!("https://a.com/{}", "x".repeat(n - "https://a.com/".len()));
        assert!(redirect_uri_ok(&long(2000)));
        assert!(!redirect_uri_ok(&long(2001)));
        assert!(!redirect_uri_ok(&long(3000)));
        for bad in [
            "http://example.com/cb",
            "http://localhost.evil.com/cb",
            "http://127.0.0.1.evil.com/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "https://example.com/cb#frag",
            "https://user:pw@example.com/cb",
            "https://user@example.com/cb",
            "https://:pw@example.com/cb",
            "https://example.com./cb",
            "https://example.com.:8443/cb",
            "http://localhost.:5000/cb",
            "cursor://anysphere.cursor-retrieval./oauth/callback",
            "my+app:/cb",
            "not a url",
            "Foo_Bar:/x",
            "ms-msdt:/id",
            "ms-officecmd:x",
            "search-ms:query=x",
            "view-source:https://a.com/",
            "smb://files.example.com/share",
            "ssh://host.example.com",
            "mailto:a@example.com",
            "tel:+15550100",
            "chrome-extension://abcdefgh/cb",
            "itms-services://?action=download-manifest",
            "content://com.example/x",
            "ldap://host.example.com/x",
        ] {
            assert!(!redirect_uri_ok(bad), "{bad}");
        }
    }

    #[test]
    fn basic_auth() {
        let mut h = HeaderMap::new();
        let v = base64::engine::general_purpose::STANDARD.encode("nauth_client_x:nauth_secret_y%2Ez");
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic {v}")).unwrap());
        assert_eq!(basic(&h), Some(("nauth_client_x".into(), "nauth_secret_y.z".into())));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        assert_eq!(basic(&h), None);
    }

    #[test]
    fn params_appended() {
        assert_eq!(with_params("https://a.com/cb?x=1", &[("code", "a b")]), "https://a.com/cb?x=1&code=a+b");
    }
}
