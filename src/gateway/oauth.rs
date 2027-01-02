//! The OAuth 2.1 authorization server, which issues access tokens for this one site.
//!
//! An app, such as an MCP client, registers itself (RFC 7591) and uses the authorization code grant with PKCE:
//! [`authorize`] shows the consent page, [`decide`] issues the code, and [`token`] exchanges it for an access token and
//! a refresh token. All of them are kept in one record, the [`Grant`]: exchanging one is a conditional write to it, so
//! a code or a refresh token works once, and presenting a used one deletes the grant with every token in it. Every
//! client is an [`App`] that acts for a user: it has no secret, and there is no grant for a client of its own. The
//! discovery metadata (RFC 8414, RFC 9728) and revocation (RFC 7009) are here too.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use base64::Engine;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::clock::{now, secs};
use crate::crypto::{Purpose, pkce_challenge};
use crate::gateway::auth::Source;
use crate::gateway::credentials::{self, Consent, held, is_secret_of};
use crate::gateway::keys::{Key, Kind};
use crate::gateway::manage::OpError;
use crate::gateway::model::{APP_KIND, APP_PREFIX, APPS, App, Grant};
use crate::gateway::recheck::Inactive;
use crate::gateway::router::Shared;
use crate::store::{StoreError, Version};

/// How long an authorization code lives.
const CODE_TTL: Duration = Duration::from_secs(60);
/// How long the consent page's form stays valid.
const CONSENT_TTL: i64 = 600;
/// The context the consent request is sealed under; public for the tests.
pub const CONSENT_CONTEXT: &str = "nauth consent";

/// How old the count of registered apps may be when registration checks it against the cap.
const APP_COUNT_TTL: Duration = Duration::from_secs(60);

/// The number of registered apps, listed at most once a minute per instance rather than on every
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
            Some((at, n)) if now.duration_since(at) < APP_COUNT_TTL => (at, n),
            _ => (now, store.list(APPS).await?.len()),
        };
        let ok = n < cap;
        *count = Some((at, n + usize::from(ok)));
        Ok(ok)
    }
}

// ---- requests and responses ----

/// How an app authenticates at the token and revocation endpoints: it names itself, and proves with PKCE that the code
/// is its own.
const AUTH_METHODS: [&str; 1] = ["none"];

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

/// The form of a request to the token or the revocation endpoint, and the app that its `client_id` names.
///
/// The error is a 401 `invalid_client` for an unknown app, and for a request with an `Authorization` header, a secret
/// or an assertion: an app has none of them, and what nauth does not check it does not accept.
async fn from_app(
    s: &Shared,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(App, BTreeMap<String, String>), Response<Body>> {
    let form = parse_form(body)?;
    let given = |name: &str| form.get(name).is_some_and(|value| !value.is_empty());
    let authenticates = headers.contains_key(header::AUTHORIZATION)
        || ["client_secret", "client_assertion", "client_assertion_type"].into_iter().any(given);
    let app = match form.get("client_id") {
        Some(client_id) if !authenticates => s.auth.ops.app(client_id).await.map_err(|e| {
            tracing::error!(error = %e, "reading an app failed");
            oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again later")
        })?,
        _ => None,
    };
    let app = app.ok_or_else(|| {
        let mut r = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed");
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"nauth\""));
        r
    })?;
    Ok((app, form))
}

// ---- discovery ----

/// The authorization server metadata (RFC 8414) for a site at `origin` with its endpoints at `paths`.
/// It has no `scopes_supported`: an MCP client asks for every scope listed there, and nauth has none.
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
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": AUTH_METHODS,
        "revocation_endpoint_auth_methods_supported": AUTH_METHODS,
        "authorization_response_iss_parameter_supported": true,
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
const OTHER_HANDLERS: [&str; 41] = [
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
    // a browser's own scheme, which opens the rest of the URI as a page
    "googlechrome",
    "googlechromes",
    "googlechrome-x-callback",
    "microsoft-edge",
    "microsoft-edge-http",
    "microsoft-edge-https",
    "x-safari-http",
    "x-safari-https",
    "firefox",
    "brave",
    "opera",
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
        // A private-use scheme is a reverse domain name, com.example.app:/callback, or a plain name. A URI that holds
        // a web address after the scheme is one for a program that opens that address: a browser nauth does not know.
        s => {
            let text = u.to_ascii_lowercase();
            let web = ["http:", "https:", "http%3a", "https%3a"].iter().any(|part| text.contains(part));
            !web && (s.contains('.') || s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        }
    }
}

/// Whether a redirect URI is on the site. For `http` and `https` that is the site's scheme, host and port
/// ([`resource_ok`]). For any other scheme it is the site's host: the Allow page would show that host, and a program
/// that opens `scheme://host/path` as a web page would send the code to the application.
fn on_site(origin: &str, u: &str) -> bool {
    match (url::Url::parse(origin), url::Url::parse(u)) {
        (Ok(site), Ok(url)) if !matches!(url.scheme(), "http" | "https") => {
            // `url` keeps the host of such a URI as it is written, with its letter case and percent escapes
            let host = url.host_str().map(|host| percent_encoding::percent_decode_str(host).decode_utf8_lossy());
            host.zip(site.host_str()).is_some_and(|(host, site)| host.eq_ignore_ascii_case(site))
        }
        _ => resource_ok(origin, u),
    }
}

/// What the Allow page says the person will be sent to. For `https` it is the host, with the port if the URI has
/// one. For any other scheme the scheme comes first: `cursor://host` is a program on the person's computer and not
/// the website `host`. A URI with no host gives the scheme alone.
pub fn redirect_shown(redirect_uri: &str) -> String {
    let Ok(u) = url::Url::parse(redirect_uri) else { return String::new() };
    let host = u.host_str().map(|h| u.port().map_or_else(|| h.to_string(), |p| format!("{h}:{p}")));
    match (u.scheme(), host) {
        ("https", Some(host)) => host,
        (scheme, Some(host)) => format!("{scheme}://{host}"),
        (scheme, None) => format!("{scheme}:"),
    }
}

/// `POST {prefix}/login/oauth/register`: registers an app (RFC 7591). Only the name and 1 to 10 redirect URIs
/// are kept, and the app gets no secret. A redirect URI on this site is refused. 503 once
/// `limits.registered_clients` apps exist.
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
        || !uris.iter().all(|u| redirect_uri_ok(u) && !on_site(origin, u))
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
            tracing::warn!("the limit of registered apps was reached");
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many apps are registered",
            );
        }
        Ok(true) => {}
        Err(e) => {
            tracing::error!(error = %e, "listing apps failed");
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
        }
    }
    let Ok(id) = s.auth.ops.secrets.new_id(APP_KIND) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    };
    let client_id = format!("{APP_PREFIX}{id}");
    // only the name and redirect URIs are kept: never URLs nobody checks (logo_uri, client_uri)
    let created = now();
    let app = App {
        client_id: client_id.clone(),
        name: name.clone(),
        redirect_uris: uris.clone(),
        created,
        last_token_expires: None,
    };
    if let Err(e) = s.auth.ops.store.create(&App::path(&client_id).unwrap_or_default(), &app).await {
        tracing::error!(error = %e, "registering an app failed");
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    }
    tracing::info!(app = %client_id, name = %name, "registered an app");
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
async fn signed_in(
    s: &Shared,
    headers: &HeaderMap,
    fresh: bool,
) -> Option<(crate::gateway::identity::Identity, String)> {
    let k = crate::headers::session_cookie(headers)?;
    let id = if fresh {
        s.auth.check_fresh(&k, Source::Cookie, "/", &http::Method::GET).await?
    } else {
        s.auth.check(&k, Source::Cookie, "/", &http::Method::GET).await?
    };
    Some((id, Key::parse(&k)?.id))
}

/// `GET {prefix}/login/oauth/authorize`: validates the request, sends a browser that is not signed in to the login
/// page (or shows it here if `site.login_page` is false), and otherwise shows the consent page.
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
    if !crate::gateway::login::page_load(&headers) {
        return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", "This page must be opened in the browser.");
    }
    let page_error = |msg: &str| s.pages.error(StatusCode::BAD_REQUEST, "Cannot continue", msg);
    // until the client and redirect URI are known good, errors are shown here, never redirected
    let Some(client_id) = q.client_id.as_deref() else { return page_error("The request names no client.") };
    let app = match s.auth.ops.app(client_id).await {
        Ok(Some(app)) => app,
        Ok(None) => {
            return page_error(
                "The application is not registered here. It may have been removed; try connecting again.",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "reading an app failed");
            return s.pages.error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again.");
        }
    };
    let Some(redirect_uri) = q.redirect_uri.as_deref().filter(|r| app.redirect_uris.iter().any(|u| u == r)) else {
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
    let Some((id, session_id)) = signed_in(&s, &headers, false).await else {
        let authorize = format!("{}/authorize", s.config.paths.oauth());
        let next = uri.path_and_query().map_or(authorize.as_str(), |p| p.as_str());
        return if s.config.login_page {
            let enc = percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC);
            found(&format!("{}?next={enc}", s.config.paths.login()))
        } else {
            crate::gateway::login::page_for_app(&s, next)
        };
    };
    let req = ConsentRequest {
        client_id: app.client_id.clone(),
        redirect_uri: redirect_uri.to_string(),
        state: q.state.clone(),
        code_challenge: q.code_challenge.clone().unwrap_or_default(),
        resource: q.resource.clone(),
        user_id: id.user.id.clone(),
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
    let redirect_host = redirect_shown(redirect_uri);
    let mut r = s.pages.page(
        StatusCode::OK,
        "consent.html",
        minijinja::context! {
            client_name => app.name,
            email => id.user.email,
            redirect_host,
            request => sealed,
        },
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

/// `POST {prefix}/login/oauth/authorize`: the consent form's submission. On `allow` it issues an authorization code
/// valid for 60 seconds and redirects to the client with it; otherwise it redirects with `access_denied`.
/// The submission must come from this site, as a form submission and not a script's `fetch`, within 10 minutes,
/// in the session that was shown the page.
pub async fn decide(
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::Form(f): axum::Form<Decision>,
) -> Response<Body> {
    // `page_load` refuses a script on the application's pages, which is same-origin: see `authorize`
    if !crate::gateway::login::same_origin(&headers, &s.config.site.origin)
        || !crate::gateway::login::page_load(&headers)
    {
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
    let user = match signed_in(&s, &headers, true).await {
        Some((id, sid)) if sid == req.session_id && id.user.id == req.user_id => id.user,
        _ => {
            return s.pages.error(
                StatusCode::FORBIDDEN,
                "Not allowed",
                "You are no longer signed in as the person who was asked.",
            );
        }
    };
    if f.decision != "allow" {
        return redirect_error(&s, &req.redirect_uri, req.state.as_deref(), "access_denied");
    }
    // the app may have been deleted since the page was shown
    if !matches!(s.auth.ops.app(&req.client_id).await, Ok(Some(_))) {
        return s.pages.error(StatusCode::BAD_REQUEST, "Cannot continue", "The application is no longer registered.");
    }
    let consent = Consent {
        user_id: user.id,
        // both of the record just checked, so that a deletion or sign-outs since then end this grant too
        user_record: user.record,
        revocations: user.revocations,
        client_id: req.client_id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        code_challenge: req.code_challenge.clone(),
        resource: req.resource.clone(),
    };
    let code = match credentials::start_grant(&s.auth.ops, consent, CODE_TTL).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "issuing a code failed");
            return s.pages.error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again.");
        }
    };
    tracing::info!(user = %req.user_id, app = %req.client_id, "allowed an app");
    let code = code.reveal();
    let mut p = vec![("code", code.as_str()), ("iss", s.config.site.origin.as_str())];
    if let Some(st) = req.state.as_deref() {
        p.push(("state", st));
    }
    found(&with_params(&req.redirect_uri, &p))
}

// ---- token ----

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
    if !is_secret_of(&s.auth.ops, key, &held.hash) {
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
fn code_refused(s: &Shared, grant: &Grant, app: &App, form: &BTreeMap<String, String>) -> Option<Response<Body>> {
    let verifier = form.get("code_verifier").map_or("", String::as_str);
    let matches = grant.client_id == app.client_id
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
async fn exchange(s: &Shared, app: &App, form: &BTreeMap<String, String>, kind: Kind) -> Response<Body> {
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
        if kind == Kind::Refresh && grant.client_id != app.client_id {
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
                tracing::warn!(app = %grant.client_id, "a used {name} was presented again; deleted its grant");
                return invalid_grant(&format!("the {name} was already used"));
            }
        }
        // Asked before the token is used: when nothing can be said about the user now, the client keeps it. The user is
        // read from the store, so that one who was deactivated or signed out elsewhere gets no new tokens.
        let user = s.auth.holder(&grant.user_id, &grant.user_record, Some(grant.revocations), true).await;
        if matches!(user, Err(Inactive::Unknown)) {
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again later");
        }
        let refused = if kind == Kind::Code { code_refused(s, &grant, app, form) } else { None };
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
            next.add_access(access.own_id(), held(ops, &access, Some(lifetimes.access_token)));
            next.refresh = Some((refresh.own_id().to_string(), held(ops, &refresh, Some(lifetimes.refresh_token))));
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
        note_token(s, app, now().saturating_add(secs(lifetimes.refresh_token))).await;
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

/// How far, in seconds, the expiry in an app's record may be behind. A registration is kept for 30 days after it.
const NOTE_EVERY: i64 = 24 * 3600;

/// Records when the app's newest token expires, which decides when an unused registration is removed. A record that is
/// less than a day behind is left as it is.
async fn note_token(s: &Shared, app: &App, expires: i64) {
    let behind = |app: &App| app.last_token_expires.is_none_or(|e| e.saturating_add(NOTE_EVERY) <= expires);
    let path = App::path(&app.client_id).unwrap_or_default();
    if behind(app)
        && let Ok(Some((mut app, v))) = s.auth.ops.store.get_fresh::<App>(&path).await
        && behind(&app)
    {
        app.last_token_expires = Some(expires);
        let _ = s.auth.ops.store.update(&path, &app, v).await;
    }
}

/// `POST {prefix}/login/oauth/token`: the `authorization_code` and `refresh_token` grants, both for an app that acts
/// for a user. A code or a refresh token is used once, and presenting a used one deletes its grant.
pub async fn token(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response<Body> {
    let (app, form) = match from_app(&s, &headers, &body).await {
        Ok(found) => found,
        Err(r) => return r,
    };
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => exchange(&s, &app, &form, Kind::Code).await,
        Some("refresh_token") => exchange(&s, &app, &form, Kind::Refresh).await,
        Some(_) => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "not a grant nauth supports"),
        None => oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "grant_type is required"),
    }
}

// ---- revocation (RFC 7009) ----

/// `POST {prefix}/login/oauth/revoke` (RFC 7009): revokes an access or refresh token of the calling app. Revoking a
/// refresh token deletes its grant. Answers 200 whether or not the token existed.
pub async fn revoke(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response<Body> {
    let (app, form) = match from_app(&s, &headers, &body).await {
        Ok(found) => found,
        Err(r) => return r,
    };
    let presented = form.get("token").map_or("", String::as_str);
    let key = Key::parse(presented)
        .filter(|k| matches!(k.kind, Kind::Access | Kind::Refresh) && k.issued(&s.auth.ops.secrets));
    if let Some(key) = key
        && let Err(e) = end_token(&s, &app, &key).await
    {
        tracing::error!(error = %e, "revoking a token failed");
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again");
    }
    json_response(StatusCode::OK, &json!({}))
}

/// Ends a token of `app` whose id nauth issued: a refresh token with its whole grant, an access token by itself. An app
/// can end only its own tokens; any other is ignored.
async fn end_token(s: &Shared, app: &App, key: &Key) -> Result<(), OpError> {
    let ops = &s.auth.ops;
    for _ in 0..3 {
        let Some((mut grant, version)) = ops.store.get_fresh::<Grant>(&key.path()).await? else { return Ok(()) };
        if grant.client_id != app.client_id {
            return Ok(());
        }
        if key.kind == Kind::Refresh {
            return if standing(s, &grant, key) == Standing::Unknown { Ok(()) } else { ops.delete_grant(&grant).await };
        }
        if !grant.access.get(key.own_id()).is_some_and(|held| is_secret_of(ops, key, &held.hash)) {
            return Ok(());
        }
        grant.access.remove(key.own_id());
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
    async fn app_count_is_listed_once_a_minute() {
        let store = crate::store::Store::memory();
        for name in ["a", "b"] {
            store.create(&format!("apps/{name}.json"), &json!({})).await.unwrap();
        }
        let r = Registrations::default();
        let t = std::time::Instant::now();
        assert!(r.reserve_at(&store, 3, t).await.unwrap(), "2 listed, so a third fits");
        for name in ["a", "b"] {
            store.delete(&format!("apps/{name}.json")).await.unwrap();
        }
        let reads = store.reads();
        assert!(!r.reserve_at(&store, 3, t + Duration::from_secs(59)).await.unwrap(), "still counted as 3");
        assert_eq!(store.reads(), reads, "not listed again within the minute");
        assert!(r.reserve_at(&store, 3, t + APP_COUNT_TTL).await.unwrap(), "listed again: 0");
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
            // a browser opens what follows its scheme
            "googlechromes://a.example/cb",
            "googlechrome://a.example/cb",
            "x-safari-https://a.example/cb",
            "microsoft-edge:https://a.example/cb",
            "firefox://open-url?url=a.example",
            // and so does a program nauth does not know
            "some-browser:https://a.example/cb",
            "some-browser:HTTP://a.example/cb",
            "some-browser://open?url=https%3A%2F%2Fa.example",
        ] {
            assert!(!redirect_uri_ok(bad), "{bad}");
        }
    }

    /// A redirect URI with another scheme than the site's is on the site when it names the site's host.
    #[test]
    fn redirect_uris_on_the_site() {
        let site = "https://app.example.com";
        for on in [
            "https://app.example.com/cb",
            "https://app.example.com:443/cb",
            "cursor://app.example.com/cb",
            "cursor://APP.example.com:8443/cb",
            "cursor://app%2Eexample.com/cb",
            "cursor://%41pp.example.com/cb",
            "com.example.app://app.example.com/cb",
        ] {
            assert!(on_site(site, on), "{on}");
        }
        for off in [
            "https://other.example.com/cb",
            "https://app.example.com:8443/cb",
            "http://127.0.0.1:33418/cb",
            "cursor://anysphere.cursor-retrieval/cb",
            "com.example.app:/cb",
            "cursor://app.example.com.evil.example/cb",
        ] {
            assert!(!on_site(site, off), "{off}");
        }
        // a site on loopback, as in development: an app's loopback redirect on another port is not on the site
        assert!(on_site("http://localhost:8000", "http://localhost:8000/cb"));
        assert!(!on_site("http://localhost:8000", "http://localhost:33418/cb"));
        assert!(on_site("http://localhost:8000", "cursor://localhost/cb"));
    }

    /// The Allow page shows a host alone only for `https`.
    #[test]
    fn redirect_shown_names_the_scheme() {
        for (uri, shown) in [
            ("https://a.example/cb", "a.example"),
            ("https://a.example:8443/cb", "a.example:8443"),
            ("http://127.0.0.1:33418/callback", "http://127.0.0.1:33418"),
            ("cursor://anysphere.cursor-retrieval/cb", "cursor://anysphere.cursor-retrieval"),
            ("evil-app://accounts.google.com/cb", "evil-app://accounts.google.com"),
            ("evil-app://accounts.google.com:444/cb", "evil-app://accounts.google.com:444"),
            ("com.example.app:/cb", "com.example.app:"),
            ("not a url", ""),
        ] {
            assert_eq!(redirect_shown(uri), shown, "{uri}");
        }
    }

    #[test]
    fn params_appended() {
        assert_eq!(with_params("https://a.com/cb?x=1", &[("code", "a b")]), "https://a.com/cb?x=1&code=a+b");
    }
}
