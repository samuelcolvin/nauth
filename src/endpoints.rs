//! The axum router for nauth's own HTTP endpoints: the JWKS, the pages' static files, sign-in and
//! sign-out, the OAuth server and its `/.well-known/` metadata, and the admin API.
//! The handlers are in `login`, `oauth` and `admin`, apart from the few short ones defined here.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::admin::api as admin;
use crate::gateway::auth::Auth;
use crate::gateway::login::Method;
use crate::gateway::oauth;

#[derive(Clone)]
pub struct Shared {
    pub auth: Arc<Auth>,
    pub config: Arc<crate::config::Config>,
    pub pages: Arc<crate::pages::Pages>,
    pub login: Arc<crate::gateway::login::Login>,
    pub registrations: Arc<crate::gateway::oauth::Registrations>,
}

/// Serves the public signing keys as a JWKS, cacheable for 5 minutes.
async fn jwks(State(s): State<Shared>) -> Response {
    let mut r = axum::Json(s.auth.signer.jwks().await).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

/// A plain-text 404, for a reserved path that matches no route.
async fn not_found() -> Response {
    crate::server::plain(StatusCode::NOT_FOUND, "not found")
}

/// Serves `nauth.css` or the fetched favicon from under `paths.static`; 404 for any other name.
async fn static_file(State(s): State<Shared>, Path(name): Path<String>) -> Response {
    s.pages.static_file(&name).unwrap_or_else(|| crate::server::plain(StatusCode::NOT_FOUND, "not found"))
}

#[derive(serde::Deserialize)]
struct Next {
    next: Option<String>,
}

/// The sign-in provider named by the `{method}` path segment.
fn method(name: &str) -> Option<Method> {
    match name {
        "google" => Some(Method::Google),
        "github" => Some(Method::Github),
        _ => None,
    }
}

/// Starts sign-in with the provider named in the path; 404 for any other name.
async fn login_start(State(s): State<Shared>, Path(m): Path<String>, Query(q): Query<Next>) -> Response {
    match method(&m) {
        Some(m) => crate::gateway::login::start(&s, m, q.next.as_deref(), false),
        None => not_found().await,
    }
}

/// Handles the provider's redirect back to nauth; 404 for an unknown provider name.
async fn login_callback(
    State(s): State<Shared>,
    Path(m): Path<String>,
    Query(q): Query<crate::gateway::login::Callback>,
    headers: HeaderMap,
) -> Response {
    match method(&m) {
        Some(m) => crate::gateway::login::callback(&s, m, q, &headers).await,
        None => not_found().await,
    }
}

/// Adds `X-Content-Type-Options: nosniff` to a response. As a layer on the router it also covers the plain text errors
/// axum makes itself, such as the 400 for a query string an extractor refuses.
async fn nosniff(mut r: Response) -> Response {
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

/// The largest request body nauth's own endpoints read. The largest legitimate one is a client registration with
/// ten redirect URIs of 2000 bytes.
pub const BODY_LIMIT: usize = 64 * 1024;

/// The router for every path nauth answers itself. `server::route` passes it only reserved paths, and one that
/// matches no route gets a 404.
pub fn router(shared: Shared) -> Router {
    let oauth = shared.config.paths.oauth();
    let crate::config::Paths { login, admin, logout, static_files } = shared.config.paths.clone();
    let users = get(admin::list_users).post(admin::create_user).patch(admin::change_user).delete(admin::delete_user);
    let admin_token = format!("{admin}/token");
    let admin_api = Router::new()
        .route(&format!("{admin}/users"), users)
        .route(&format!("{admin}/tokens"), get(admin::list_tokens).post(admin::create_token))
        .route(&format!("{admin}/tokens/{{id}}"), delete(admin::revoke_token))
        .route(&format!("{admin}/clients"), get(admin::list_clients).post(admin::create_client))
        .route(&format!("{admin}/clients/{{id}}"), delete(admin::delete_client))
        .route(&format!("{admin}/sessions"), get(admin::list_sessions).delete(admin::revoke_sessions))
        .route(&format!("{admin}/sessions/{{kind}}/{{id}}"), delete(admin::revoke_session))
        .route(&format!("{admin}/links"), get(admin::list_links).post(admin::create_link))
        .route(&format!("{admin}/links/{{id}}"), delete(admin::revoke_link))
        .route(&format!("{admin}/keys"), get(admin::list_keys))
        .route(&format!("{admin}/keys/rotate"), post(admin::rotate_keys))
        // runs before a handler's extractors, so nauth reads a body only from a caller with a token
        .route_layer(axum::middleware::from_fn_with_state(shared.clone(), admin::authenticate));
    Router::new()
        .route(crate::path::JWKS, get(jwks))
        .route(&format!("{static_files}/{{name}}"), get(static_file))
        .route(&login, get(crate::gateway::login::page))
        .route(&format!("{login}/{{method}}"), get(login_start))
        .route(&format!("{login}/{{method}}/callback"), get(login_callback))
        .route(&logout, post(crate::gateway::login::logout))
        // OAuth
        .route("/.well-known/oauth-authorization-server", get(oauth::authorization_server))
        .route("/.well-known/oauth-authorization-server/{*rest}", get(oauth::authorization_server))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(oauth::protected_resource))
        .route(&format!("{oauth}/authorize"), get(oauth::authorize).post(oauth::decide))
        .route(&format!("{oauth}/token"), post(oauth::token))
        .route(&format!("{oauth}/register"), post(oauth::register))
        .route(&format!("{oauth}/revoke"), post(oauth::revoke))
        // outside the admin API's middleware, because a client has no token yet
        .route(&admin_token, post(admin::token).delete(admin::end_token))
        .merge(admin_api)
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::map_response(nosniff))
        .with_state(shared)
}
