//! The routes of the gateway side: the JWKS, the pages' static files, sign-in and sign-out, and the OAuth server with
//! its `/.well-known/` metadata. The handlers are in [`login`](crate::gateway::login) and
//! [`oauth`], apart from the few short ones defined here.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Extension, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::endpoints::not_found;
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

/// Serves `nauth.css` or the fetched favicon from under `{prefix}/static`; 404 for any other name.
async fn static_file(State(s): State<Shared>, Path(name): Path<String>) -> Response {
    s.pages.static_file(&name).unwrap_or_else(|| crate::server::plain(StatusCode::NOT_FOUND, "not found"))
}

#[derive(serde::Deserialize)]
struct Start {
    next: Option<String>,
    invitation: Option<String>,
    request: Option<String>,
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
async fn login_start(State(s): State<Shared>, Path(m): Path<String>, Query(q): Query<Start>) -> Response {
    match method(&m) {
        Some(m) => {
            let (next, with, link) = (q.next.as_deref(), q.invitation.as_deref(), q.request.as_deref());
            crate::gateway::login::begin(&s, m, next, with, link)
        }
        None => not_found().await,
    }
}

/// Handles the provider's redirect back to nauth; 404 for an unknown provider name.
async fn login_callback(
    State(s): State<Shared>,
    Path(m): Path<String>,
    Query(q): Query<crate::gateway::login::Callback>,
    Extension(peer): Extension<crate::server::Peer>,
    headers: HeaderMap,
) -> Response {
    match method(&m) {
        Some(m) => crate::gateway::login::callback(&s, m, q, &headers, peer.0.ip()).await,
        None => not_found().await,
    }
}

/// The route of the JWKS alone, for the listener on loopback.
pub fn keys(shared: Shared) -> Router {
    Router::new().route(crate::path::JWKS, get(jwks)).with_state(shared)
}

/// The routes of this side.
pub fn router(shared: Shared) -> Router {
    let paths = &shared.config.paths;
    let (login, oauth) = (paths.login(), paths.oauth());
    Router::new()
        .route(crate::path::JWKS, get(jwks))
        .route(&format!("{}/{{name}}", paths.static_files()), get(static_file))
        .route(&login, get(crate::gateway::login::page))
        .route(&format!("{login}/{{method}}"), get(login_start))
        .route(&format!("{login}/{{method}}/callback"), get(login_callback))
        .route(&paths.logout(), post(crate::gateway::login::logout))
        // OAuth
        .route("/.well-known/oauth-authorization-server", get(oauth::authorization_server))
        .route("/.well-known/oauth-authorization-server/{*rest}", get(oauth::authorization_server))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(oauth::protected_resource))
        .route(&format!("{oauth}/authorize"), get(oauth::authorize).post(oauth::decide))
        .route(&format!("{oauth}/token"), post(oauth::token))
        .route(&format!("{oauth}/register"), post(oauth::register))
        .route(&format!("{oauth}/revoke"), post(oauth::revoke))
        .with_state(shared)
}
