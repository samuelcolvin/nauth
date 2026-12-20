//! nauth's own HTTP endpoints, under `/.nauth/` and `/.well-known/` (plan section 6).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::auth::Auth;
use crate::login::Method;

#[derive(Clone)]
pub struct Shared {
    pub auth: Arc<Auth>,
    pub config: Arc<crate::config::Config>,
    pub pages: Arc<crate::pages::Pages>,
    pub login: Arc<crate::login::Login>,
}

async fn jwks(State(s): State<Shared>) -> Response {
    let mut r = axum::Json(s.auth.signer.jwks().await).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

async fn not_found() -> Response {
    crate::server::plain(StatusCode::NOT_FOUND, "not found")
}

async fn stylesheet(State(s): State<Shared>, Path(name): Path<String>) -> Response {
    s.pages.stylesheet(&name).unwrap_or_else(|| crate::server::plain(StatusCode::NOT_FOUND, "not found"))
}

#[derive(serde::Deserialize)]
struct Next {
    next: Option<String>,
}

fn method(name: &str) -> Option<Method> {
    match name {
        "google" => Some(Method::Google),
        "github" => Some(Method::Github),
        _ => None,
    }
}

async fn login_start(State(s): State<Shared>, Path(m): Path<String>, Query(q): Query<Next>) -> Response {
    match method(&m) {
        Some(m) => crate::login::start(&s, m, q.next.as_deref()),
        None => not_found().await,
    }
}

async fn login_callback(
    State(s): State<Shared>,
    Path(m): Path<String>,
    Query(q): Query<crate::login::Callback>,
    headers: HeaderMap,
) -> Response {
    match method(&m) {
        Some(m) => crate::login::callback(&s, m, q, &headers).await,
        None => not_found().await,
    }
}

pub fn router(shared: Shared) -> Router {
    Router::new()
        .route("/.nauth/jwks.json", get(jwks))
        .route("/.nauth/static/{name}", get(stylesheet))
        .route("/.nauth/login", get(crate::login::page))
        .route("/.nauth/login/{method}", get(login_start))
        .route("/.nauth/login/{method}/callback", get(login_callback))
        .route("/.nauth/logout", post(crate::login::logout))
        .fallback(not_found)
        .with_state(shared)
}
