//! nauth's own HTTP endpoints, under `/.nauth/` and `/.well-known/` (plan section 6).

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, StatusCode, header};

use crate::auth::Auth;

#[derive(Clone)]
pub struct Shared {
    pub auth: Arc<Auth>,
    pub config: Arc<crate::config::Config>,
}

async fn jwks(State(s): State<Shared>) -> Response {
    let mut r = axum::Json(s.auth.signer.jwks().await).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    r
}

async fn not_found() -> Response {
    crate::server::plain(StatusCode::NOT_FOUND, "not found")
}

pub fn router(shared: Shared) -> Router {
    Router::new().route("/.nauth/jwks.json", get(jwks)).fallback(not_found).with_state(shared)
}
