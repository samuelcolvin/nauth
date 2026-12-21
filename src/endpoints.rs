//! nauth's own HTTP endpoints, under `/.nauth/`, `/.well-known/` and the paths in `[paths]` (plan section 6).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::auth::Auth;
use crate::login::Method;
use crate::{admin, oauth, scim};

#[derive(Clone)]
pub struct Shared {
    pub auth: Arc<Auth>,
    pub config: Arc<crate::config::Config>,
    pub pages: Arc<crate::pages::Pages>,
    pub login: Arc<crate::login::Login>,
    pub registrations: Arc<crate::oauth::Registrations>,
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
    let crate::config::Paths { login, admin, logout } = shared.config.paths.clone();
    Router::new()
        .route("/.nauth/jwks.json", get(jwks))
        .route("/.nauth/static/{name}", get(stylesheet))
        .route(&login, get(crate::login::page))
        .route(&format!("{login}/{{method}}"), get(login_start))
        .route(&format!("{login}/{{method}}/callback"), get(login_callback))
        .route(&logout, post(crate::login::logout))
        // OAuth (plan section 8)
        .route("/.well-known/oauth-authorization-server", get(oauth::authorization_server))
        .route("/.well-known/oauth-authorization-server/{*rest}", get(oauth::authorization_server))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(oauth::protected_resource))
        .route("/.nauth/oauth/authorize", get(oauth::authorize).post(oauth::decide))
        .route("/.nauth/oauth/token", post(oauth::token))
        .route("/.nauth/oauth/register", post(oauth::register))
        .route("/.nauth/oauth/revoke", post(oauth::revoke))
        // the admin API (plan section 9)
        .route(&format!("{admin}/tokens"), get(admin::list_tokens).post(admin::create_token))
        .route(&format!("{admin}/tokens/{{id}}"), delete(admin::revoke_token))
        .route(&format!("{admin}/admins"), get(admin::list_admins).post(admin::create_admin))
        .route(&format!("{admin}/admins/{{name}}"), delete(admin::remove_admin))
        .route(&format!("{admin}/clients"), get(admin::list_clients).post(admin::create_client))
        .route(&format!("{admin}/clients/{{id}}"), delete(admin::delete_client))
        .route(&format!("{admin}/sessions"), get(admin::list_sessions).delete(admin::revoke_sessions))
        .route(&format!("{admin}/sessions/{{kind}}/{{id}}"), delete(admin::revoke_session))
        .route(&format!("{admin}/links"), get(admin::list_links).post(admin::create_link))
        .route(&format!("{admin}/links/{{id}}"), delete(admin::revoke_link))
        .route(&format!("{admin}/keys"), get(admin::list_keys))
        .route(&format!("{admin}/keys/rotate"), post(admin::rotate_keys))
        // SCIM
        .route(&format!("{admin}/scim/v2/Users"), get(scim::list).post(scim::create))
        .route(
            &format!("{admin}/scim/v2/Users/{{id}}"),
            get(scim::get_user).put(scim::replace).patch(scim::patch).delete(scim::delete),
        )
        .route(&format!("{admin}/scim/v2/ServiceProviderConfig"), get(scim::service_provider_config))
        .route(&format!("{admin}/scim/v2/ResourceTypes"), get(scim::resource_types))
        .route(&format!("{admin}/scim/v2/Schemas"), get(scim::schemas))
        .fallback(not_found)
        .with_state(shared)
}
