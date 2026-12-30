//! What nauth's own HTTP endpoints have in common, whichever side they are on: the size of a body, the 404 for a path
//! that nauth does not have, and `nosniff`.
//!
//! [`crate::gateway::router`] and [`crate::admin::api`] each have their own routes, state and check of the caller.

use axum::Router;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};

/// A plain-text 404, for a reserved path that matches no route.
pub async fn not_found() -> Response {
    crate::server::plain(StatusCode::NOT_FOUND, "not found")
}

/// Adds `X-Content-Type-Options: nosniff` to a response. As a layer on the router it also covers the plain text errors
/// axum makes itself, such as the 400 for a query string an extractor refuses.
async fn nosniff(mut r: Response) -> Response {
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

/// The largest request body nauth's own endpoints read. The largest legitimate one is the registration of an app with
/// ten redirect URIs of 2000 bytes.
pub const BODY_LIMIT: usize = 64 * 1024;

/// The router for every path nauth answers itself, from the one of each side. `server::route` passes it only reserved
/// paths, and one that matches no route gets a 404.
pub fn router(gateway: Router, admin: Router) -> Router {
    gateway
        .merge(admin)
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::map_response(nosniff))
}
