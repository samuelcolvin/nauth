//! The check of who calls the admin API, and of whether that admin may.
//!
//! [`protect`] puts it in front of every route, so a handler runs only for an admin whose access allows the method.
//! The admin sends a JWT that it signed ([`crate::admin::signing`]) in the `Authorization` header, and nothing else is
//! accepted there.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use tracing::Instrument as _;

use crate::admin::admins::{Access, Admin, find};
use crate::admin::api::error;
use crate::clock::now;
use crate::crypto::Secrets;
use crate::store::{Store, StoreError};

/// What the check of a caller reads.
#[derive(Clone)]
pub struct Gate {
    pub store: Store,
    pub secrets: Arc<Secrets>,
    /// the URL of this admin API, which a JWT must name as its `aud`
    pub audience: String,
    /// `limits.store_timeout`: how long reading the admin's record may take
    pub store_timeout: Duration,
}

/// The admin that a request is from. A handler takes it as an extension, which only [`protect`] sets.
#[derive(Clone)]
pub struct Caller(pub Arc<Admin>);

/// Why a request has no caller.
enum Refused {
    /// the reason, for the log only: the response is the same 401 for each
    No(String),
    Store(StoreError),
}

/// The admin that signed the JWT in the `Authorization` header. The id's tag is checked before the store is read, and
/// the signature and the claims with the key in the admin's record.
async fn caller(gate: &Gate, headers: &HeaderMap) -> Result<Admin, Refused> {
    let no = |why: &str| Refused::No(why.to_string());
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().map_err(|_| no("the Authorization header is not text"))?,
        (None, _) => return Err(no("no Authorization header")),
        (Some(_), Some(_)) => return Err(no("more than one Authorization header")),
    };
    let jwt = value.split_once(' ').filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
    let jwt = jwt.map(|(_, jwt)| jwt.trim()).ok_or_else(|| no("not a bearer credential"))?;
    let claims = crate::jwt::decode_claims(jwt).map_err(Refused::No)?;
    let id = claims["sub"].as_str().ok_or_else(|| no("no sub"))?;
    let admin = find(&gate.store.reads_within(gate.store_timeout), &gate.secrets, id).await.map_err(Refused::Store)?;
    let admin = admin.ok_or_else(|| no("no admin has this id"))?;
    crate::admin::signing::verify(jwt, &admin.id, &admin.public_key, &gate.audience, now()).map_err(Refused::No)?;
    Ok(admin)
}

/// Whether an admin with this access may send a request with `method`.
fn allows(access: Access, method: &Method) -> bool {
    match access {
        Access::ReadWrite => true,
        Access::ReadOnly => *method == Method::GET,
    }
}

/// The middleware of [`protect`]: 401 for a request that no admin signed and 403 for one that the admin's access does
/// not allow, both before the body is read.
///
/// Any request but a `GET` runs as a task of its own. The server drops the future of a request whose client has gone,
/// which would leave a change half made and not logged, such as a user who is inactive and whose tokens still exist.
async fn check(State(gate): State<Gate>, mut req: Request, next: Next) -> Response<Body> {
    let admin = match caller(&gate, req.headers()).await {
        Ok(admin) => admin,
        Err(Refused::No(reason)) => {
            tracing::info!(reason, "refused a request to the admin API");
            let mut r = error(StatusCode::UNAUTHORIZED, "a JWT signed with an admin's key is required");
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer error=\"invalid_token\""));
            return r;
        }
        Err(Refused::Store(e)) => {
            tracing::error!(error = %e, "reading an admin failed");
            return error(StatusCode::SERVICE_UNAVAILABLE, "the store cannot be read; try again later");
        }
    };
    tracing::Span::current().record("nauth.admin.id", admin.id.as_str());
    if !allows(admin.access, req.method()) {
        return error(StatusCode::FORBIDDEN, "this admin is read-only");
    }
    req.extensions_mut().insert(Caller(Arc::new(admin)));
    if req.method() == Method::GET {
        next.run(req).await
    } else {
        match tokio::spawn(next.run(req).instrument(tracing::Span::current())).await {
            Ok(r) => r,
            Err(e) => match e.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(e) => {
                    tracing::error!(error = %e, "an admin request was stopped");
                    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                }
            },
        }
    }
}

/// `routes`, each of which runs only for an admin whose access allows the method. A route added after this is not
/// protected, so [`crate::admin::api::router`] calls it last.
pub fn protect(routes: Router, gate: Gate) -> Router {
    routes.route_layer(axum::middleware::from_fn_with_state(gate, check))
}
