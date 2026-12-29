//! The admin API under `paths.admin`, `/auth/admin/` by default: bearer tokens, admins, service clients,
//! sessions, links and signing keys.
//!
//! Requests and responses are JSON. Every endpoint requires an access token from the client credentials grant
//! with the `nauth:admin` scope, except creating a link, which `nauth:links` also allows.
//! Each handler calls [`crate::ops::Ops`], which the CLI calls too.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::{HeaderMap, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Source;
use crate::endpoints::Shared;
use crate::identity::{Identity, Via};
use crate::keys::Kind;
use crate::model::{ClientKind, SCOPE_ADMIN, SCOPE_LINKS};
use crate::ops::{NewCred, OpError};

type R = Response<Body>;

/// A JSON error response: `{"error": msg}`.
pub fn error(status: StatusCode, msg: &str) -> R {
    (status, axum::Json(json!({"error": msg}))).into_response()
}

/// The response for a failed operation: 404, 409 or 400 with the error's message, or a 500 with the cause logged
/// for a store or crypto error.
pub fn op_error(e: &OpError) -> R {
    match e {
        OpError::NotFound(_) => error(StatusCode::NOT_FOUND, &e.to_string()),
        OpError::Conflict(_) => error(StatusCode::CONFLICT, &e.to_string()),
        OpError::Invalid(_) => error(StatusCode::BAD_REQUEST, &e.to_string()),
        OpError::Store(_) | OpError::Crypto(_) => {
            tracing::error!(error = %e, "an admin operation failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// A 200 JSON response with `Cache-Control: no-store`.
fn ok(v: impl serde::Serialize) -> R {
    let mut r = axum::Json(v).into_response();
    r.headers_mut().insert(http::header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    r
}

/// A 201 JSON response with `Cache-Control: no-store`.
fn created(v: impl serde::Serialize) -> R {
    let mut r = ok(v);
    *r.status_mut() = StatusCode::CREATED;
    r
}

/// The caller, who must hold an access token from the client credentials grant with one of `scopes`.
/// The error is the response to send: 401 for a missing or invalid token, 403 for a token without the scope.
pub async fn caller(s: &Shared, headers: &HeaderMap, scopes: &[&str]) -> Result<Identity, R> {
    let unauthorized = || {
        let mut r = error(StatusCode::UNAUTHORIZED, "an access token with the nauth:admin scope is required");
        r.headers_mut()
            .insert(http::header::WWW_AUTHENTICATE, http::HeaderValue::from_static("Bearer error=\"invalid_token\""));
        r
    };
    let Some(token) = crate::auth::bearer(headers) else { return Err(unauthorized()) };
    let Some(id) = s.auth.check(token, Source::Bearer, &s.config.paths.admin, &http::Method::GET).await else {
        return Err(unauthorized());
    };
    if id.via != Via::Oauth || id.user.is_some() {
        return Err(unauthorized());
    }
    if !id.scopes.iter().any(|h| scopes.contains(&h.as_str())) {
        return Err(error(StatusCode::FORBIDDEN, "the token does not have the scope this needs"));
    }
    Ok(id)
}

/// Middleware for every admin route: answers 401 or 403 to a request without a valid token holding `nauth:admin`
/// or `nauth:links`, before the request body is read. Each handler then checks the scope it needs.
pub async fn authenticate(State(s): State<Shared>, req: axum::extract::Request, next: axum::middleware::Next) -> R {
    match caller(&s, req.headers(), &[SCOPE_ADMIN, SCOPE_LINKS]).await {
        Ok(_) => next.run(req).await,
        Err(r) => r,
    }
}

macro_rules! admin {
    ($s:expr, $h:expr) => {
        match caller(&$s, &$h, &[SCOPE_ADMIN]).await {
            Ok(id) => id,
            Err(r) => return r,
        }
    };
}

/// Parses an optional duration written as in `nauth.toml`. The error is a 400 response.
fn ttl(s: Option<&str>) -> Result<Option<std::time::Duration>, R> {
    s.map(|e| crate::config::Span::parse(e).map(|s| s.0)).transpose().map_err(|e| error(StatusCode::BAD_REQUEST, &e))
}

// ---- tokens ----

#[derive(Deserialize)]
pub struct UserFilter {
    user: Option<String>,
}

/// `GET {admin}/tokens`: every bearer token, or one user's with `?user=`.
pub async fn list_tokens(State(s): State<Shared>, h: HeaderMap, Query(q): Query<UserFilter>) -> R {
    admin!(s, h);
    list_kind(&s, Kind::Token, &q).await
}

#[derive(Deserialize)]
pub struct NewToken {
    user: String,
    name: String,
    expires: Option<String>,
}

/// `POST {admin}/tokens`: creates a bearer token for a user. The response holds the key, which is not stored.
pub async fn create_token(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewToken>) -> R {
    admin!(s, h);
    match ttl(b.expires.as_deref()) {
        Ok(ttl) => {
            let new = NewCred::Token { name: &b.name, ttl };
            s.auth.ops.create_cred(&b.user, new).await.map_or_else(|e| op_error(&e), created)
        }
        Err(r) => r,
    }
}

/// The response for a listing of tokens or links: all of them, or one user's.
async fn list_kind(s: &Shared, kind: Kind, q: &UserFilter) -> R {
    s.auth.ops.list_creds(kind, q.user.as_deref()).await.map_or_else(|e| op_error(&e), ok)
}

/// Revokes one key: 204, or 404 if there is no such key.
async fn revoke_kind(s: &Shared, kind: Kind, id: &str) -> R {
    revoked(s.auth.ops.revoke(kind, id).await)
}

/// The response for a revocation: 204, or 404 if there was nothing with that id.
fn revoked(result: Result<bool, OpError>) -> R {
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => error(StatusCode::NOT_FOUND, "no such key"),
        Err(e) => op_error(&e),
    }
}

/// `DELETE {admin}/tokens/{id}`: revokes a bearer token.
pub async fn revoke_token(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    admin!(s, h);
    revoke_kind(&s, Kind::Token, &id).await
}

// ---- admins and clients ----

/// A client as the API returns it, without the hash of its secret.
fn client_json(c: &crate::model::Client) -> Value {
    json!({
        "client_id": c.client_id, "kind": c.kind, "name": c.name, "scopes": c.scopes,
        "redirect_uris": c.redirect_uris, "created": c.created, "last_token_expires": c.last_token_expires,
    })
}

/// Deletes a client and revokes its keys: 204, or the response for the error.
async fn remove_client(s: &Shared, client_id: &str) -> R {
    match s.auth.ops.delete_client(client_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => op_error(&e),
    }
}

/// `GET {admin}/admins`: the admin clients.
pub async fn list_admins(State(s): State<Shared>, h: HeaderMap) -> R {
    admin!(s, h);
    match s.auth.ops.list_clients().await {
        Ok(c) => ok(c.iter().filter(|c| c.kind == ClientKind::Admin).map(client_json).collect::<Vec<_>>()),
        Err(e) => op_error(&e),
    }
}

#[derive(Deserialize)]
pub struct NewAdmin {
    name: String,
}

/// `POST {admin}/admins`: creates an admin client with `nauth:admin`. The response holds its secret, which is
/// not stored.
pub async fn create_admin(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewAdmin>) -> R {
    admin!(s, h);
    match s.auth.ops.create_client(ClientKind::Admin, &b.name, vec![SCOPE_ADMIN.into()]).await {
        Ok(c) => created(json!({"name": c.record.name, "client_id": c.record.client_id, "client_secret": c.key})),
        Err(e) => op_error(&e),
    }
}

/// `DELETE {admin}/admins/{name}`: deletes an admin, given by name or client id. 409 if it is the caller.
pub async fn remove_admin(State(s): State<Shared>, h: HeaderMap, Path(name): Path<String>) -> R {
    let me = admin!(s, h);
    match s.auth.ops.find_admin(&name).await {
        // the CLI can still do it; over HTTP it would lock the caller out mid-request
        Ok(a) if a.client_id == me.client_id => error(StatusCode::CONFLICT, "an admin cannot remove itself over HTTP"),
        Ok(a) => remove_client(&s, &a.client_id).await,
        Err(e) => op_error(&e),
    }
}

/// `GET {admin}/clients`: the dynamic and service clients. Admins are listed by `list_admins`.
pub async fn list_clients(State(s): State<Shared>, h: HeaderMap) -> R {
    admin!(s, h);
    match s.auth.ops.list_clients().await {
        Ok(c) => ok(c.iter().filter(|c| c.kind != ClientKind::Admin).map(client_json).collect::<Vec<_>>()),
        Err(e) => op_error(&e),
    }
}

#[derive(Deserialize)]
pub struct NewClient {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
}

/// `POST {admin}/clients`: creates a service client, which may hold only `nauth:links`. The response holds its
/// secret, which is not stored.
pub async fn create_client(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewClient>) -> R {
    admin!(s, h);
    if b.scopes.iter().any(|x| x != SCOPE_LINKS) {
        // nauth:admin is given only through `admins`
        error(StatusCode::BAD_REQUEST, "a service client may hold only nauth:links; create an admin for nauth:admin")
    } else {
        match s.auth.ops.create_client(ClientKind::Service, &b.name, b.scopes).await {
            Ok(c) => created(json!({
                "name": c.record.name, "client_id": c.record.client_id, "client_secret": c.key,
                "scopes": c.record.scopes,
            })),
            Err(e) => op_error(&e),
        }
    }
}

/// `DELETE {admin}/clients/{id}`: deletes a dynamic or service client and revokes its keys. 400 for an admin.
pub async fn delete_client(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    admin!(s, h);
    match s.auth.ops.client(&id).await {
        Ok(Some(c)) if c.kind == ClientKind::Admin => {
            error(StatusCode::BAD_REQUEST, &format!("remove admins through {}/admins", s.config.paths.admin))
        }
        Ok(Some(_)) => remove_client(&s, &id).await,
        Ok(None) => error(StatusCode::NOT_FOUND, "no such client"),
        Err(e) => op_error(&e),
    }
}

// ---- sessions ----

#[derive(Deserialize)]
pub struct NeedUser {
    user: String,
}

/// `GET {admin}/sessions?user=`: a user's sessions and OAuth grants.
pub async fn list_sessions(State(s): State<Shared>, h: HeaderMap, Query(q): Query<NeedUser>) -> R {
    admin!(s, h);
    s.auth.ops.sessions(&q.user).await.map_or_else(|e| op_error(&e), ok)
}

/// `DELETE {admin}/sessions?user=`: ends a user's sessions and OAuth grants, and returns how many.
pub async fn revoke_sessions(State(s): State<Shared>, h: HeaderMap, Query(q): Query<NeedUser>) -> R {
    admin!(s, h);
    match s.auth.ops.revoke_sessions(&q.user).await {
        Ok(n) => ok(json!({"revoked": n})),
        Err(e) => op_error(&e),
    }
}

/// `DELETE {admin}/sessions/{kind}/{id}`: ends one session, or one OAuth grant with every token in it.
pub async fn revoke_session(State(s): State<Shared>, h: HeaderMap, Path((kind, id)): Path<(String, String)>) -> R {
    admin!(s, h);
    match kind.as_str() {
        "session" => revoke_kind(&s, Kind::Session, &id).await,
        crate::model::GRANT_KIND => revoked(s.auth.ops.revoke_grant(&id).await),
        _ => error(StatusCode::NOT_FOUND, "no such kind"),
    }
}

// ---- links ----

#[derive(Deserialize)]
pub struct NewLink {
    user: String,
    path: String,
    #[serde(default)]
    prefix: bool,
    #[serde(default)]
    methods: Vec<String>,
    /// [`crate::ops::DEFAULT_LINK_TTL`] if absent
    expires: Option<String>,
    data: Option<Value>,
}

/// `POST {admin}/links`: creates a link and returns its URL.
/// Creating a link is the one thing a `nauth:links` token may do: it is how the application makes them.
pub async fn create_link(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewLink>) -> R {
    if let Err(r) = caller(&s, &h, &[SCOPE_ADMIN, SCOPE_LINKS]).await {
        return r;
    }
    let ttl = match ttl(b.expires.as_deref()) {
        Ok(ttl) => ttl,
        Err(r) => return r,
    };
    let new = NewCred::Link(crate::ops::NewLink {
        path: &b.path,
        prefix: b.prefix,
        methods: b.methods,
        data: b.data,
        ttl,
        max: s.config.lifetimes.link_max,
        paths: &s.config.paths,
    });
    match s.auth.ops.create_cred(&b.user, new).await {
        Ok(c) => {
            let url = format!("{}?auth={}", s.config.site.url(&b.path), c.key);
            created(json!({"url": url, "key": c.key, "link": c.record}))
        }
        Err(e) => op_error(&e),
    }
}

/// `GET {admin}/links`: every link, or one user's with `?user=`.
pub async fn list_links(State(s): State<Shared>, h: HeaderMap, Query(q): Query<UserFilter>) -> R {
    admin!(s, h);
    list_kind(&s, Kind::Link, &q).await
}

/// `DELETE {admin}/links/{id}`: revokes a link.
pub async fn revoke_link(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    admin!(s, h);
    revoke_kind(&s, Kind::Link, &id).await
}

// ---- signing keys ----

/// `GET {admin}/keys`: each signing key's `kid`, creation time and retirement time.
pub async fn list_keys(State(s): State<Shared>, h: HeaderMap) -> R {
    admin!(s, h);
    let keys: Vec<_> = s
        .auth
        .signer
        .records()
        .await
        .into_iter()
        .map(|k| json!({"kid": k.kid, "created": k.created, "retire_after": k.retire_after}))
        .collect();
    ok(keys)
}

/// `POST {admin}/keys/rotate`: adds a signing key and retires the others. This instance signs with the new key at once.
pub async fn rotate_keys(State(s): State<Shared>, h: HeaderMap) -> R {
    admin!(s, h);
    let l = &s.config.lifetimes;
    match crate::identity::rotate(&s.auth.ops.store, &s.auth.ops.secrets, l.identity_jwt, l.cache).await {
        Ok(kid) => ok(json!({"kid": kid})),
        Err(e) => {
            tracing::error!(error = %e, "rotating signing keys failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}
