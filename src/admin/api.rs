//! The admin API under `{prefix}/admin`, `/auth/admin` by default: users, tokens, invitations, sessions and signing
//! keys. Admins are managed only with `nauth admins`: nothing here lists, creates, changes or removes one. Nothing here
//! creates a user either: a person becomes one by signing in.
//!
//! Requests and responses are JSON. [`crate::admin::caller`] checks who a request is from before a handler runs, and
//! lets a read-only admin send only `GET`. So a `GET` here changes nothing and returns no secret. Each handler calls
//! [`crate::gateway::manage::Ops`], and each change is recorded in the traces. The `nauth` command line is a client of
//! this API ([`crate::admin::client`]).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use http::{Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::caller::{Caller, Gate, protect};
use crate::config::Config;
use crate::gateway::manage::{CreatedBy, Listing, NewToken, OpError, Ops, PAGE_SIZE, SentIn, Start, TokenLimits, User};

type R = Response<Body>;

/// A JSON error response, `{"error": msg}`, with `Cache-Control: no-store`: a message can name an email address.
pub fn error(status: StatusCode, msg: &str) -> R {
    let mut r = ok(json!({"error": msg}));
    *r.status_mut() = status;
    r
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
    let mut r = Json(v).into_response();
    r.headers_mut().insert(http::header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    r
}

/// A 201 JSON response with `Cache-Control: no-store`.
fn created(v: impl serde::Serialize) -> R {
    let mut r = ok(v);
    *r.status_mut() = StatusCode::CREATED;
    r
}

/// What a handler can use. It has nothing that signs a person in or checks a user's credential.
#[derive(Clone)]
pub struct Shared {
    pub ops: Ops,
    pub config: Arc<Config>,
}

/// The routes of the admin API, each behind the check of its caller.
pub fn router(shared: Shared) -> Router {
    let admin = shared.config.paths.admin();
    let gate = Gate {
        store: shared.ops.store.clone(),
        secrets: shared.ops.secrets.clone(),
        audience: shared.config.site.url(&admin),
        store_timeout: shared.config.limits.store_timeout,
    };
    let routes = Router::new()
        .route(&format!("{admin}/users"), get(list_users).patch(change_user).delete(delete_user))
        .route(&format!("{admin}/tokens"), get(list_tokens).post(create_token))
        .route(&format!("{admin}/tokens/{{id}}"), delete(revoke_token))
        .route(&format!("{admin}/invitations"), get(list_invitations).post(create_invitation))
        .route(&format!("{admin}/invitations/{{id}}"), delete(revoke_invitation))
        .route(&format!("{admin}/sessions"), get(list_sessions).delete(revoke_sessions))
        .route(&format!("{admin}/sessions/{{id}}"), delete(revoke_session))
        .route(&format!("{admin}/keys"), get(list_keys))
        .route(&format!("{admin}/keys/rotate"), post(rotate_keys))
        .with_state(shared);
    protect(routes, gate)
}

/// The admin, as the records of what it creates name it.
fn creator(by: &Caller) -> CreatedBy {
    CreatedBy { id: by.0.id.clone(), name: by.0.name.clone() }
}

/// Records a change that an admin has made, as an event in the request's span. It holds ids only: no secret, no
/// email address and no link's URL.
///
/// # Arguments
/// * `change` - what was done, such as `create token`
/// * `id` - the id of what was changed
/// * `user` - the id of the user who holds it, where the caller knows it
fn log_change(by: &Caller, change: &'static str, id: &str, user: Option<&str>) {
    tracing::info!(admin = %by.0.id, change, id, user, "an admin made a change");
}

/// Records that a change failed after it may have been partly made. Like [`log_change`] it holds ids only, so `id` is
/// `None` when the request gave an email address or something that is not an id.
fn log_failure(by: &Caller, change: &'static str, id: Option<&str>) {
    tracing::warn!(admin = %by.0.id, change, id, "an admin's change failed and may be partly made");
}

/// [`op_error`] for a change, which is also recorded when the store failed. The other errors are given before anything
/// is changed.
fn change_error(by: &Caller, change: &'static str, id: Option<&str>, e: &OpError) -> R {
    if matches!(e, OpError::Store(_) | OpError::Crypto(_)) {
        log_failure(by, change, id);
    }
    op_error(e)
}

/// The most records that a listing returns at once.
const MAX_LIMIT: usize = 500;

/// The query of a listing: `page` or `after`, and `limit`. `user` is for the listings that one user's records can be
/// picked from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    user: Option<String>,
    limit: Option<usize>,
    page: Option<usize>,
    after: Option<String>,
}

impl ListQuery {
    /// Whether the query asks for a certain part of the listing.
    fn is_paged(&self) -> bool {
        self.limit.is_some() || self.page.is_some() || self.after.is_some()
    }

    /// The part of the listing that is asked for. The error is a 400 response.
    fn listing(self) -> Result<Listing, R> {
        let limit = self.limit.unwrap_or(PAGE_SIZE);
        let start = match (self.page, self.after) {
            (Some(_), Some(_)) => Err("give page or after, not both"),
            (Some(0), None) => Err("the first page is 1"),
            (page, None) => Ok(Start::Page(page.unwrap_or(1))),
            (None, Some(id)) => Ok(Start::After(id)),
        };
        match start {
            Ok(start) if (1..=MAX_LIMIT).contains(&limit) => Ok(Listing { limit, start }),
            Ok(_) => Err(error(StatusCode::BAD_REQUEST, &format!("limit must be from 1 to {MAX_LIMIT}"))),
            Err(msg) => Err(error(StatusCode::BAD_REQUEST, msg)),
        }
    }
}

// ---- users ----

/// A user as the API returns one: without their sessions, and without the provider's tokens. `checked` is when the
/// provider last confirmed the person, which is null when nauth cannot ask it until they sign in again.
fn user_json(u: &User) -> Value {
    let link = u.link.as_ref();
    let provider = u.id.split_once(':').map(|(provider, _)| provider);
    json!({
        "id": u.id, "provider": provider, "email": u.email, "name": u.name,
        "given_name": u.given_name, "family_name": u.family_name, "picture": u.picture, "github_orgs": u.github_orgs,
        "invitation": u.invitation, "active": u.active, "checked": link.map(|l| l.checked),
        "refused": link.is_some_and(|l| l.refused), "created": u.created, "updated": u.updated,
    })
}

/// `GET {admin}/users`: a page of the users, or with `?user=` the one with that id.
async fn list_users(State(s): State<Shared>, Query(q): Query<ListQuery>) -> R {
    match (&q.user, q.is_paged()) {
        (Some(_), true) => error(StatusCode::BAD_REQUEST, "one user has no pages"),
        (Some(id), false) => s.ops.current_user(id).await.map_or_else(|e| op_error(&e), |u| ok(user_json(&u))),
        (None, _) => {
            let listing = match q.listing() {
                Ok(listing) => listing,
                Err(r) => return r,
            };
            match s.ops.page_of_users(&listing).await {
                Ok(page) => {
                    let users = page.items.iter().map(user_json).collect();
                    ok(page.with::<Value>(users))
                }
                Err(e) => op_error(&e),
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserChange {
    active: bool,
}

#[derive(Deserialize)]
struct NeedUser {
    user: String,
}

/// `PATCH {admin}/users?user=`: activates or deactivates a user. Deactivating revokes everything they hold.
async fn change_user(
    State(s): State<Shared>,
    Extension(by): Extension<Caller>,
    Query(q): Query<NeedUser>,
    Json(b): Json<UserChange>,
) -> R {
    let change = if b.active { "activate user" } else { "deactivate user" };
    let id = match s.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, change, None, &e),
    };
    match s.ops.set_active(&id, b.active).await {
        Ok(u) => {
            log_change(&by, change, &id, None);
            ok(user_json(&u))
        }
        Err(e) => change_error(&by, change, Some(&id), &e),
    }
}

/// `DELETE {admin}/users?user=`: deletes a user and everything they hold.
async fn delete_user(State(s): State<Shared>, Extension(by): Extension<Caller>, Query(q): Query<NeedUser>) -> R {
    let id = match s.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, "delete user", None, &e),
    };
    match s.ops.delete_user(&id).await {
        Ok(()) => {
            log_change(&by, "delete user", &id, None);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => change_error(&by, "delete user", Some(&id), &e),
    }
}

/// Parses an optional duration written as in `nauth.toml`. The error is a 400 response.
fn ttl(s: Option<&str>) -> Result<Option<std::time::Duration>, R> {
    s.map(|e| crate::config::Span::parse(e).map(|s| s.0)).transpose().map_err(|e| error(StatusCode::BAD_REQUEST, &e))
}

// ---- tokens ----

/// `GET {admin}/tokens`: a page of the tokens and links, or of one user's with `?user=`.
async fn list_tokens(State(s): State<Shared>, Query(mut q): Query<ListQuery>) -> R {
    let user = q.user.take();
    match q.listing() {
        Ok(listing) => s.ops.list_tokens(user.as_deref(), &listing).await.map_or_else(|e| op_error(&e), ok),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTokenBody {
    /// the user's id
    user: String,
    send: SentIn,
    name: Option<String>,
    /// with `"send": "url"`, the path of the page that the link opens
    page: Option<String>,
    paths: Option<Vec<String>>,
    /// as in `nauth.toml`, such as `90d`
    expires: Option<String>,
    data: Option<Value>,
}

/// `POST {admin}/tokens`: creates a token for a user, or a link. The response holds the key, which is not stored, and
/// for a link its URL.
async fn create_token(State(s): State<Shared>, Extension(by): Extension<Caller>, Json(b): Json<NewTokenBody>) -> R {
    let ttl = match ttl(b.expires.as_deref()) {
        Ok(ttl) => ttl,
        Err(r) => return r,
    };
    let link = match (b.send, &b.page) {
        (SentIn::Url, None) => return error(StatusCode::BAD_REQUEST, "a link needs the page that it opens"),
        (SentIn::Header, Some(_)) => return error(StatusCode::BAD_REQUEST, "only a link has a page"),
        (_, page) => page.as_deref(),
    };
    let new =
        NewToken { link, name: b.name.as_deref(), paths: b.paths, ttl, data: b.data, created_by: Some(creator(&by)) };
    let limits = TokenLimits { link_max: s.config.lifetimes.link_max, own_paths: &s.config.paths };
    match s.ops.create_token(&b.user, new, &limits).await {
        Ok(c) => {
            log_change(&by, "create token", &c.token.id, Some(&c.token.user_id));
            let url = link.map(|page| format!("{}?auth={}", s.config.site.url(page), c.key));
            let mut out = json!(c);
            if let Some(url) = url {
                out["url"] = json!(url);
            }
            created(out)
        }
        Err(e) => change_error(&by, "create token", None, &e),
    }
}

/// The response for a revocation, which is logged as `change`: 204, or 404 if there was nothing with that id.
fn revoked(by: &Caller, change: &'static str, id: &str, result: Result<bool, OpError>) -> R {
    match result {
        Ok(true) => {
            log_change(by, change, id, None);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "nothing has this id"),
        Err(e) => change_error(by, change, Some(id), &e),
    }
}

/// `DELETE {admin}/tokens/{id}`: revokes a token or a link.
async fn revoke_token(State(s): State<Shared>, Extension(by): Extension<Caller>, Path(id): Path<String>) -> R {
    revoked(&by, "revoke token", &id, s.ops.revoke_token(&id).await)
}

// ---- invitations ----

/// `GET {admin}/invitations`: a page of the invitations, each with who has used it.
async fn list_invitations(State(s): State<Shared>, Query(q): Query<ListQuery>) -> R {
    if q.user.is_some() {
        return error(StatusCode::BAD_REQUEST, "an invitation is for no user in particular");
    }
    match q.listing() {
        Ok(listing) => s.ops.list_invitations(&listing).await.map_or_else(|e| op_error(&e), ok),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewInvitationBody {
    /// how many people it admits, 1 if absent
    uses: Option<i64>,
    /// as in `nauth.toml`, such as `7d`, which it is if absent
    expires: Option<String>,
}

/// `POST {admin}/invitations`: creates an invitation. The response holds its URL, whose secret is not stored.
async fn create_invitation(
    State(s): State<Shared>,
    Extension(by): Extension<Caller>,
    Json(b): Json<NewInvitationBody>,
) -> R {
    let ttl = match ttl(b.expires.as_deref()) {
        Ok(ttl) => ttl,
        Err(r) => return r,
    };
    // a number that is not a u32 is outside the limits, which 0 is too
    let uses = b.uses.map(|uses| u32::try_from(uses).unwrap_or(0));
    match s.ops.create_invitation(uses, ttl, creator(&by)).await {
        Ok(c) => {
            log_change(&by, "create invitation", &c.invitation.id, None);
            let url = s.config.site.url(&format!("{}?invitation={}", s.config.paths.login(), c.key));
            created(json!({"url": url, "invitation": c.invitation}))
        }
        Err(e) => change_error(&by, "create invitation", None, &e),
    }
}

/// `DELETE {admin}/invitations/{id}`: revokes an invitation. The users whom it admitted stay.
async fn revoke_invitation(State(s): State<Shared>, Extension(by): Extension<Caller>, Path(id): Path<String>) -> R {
    revoked(&by, "revoke invitation", &id, s.ops.revoke_invitation(&id).await)
}

// ---- sessions ----

/// `GET {admin}/sessions`: with `?user=` that user's sessions and OAuth grants, as a list. Without it those of
/// everyone, as a page, whose `limit` counts users.
async fn list_sessions(State(s): State<Shared>, Query(q): Query<ListQuery>) -> R {
    match (&q.user, q.is_paged()) {
        (Some(_), true) => error(StatusCode::BAD_REQUEST, "one user's sessions have no pages"),
        (Some(who), false) => s.ops.sessions(who).await.map_or_else(|e| op_error(&e), ok),
        (None, _) => match q.listing() {
            Ok(listing) => s.ops.all_sessions(&listing).await.map_or_else(|e| op_error(&e), ok),
            Err(r) => r,
        },
    }
}

/// `DELETE {admin}/sessions?user=`: ends a user's sessions and OAuth grants, and returns how many.
async fn revoke_sessions(State(s): State<Shared>, Extension(by): Extension<Caller>, Query(q): Query<NeedUser>) -> R {
    let user = match s.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, "revoke sessions", None, &e),
    };
    match s.ops.revoke_sessions(&user).await {
        Ok(n) => {
            log_change(&by, "revoke sessions", &user, None);
            ok(json!({"revoked": n}))
        }
        Err(e) => change_error(&by, "revoke sessions", Some(&user), &e),
    }
}

/// `DELETE {admin}/sessions/{id}`: ends one session, or one OAuth grant with every token in it.
async fn revoke_session(State(s): State<Shared>, Extension(by): Extension<Caller>, Path(id): Path<String>) -> R {
    revoked(&by, "revoke session", &id, s.ops.end_one(&id).await.map(|kind| kind.is_some()))
}

// ---- signing keys ----

/// `GET {admin}/keys`: each signing key's `kid`, creation time and retirement time.
async fn list_keys(State(s): State<Shared>) -> R {
    s.ops.signing_keys().await.map_or_else(|e| op_error(&e), ok)
}

/// `POST {admin}/keys/rotate`: adds a signing key and retires the others. This instance signs with the new key at once.
async fn rotate_keys(State(s): State<Shared>, Extension(by): Extension<Caller>) -> R {
    let l = &s.config.lifetimes;
    match s.ops.rotate_signing_keys(l.identity_jwt, l.cache).await {
        Ok(kid) => {
            log_change(&by, "rotate keys", &kid, None);
            ok(json!({"kid": kid}))
        }
        Err(e) => {
            tracing::error!(error = %e, "rotating signing keys failed");
            log_failure(&by, "rotate keys", None);
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}
