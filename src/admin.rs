//! The admin API under `paths.admin`, `/auth/admin/` by default: users, bearer tokens, service clients, sessions, links
//! and signing keys. Admins are managed only with `nauth admins`, so an admin's token cannot create an admin.
//!
//! Requests and responses are JSON. [`token`] gives an admin, or a service client that has a scope, an access token of
//! a kind that only this API accepts ([`Kind::Admin`]), and the other endpoints require one. The client's record says
//! what it may do ([`Needs`]): an admin everything, a `nauth:users` client manage users, and a `nauth:links` client
//! create links and revoke its own. Each handler calls [`crate::ops::Ops`]. The `nauth` command line is a client of
//! this API ([`crate::client`]). Each change is recorded in the traces, except to links by a `nauth:links` client. It
//! runs as a task of its own ([`authenticate`]), so a client that disconnects does not stop it half way.

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::{HeaderMap, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::Instrument as _;

use crate::client_auth::{self, Endpoint, json_response, oauth_error};
use crate::endpoints::Shared;
use crate::keys::{Key, Kind};
use crate::model::{Client, ClientKind, Cred, PublicKey, SCOPE_LINKS, SCOPE_USERS, SCOPES, User, now, secs};
use crate::ops::{Listing, NewCred, NewUser, OpError, PAGE_SIZE, Start};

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

/// The least that a caller must be allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// everything, which only an admin may
    Admin,
    /// to manage users, which a `nauth:users` client may too
    Users,
    /// to create links and revoke its own, which a `nauth:links` client may too
    Links,
    /// only a token for this API
    Token,
}

/// The client that holds the presented admin token.
pub struct Caller {
    client: Client,
    /// the token's id
    token_id: String,
}

impl Caller {
    /// Whether the caller is an admin, and not a service client, which may do only what its scopes say.
    fn is_admin(&self) -> bool {
        self.client.kind == ClientKind::Admin
    }

    /// Whether the caller's client allows what `needs` says.
    fn may(&self, needs: Needs) -> bool {
        let holds = |scope: &str| self.client.scopes.iter().any(|x| x == scope);
        self.is_admin()
            || match needs {
                Needs::Admin => false,
                Needs::Users => holds(SCOPE_USERS),
                Needs::Links => holds(SCOPE_LINKS),
                Needs::Token => true,
            }
    }
}

/// The client whose admin token is in the `Authorization` header. `None` is no token or an invalid one, whatever the
/// reason. This is the only check of an admin token: [`crate::auth::Auth`] accepts none.
async fn holder(s: &Shared, headers: &HeaderMap) -> Option<Caller> {
    let key = crate::auth::bearer(headers).and_then(Key::parse).filter(|key| key.kind == Kind::Admin)?;
    let ops = &s.auth.ops;
    let read = async {
        let cred = ops.presented(&key, false).await?.map(|p| p.cred).filter(|cred| !cred.expired(now()));
        // the client must still exist: removing it ends its tokens
        match cred.and_then(|cred| cred.client_id) {
            Some(id) => ops.client(&id).await,
            None => Ok(None),
        }
    };
    match read.await {
        Ok(client) => client.filter(Client::for_admin_api).map(|client| Caller { client, token_id: key.id }),
        Err(e) => {
            tracing::error!(error = %e, "reading an admin token failed");
            None
        }
    }
}

/// The caller, who must hold an admin token and be allowed what `needs` says.
/// The error is the response to send: 401 for a missing or invalid token, 403 for a client that may not do this.
pub async fn caller(s: &Shared, headers: &HeaderMap, needs: Needs) -> Result<Caller, R> {
    match holder(s, headers).await {
        None => {
            let mut r = error(StatusCode::UNAUTHORIZED, "an access token for the admin API is required");
            let challenge = http::HeaderValue::from_static("Bearer error=\"invalid_token\"");
            r.headers_mut().insert(http::header::WWW_AUTHENTICATE, challenge);
            Err(r)
        }
        Some(by) if by.may(needs) => Ok(by),
        Some(_) => Err(error(StatusCode::FORBIDDEN, "the client is not allowed to do this")),
    }
}

/// `POST {admin}/token`: gives an admin or a service client with a scope an access token for this API, with the
/// `client_credentials` grant. A client of the OAuth server gets none here, and these clients get none there.
pub async fn token(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> R {
    let form = match client_auth::parse_form(&body) {
        Ok(form) => form,
        Err(r) => return r,
    };
    let client = match client_auth::authenticate(&s, &headers, &form, Endpoint::Admin).await {
        Ok(caller) => caller.client,
        Err(r) => return r,
    };
    let refused = |error, why| oauth_error(StatusCode::BAD_REQUEST, error, why);
    match form.get("grant_type").map(String::as_str) {
        Some("client_credentials") if form.get("scope").is_some_and(|scope| !scope.trim().is_empty()) => {
            refused("invalid_scope", "a token has no scopes: the client's record says what it may do")
        }
        Some("client_credentials") => {
            let ttl = s.config.lifetimes.access_token;
            let cred = Cred { client_id: Some(client.client_id), ..Cred::default() };
            match s.auth.ops.issue(Kind::Admin, cred, Some(ttl)).await {
                Ok(key) => json_response(
                    StatusCode::OK,
                    &json!({"access_token": key.reveal().as_str(), "token_type": "Bearer", "expires_in": secs(ttl)}),
                ),
                Err(e) => {
                    tracing::error!(error = %e, "issuing an admin token failed");
                    oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error")
                }
            }
        }
        Some(_) => refused("unsupported_grant_type", "only client_credentials is supported here"),
        None => refused("invalid_request", "grant_type is required"),
    }
}

/// `DELETE {admin}/token`: ends the token that the request is made with.
pub async fn end_token(State(s): State<Shared>, h: HeaderMap) -> R {
    match caller(&s, &h, Needs::Token).await {
        Ok(by) => match s.auth.ops.revoke(Kind::Admin, &by.token_id).await {
            Ok(_) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => op_error(&e),
        },
        Err(r) => r,
    }
}

/// Middleware for every admin route: answers 401 to a request without a valid admin token, before the
/// request body is read. Each handler then checks what the caller may do.
///
/// Any request but a `GET` runs as a task of its own. The server drops the future of a request whose client has gone,
/// which would leave a change half made and not logged, such as a user who is inactive and whose tokens still exist.
pub async fn authenticate(State(s): State<Shared>, req: axum::extract::Request, next: axum::middleware::Next) -> R {
    match caller(&s, req.headers(), Needs::Token).await {
        // mutants-equivalent: `req.method() == http::Method::GET with false` a read answers the same from its own task
        Ok(_) if req.method() == http::Method::GET => next.run(req).await,
        Ok(_) => match tokio::spawn(next.run(req).instrument(tracing::Span::current())).await {
            Ok(r) => r,
            Err(e) => match e.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(e) => {
                    tracing::error!(error = %e, "an admin request was stopped");
                    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                }
            },
        },
        Err(r) => r,
    }
}

/// The [`Caller`], who must be an admin. Returns from the handler with a 401 or 403 when there is none.
macro_rules! admin {
    ($s:expr, $h:expr) => {
        match caller(&$s, &$h, Needs::Admin).await {
            Ok(id) => id,
            Err(r) => return r,
        }
    };
}

/// The [`Caller`], who must be allowed to manage users. Returns from the handler like `admin!`.
macro_rules! users {
    ($s:expr, $h:expr) => {
        match caller(&$s, &$h, Needs::Users).await {
            Ok(by) => by,
            Err(r) => return r,
        }
    };
}

/// Records a change that a client has made, as an event in the request's span. It holds ids only: no secret, no
/// email address and no link's URL.
///
/// # Arguments
/// * `change` - what was done, such as `create token`
/// * `id` - the id of what was changed
/// * `user` - the id of the user who holds it, where the caller knows it
fn log_change(by: &Caller, change: &'static str, id: &str, user: Option<&str>) {
    tracing::info!(client = %by.client.client_id, change, id, user, "a client made a change");
}

/// Records that a change failed after it may have been partly made. Like [`log_change`] it holds ids only, so `id` is
/// `None` when the request named the user by email.
fn log_failure(by: &Caller, change: &'static str, id: Option<&str>) {
    tracing::warn!(client = %by.client.client_id, change, id, "a client's change failed and may be partly made");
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
pub struct ListQuery {
    user: Option<String>,
    limit: Option<usize>,
    page: Option<usize>,
    after: Option<String>,
}

impl ListQuery {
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

/// A user as the API returns one: without their sessions, and without the providers' tokens.
fn user_json(u: &User) -> Value {
    let providers: serde_json::Map<String, Value> = u
        .providers
        .iter()
        .map(|(name, link)| (name.clone(), json!({"checked": link.checked, "refused": link.refused})))
        .collect();
    json!({
        "id": u.id, "email": u.email, "name": u.name, "given_name": u.given_name, "family_name": u.family_name,
        "picture": u.picture, "github_orgs": u.github_orgs, "signed_up": u.signed_up, "active": u.active,
        "providers": providers, "created": u.created, "updated": u.updated,
    })
}

/// `GET {admin}/users`: a page of the users, or with `?user=` the one with that id or email.
pub async fn list_users(State(s): State<Shared>, h: HeaderMap, Query(q): Query<ListQuery>) -> R {
    users!(s, h);
    match (&q.user, q.limit.is_some() || q.page.is_some() || q.after.is_some()) {
        (Some(_), true) => error(StatusCode::BAD_REQUEST, "one user has no pages"),
        (Some(who), false) => s.auth.ops.current_user(who).await.map_or_else(|e| op_error(&e), |u| ok(user_json(&u))),
        (None, _) => {
            let listing = match q.listing() {
                Ok(listing) => listing,
                Err(r) => return r,
            };
            match s.auth.ops.page_of_users(&listing).await {
                Ok(page) => {
                    let users = page.items.iter().map(user_json).collect();
                    ok(page.with::<Value>(users))
                }
                Err(e) => op_error(&e),
            }
        }
    }
}

/// The body of a request for a new user. It refuses every other field of [`User`], such as `signed_up`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUserBody {
    email: String,
    name: Option<String>,
    active: Option<bool>,
}

/// `POST {admin}/users`: adds a user, active unless `active` is false. 409 if the email is taken.
pub async fn create_user(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewUserBody>) -> R {
    let by = users!(s, h);
    let new = NewUser { email: b.email, name: b.name, active: b.active.unwrap_or(true), ..NewUser::default() };
    match s.auth.ops.create_user(new).await {
        Ok(u) => {
            log_change(&by, "create user", &u.id, None);
            created(user_json(&u))
        }
        Err(e) => change_error(&by, "create user", None, &e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserChange {
    active: bool,
}

/// `PATCH {admin}/users?user=`: activates or deactivates a user. Deactivating revokes everything they hold.
pub async fn change_user(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(q): Query<NeedUser>,
    axum::Json(b): axum::Json<UserChange>,
) -> R {
    let by = users!(s, h);
    let change = if b.active { "activate user" } else { "deactivate user" };
    let id = match s.auth.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, change, None, &e),
    };
    match s.auth.ops.set_active(&id, b.active).await {
        Ok(u) => {
            log_change(&by, change, &id, None);
            ok(user_json(&u))
        }
        Err(e) => change_error(&by, change, Some(&id), &e),
    }
}

/// `DELETE {admin}/users?user=`: deletes a user and everything they hold.
pub async fn delete_user(State(s): State<Shared>, h: HeaderMap, Query(q): Query<NeedUser>) -> R {
    let by = users!(s, h);
    let id = match s.auth.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, "delete user", None, &e),
    };
    match s.auth.ops.delete_user(&id).await {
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

/// `GET {admin}/tokens`: a page of the bearer tokens, or of one user's with `?user=`.
pub async fn list_tokens(State(s): State<Shared>, h: HeaderMap, Query(q): Query<ListQuery>) -> R {
    admin!(s, h);
    list_kind(&s, Kind::Token, q).await
}

#[derive(Deserialize)]
pub struct NewToken {
    user: String,
    name: String,
    expires: Option<String>,
}

/// `POST {admin}/tokens`: creates a bearer token for a user. The response holds the key, which is not stored.
pub async fn create_token(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewToken>) -> R {
    let by = admin!(s, h);
    let ttl = match ttl(b.expires.as_deref()) {
        Ok(ttl) => ttl,
        Err(r) => return r,
    };
    match s.auth.ops.create_cred(&b.user, NewCred::Token { name: &b.name, ttl }).await {
        Ok(c) => {
            log_change(&by, "create token", &c.record.id, c.record.user_id.as_deref());
            created(c)
        }
        Err(e) => change_error(&by, "create token", None, &e),
    }
}

/// The response for a page of tokens or links: of all of them, or of one user's.
async fn list_kind(s: &Shared, kind: Kind, mut q: ListQuery) -> R {
    let user = q.user.take();
    match q.listing() {
        Ok(listing) => s.auth.ops.list_creds(kind, user.as_deref(), &listing).await.map_or_else(|e| op_error(&e), ok),
        Err(r) => r,
    }
}

/// The response for a revocation, which is logged as `change`: 204, or 404 if there was nothing with that id.
fn revoked(by: &Caller, change: &'static str, id: &str, result: Result<bool, OpError>) -> R {
    match result {
        Ok(true) => {
            log_change(by, change, id, None);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "no such key"),
        Err(e) => change_error(by, change, Some(id), &e),
    }
}

/// `DELETE {admin}/tokens/{id}`: revokes a bearer token.
pub async fn revoke_token(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    let by = admin!(s, h);
    revoked(&by, "revoke token", &id, s.auth.ops.revoke(Kind::Token, &id).await)
}

// ---- clients ----

/// A client as the API returns it, without the hash of its secret.
fn client_json(c: &Client) -> Value {
    json!({
        "client_id": c.client_id, "kind": c.kind, "name": c.name, "scopes": c.scopes,
        "redirect_uris": c.redirect_uris, "created": c.created, "last_token_expires": c.last_token_expires,
    })
}

/// `GET {admin}/clients`: a page of the dynamic and service clients. Admins are listed by `nauth admins list`.
pub async fn list_clients(State(s): State<Shared>, h: HeaderMap, Query(q): Query<ListQuery>) -> R {
    admin!(s, h);
    if q.user.is_some() {
        return error(StatusCode::BAD_REQUEST, "a client belongs to no user");
    }
    let listing = match q.listing() {
        Ok(listing) => listing,
        Err(r) => return r,
    };
    match s.auth.ops.page_of_clients(&listing).await {
        Ok(page) => {
            let clients = page.items.iter().map(client_json).collect();
            ok(page.with::<Value>(clients))
        }
        Err(e) => op_error(&e),
    }
}

#[derive(Deserialize)]
pub struct NewClient {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    /// the client signs assertions with the private half of this key, and has no secret
    public_key: Option<PublicKey>,
}

/// `POST {admin}/clients`: creates a service client, which may hold only the scopes in [`SCOPES`]. The response holds
/// its secret, which is not stored, unless the request has a public key.
pub async fn create_client(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewClient>) -> R {
    let by = admin!(s, h);
    if b.scopes.iter().any(|x| !SCOPES.contains(&x.as_str())) {
        error(
            StatusCode::BAD_REQUEST,
            "a service client may hold only nauth:links and nauth:users; create an admin with `nauth admins add`",
        )
    } else {
        let ops = &s.auth.ops;
        let made = match b.public_key {
            Some(key) => ops.create_key_client(ClientKind::Service, &b.name, b.scopes, key).await.map(|c| (c, None)),
            None => ops.create_client(&b.name, b.scopes).await.map(|c| (c.record, Some(c.key))),
        };
        match made {
            Ok((client, secret)) => {
                log_change(&by, "create client", &client.client_id, None);
                let mut out = json!({"name": client.name, "client_id": client.client_id, "scopes": client.scopes});
                if let Some(secret) = secret {
                    out["client_secret"] = json!(secret);
                }
                created(out)
            }
            Err(e) => change_error(&by, "create client", None, &e),
        }
    }
}

/// `DELETE {admin}/clients/{id}`: deletes a dynamic or service client and revokes its keys. 400 for an admin.
pub async fn delete_client(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    let by = admin!(s, h);
    match s.auth.ops.client(&id).await {
        Ok(Some(c)) if c.kind == ClientKind::Admin => {
            error(StatusCode::BAD_REQUEST, "remove an admin with `nauth admins remove`")
        }
        Ok(Some(_)) => match s.auth.ops.delete_client(&id).await {
            Ok(()) => {
                log_change(&by, "delete client", &id, None);
                StatusCode::NO_CONTENT.into_response()
            }
            Err(e) => change_error(&by, "delete client", Some(&id), &e),
        },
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
    let by = admin!(s, h);
    let user = match s.auth.ops.current_user(&q.user).await {
        Ok(u) => u.id,
        Err(e) => return change_error(&by, "revoke sessions", None, &e),
    };
    match s.auth.ops.revoke_sessions(&user).await {
        Ok(n) => {
            log_change(&by, "revoke sessions", &user, None);
            ok(json!({"revoked": n}))
        }
        Err(e) => change_error(&by, "revoke sessions", Some(&user), &e),
    }
}

/// `DELETE {admin}/sessions/{kind}/{id}`: ends one session, or one OAuth grant with every token in it.
pub async fn revoke_session(State(s): State<Shared>, h: HeaderMap, Path((kind, id)): Path<(String, String)>) -> R {
    let by = admin!(s, h);
    match kind.as_str() {
        "session" => revoked(&by, "revoke session", &id, s.auth.ops.revoke(Kind::Session, &id).await),
        crate::model::GRANT_KIND => revoked(&by, "revoke grant", &id, s.auth.ops.revoke_grant(&id).await),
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
/// The application makes links with a `nauth:links` token, perhaps on every page view, so only an admin's are logged.
pub async fn create_link(State(s): State<Shared>, h: HeaderMap, axum::Json(b): axum::Json<NewLink>) -> R {
    let by = match caller(&s, &h, Needs::Links).await {
        Ok(by) => by,
        Err(r) => return r,
    };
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
        client_id: Some(by.client.client_id.clone()),
    });
    let by_admin = by.is_admin();
    match s.auth.ops.create_cred(&b.user, new).await {
        Ok(c) => {
            if by_admin {
                log_change(&by, "create link", &c.record.id, c.record.user_id.as_deref());
            }
            let url = format!("{}?auth={}", s.config.site.url(&b.path), c.key);
            created(json!({"url": url, "key": c.key, "link": c.record}))
        }
        Err(e) if by_admin => change_error(&by, "create link", None, &e),
        Err(e) => op_error(&e),
    }
}

/// `GET {admin}/links`: a page of the links, or of one user's with `?user=`.
pub async fn list_links(State(s): State<Shared>, h: HeaderMap, Query(q): Query<ListQuery>) -> R {
    admin!(s, h);
    list_kind(&s, Kind::Link, q).await
}

/// `DELETE {admin}/links/{id}`: revokes a link. A `nauth:links` client may revoke those it created, and any other is a
/// 404 to it, as if there were none. Like the links it creates, what it revokes is not logged.
pub async fn revoke_link(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    match caller(&s, &h, Needs::Links).await {
        Ok(by) if by.is_admin() => revoked(&by, "revoke link", &id, s.auth.ops.revoke(Kind::Link, &id).await),
        Ok(by) => match s.auth.ops.revoke_link_of(&by.client.client_id, &id).await {
            Ok(true) => StatusCode::NO_CONTENT.into_response(),
            Ok(false) => error(StatusCode::NOT_FOUND, "no such key"),
            Err(e) => op_error(&e),
        },
        Err(r) => r,
    }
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
    let by = admin!(s, h);
    let l = &s.config.lifetimes;
    match crate::identity::rotate(&s.auth.ops.store, &s.auth.ops.secrets, l.identity_jwt, l.cache).await {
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
