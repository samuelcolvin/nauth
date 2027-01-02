//! Browser sign-in with Google (OpenID Connect) or GitHub (OAuth), and sign-out.
//!
//! [`start`] redirects to the provider with a `state`, a nonce and a PKCE challenge, and keeps them in an
//! encrypted cookie for 10 minutes. [`callback`] exchanges the code and verifies who the person is, and [`admit`]
//! decides whether they may sign in: an existing active user may, and a new person only as
//! `signup.mode` or an invitation allows. The user is found by the account's permanent id at the provider, never by an
//! email address. A sign-in that succeeds creates a session key and sets it as the `__Host-nauth` cookie.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Query, RawQuery, State};
use futures_util::future::join;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::clock::{now, secs};
use crate::config::{Config, Provider, ReadOrgs, SignupMode};
use crate::crypto::{Purpose, pkce_challenge, random_token};
use crate::gateway::credentials::{is_open_invitation, new_session, take_use};
use crate::gateway::keys::{Key, Kind};
use crate::gateway::manage::{NewUser, OpError, Ops};
use crate::gateway::model::{ProviderLink, SignIn, USER_AGENT_LEN, User};
use crate::gateway::router::Shared;
use crate::gateway::user_id::user_id;
use crate::outbound::Http;
use crate::store::Version;

pub const SIGNIN_COOKIE: &str = "__Host-nauth-signin";
const SIGNIN_TTL: i64 = 600;
/// The most bytes of a `Set-Cookie` value: browsers drop a cookie whose name and value are longer than this.
const MOST_COOKIE: usize = 4096;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Google,
    Github,
}

impl Method {
    /// The provider's name as shown to a person.
    fn name(self) -> &'static str {
        match self {
            Method::Google => "Google",
            Method::Github => "GitHub",
        }
    }
    /// The provider's name in URLs.
    pub fn slug(self) -> &'static str {
        match self {
            Method::Google => "google",
            Method::Github => "github",
        }
    }

    /// The method with that [`Method::slug`].
    pub fn from_slug(slug: &str) -> Option<Self> {
        [Method::Google, Method::Github].into_iter().find(|m| m.slug() == slug)
    }
}

/// What a sign-in carries between the redirect out and the callback: in an encrypted cookie, so nothing is
/// written to the store until a sign-in succeeds.
///
/// It has no `Debug`, because it holds secrets.
#[derive(Serialize, Deserialize)]
struct SignInState {
    method: Method,
    state: String,
    nonce: String,
    verifier: String,
    next: String,
    exp: i64,
    /// the sign-in asks Google for consent again, to be given a refresh token
    #[serde(default)]
    consent: bool,
    /// the invitation whose link the person opened, as a whole key
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invitation: Option<String>,
}

/// What a provider says about the person.
#[derive(Debug, Clone, Default)]
pub struct Verified {
    /// the id of the user that the account is ([`crate::gateway::user_id`])
    pub user_id: String,
    pub email: String,
    pub email_verified: bool,
    /// Google's Workspace domain claim
    pub hd: Option<String>,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    /// the GitHub organizations the person is an active member of, lowercased and sorted; `None` when the
    /// sign-in did not read them
    pub github_orgs: Option<Vec<String>>,
}

/// Why a provider did not confirm a person.
#[derive(Debug)]
pub enum Failure {
    /// The provider answered, and the answer is no: it no longer accepts the token, or what it says about the
    /// person is not enough.
    Refused(String),
    /// There is no answer to go by: the provider could not be reached, limited the rate, or failed.
    Unknown(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Refused(why) | Failure::Unknown(why) => f.write_str(why),
        }
    }
}

/// A provider's tokens for one person, kept encrypted in a user's `ProviderLink`. It has no `Debug`, because
/// every field is a secret.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProviderTokens {
    /// GitHub: the access token for its API
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// GitHub: when `access` expires, for an app whose tokens expire
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_expires: Option<i64>,
    /// Google: the token that gets a new ID token. GitHub: the one that replaces an expired access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<String>,
}

impl ProviderTokens {
    /// The tokens to keep from a token endpoint's answer, or `None` when the answer lacks the one nauth needs
    /// to ask again: Google's refresh token, GitHub's access token.
    fn from_response(method: Method, t: &TokenResponse) -> Option<Self> {
        match method {
            Method::Google => Some(Self { refresh: Some(t.refresh_token.clone()?), ..Self::default() }),
            Method::Github => Some(Self {
                access: Some(t.access_token.clone()?),
                access_expires: t.expires_in.map(|s| now().saturating_add(s)),
                refresh: t.refresh_token.clone(),
            }),
        }
    }

    /// Encrypts the tokens for the record of `user_id`. The user and the provider are bound in, so the result
    /// opens for no other user or provider.
    pub fn seal(&self, secrets: &crate::crypto::Secrets, user_id: &str, method: Method) -> Result<String, OpError> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(self).unwrap_or_default());
        secrets
            .encrypt(Purpose::ProviderToken, &format!("{}:{user_id}", method.slug()), &plain)
            .map_err(|e| OpError::Invalid(e.to_string()))
    }

    /// Reverses [`ProviderTokens::seal`]. `None` if `sealed` was not made for this user and provider under this
    /// `NAUTH_SECRET`.
    pub fn open(secrets: &crate::crypto::Secrets, user_id: &str, method: Method, sealed: &str) -> Option<Self> {
        let plain = secrets.decrypt(Purpose::ProviderToken, &format!("{}:{user_id}", method.slug()), sealed).ok()?;
        serde_json::from_slice(&plain).ok()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("{0} is not allowed to sign in to this site. Ask its administrator to invite you.")]
    NotInvited(String),
    /// one message for every reason
    #[error("This invitation does not work. Ask the person who sent it to you for a new one.")]
    Invitation,
    /// a use of the invitation could not be taken now, and it may work later
    #[error("the invitation could not be read or changed: {0}")]
    Busy(OpError),
    #[error("This account has been deactivated.")]
    Inactive,
    #[error("Your email address is not verified with {0}.")]
    Unverified(&'static str),
    #[error(transparent)]
    Op(#[from] OpError),
}

impl Refused {
    /// The refusal for the log, which has the user's id and must not have the address that the message for the
    /// person names.
    fn reason(&self) -> &'static str {
        match self {
            Self::NotInvited(_) => "signup.mode does not admit the person, who has no invitation",
            Self::Invitation => "the invitation does not work",
            Self::Busy(_) => "the invitation could not be read or changed",
            Self::Inactive => "the user is deactivated",
            Self::Unverified(_) => "the provider has not verified the email address",
            Self::Op(_) => "an operation failed",
        }
    }
}

/// The `error` parameter of a provider's redirect, for the log: as it is when it is an OAuth error code (RFC 6749
/// section 4.1.2.1) of at most 64 characters, and `invalid` otherwise. Anyone who has started a sign-in can send the
/// callback with a text of their own.
fn logged_error(error: &str) -> &str {
    let code = |b: u8| matches!(b, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e);
    if error.len() <= 64 && error.bytes().all(code) { error } else { "invalid" }
}

/// Whether `signup.mode` admits what a provider says about a person. Asked of a new person, and of a user whom
/// no invitation admitted at every sign-in and every later check. `signup.google_domains` is only for Google sign-ins,
/// and `signup.github_orgs` only for GitHub sign-ins, whatever the person's address is.
///
/// # Arguments
/// * `email` - the person's address, normalized
pub fn passes(config: &Config, method: Method, email: &str, v: &Verified) -> bool {
    let domain_ok = method == Method::Google
        && v.hd.as_deref().is_some_and(|hd| {
            // hd is Google's assertion of the Workspace; the email must also be in it
            let hd = hd.to_ascii_lowercase();
            config.signup_google_domains.contains(&hd)
                && email.strip_suffix(hd.as_str()).is_some_and(|local| local.ends_with('@'))
        });
    let org_ok = method == Method::Github
        && v.github_orgs.iter().flatten().any(|org| config.signup_github_orgs.iter().any(|o| o == org));
    match config.signup_mode {
        SignupMode::Invite => false,
        SignupMode::Organizations => domain_ok || org_ok,
        SignupMode::Open => true,
    }
}

/// A person who may sign in.
#[derive(Debug)]
pub struct Admitted {
    pub user: User,
    /// A new session, which the user's record holds. `None` when the record has no tokens that the provider accepts,
    /// because nauth could not ask about the user again: Google gave no refresh token, and nauth holds none, or one
    /// that Google has refused.
    pub session: Option<Key>,
}

/// A sign-in whose provider has verified the person, as [`admit`] and [`readmit`] use it.
struct Arrival<'a> {
    method: Method,
    v: &'a Verified,
    /// the person's address, normalized
    email: String,
    /// `signup.mode` admits the person
    passes: bool,
    /// the invitation that the sign-in started with
    invitation: Option<&'a Key>,
    tokens: Option<&'a ProviderTokens>,
    from: &'a SignIn,
}

impl Arrival<'_> {
    /// The refusal of a person whom neither `signup.mode` nor an invitation admits.
    fn refused(&self) -> Refused {
        if self.invitation.is_some() { Refused::Invitation } else { Refused::NotInvited(self.email.clone()) }
    }
}

/// Decides whether a verified person may sign in, creating their user when `signup.mode` ([`passes`]) or an invitation
/// admits them. One write to the user's record keeps the provider's tokens, that it confirmed the person now, and the
/// new session.
///
/// Refuses an email the provider has not verified, an inactive user, and a new person whom nothing admits. An existing
/// user goes through `readmit`. A use of the invitation is taken only for a person whom nothing else admits.
///
/// # Arguments
/// * `v` - what the provider says about the person
/// * `invitation` - the invitation that the sign-in started with. One that does not work changes nothing for a person
///   who is admitted without it.
/// * `tokens` - the provider's tokens, if it gave the ones that nauth needs to ask it again
/// * `from` - what the record of the session says about the sign-in, whose `method` is the provider
pub async fn admit(
    ops: &Ops,
    config: &Config,
    method: Method,
    v: &Verified,
    invitation: Option<&Key>,
    tokens: Option<&ProviderTokens>,
    from: &SignIn,
) -> Result<Admitted, Refused> {
    if !v.email_verified {
        return Err(Refused::Unverified(method.name()));
    }
    let email = crate::gateway::manage::normalize_email(&v.email)?;
    let passes = passes(config, method, &email, v);
    let a = &Arrival { method, v, email, passes, invitation, tokens, from };
    let path = User::path(&v.user_id);
    for _ in 0..ADMIT_TRIES {
        // not from the cache, which may remember that there was no user, or have one that is deleted
        let done = match ops.store.get_fresh::<User>(&path).await.map_err(OpError::from)? {
            Some(read) if !read.0.deleted => match readmit(ops, config, a, read).await {
                // the user was deleted since the record was read, and the person is someone new now
                Err(Refused::Op(OpError::NotFound(_))) => None,
                done => Some(done),
            },
            deleted => match create(ops, config, a, deleted).await {
                // the person's record is no longer what was read: another sign-in of theirs has created the user, who
                // may also be deleted already. The use of the invitation may not count any more.
                Err(Refused::Op(OpError::Conflict(_))) => None,
                done => Some(done),
            },
        };
        if let Some(done) = done {
            return done;
        }
    }
    Err(OpError::Conflict("the user changed; try again".into()).into())
}

/// How often a sign-in starts again because the person's record was created or deleted during it.
const ADMIT_TRIES: u32 = 3;

/// [`admit`] for a person who is no user. A use of the invitation is taken before the user is created, and after the
/// store was asked whether there is one. The write is conditional on that answer, so a user who is deleted during the
/// sign-in does not come back by the use that they had.
///
/// # Arguments
/// * `deleted` - what a deleted user left as the person's record ([`User::remains`]), and its version. `None` when
///   there is no record.
async fn create(
    ops: &Ops,
    config: &Config,
    a: &Arrival<'_>,
    deleted: Option<(User, Version)>,
) -> Result<Admitted, Refused> {
    let v = a.v;
    let (record, replaces) = deleted.map(|(left, version)| (left.record, version)).unzip();
    let accepted = if a.passes {
        None
    } else {
        let Some(key) = a.invitation else { return Err(a.refused()) };
        if !take_use(ops, key, &v.user_id, record.as_deref()).await.map_err(Refused::Busy)? {
            return Err(a.refused());
        }
        Some(key)
    };
    // without the provider's tokens there is no session, and the person has to sign in again
    let (link, session, held) = match a.tokens {
        Some(t) => {
            let sealed = t.seal(&ops.secrets, &v.user_id, a.method)?;
            let link = ProviderLink { sealed, checked: now(), ..Default::default() };
            let (key, held) = new_session(ops, &v.user_id, Some(config.lifetimes.session), a.from.clone())?;
            let held = (key.own_id().to_string(), held);
            (Some(link), Some(key), Some(held))
        }
        None => (None, None, None),
    };
    let new = NewUser {
        id: v.user_id.clone(),
        email: a.email.clone(),
        name: v.name.clone(),
        given_name: v.given_name.clone(),
        family_name: v.family_name.clone(),
        picture: v.picture.clone(),
        github_orgs: v.github_orgs.clone(),
        invitation: accepted.map(|key| key.id.clone()),
        link,
        session: held,
        replaces,
    };
    let user = ops.create_user(new).await?;
    if let Some(key) = accepted {
        tracing::info!(user = %user.id, invitation = %key.id, "an invitation admitted a new user");
    }
    Ok(Admitted { user, session })
}

/// [`admit`] for a user who has a record, which was `read` from the store.
///
/// A user whom no invitation admitted must pass the rule again, so that leaving the organization or the domain ends
/// their access. If they do not, a use of the invitation that they come with admits them, and they count as invited
/// from then on. Otherwise the same write marks their link refused and ends their sessions, tokens and grants.
/// The address is replaced by the one that the provider gives now, and a missing name and picture are filled in.
/// The GitHub organizations are replaced by the ones this sign-in read, also when it is then refused.
/// `NotFound` when the user was deleted since `read`.
async fn readmit(ops: &Ops, config: &Config, a: &Arrival<'_>, read: (User, Version)) -> Result<Admitted, Refused> {
    if !read.0.active {
        return Err(Refused::Inactive);
    }
    let v = a.v;
    let sealed = a.tokens.map(|t| t.seal(&ops.secrets, &read.0.id, a.method)).transpose()?;
    let (session, held) = new_session(ops, &read.0.id, Some(config.lifetimes.session), a.from.clone())?;
    let at = now();
    let record = read.0.record.clone();
    let accepted = match a.invitation {
        Some(key) if !a.passes && read.0.invitation.is_none() => {
            let taken = take_use(ops, key, &read.0.id, Some(&record)).await.map_err(Refused::Busy)?;
            taken.then_some(key)
        }
        _ => None,
    };
    let admitted = |u: &User| a.passes || u.invitation.is_some();
    // with no new tokens, the ones of a link that the provider has not refused stay
    let linked = |u: &User| sealed.is_some() || u.link.as_ref().is_some_and(|link| !link.refused);
    // it runs again on the current record when that is not the one in `read`, so it checks what it is given
    let change = |u: &mut User| {
        // deactivated since it was read
        if !u.active {
            return;
        }
        // the use counts only for the `record` that it was taken for, which a user who was created, deactivated or
        // refused since does not have
        if let Some(key) = accepted
            && u.invitation.is_none()
            && u.record == record
        {
            u.invitation = Some(key.id.clone());
        }
        u.email.clone_from(&a.email);
        // fill in what the user record lacks
        u.name = u.name.take().or_else(|| v.name.clone());
        u.given_name = u.given_name.take().or_else(|| v.given_name.clone());
        u.family_name = u.family_name.take().or_else(|| v.family_name.clone());
        u.picture = u.picture.take().or_else(|| v.picture.clone());
        if admitted(u) || u.link.is_some() {
            // The provider is the only source of these, so the newest reading replaces the last. Without a link nauth
            // could not ask for them again, and they would stay as they are.
            u.github_orgs = v.github_orgs.clone().or_else(|| u.github_orgs.take());
        }
        if admitted(u) && linked(u) {
            let link = u.link.get_or_insert_default();
            if let Some(sealed) = &sealed {
                link.sealed.clone_from(sealed);
                link.refused = false;
                link.rotating = None;
            }
            link.checked = at;
            u.add_session(session.own_id(), held.clone());
        }
        if !admitted(u) {
            // What the next check of the person would write ([`crate::gateway::recheck`]), up to `lifetimes.recheck`
            // later: the provider has just said that the rule does not admit them. `Ops::write_user` gives the
            // record a new `User::record` for it, which ends their tokens and grants.
            u.link.get_or_insert_default().refused = true;
            u.end_sessions();
        }
    };
    let mut changed = read.0.clone();
    change(&mut changed);
    let user = if changed == read.0 { changed } else { ops.update_user_from(&read.0.id.clone(), read, change).await? };
    if let Some(key) = accepted
        && user.invitation.as_ref() == Some(&key.id)
    {
        tracing::info!(user = %user.id, invitation = %key.id, "an invitation admitted an existing user");
    }
    if !user.active {
        // deactivated since this sign-in read the record
        Err(Refused::Inactive)
    } else if !admitted(&user) {
        Err(a.refused())
    } else {
        Ok(Admitted { session: linked(&user).then_some(session), user })
    }
}

/// Where to go after sign-in: `next` if it is a path on this site, otherwise `/`.
/// Such a path has no scheme, no host, and no `//` or `/\` (which browsers read as another host), and is not one
/// of nauth's own pages, apart from the OAuth consent step.
pub fn safe_next<'a>(next: Option<&'a str>, paths: &crate::config::Paths) -> &'a str {
    let ok = |n: &str| {
        let path = n.split(['?', '#']).next().unwrap_or("");
        n.starts_with('/')
            && !n.starts_with("//")
            && !n.starts_with("/\\")
            && !n.chars().any(|c| c.is_control() || c == '\\')
            && crate::path::check(path).is_ok()
            // nauth's own pages are not somewhere to come back to, except the OAuth consent step
            && (!paths.is_reserved(path) || path == format!("{}/authorize", paths.oauth()))
    };
    next.filter(|n| ok(n)).unwrap_or("/")
}

/// A request from this site's own pages: `Sec-Fetch-Site`, or `Origin` where a browser sends no fetch metadata.
pub fn same_origin(h: &HeaderMap, origin: &str) -> bool {
    match h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        Some(site) => site == "same-origin",
        None => h.get(header::ORIGIN).and_then(|v| v.to_str().ok()).is_some_and(|o| o == origin),
    }
}

/// Whether the browser says the request loads a page in a tab or window: `Sec-Fetch-Mode: navigate` and
/// `Sec-Fetch-Dest: document`. A script's `fetch` sends `cors` and `empty`, and cannot set either header.
/// A header that is absent passes, so a browser that sends no fetch metadata still works.
pub fn page_load(h: &HeaderMap) -> bool {
    let is = |name: &str, want: &str| h.get(name).is_none_or(|v| v == want);
    is("sec-fetch-mode", "navigate") && is("sec-fetch-dest", "document")
}

/// A `Set-Cookie` value with `Path=/; Secure; HttpOnly; SameSite=Lax`. A `max_age` of 0 deletes the cookie.
pub fn cookie(name: &str, value: &str, max_age: i64) -> HeaderValue {
    let v = format!("{name}={value}; Max-Age={max_age}; Path=/; Secure; HttpOnly; SameSite=Lax");
    HeaderValue::from_str(&v)
        .unwrap_or_else(|_| HeaderValue::from_static("__Host-nauth-invalid=; Max-Age=0; Path=/; Secure"))
}

/// Whether a browser may drop the cookie of this `Set-Cookie` value for its length. The attributes count here, which a
/// browser does not count.
fn too_long(cookie: &HeaderValue) -> bool {
    cookie.len() > MOST_COOKIE
}

/// The value of the first cookie called `name`.
fn read_cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<std::borrow::Cow<'a, str>> {
    h.get_all(header::COOKIE)
        .iter()
        .flat_map(crate::headers::cookie_pairs)
        .find_map(|(k, v)| (k == name.as_bytes()).then(|| String::from_utf8_lossy(v)))
}

/// A 302 to `to` with `Cache-Control: no-store`.
fn redirect(to: &str) -> Response<Body> {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `base` with `params` appended as a form-encoded query.
fn form_url(base: &str, params: &[(&str, &str)]) -> String {
    let mut u = url::Url::parse(base).map_or_else(|_| base.to_string(), |u| u.to_string());
    let q = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params).finish();
    u.push(if u.contains('?') { '&' } else { '?' });
    u.push_str(&q);
    u
}

/// Google's signing keys, fetched on first use and again when an unknown `kid` appears (at most once a minute).
pub struct GoogleKeys {
    keys: RwLock<(Vec<serde_json::Value>, Option<Instant>)>,
}

impl GoogleKeys {
    /// An empty set of keys. The keys are fetched on first use.
    pub fn new() -> Self {
        Self { keys: RwLock::new((Vec::new(), None)) }
    }

    /// The JWK with that `kid`. Fetches `url` if the key is not among those held, unless `url` was fetched in the
    /// last minute.
    async fn find(&self, http: &Http, url: &str, kid: &str) -> Result<serde_json::Value, String> {
        let fresh = {
            let k = self.keys.read().await;
            if let Some(found) = k.0.iter().find(|j| j["kid"] == kid) {
                return Ok(found.clone());
            }
            k.1.is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        };
        if fresh {
            return Err(format!("unknown key {kid}"));
        }
        let jwks: serde_json::Value = http
            .send(http.get(url), None)
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        let keys = jwks["keys"].as_array().cloned().unwrap_or_default();
        let found = keys.iter().find(|j| j["kid"] == kid).cloned();
        *self.keys.write().await = (keys, Some(Instant::now()));
        found.ok_or_else(|| format!("unknown key {kid}"))
    }
}

impl Default for GoogleKeys {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Login {
    pub http: Http,
    pub google_keys: GoogleKeys,
}

impl Login {
    /// The state sign-in needs: the outbound HTTP client and Google's keys.
    pub fn new(http: Http) -> Self {
        Self { http, google_keys: GoogleKeys::new() }
    }
}

/// The URL that a provider sends the person back to, which has to be registered with the provider.
pub fn callback_url(config: &Config, m: Method) -> String {
    config.site.url(&format!("{}/{}/callback", config.paths.login(), m.slug()))
}

/// The configuration of a sign-in method, or `None` if it is not configured.
pub fn provider(config: &Config, m: Method) -> Option<&Provider> {
    match m {
        Method::Google => config.google.as_ref(),
        Method::Github => config.github.as_ref(),
    }
}

#[derive(Deserialize)]
pub struct PageQuery {
    next: Option<String>,
    invitation: Option<String>,
}

/// The parameter [`logout`] adds to the sign-in page's address, and what the page says when it is there.
const SIGNED_OUT: &str = "signed_out";
const SIGNED_OUT_NOTICE: &str = "You have signed out.";

/// What the sign-in page says for the query of its request: `SIGNED_OUT_NOTICE` when one of the parameters is
/// named `signed_out`, whatever its value. Nothing from the query is ever in the text.
pub fn notice(query: Option<&str>) -> Option<&'static str> {
    let named = url::form_urlencoded::parse(query.unwrap_or("").as_bytes()).any(|(name, _)| name == SIGNED_OUT);
    named.then_some(SIGNED_OUT_NOTICE)
}

/// The parameter of the sign-in page that holds an invitation, and what the page then says.
pub const INVITATION: &str = "invitation";
const INVITED_NOTICE: &str = "You have been invited. Sign in to accept.";

/// The invitation in the text of [`INVITATION`]. `None` for anything that this `NAUTH_SECRET` did not issue as one.
fn invitation(s: &Shared, text: &str) -> Option<Key> {
    Key::parse(text).filter(|key| key.kind == Kind::Invitation && key.issued(&s.auth.ops.secrets))
}

/// The page for an invitation that does not work, whatever the reason.
fn bad_invitation(s: &Shared) -> Response<Body> {
    s.pages.error(StatusCode::FORBIDDEN, "Not allowed", &Refused::Invitation.to_string())
}

/// The page for when an invitation could not be read, or a use of it not be taken: the person can try again.
fn busy(s: &Shared) -> Response<Body> {
    let text = "The site is busy, and could not check your invitation. Open its link again in a minute.";
    s.pages.error(StatusCode::SERVICE_UNAVAILABLE, "Try again", text)
}

/// The context that a `StartLink` is sealed under; public for the tests.
pub const START_CONTEXT: &str = "nauth sign-in start";

/// What the buttons of the sign-in page carry when `site.login_page` is false, encrypted: proof that nauth showed the
/// page for an authorization request, so that nobody starts a sign-in at a provider's address without one.
#[derive(Serialize, Deserialize)]
struct StartLink {
    /// the authorization request
    next: String,
    exp: i64,
}

impl StartLink {
    fn expired(&self, at: i64) -> bool {
        self.exp < at
    }
}

/// `GET {prefix}/login/{google,github}`: starts the sign-in ([`start`]). If `site.login_page` is false, only with an
/// invitation or a `StartLink`, and otherwise the answer is a 404. An expired link goes back to its authorization
/// request, which shows the buttons again.
///
/// # Arguments
/// * `with` - the invitation that the person has
/// * `link` - the sealed `StartLink`
pub fn begin(s: &Shared, method: Method, next: Option<&str>, with: Option<&str>, link: Option<&str>) -> Response<Body> {
    if s.config.login_page || with.is_some() {
        start(s, method, next, with, false)
    } else {
        let link = link
            .and_then(|sealed| s.auth.ops.secrets.decrypt(Purpose::SignInState, START_CONTEXT, sealed).ok())
            .and_then(|plain| serde_json::from_slice::<StartLink>(&plain).ok());
        match link {
            Some(link) if link.expired(now()) => redirect(&link.next),
            Some(link) => start(s, method, Some(&link.next), None, false),
            None => s.pages.unauthorized(StatusCode::NOT_FOUND),
        }
    }
}

/// The sign-in page for a person who has to sign in before they can allow an app: `next` is the authorization request.
/// It is shown at the address of that request, because `{prefix}/login` may be off.
pub fn page_for_app(s: &Shared, next: &str) -> Response<Body> {
    login_page(s, next, None, None, false, StatusCode::OK)
}

/// `GET {prefix}/login`: the sign-in page, or straight on when already signed in. After [`logout`] the page says
/// that the person has signed out. With an invitation in the query, the links of the page carry it. Opening the page
/// uses nothing up, because mail scanners and previews open links too.
/// If `site.login_page` is false, a request with no invitation gets a 404 that says how to connect.
pub async fn page(
    State(s): State<Shared>,
    Query(q): Query<PageQuery>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response<Body> {
    let next = safe_next(q.next.as_deref(), &s.config.paths);
    if !s.config.login_page && q.invitation.is_none() {
        s.pages.unauthorized(StatusCode::NOT_FOUND)
    } else if let Some(k) = crate::headers::session_cookie(&headers)
        && s.auth.check(&k, crate::gateway::auth::Source::Cookie, "/", &http::Method::GET).await.is_some()
    {
        redirect(next)
    } else if let Some(text) = &q.invitation {
        let open = match invitation(&s, text) {
            Some(key) => is_open_invitation(&s.auth.ops, &key).await,
            None => Ok(false),
        };
        match open {
            Ok(true) => login_page(&s, next, Some(text), Some(INVITED_NOTICE), true, StatusCode::OK),
            Ok(false) => bad_invitation(&s),
            Err(e) => {
                tracing::error!(error = %e, "an invitation could not be read");
                busy(&s)
            }
        }
    } else {
        let done = notice(raw.as_deref());
        login_page(&s, next, None, done, done.is_some(), StatusCode::OK)
    }
}

/// The sign-in page, with a link for each configured provider and an optional message.
///
/// # Arguments
/// * `invitation` - the invitation that the links carry
/// * `message` - the notice above the buttons
/// * `done` - whether the message reports something that worked (`role="status"`) and not a refusal (`alert`)
fn login_page(
    s: &Shared,
    next: &str,
    invitation: Option<&str>,
    message: Option<&str>,
    done: bool,
    status: StatusCode,
) -> Response<Body> {
    let sealed = if s.config.login_page || invitation.is_some() {
        None
    } else {
        let link = StartLink { next: next.to_string(), exp: now() + SIGNIN_TTL };
        let plain = serde_json::to_vec(&link).unwrap_or_default();
        match s.auth.ops.secrets.encrypt(Purpose::SignInState, START_CONTEXT, &plain) {
            Ok(sealed) => Some(sealed),
            Err(_) => return crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        }
    };
    let params: Vec<_> = match &sealed {
        Some(sealed) => vec![("request", sealed.as_str())],
        None => [("next", next)].into_iter().chain(invitation.map(|text| (INVITATION, text))).collect(),
    };
    let providers: Vec<_> = [Method::Google, Method::Github]
        .into_iter()
        .filter(|m| provider(&s.config, *m).is_some())
        .map(|m| crate::pages::Provider {
            name: m.name(),
            url: form_url(&format!("{}/{}", s.config.paths.login(), m.slug()), &params),
        })
        .collect();
    let providers = minijinja::Value::from(minijinja::value::Serde(providers));
    s.pages.page(status, "login.html", minijinja::context! { providers, message => message.unwrap_or(""), done })
}

/// Redirects to the provider's authorization page.
/// The `state`, the nonce, the PKCE verifier and `next` are set in an encrypted cookie that lasts 10 minutes. A `next`
/// that makes the cookie longer than a browser keeps is replaced by `/`.
///
/// # Arguments
/// * `with` - the invitation that the person has, which goes into the cookie and not to the provider
/// * `consent` - makes Google ask for consent again, which is when it gives a refresh token to an application the
///   person has already allowed
pub fn start(s: &Shared, method: Method, next: Option<&str>, with: Option<&str>, consent: bool) -> Response<Body> {
    let Some(p) = provider(&s.config, method) else {
        return s.pages.error(StatusCode::NOT_FOUND, "Not available", "That sign-in method is not configured.");
    };
    if with.is_some_and(|text| invitation(s, text).is_none()) {
        return bad_invitation(s);
    }
    let (Ok(state), Ok(nonce), Ok(verifier)) = (random_token(), random_token(), random_token()) else {
        return crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let mut st = SignInState {
        method,
        state,
        nonce,
        verifier,
        next: safe_next(next, &s.config.paths).to_string(),
        exp: now() + SIGNIN_TTL,
        consent,
        invitation: with.map(ToString::to_string),
    };
    let seal = |st: &SignInState| {
        let plain = serde_json::to_vec(st).unwrap_or_default();
        let sealed = s.auth.ops.secrets.encrypt(Purpose::SignInState, SIGNIN_COOKIE, &plain);
        sealed.map(|sealed| cookie(SIGNIN_COOKIE, &sealed, SIGNIN_TTL))
    };
    let mut sealed = seal(&st);
    if sealed.as_ref().is_ok_and(too_long) {
        st.next = "/".into();
        sealed = seal(&st);
    }
    let Ok(state_cookie) = sealed else {
        return crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let redirect_uri = callback_url(&s.config, method);
    let challenge = pkce_challenge(&st.verifier);
    let url = match method {
        Method::Google => {
            let mut params = vec![
                ("client_id", p.client_id.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("response_type", "code"),
                ("scope", "openid email profile"),
                ("state", st.state.as_str()),
                ("nonce", st.nonce.as_str()),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                // a refresh token, with which nauth later asks Google whether the account still stands
                ("access_type", "offline"),
            ];
            // without `prompt`, Google asks nothing of a person with one account who has signed in here before
            match (p.select_account, consent) {
                (true, true) => params.push(("prompt", "select_account consent")),
                (true, false) => params.push(("prompt", "select_account")),
                (false, true) => params.push(("prompt", "consent")),
                (false, false) => {}
            }
            form_url(&p.authorize_url, &params)
        }
        Method::Github => form_url(
            &p.authorize_url,
            &[
                ("client_id", &p.client_id),
                ("redirect_uri", &redirect_uri),
                // read:org is what lets `github` list every organization; the public ones need no scope
                (
                    "scope",
                    if p.read_orgs == ReadOrgs::All { "read:user user:email read:org" } else { "read:user user:email" },
                ),
                ("state", &st.state),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("allow_signup", "false"),
            ],
        ),
    };
    let mut r = redirect(&url);
    r.headers_mut().append(header::SET_COOKIE, state_cookie);
    r
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET {prefix}/login/{google,github}/callback`: finishes the sign-in, and deletes the sign-in cookie whether or
/// not it succeeded.
///
/// # Arguments
/// * `peer` - the address of the connection, which the session's record keeps unless `upstream.behind_proxy` gives the
///   browser's
pub async fn callback(
    s: &Shared,
    method: Method,
    q: Callback,
    headers: &HeaderMap,
    peer: std::net::IpAddr,
) -> Response<Body> {
    let mut resp = callback_inner(s, method, q, headers, peer).await;
    // the sign-in state is used once, whatever happened; a sign-in that starts again has set a new one
    let restarted = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|c| c.as_bytes().strip_prefix(SIGNIN_COOKIE.as_bytes()).is_some_and(|rest| rest.starts_with(b"=")));
    if !restarted {
        resp.headers_mut().append(header::SET_COOKIE, cookie(SIGNIN_COOKIE, "", 0));
    }
    resp
}

/// What the record of a new session says about the sign-in: the provider, the start of the browser's `User-Agent`
/// without control characters, and its address.
pub fn sign_in(method: Method, headers: &HeaderMap, client: std::net::IpAddr) -> SignIn {
    let agent = headers.get(header::USER_AGENT).map(|v| String::from_utf8_lossy(v.as_bytes()));
    let agent = agent.map(|a| a.chars().filter(|c| !c.is_control()).take(USER_AGENT_LEN).collect::<String>());
    SignIn {
        method: method.slug().into(),
        user_agent: agent.filter(|a| !a.is_empty()),
        // an IPv4 client of a listener on every IPv6 address
        address: Some(client.to_canonical().to_string()),
    }
}

/// Checks the sign-in cookie against `state`, exchanges the code, verifies the person, admits them, creates a
/// session and redirects to `next` with the session cookie. Any failure gives an error page instead.
async fn callback_inner(
    s: &Shared,
    method: Method,
    q: Callback,
    headers: &HeaderMap,
    peer: std::net::IpAddr,
) -> Response<Body> {
    let bad = |msg: &str| s.pages.error(StatusCode::BAD_REQUEST, "Sign-in failed", msg);
    let Some(p) = provider(&s.config, method) else { return bad("That sign-in method is not configured.") };
    let Some(sealed) = read_cookie(headers, SIGNIN_COOKIE) else {
        return bad("The sign-in took too long or started in another browser. Please try again.");
    };
    let Some(st) = s
        .auth
        .ops
        .secrets
        .decrypt(Purpose::SignInState, SIGNIN_COOKIE, &sealed)
        .ok()
        .and_then(|b| serde_json::from_slice::<SignInState>(&b).ok())
    else {
        return bad("The sign-in could not be read. Please try again.");
    };
    if st.method != method || st.exp < now() || !q.state.as_deref().is_some_and(|x| crate::crypto::eq(x, &st.state)) {
        return bad("The sign-in took too long or started in another browser. Please try again.");
    }
    if let Some(e) = q.error {
        tracing::info!(provider = method.slug(), error = logged_error(&e), "the provider refused the sign-in");
        let with = st.invitation.as_deref();
        return login_page(s, &st.next, with, Some("Sign-in was canceled."), false, StatusCode::OK);
    }
    let Some(code) = q.code else { return bad("The provider sent no code.") };
    let redirect_uri = callback_url(&s.config, method);
    let tokens = exchange(&s.login, p, &code, &redirect_uri, &st.verifier).await;
    let verified = match (method, &tokens) {
        (_, Err(e)) => Err(e.clone()),
        (Method::Google, Ok(t)) => match t.id_token.as_deref() {
            Some(id_token) => google_verified(&s.login, p, id_token, Some(&st.nonce)).await,
            None => Err("no id_token".into()),
        },
        (Method::Github, Ok(t)) => match t.access_token.as_deref() {
            Some(access) => github_verified(&s.login, p, access).await.map_err(|e| e.to_string()),
            None => Err("no access_token".into()),
        },
    };
    let v = match verified {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(provider = method.slug(), error = %e, "sign-in verification failed");
            return bad("The provider's answer could not be verified. Please try again.");
        }
    };
    let tokens = tokens.ok().and_then(|t| ProviderTokens::from_response(method, &t));
    let client = s.config.front.as_ref().and_then(|front| front.kind.client(headers));
    let from = sign_in(method, headers, client.unwrap_or(peer));
    let key = st.invitation.as_deref().and_then(|text| invitation(s, text));
    let admitted = admit(&s.auth.ops, &s.config, method, &v, key.as_ref(), tokens.as_ref(), &from).await;
    let (user, session) = match admitted {
        Ok(Admitted { user, session: Some(session) }) => (user, session),
        // Google gives a refresh token at the first consent only, and nauth holds none that it accepts
        Ok(_) if !st.consent => return start(s, method, Some(&st.next), st.invitation.as_deref(), true),
        Ok(_) => {
            tracing::warn!(provider = method.slug(), "the provider gave no refresh token after consent");
            return bad("The provider did not give what nauth needs to keep you signed in. Please try again.");
        }
        Err(Refused::Op(e)) => {
            tracing::error!(error = %e, "sign-in failed");
            return s.pages.error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in failed",
                "Something went wrong. Please try again.",
            );
        }
        Err(Refused::Busy(e)) => {
            tracing::warn!(provider = method.slug(), error = %e, "an invitation could not be used");
            return busy(s);
        }
        Err(Refused::Invitation) => {
            tracing::info!(provider = method.slug(), "sign-in refused: the invitation does not work");
            return bad_invitation(s);
        }
        Err(e) => {
            tracing::info!(provider = method.slug(), user = %v.user_id, reason = e.reason(), "sign-in refused");
            let not_member = matches!((&e, method), (Refused::NotInvited(_), Method::Github)
                if !s.config.signup_github_orgs.is_empty());
            return if not_member {
                not_a_member(s, p)
            } else {
                s.pages.error(StatusCode::FORBIDDEN, "Not allowed", &e.to_string())
            };
        }
    };
    tracing::Span::current().record("session.id", session.id.as_str());
    tracing::info!(user = %user.id, provider = method.slug(), "signed in");
    let mut r = redirect(&st.next);
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie(crate::headers::COOKIE_NAME, &session.reveal(), secs(s.config.lifetimes.session)),
    );
    r
}

/// A token endpoint's answer. It has no `Debug`, because it holds tokens.
#[derive(Deserialize)]
pub struct TokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
    refresh_token: Option<String>,
    /// seconds until `access_token` expires
    expires_in: Option<i64>,
    error: Option<String>,
}

/// Posts `form` to the provider's token endpoint, and returns the status and the parsed answer, which may hold an
/// error. No answer, or one that is not the JSON of a token endpoint, is `Failure::Unknown`.
async fn token_answer(
    login: &Login,
    p: &Provider,
    form: &[(&str, &str)],
) -> Result<(StatusCode, TokenResponse), Failure> {
    let request = login.http.post(&p.token_url).header(header::ACCEPT, "application/json").form(form);
    let r = login.http.send(request, None).await.map_err(|e| Failure::Unknown(e.to_string()))?;
    let status = r.status();
    let t = r.json().await.map_err(|e| Failure::Unknown(format!("token response ({status}): {e}")))?;
    Ok((status, t))
}

/// Posts `form` to the provider's token endpoint. An answer that says the code or the refresh token is no longer
/// accepted is `Failure::Refused`; no answer, or any other error, is `Failure::Unknown`.
async fn token_request(login: &Login, p: &Provider, form: &[(&str, &str)]) -> Result<TokenResponse, Failure> {
    let (_, t) = token_answer(login, p, form).await?;
    match t.error.as_deref() {
        // Google's and GitHub's words for a code or a refresh token they no longer accept
        Some(e @ ("invalid_grant" | "bad_refresh_token")) => Err(Failure::Refused(format!("token endpoint: {e}"))),
        Some(e) => Err(Failure::Unknown(format!("token endpoint: {e}"))),
        None => Ok(t),
    }
}

/// Tests a provider's client id and secret for `nauth check`, by sending its token endpoint an authorization code
/// that it never issued. A provider that accepts the client answers that the code is wrong.
/// `Failure::Refused` is a client id or secret the provider does not accept, and `Failure::Unknown` any other
/// answer or none.
pub async fn check_client(login: &Login, p: &Provider, method: Method, redirect_uri: &str) -> Result<(), Failure> {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", "nauth-check"),
        ("redirect_uri", redirect_uri),
        ("client_id", &p.client_id),
        ("client_secret", &p.client_secret),
    ];
    let (status, t) = token_answer(login, p, &form).await?;
    match (method, t.error.as_deref()) {
        (Method::Google, Some("invalid_grant")) | (Method::Github, Some("bad_verification_code")) => Ok(()),
        (Method::Google, Some(e @ "invalid_client")) | (Method::Github, Some(e @ "incorrect_client_credentials")) => {
            Err(Failure::Refused(e.to_string()))
        }
        // GitHub's answer to a client id that no app has
        (Method::Github, Some(_)) if status == StatusCode::NOT_FOUND => {
            Err(Failure::Refused("no app has this client id".into()))
        }
        (_, Some(e)) => Err(Failure::Unknown(format!("token endpoint: {e}"))),
        (_, None) => Err(Failure::Unknown(format!("token endpoint: {status} with no error"))),
    }
}

/// Exchanges an authorization code for tokens at the provider's token endpoint, sending the client secret and
/// the PKCE verifier.
async fn exchange(
    login: &Login,
    p: &Provider,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<TokenResponse, String> {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", &p.client_id),
        ("client_secret", &p.client_secret),
        ("code_verifier", verifier),
    ];
    token_request(login, p, &form).await.map_err(|e| e.to_string())
}

/// Uses a refresh token at the provider's token endpoint.
async fn refresh(login: &Login, p: &Provider, refresh_token: &str) -> Result<TokenResponse, Failure> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", &p.client_id),
        ("client_secret", &p.client_secret),
    ];
    token_request(login, p, &form).await
}

#[derive(Deserialize)]
struct GoogleClaims {
    sub: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    hd: Option<String>,
    nonce: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    picture: Option<String>,
}

/// Verifies a Google ID token: its signature against Google's keys, its issuer, audience and expiry, and its
/// nonce against `nonce`, the one in the sign-in cookie. An ID token from a refresh has no nonce, and `nonce` is
/// then `None`.
async fn google_verified(login: &Login, p: &Provider, id_token: &str, nonce: Option<&str>) -> Result<Verified, String> {
    let header = crate::jwt::decode_header(id_token)?;
    if header.alg != "RS256" {
        return Err(format!("unexpected algorithm {:?}", header.alg));
    }
    let kid = header.kid.ok_or("no kid")?;
    let jwk = login.google_keys.find(&login.http, &p.keys_url, &kid).await?;
    let (Some(n), Some(e)) = (jwk["n"].as_str(), jwk["e"].as_str()) else { return Err("bad key".into()) };
    // Google uses both spellings of its issuer
    let bare = p.issuer.trim_start_matches("https://");
    let expect = crate::jwt::Expect { issuers: &[p.issuer.as_str(), bare], audiences: &[&p.client_id], leeway: 60 };
    let claims = crate::jwt::verify(id_token, n, e, &expect, now())?;
    let c: GoogleClaims = serde_json::from_value(claims).map_err(|e| format!("the ID token's claims: {e}"))?;
    if nonce.is_some_and(|want| !c.nonce.as_deref().is_some_and(|n| crate::crypto::eq(n, want))) {
        return Err("nonce mismatch".into());
    }
    let sub = c.sub.ok_or("no sub")?;
    Ok(Verified {
        user_id: user_id(Method::Google, &sub).ok_or("the sub is not one that Google gives")?,
        email: c.email.ok_or("no email")?,
        email_verified: c.email_verified,
        hd: c.hd,
        name: c.name,
        given_name: c.given_name,
        family_name: c.family_name,
        picture: c.picture,
        github_orgs: None,
    })
}

#[derive(Deserialize)]
struct GithubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

#[derive(Deserialize)]
struct GithubUser {
    /// the account's permanent id
    id: u64,
    name: Option<String>,
    login: Option<String>,
    avatar_url: Option<String>,
}

/// An item of `/user/memberships/orgs`.
#[derive(Deserialize)]
struct GithubMembership {
    state: String,
    organization: GithubOrg,
}

/// An organization: an item of `/users/{login}/orgs`, and part of a [`GithubMembership`].
#[derive(Deserialize)]
struct GithubOrg {
    login: String,
}

/// Whether `login` can go into the path of a request to GitHub: letters, digits, `-` and `_`, which is every
/// character of a GitHub login, including the `_` of an Enterprise Managed User.
fn login_for_path(login: &str) -> bool {
    (1..=100).contains(&login.len()) && login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// How many memberships GitHub returns in one page, and how many pages [`github_verified`] reads before it gives up.
const ORGS_PER_PAGE: usize = 100;
const ORGS_PAGES: usize = 10;

/// Whether a GitHub API answer that is not a success refuses the token: a 401 for one that GitHub no longer accepts,
/// or a 403 for what the token may not read. A 403 is also GitHub's answer to too many requests, which has a
/// `Retry-After` header, no requests left in `X-RateLimit-Remaining`, or only a message that names the rate limit or,
/// in GitHub's older words, abuse detection.
/// Every other status says nothing about the person.
fn github_refuses(status: StatusCode, headers: &HeaderMap, body: &str) -> bool {
    let named = || {
        let body = body.to_ascii_lowercase();
        ["rate limit", "abuse detection"].iter().any(|words| body.contains(words))
    };
    let limited = || {
        headers.contains_key(header::RETRY_AFTER)
            || headers.get("x-ratelimit-remaining").is_some_and(|left| left == "0")
            || named()
    };
    status == StatusCode::UNAUTHORIZED || (status == StatusCode::FORBIDDEN && !limited())
}

/// Reads what GitHub says about the account that `token` is for: the primary email from `/user/emails`, and the
/// permanent id, the name and the avatar from `/user`. With `login.github.read_orgs`, also the person's organizations:
/// `all` reads the active memberships from `/user/memberships/orgs`, and `public` the public ones from
/// `/users/{login}/orgs`, which needs `/user` for the login. Requests that do not need each other's answer are sent
/// together. A failure of any of them is an error.
async fn github_verified(login: &Login, p: &Provider, token: &str) -> Result<Verified, Failure> {
    let api = p.api_url.trim_end_matches('/');
    let get = async |path: &str| {
        let request = login
            .http
            .get(&format!("{api}{path}"))
            .bearer_auth(token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28");
        // the span does not name the person
        let shown = path.starts_with("/users/").then_some("/users/{login}/orgs");
        // nor does the error, which would have the URL
        let sent = login.http.send(request, shown).await;
        let r = sent.map_err(|e| Failure::Unknown(e.without_url().to_string()))?;
        let why = format!("GitHub answered {} to {}", r.status(), shown.unwrap_or(path));
        if r.status().is_success() {
            Ok(r)
        } else {
            let (status, headers) = (r.status(), r.headers().clone());
            // only the meaning of a 403 depends on the body, and one that cannot be read may be a rate limit
            let body = if status == StatusCode::FORBIDDEN { r.text().await } else { Ok(String::new()) };
            let refused = body.is_ok_and(|body| github_refuses(status, &headers, &body));
            Err(if refused { Failure::Refused(why) } else { Failure::Unknown(why) })
        }
    };
    let unknown = |e: reqwest::Error| Failure::Unknown(e.without_url().to_string());
    let read_primary = async {
        let emails: Vec<GithubEmail> = get("/user/emails").await?.json().await.map_err(unknown)?;
        // only the verified primary address counts
        emails.into_iter().find(|e| e.primary).ok_or_else(|| Failure::Refused("no primary email".into()))
    };
    let read_user = async || -> Result<GithubUser, Failure> { get("/user").await?.json().await.map_err(unknown) };
    // `list` is the path of the list to read, up to its page parameters
    let read_orgs = async |list: &str| {
        let mut orgs = Vec::new();
        for page in 1..=ORGS_PAGES {
            let body =
                get(&format!("{list}per_page={ORGS_PER_PAGE}&page={page}")).await?.bytes().await.map_err(unknown)?;
            let bad = |e: serde_json::Error| Failure::Unknown(e.to_string());
            let (count, names): (usize, Vec<String>) = if p.read_orgs == ReadOrgs::All {
                let items: Vec<GithubMembership> = serde_json::from_slice(&body).map_err(bad)?;
                (items.len(), items.into_iter().filter(|m| m.state == "active").map(|m| m.organization.login).collect())
            } else {
                let items: Vec<GithubOrg> = serde_json::from_slice(&body).map_err(bad)?;
                (items.len(), items.into_iter().map(|org| org.login).collect())
            };
            let full = count >= ORGS_PER_PAGE;
            orgs.extend(names.iter().map(|name| name.to_ascii_lowercase()));
            if !full {
                break;
            }
            if page == ORGS_PAGES {
                return Err(Failure::Refused("more organizations than nauth reads".into()));
            }
        }
        orgs.sort();
        orgs.dedup();
        Ok(orgs)
    };
    let read_account = async {
        match p.read_orgs {
            ReadOrgs::Off => Ok((read_user().await?, None)),
            ReadOrgs::All => {
                let (user, orgs) = join(read_user(), read_orgs("/user/memberships/orgs?state=active&")).await;
                Ok((user?, Some(orgs?)))
            }
            ReadOrgs::Public => {
                // GitHub lists only public memberships here, whatever the token; the login is the token's own account
                let user = read_user().await?;
                let Some(name) = user.login.as_deref().filter(|name| login_for_path(name)) else {
                    return Err(Failure::Refused("GitHub did not return the account's login".into()));
                };
                let orgs = read_orgs(&format!("/users/{name}/orgs?")).await?;
                Ok((user, Some(orgs)))
            }
        }
    };
    let (primary, account) = join(read_primary, read_account).await;
    // the email first: when both failed, which failure counts does not depend on which answer came first
    let primary = primary?;
    let (user, github_orgs) = account?;
    let id = user_id(Method::Github, &user.id.to_string());
    Ok(Verified {
        user_id: id.ok_or_else(|| Failure::Unknown("GitHub did not return the account's id".into()))?,
        email: primary.email,
        email_verified: primary.verified,
        hd: None,
        name: user.name.or(user.login),
        given_name: None,
        family_name: None,
        picture: user.avatar_url,
        github_orgs,
    })
}

/// The page for a person refused because GitHub listed none of `signup.github_orgs` for them. It names those
/// organizations only with `signup.show_organizations`, and links to where the person can change what GitHub lists:
/// the application's page in their GitHub settings, since GitHub offers "Grant" only at the first sign-in.
fn not_a_member(s: &Shared, p: &Provider) -> Response<Body> {
    let which = if s.config.signup_show_organizations {
        format!(" ({})", any_of(&s.config.signup_github_orgs))
    } else {
        String::new()
    };
    let (advice, text, url) = if p.read_orgs == ReadOrgs::Public {
        (
            "make your membership public on the required organization's People page, then try again.",
            "Your organizations on GitHub",
            "https://github.com/settings/organizations".to_string(),
        )
    } else {
        (
            "try again and click Grant next to the required organization.",
            "Grant access on GitHub",
            format!("https://github.com/settings/connections/applications/{}", p.client_id),
        )
    };
    let message = format!(
        "GitHub didn't show that you belong to an organization that can sign in here{which}. \
         If you're a member, {advice}"
    );
    // nothing here needs escaping: the names are letters, digits and hyphens, which the configuration checks
    let message = minijinja::Value::from_safe_string(message);
    s.pages.error_with_link(StatusCode::FORBIDDEN, "Not allowed", &message, (text, &url))
}

/// `names` as HTML that offers a choice, each in a `<code>`: `a`, `a or b`, `a, b or c`. The names are not escaped.
fn any_of(names: &[String]) -> String {
    let names: Vec<String> = names.iter().map(|name| format!("<code>{name}</code>")).collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// Whether asking with these tokens starts by using the refresh token: GitHub's access token has expired, or
/// does within a minute. GitHub accepts a refresh token once, so only one instance may do this.
pub fn access_expired(tokens: &ProviderTokens) -> bool {
    tokens.refresh.is_some() && tokens.access_expires.is_some_and(|at| at <= now().saturating_add(60))
}

/// The tokens to ask a provider with, after [`renew`].
pub struct Renewed {
    pub tokens: ProviderTokens,
    /// `tokens` holds new ones, which the caller must keep: the provider may no longer accept the ones before
    pub replaced: bool,
    /// Google: the ID token that came with the refresh
    id_token: Option<String>,
}

/// The first step of asking a provider about the person behind a link: uses the refresh token kept at their
/// sign-in. Google's is always used, for the ID token that comes back; GitHub's only when the access token has
/// expired.
pub async fn renew(login: &Login, p: &Provider, method: Method, tokens: ProviderTokens) -> Result<Renewed, Failure> {
    match (method, tokens.refresh.as_deref()) {
        (Method::Google, None) => Err(Failure::Refused("no refresh token is kept".into())),
        (Method::Google, Some(refresh_token)) => {
            let t = refresh(login, p, refresh_token).await?;
            // Google keeps the refresh token as it is, unless it sends another
            let replaced = t.refresh_token.is_some();
            let refresh = t.refresh_token.or(tokens.refresh);
            Ok(Renewed { tokens: ProviderTokens { refresh, ..tokens }, replaced, id_token: t.id_token })
        }
        (Method::Github, Some(refresh_token)) if access_expired(&tokens) => {
            let t = refresh(login, p, refresh_token).await?;
            let tokens = ProviderTokens::from_response(method, &t)
                .ok_or_else(|| Failure::Unknown("the refresh gave no access_token".into()))?;
            Ok(Renewed { tokens, replaced: true, id_token: None })
        }
        (Method::Github, _) => Ok(Renewed { tokens, replaced: false, id_token: None }),
    }
}

/// The second step: what the provider says about the person now. Google: the ID token that [`renew`] got. GitHub:
/// the account, read as at sign-in.
pub async fn read_person(login: &Login, p: &Provider, method: Method, renewed: &Renewed) -> Result<Verified, Failure> {
    match method {
        Method::Google => match renewed.id_token.as_deref() {
            Some(id_token) => google_verified(login, p, id_token, None).await.map_err(Failure::Unknown),
            None => Err(Failure::Unknown("the refresh gave no id_token".into())),
        },
        Method::Github => match renewed.tokens.access.as_deref() {
            Some(access) => github_verified(login, p, access).await,
            None => Err(Failure::Refused("no access token is kept".into())),
        },
    }
}

/// `POST {prefix}/logout`: revokes the session in the cookie, deletes the cookie and redirects (303) to the sign-in
/// page, which then says that the person has signed out.
/// 403 unless the request comes from one of this site's own pages. 503 when the session could not be revoked, and the
/// browser then keeps the cookie, with which the person can try again.
pub async fn logout(State(s): State<Shared>, headers: HeaderMap) -> Response<Body> {
    if !same_origin(&headers, &s.config.site.origin) {
        return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", "Signing out must come from this site.");
    }
    if let Some(k) = crate::headers::session_cookie(&headers).and_then(|k| Key::parse(&k))
        && k.kind == Kind::Session
    {
        // only the holder of the session can end it: `end_session` checks the secret
        match crate::gateway::credentials::end_session(&s.auth.ops, &k).await {
            Ok(Some(user)) => {
                tracing::Span::current().record("session.id", k.id.as_str());
                tracing::info!(user, "signed out");
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, "ending a session failed");
                return s.pages.error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Not signed out",
                    "Something went wrong, and you are still signed in. Please try again.",
                );
            }
        }
    }
    let mut r = redirect(&format!("{}?{SIGNED_OUT}", s.config.paths.login()));
    // 303, so that the browser follows the POST with a GET
    *r.status_mut() = StatusCode::SEE_OTHER;
    r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(crate::gateway::auth::CLEAR_COOKIE));
    r
}

/// A [`Login`] in an `Arc`, as [`crate::gateway::router::Shared`] holds it.
pub fn shared_login(http: Http) -> Arc<Login> {
    Arc::new(Login::new(http))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_choice_of_organizations() {
        let html = |names: &[&str]| any_of(&names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>());
        assert_eq!(html(&["a"]), "<code>a</code>");
        assert_eq!(html(&["a", "b"]), "<code>a</code> or <code>b</code>");
        assert_eq!(html(&["a", "b", "c"]), "<code>a</code>, <code>b</code> or <code>c</code>");
    }

    /// Operations on an empty store, an invitation, and the user that Google's account 1 has with `invitation`.
    async fn invited(uses: u32) -> (Ops, Key, NewUser) {
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let ops = Ops::new(crate::store::Store::memory(), secrets);
        let by = crate::gateway::manage::CreatedBy { id: "0".into(), name: "ops".into() };
        let key = Key::parse(&ops.create_invitation(Some(uses), None, by).await.unwrap().key).unwrap();
        let new = NewUser { id: "google:1".into(), email: "ada@example.com".into(), ..NewUser::default() };
        (ops, key, new)
    }

    /// A use that is taken for a user admits only them: not a user with the same id who was created since.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn a_use_is_for_the_user_it_was_taken_for() {
        let (ops, key, new) = invited(1).await;
        let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
        let env = crate::config::Env::from_map(std::collections::BTreeMap::new());
        let config = Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
        ops.create_user(new.clone()).await.unwrap();
        let read = ops.store.get_fresh::<User>(&User::path("google:1")).await.unwrap().unwrap();
        ops.delete_user("google:1").await.unwrap();
        let replaces = ops.store.get_fresh::<User>(&User::path("google:1")).await.unwrap().map(|(_, version)| version);
        let second = ops.create_user(NewUser { replaces, ..new }).await.unwrap();
        let v = Verified { user_id: "google:1".into(), ..Verified::default() };
        let from = SignIn::default();
        let email = "ada@example.com".to_string();
        let a = Arrival {
            method: Method::Google,
            v: &v,
            email,
            passes: false,
            invitation: Some(&key),
            tokens: None,
            from: &from,
        };
        assert!(matches!(readmit(&ops, &config, &a, read).await, Err(Refused::Invitation)));
        let now = ops.current_user("google:1").await.unwrap();
        assert_eq!(now.invitation, None);
        // the rule does not admit the second user either, which ends what they hold
        assert_ne!(now.record, second.record);
        assert!(now.link.is_some_and(|link| link.refused));
    }

    /// An OAuth error code is logged as it is, and any other text as `invalid`.
    #[test]
    fn only_an_error_code_is_logged() {
        let longest = "e".repeat(64);
        for code in ["access_denied", "temporarily_unavailable", "a b!#[]~", "", longest.as_str()] {
            assert_eq!(logged_error(code), code);
        }
        let too_long = "e".repeat(65);
        for text in [too_long.as_str(), "a\"b", "a\\b", "a\nb", "a\u{7f}b", "a\u{1f}", "\u{e9}t\u{e9}", "tab\there"] {
            assert_eq!(logged_error(text), "invalid", "{text:?}");
        }
    }

    /// The reason for the log never has the person's address, which the message on the page has.
    #[test]
    fn a_refusal_is_logged_without_the_address() {
        let refused = Refused::NotInvited("ada@example.com".into());
        assert!(refused.to_string().contains("ada@example.com"));
        assert_eq!(refused.reason(), "signup.mode does not admit the person, who has no invitation");
        let busy = Refused::Busy(OpError::Conflict("ada@example.com".into()));
        let failed = Refused::Op(OpError::Conflict("ada@example.com".into()));
        let all = [refused, Refused::Invitation, busy, Refused::Inactive, Refused::Unverified("Google"), failed];
        let reasons: std::collections::BTreeSet<&str> = all.iter().map(Refused::reason).collect();
        assert_eq!(reasons.len(), all.len(), "each refusal has a reason of its own");
        assert!(reasons.iter().all(|reason| !reason.contains('@')));
    }

    /// The notice needs a parameter named `signed_out`; the name in a value or in part of a name is not one.
    #[test]
    fn signed_out_notice() {
        for yes in ["signed_out", "signed_out=", "signed_out=<script>", "next=%2F&signed_out", "signed%5Fout=1"] {
            assert_eq!(notice(Some(yes)), Some("You have signed out."), "{yes}");
        }
        assert_eq!(notice(None), None);
        for no in ["", "next=signed_out", "next=%2Fx%3Fsigned_out", "signed_out2", "xsigned_out=1", "Signed_Out"] {
            assert_eq!(notice(Some(no)), None, "{no}");
        }
    }

    #[test]
    fn start_link_expires_after_its_last_second() {
        let link = StartLink { next: "/".into(), exp: 100 };
        assert_eq!([99, 100, 101].map(|at| link.expired(at)), [false, false, true]);
    }

    #[test]
    fn next_only_local_paths() {
        let paths = crate::config::Paths::default();
        let safe_next = |n| safe_next(n, &paths);
        assert_eq!(safe_next(Some("/a/b?c=1")), "/a/b?c=1");
        assert_eq!(safe_next(Some("/")), "/");
        for bad in [
            "https://evil.com",
            "//evil.com",
            "/\\evil.com",
            "/a\\b",
            "evil.com",
            "/../x",
            "/a//b",
            "/auth/static/nauth.css",
            "/.well-known/jwks.json",
            "/auth/login/oauth/token",
            "/auth/login",
            "/auth/login/google",
            "/auth/admin/tokens",
            "/auth/logout",
            "/auth/login/oauth/authorize/x",
            "/x\n",
            "/a?b\\c",
            "/a?b\tc",
            "",
            "javascript:alert(1)",
            // forms that passed the same check in other products in 2026
            "///evil.com",
            "////evil.com",
            "\\/evil.com",
            "\\\\evil.com",
            "/%5Cevil.com/",
            "/../\\evil.com",
            "/a/../\\evil.com",
            "/.//evil.com",
            "/.;//evil.com",
            "./x",
            "/\t/evil.com",
            "/%09/evil.com",
            "/\\\tevil.com",
            "/\r/evil.com",
            "/%0d%0aSet-Cookie:a=b",
            "http:evil.com",
            "http:///evil.com",
            "/%252Fevil.com/",
            "/%2F/evil.com",
            "//evil.com/%2e%2e/x",
            "https://site@evil.com/",
            "@evil.com",
            "https://evil.com\\@site/",
            " //evil.com",
            "\t//evil.com",
            "JaVaScript:alert(1)",
            "data:text/html,x",
            "/x\u{7f}",
        ] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad:?}");
        }
        assert_eq!(safe_next(None), "/");
        assert_eq!(
            safe_next(Some("/auth/login/oauth/authorize?client_id=x")),
            "/auth/login/oauth/authorize?client_id=x"
        );
        // nauth has nothing under /.nauth, so it is the application's
        assert_eq!(safe_next(Some("/.nauth/x")), "/.nauth/x");
    }

    #[test]
    fn cookies_that_browsers_keep() {
        let of = |len: usize| HeaderValue::from_str(&"a".repeat(len)).unwrap();
        assert!(!too_long(&of(4096)));
        assert!(too_long(&of(4097)));
    }

    #[test]
    fn page_loads() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            pairs.iter().map(|(k, v)| (http::HeaderName::from_static(k), HeaderValue::from_static(v))).collect()
        };
        let loads: [&[(&str, &str)]; 4] = [
            &[],
            &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")],
            &[("sec-fetch-mode", "navigate")],
            &[("sec-fetch-dest", "document")],
        ];
        for pairs in loads {
            assert!(page_load(&h(pairs)), "{pairs:?}");
        }
        let scripts: [&[(&str, &str)]; 6] = [
            &[("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")],
            &[("sec-fetch-mode", "same-origin"), ("sec-fetch-dest", "empty")],
            &[("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "document")],
            &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")],
            &[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "empty")],
            &[("sec-fetch-dest", "empty")],
        ];
        for pairs in scripts {
            assert!(!page_load(&h(pairs)), "{pairs:?}");
        }
    }

    /// Only a 401, and a 403 with no sign of a rate limit, is GitHub's refusal.
    #[test]
    fn github_answers() {
        let with = |name: &'static str, value: &'static str| {
            HeaderMap::from_iter([(http::HeaderName::from_static(name), HeaderValue::from_static(value))])
        };
        let none = HeaderMap::new();
        for status in [302, 400, 404, 408, 410, 422, 429, 451, 500, 502] {
            assert!(!github_refuses(StatusCode::from_u16(status).unwrap(), &none, ""), "{status}");
        }
        assert!(!github_refuses(StatusCode::FORBIDDEN, &with("retry-after", "60"), ""));
        assert!(!github_refuses(StatusCode::FORBIDDEN, &with("x-ratelimit-remaining", "0"), ""));
        for message in [
            "You have exceeded a secondary rate limit.",
            "API Rate Limit exceeded for user ID 1.",
            "You have triggered an abuse detection mechanism.",
        ] {
            assert!(!github_refuses(StatusCode::FORBIDDEN, &none, message), "{message}");
        }
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            assert!(github_refuses(status, &none, "Resource not accessible"), "{status}");
            assert!(github_refuses(status, &with("x-ratelimit-remaining", "4999"), ""), "{status}");
        }
        // a rate limit is not a 401, so the token is refused whatever else the answer says
        assert!(github_refuses(StatusCode::UNAUTHORIZED, &with("x-ratelimit-remaining", "0"), "rate limit"));
    }

    #[test]
    fn same_origin_rules() {
        let mut h = HeaderMap::new();
        assert!(!same_origin(&h, "https://a.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://a.com"));
        assert!(same_origin(&h, "https://a.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.com"));
        assert!(!same_origin(&h, "https://a.com"));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://a.com"));
        assert!(!same_origin(&h, "https://a.com"), "fetch metadata wins over Origin");
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(same_origin(&h, "https://a.com"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(!same_origin(&h, "https://a.com"));
    }
}
