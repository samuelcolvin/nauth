//! Browser sign-in with Google (OpenID Connect) or GitHub (OAuth), and sign-out.
//!
//! [`start`] redirects to the provider with a `state`, a nonce and a PKCE challenge, and keeps them in an
//! encrypted cookie for 10 minutes. [`callback`] exchanges the code and verifies who the person is, and [`admit`]
//! decides whether they may sign in: an existing active user may, and a new person only as `signup.mode` allows.
//! A sign-in that succeeds creates a session key and sets it as the `__Host-nauth` cookie.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Query, RawQuery, State};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::{Config, Provider, ReadOrgs, SignupMode};
use crate::crypto::{Purpose, pkce_challenge, random_token};
use crate::endpoints::Shared;
use crate::keys::{Key, Kind};
use crate::model::{Cred, User, now, secs};
use crate::ops::{NewUser, OpError, Ops};

pub const SIGNIN_COOKIE: &str = "__Host-nauth-signin";
const SIGNIN_TTL: i64 = 600;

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
    fn slug(self) -> &'static str {
        match self {
            Method::Google => "google",
            Method::Github => "github",
        }
    }
}

/// What a sign-in carries between the redirect out and the callback: in an encrypted cookie, so nothing is
/// written to the store until a sign-in succeeds.
#[derive(Debug, Serialize, Deserialize)]
struct SignInState {
    method: Method,
    state: String,
    nonce: String,
    verifier: String,
    next: String,
    exp: i64,
}

/// What a provider says about the person.
#[derive(Debug, Clone, Default)]
pub struct Verified {
    pub email: String,
    pub email_verified: bool,
    /// Google's Workspace domain claim
    pub hd: Option<String>,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    /// the GitHub organisations the person is an active member of, lowercased and sorted; `None` when the
    /// sign-in did not read them
    pub github_orgs: Option<Vec<String>>,
}

#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("{0} is not allowed to sign in to this site. Ask its administrator to add you.")]
    NotInvited(String),
    #[error("This account has been deactivated.")]
    Inactive,
    #[error("Your email address is not verified with {0}.")]
    Unverified(&'static str),
    #[error(transparent)]
    Op(#[from] OpError),
}

/// Decides whether a verified person may sign in, creating them when the sign-up mode allows.
///
/// Refuses an email the provider has not verified, an inactive user, and a new person that `signup.mode` does not
/// admit: `invite` admits none, `organizations` a Google Workspace account in `signup.domains` or a GitHub member of
/// an organisation in `signup.github_orgs`, and `open` anyone.
/// A user that an earlier sign-in created must pass the same rule again, or is refused; one an admin added is not
/// asked. An existing user's missing name and picture are filled in from the provider, and their GitHub
/// organisations are replaced by the ones this sign-in read, also when the sign-in is then refused.
pub async fn admit(ops: &Ops, config: &Config, method: Method, v: &Verified) -> Result<User, Refused> {
    if !v.email_verified {
        return Err(Refused::Unverified(method.name()));
    }
    let email = crate::ops::normalise_email(&v.email)?;
    let domain_ok = method == Method::Google
        && v.hd.as_deref().is_some_and(|hd| {
            // hd is Google's assertion of the Workspace; the email must also be in it
            let hd = hd.to_ascii_lowercase();
            config.signup_domains.iter().any(|d| d.eq_ignore_ascii_case(&hd))
                && email.strip_suffix(hd.as_str()).is_some_and(|local| local.ends_with('@'))
        });
    let org_ok = method == Method::Github
        && v.github_orgs.iter().flatten().any(|org| config.signup_github_orgs.iter().any(|o| o == org));
    // whether `signup.mode` admits this sign-in: asked of a new person, and of a user that a sign-in created
    let passes = match config.signup_mode {
        SignupMode::Invite => false,
        SignupMode::Organizations => domain_ok || org_ok,
        SignupMode::Open => true,
    };
    if let Some(user) = ops.user_by_email(&email).await? {
        if !user.active {
            return Err(Refused::Inactive);
        }
        let stale = (user.name.is_none() && v.name.is_some())
            || (user.picture.is_none() && v.picture.is_some())
            || (v.github_orgs.is_some() && user.github_orgs != v.github_orgs);
        let user = if stale {
            // fill in what the user record lacks; never overwrite what an admin set
            let v = v.clone();
            let filled = ops
                .update_user(&user.id, move |u| {
                    u.name = u.name.take().or(v.name);
                    u.given_name = u.given_name.take().or(v.given_name);
                    u.family_name = u.family_name.take().or(v.family_name);
                    u.picture = u.picture.take().or(v.picture);
                    // the provider is the only source of these, so the newest reading replaces the last
                    u.github_orgs = v.github_orgs.or(u.github_orgs.take());
                    Ok(())
                })
                .await;
            match filled {
                // `update_user` read the record from the store, and the user may have been deactivated since
                // this instance cached them
                Ok(current) if !current.active => return Err(Refused::Inactive),
                Ok(current) => current,
                Err(_) => user,
            }
        } else {
            user
        };
        // The rule that let a sign-in create this user must hold at every later sign-in, so that leaving the
        // organisation or the domain ends their access. A user an admin added needs no rule.
        return if user.signed_up && !passes { Err(Refused::NotInvited(email)) } else { Ok(user) };
    }
    if !passes {
        return Err(Refused::NotInvited(email));
    }
    let new = NewUser {
        email: email.clone(),
        name: v.name.clone(),
        given_name: v.given_name.clone(),
        family_name: v.family_name.clone(),
        picture: v.picture.clone(),
        github_orgs: v.github_orgs.clone(),
        signed_up: true,
        active: true,
    };
    match ops.create_user(new).await {
        Ok(u) => Ok(u),
        // Two first sign-ins at once: the other one created the user. Or the user was added elsewhere while this
        // instance still remembered the address as unknown, and that user may be inactive.
        Err(OpError::Conflict(_)) => ops.user_by_email(&email).await?.filter(|u| u.active).ok_or(Refused::Inactive),
        Err(e) => Err(e.into()),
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
            && (!paths.is_reserved(path) || path.strip_prefix(paths.oauth().as_str()) == Some("/authorize"))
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
    async fn find(&self, http: &reqwest::Client, url: &str, kid: &str) -> Result<serde_json::Value, String> {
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
            .get(url)
            .send()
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
    pub http: reqwest::Client,
    pub google_keys: GoogleKeys,
}

impl Login {
    /// The state sign-in needs: the outbound HTTP client and Google's keys.
    pub fn new(http: reqwest::Client) -> Self {
        Self { http, google_keys: GoogleKeys::new() }
    }
}

/// The configuration of a sign-in method, or `None` if it is not configured.
fn provider(config: &Config, m: Method) -> Option<&Provider> {
    match m {
        Method::Google => config.google.as_ref(),
        Method::Github => config.github.as_ref(),
    }
}

#[derive(Deserialize)]
pub struct NextQuery {
    next: Option<String>,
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

/// `GET {paths.login}`: the sign-in page, or straight on when already signed in. After [`logout`] the page says
/// that the person has signed out.
pub async fn page(
    State(s): State<Shared>,
    Query(q): Query<NextQuery>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response<Body> {
    let next = safe_next(q.next.as_deref(), &s.config.paths);
    if let Some(k) = crate::headers::session_cookie(&headers)
        && s.auth.check(&k, crate::auth::Source::Cookie, "/", &http::Method::GET).await.is_some()
    {
        redirect(next)
    } else {
        let done = notice(raw.as_deref());
        login_page(&s, next, done, done.is_some(), StatusCode::OK)
    }
}

/// The sign-in page, with a link for each configured provider and an optional message.
///
/// # Arguments
/// * `message` - the notice above the buttons
/// * `done` - whether the message reports something that worked (`role="status"`) and not a refusal (`alert`)
fn login_page(s: &Shared, next: &str, message: Option<&str>, done: bool, status: StatusCode) -> Response<Body> {
    let providers: Vec<_> = [Method::Google, Method::Github]
        .into_iter()
        .filter(|m| provider(&s.config, *m).is_some())
        .map(|m| crate::pages::Provider {
            name: m.name(),
            url: form_url(&format!("{}/{}", s.config.paths.login, m.slug()), &[("next", next)]),
        })
        .collect();
    let providers = minijinja::Value::from(minijinja::value::Serde(providers));
    s.pages.page(status, "login.html", minijinja::context! { providers, message => message.unwrap_or(""), done })
}

/// `GET {paths.login}/{google,github}`: redirects to the provider's authorization page.
/// The `state`, the nonce, the PKCE verifier and `next` are set in an encrypted cookie that lasts 10 minutes.
pub fn start(s: &Shared, method: Method, next: Option<&str>) -> Response<Body> {
    let Some(p) = provider(&s.config, method) else {
        return s.pages.error(StatusCode::NOT_FOUND, "Not available", "That sign-in method is not configured.");
    };
    let (Ok(state), Ok(nonce), Ok(verifier)) = (random_token(), random_token(), random_token()) else {
        return crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let st = SignInState {
        method,
        state,
        nonce,
        verifier,
        next: safe_next(next, &s.config.paths).to_string(),
        exp: now() + SIGNIN_TTL,
    };
    let Ok(sealed) =
        s.auth.ops.secrets.encrypt(Purpose::SignInState, SIGNIN_COOKIE, &serde_json::to_vec(&st).unwrap_or_default())
    else {
        return crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let redirect_uri = s.config.site.url(&format!("{}/{}/callback", s.config.paths.login, method.slug()));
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
            ];
            // without `prompt`, Google asks nothing of a person with one account who has signed in here before
            if p.select_account {
                params.push(("prompt", "select_account"));
            }
            form_url(&p.authorize_url, &params)
        }
        Method::Github => form_url(
            &p.authorize_url,
            &[
                ("client_id", &p.client_id),
                ("redirect_uri", &redirect_uri),
                // read:org is what lets `github` list every organisation; the public ones need no scope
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
    r.headers_mut().append(header::SET_COOKIE, cookie(SIGNIN_COOKIE, &sealed, SIGNIN_TTL));
    r
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET {paths.login}/{google,github}/callback`: finishes the sign-in, and deletes the sign-in cookie whether or
/// not it succeeded.
pub async fn callback(s: &Shared, method: Method, q: Callback, headers: &HeaderMap) -> Response<Body> {
    let mut resp = callback_inner(s, method, q, headers).await;
    // the sign-in state is used once, whatever happened
    resp.headers_mut().append(header::SET_COOKIE, cookie(SIGNIN_COOKIE, "", 0));
    resp
}

/// Checks the sign-in cookie against `state`, exchanges the code, verifies the person, admits them, creates a
/// session and redirects to `next` with the session cookie. Any failure gives an error page instead.
async fn callback_inner(s: &Shared, method: Method, q: Callback, headers: &HeaderMap) -> Response<Body> {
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
        tracing::info!(provider = method.slug(), error = %e, "the provider refused the sign-in");
        return login_page(s, &st.next, Some("Sign-in was cancelled."), false, StatusCode::OK);
    }
    let Some(code) = q.code else { return bad("The provider sent no code.") };
    let redirect_uri = s.config.site.url(&format!("{}/{}/callback", s.config.paths.login, method.slug()));
    let verified = match method {
        Method::Google => google(s, p, &code, &redirect_uri, &st).await,
        Method::Github => github(s, p, &code, &redirect_uri, &st).await,
    };
    let v = match verified {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(provider = method.slug(), error = %e, "sign-in verification failed");
            return bad("The provider's answer could not be verified. Please try again.");
        }
    };
    let user = match admit(&s.auth.ops, &s.config, method, &v).await {
        Ok(u) => u,
        Err(Refused::Op(e)) => {
            tracing::error!(error = %e, "sign-in failed");
            return s.pages.error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in failed",
                "Something went wrong. Please try again.",
            );
        }
        Err(e) => {
            tracing::info!(provider = method.slug(), reason = %e, "sign-in refused");
            return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", &e.to_string());
        }
    };
    let session = match s
        .auth
        .ops
        .issue(
            Kind::Session,
            Cred { user_id: Some(user.id.clone()), ..Cred::default() },
            Some(s.config.lifetimes.session),
        )
        .await
    {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "creating a session failed");
            return s.pages.error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in failed",
                "Something went wrong. Please try again.",
            );
        }
    };
    tracing::info!(user = %user.id, provider = method.slug(), "signed in");
    let mut r = redirect(&st.next);
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie(crate::headers::COOKIE_NAME, &session.reveal(), secs(s.config.lifetimes.session)),
    );
    r
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
    error: Option<String>,
}

/// Exchanges an authorization code for tokens at the provider's token endpoint, sending the client secret and
/// the PKCE verifier.
async fn exchange(
    s: &Shared,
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
    let r = s
        .login
        .http
        .post(&p.token_url)
        .header(header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status();
    let t: TokenResponse = r.json().await.map_err(|e| format!("token response ({status}): {e}"))?;
    match &t.error {
        Some(e) => Err(format!("token endpoint: {e}")),
        None => Ok(t),
    }
}

#[derive(Deserialize)]
struct GoogleClaims {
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

/// Verifies a Google sign-in. Exchanges the code, then checks the ID token: its signature against Google's
/// keys, its issuer, audience and expiry, and its nonce against the one in the sign-in cookie.
async fn google(
    s: &Shared,
    p: &Provider,
    code: &str,
    redirect_uri: &str,
    st: &SignInState,
) -> Result<Verified, String> {
    let t = exchange(s, p, code, redirect_uri, &st.verifier).await?;
    let id_token = t.id_token.ok_or("no id_token")?;
    let header = crate::jwt::decode_header(&id_token)?;
    if header.alg != "RS256" {
        return Err(format!("unexpected algorithm {:?}", header.alg));
    }
    let kid = header.kid.ok_or("no kid")?;
    let jwk = s.login.google_keys.find(&s.login.http, &p.keys_url, &kid).await?;
    let (Some(n), Some(e)) = (jwk["n"].as_str(), jwk["e"].as_str()) else { return Err("bad key".into()) };
    // Google uses both spellings of its issuer
    let bare = p.issuer.trim_start_matches("https://");
    let expect = crate::jwt::Expect { issuers: &[p.issuer.as_str(), bare], audience: &p.client_id, leeway: 60 };
    let claims = crate::jwt::verify(&id_token, n, e, &expect, now())?;
    let c: GoogleClaims = serde_json::from_value(claims).map_err(|e| format!("the ID token's claims: {e}"))?;
    if !c.nonce.as_deref().is_some_and(|n| crate::crypto::eq(n, &st.nonce)) {
        return Err("nonce mismatch".into());
    }
    Ok(Verified {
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

/// An organisation: an item of `/users/{login}/orgs`, and part of a [`GithubMembership`].
#[derive(Deserialize)]
struct GithubOrg {
    login: String,
}

/// Whether `login` can go into the path of a request to GitHub: letters, digits, `-` and `_`, which is every
/// character of a GitHub login, including the `_` of an Enterprise Managed User.
fn login_for_path(login: &str) -> bool {
    (1..=100).contains(&login.len()) && login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// How many memberships GitHub returns in one page, and how many pages [`github`] reads before it gives up.
const ORGS_PER_PAGE: usize = 100;
const ORGS_PAGES: usize = 10;

/// Verifies a GitHub sign-in. Exchanges the code, then reads the account's primary email from `/user/emails`,
/// and the name and avatar from `/user`. With `login.github.read_orgs`, also reads the person's organisations:
/// `all` reads the active memberships from `/user/memberships/orgs`, and `public` the public ones from
/// `/users/{login}/orgs`. A failure there fails the sign-in.
async fn github(
    s: &Shared,
    p: &Provider,
    code: &str,
    redirect_uri: &str,
    st: &SignInState,
) -> Result<Verified, String> {
    let t = exchange(s, p, code, redirect_uri, &st.verifier).await?;
    let token = t.access_token.ok_or("no access_token")?;
    let api = p.api_url.trim_end_matches('/');
    let get = |path: &str| {
        s.login
            .http
            .get(format!("{api}{path}"))
            .bearer_auth(&token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .send()
    };
    let emails: Vec<GithubEmail> = get("/user/emails")
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    // only the verified primary address counts
    let primary = emails.into_iter().find(|e| e.primary).ok_or("no primary email")?;
    let user: Option<GithubUser> = match get("/user").await {
        Ok(r) if r.status().is_success() => r.json().await.ok(),
        _ => None,
    };
    // the list to read, up to its page parameters
    let list = match p.read_orgs {
        ReadOrgs::Off => None,
        ReadOrgs::All => Some("/user/memberships/orgs?state=active&".to_string()),
        ReadOrgs::Public => {
            // GitHub lists only public memberships here, whatever the token; the login is the token's own account
            let login = user.as_ref().and_then(|u| u.login.as_deref()).filter(|login| login_for_path(login));
            Some(format!("/users/{}/orgs?", login.ok_or("GitHub did not return the account's login")?))
        }
    };
    let github_orgs = if let Some(list) = list {
        let mut orgs = Vec::new();
        for page in 1..=ORGS_PAGES {
            let body = get(&format!("{list}per_page={ORGS_PER_PAGE}&page={page}"))
                .await
                .map_err(|e| e.to_string())?
                .error_for_status()
                .map_err(|e| e.to_string())?
                .bytes()
                .await
                .map_err(|e| e.to_string())?;
            let (count, names): (usize, Vec<String>) = if p.read_orgs == ReadOrgs::All {
                let items: Vec<GithubMembership> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                (items.len(), items.into_iter().filter(|m| m.state == "active").map(|m| m.organization.login).collect())
            } else {
                let items: Vec<GithubOrg> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                (items.len(), items.into_iter().map(|org| org.login).collect())
            };
            let full = count >= ORGS_PER_PAGE;
            orgs.extend(names.iter().map(|name| name.to_ascii_lowercase()));
            if !full {
                break;
            }
            if page == ORGS_PAGES {
                return Err("more organisations than nauth reads".into());
            }
        }
        orgs.sort();
        orgs.dedup();
        Some(orgs)
    } else {
        None
    };
    Ok(Verified {
        email: primary.email,
        email_verified: primary.verified,
        hd: None,
        name: user.as_ref().and_then(|u| u.name.clone().or_else(|| u.login.clone())),
        given_name: None,
        family_name: None,
        picture: user.and_then(|u| u.avatar_url),
        github_orgs,
    })
}

/// `POST {paths.logout}`: revokes the session in the cookie, deletes the cookie and redirects (303) to the sign-in
/// page, which then says that the person has signed out.
/// 403 unless the request comes from one of this site's own pages.
pub async fn logout(State(s): State<Shared>, headers: HeaderMap) -> Response<Body> {
    if !same_origin(&headers, &s.config.site.origin) {
        return s.pages.error(StatusCode::FORBIDDEN, "Not allowed", "Signing out must come from this site.");
    }
    if let Some(k) = crate::headers::session_cookie(&headers).and_then(|k| Key::parse(&k))
        && k.kind == Kind::Session
        && let Some(id) = s.auth.check(&k.reveal(), crate::auth::Source::Cookie, "/", &http::Method::GET).await
    {
        // only the holder of the session can end it: checked above
        if let Err(e) = s.auth.ops.revoke(Kind::Session, &k.id).await {
            tracing::error!(error = %e, "ending a session failed");
        }
        tracing::info!(user = %id.sub(), "signed out");
    }
    let mut r = redirect(&format!("{}?{SIGNED_OUT}", s.config.paths.login));
    // 303, so that the browser follows the POST with a GET
    *r.status_mut() = StatusCode::SEE_OTHER;
    r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(crate::auth::CLEAR_COOKIE));
    r
}

/// A [`Login`] in an `Arc`, as [`crate::endpoints::Shared`] holds it.
pub fn shared_login(http: reqwest::Client) -> Arc<Login> {
    Arc::new(Login::new(http))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        ] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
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
