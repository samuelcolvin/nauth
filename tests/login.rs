//! Signing in with a stubbed Google and GitHub, sessions, the sign-up modes, the pages.

use crate::common;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use axum::extract::{Form, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::*;
use serde_json::{Value, json};

/// What the stub provider will say about the person who signs in next.
#[derive(Clone, Default)]
pub struct Person {
    /// the permanent id of the account, in place of the one that [`id_of`] or [`github_id_of`] derives from `email`
    pub id: Option<String>,
    pub email: String,
    pub verified: bool,
    pub hd: Option<String>,
    /// sign the ID token with a key the JWKS does not list
    pub forge: bool,
    /// put another nonce in the ID token
    pub wrong_nonce: bool,
    /// sign the ID token with a key id the JWKS does not list
    pub unknown_kid: bool,
    /// the GitHub organization memberships, as (login, state)
    pub orgs: Vec<(String, String)>,
    /// answer the request for the memberships with a 500
    pub orgs_fail: bool,
    /// the organizations of `orgs` where the membership is public
    pub public_orgs: Vec<String>,
    /// the login that `/user` gives, in place of `ada`
    pub login: Option<String>,
    /// Google gives no refresh token with the code, as it does for a person who has consented before
    pub no_refresh: bool,
    /// GitHub's access token expires after this many seconds, and comes with a refresh token
    pub expiring: Option<i64>,
    /// Google replaces the refresh token each time it is used, and no longer accepts the one before
    pub rotating: bool,
}

impl Person {
    /// The permanent id of the person's account at the provider.
    fn account(&self, github: bool) -> String {
        let email = self.email.to_ascii_lowercase();
        let user = if github { github_id_of(&email) } else { id_of(&email) };
        self.id.clone().unwrap_or_else(|| user.split_once(':').unwrap().1.to_string())
    }
}

#[derive(Default)]
pub struct IdpState {
    /// code -> (person, nonce, PKCE challenge)
    pub codes: HashMap<String, (Person, String, String)>,
    pub tokens: HashMap<String, Person>,
    /// how many times nauth fetched Google's keys
    pub certs_fetched: usize,
    /// how many pages of GitHub organization memberships nauth fetched
    pub orgs_fetched: usize,
    /// refresh token -> person. A test changes the person, or removes the entry so that the token is refused.
    pub refresh: HashMap<String, Person>,
    /// how many times a refresh token was used
    pub refreshes: usize,
    /// the token endpoint and GitHub's API answer 500
    pub down: bool,
    /// the status and body that GitHub's `/user/emails` answers with, in place of the emails
    pub emails_answer: Option<(u16, &'static str)>,
    /// how many tokens were issued, which numbers the next one
    pub issued: usize,
    /// how many times nauth read GitHub's `/user`
    pub users_fetched: usize,
    /// how long the token endpoint waits before it answers
    pub token_delay: std::time::Duration,
    /// how long GitHub's `/user/emails` waits before it answers
    pub emails_delay: std::time::Duration,
    /// how many requests the token endpoint got, whatever it answered
    pub token_requests: usize,
}

#[derive(Clone)]
pub struct Idp {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<IdpState>>,
}

struct Keys {
    good: RsaKeyPair,
    bad: RsaKeyPair,
}

fn jwk(k: &RsaKeyPair, kid: &str) -> Value {
    let p: PublicKeyComponents<Vec<u8>> = k.public_key().into();
    json!({"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": B64.encode(&p.n), "e": B64.encode(&p.e)})
}

fn sign(k: &RsaKeyPair, kid: &str, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        B64.encode(json!({"alg": "RS256", "kid": kid, "typ": "JWT"}).to_string()),
        B64.encode(claims.to_string())
    );
    let mut sig = vec![0; k.public_modulus_len()];
    k.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
    format!("{input}.{}", B64.encode(sig))
}

fn s256(v: &str) -> String {
    B64.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, v.as_bytes()).as_ref())
}

#[allow(clippy::items_after_statements)]
pub async fn idp() -> Idp {
    let state = Arc::new(Mutex::new(IdpState::default()));
    let keys = Arc::new(Keys {
        good: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
        bad: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
    });
    type S = (Arc<Mutex<IdpState>>, Arc<Keys>);

    async fn certs(State((st, k)): State<S>) -> impl IntoResponse {
        st.lock().unwrap().certs_fetched += 1;
        axum::Json(json!({"keys": [jwk(&k.good, "good")]}))
    }
    fn id_token(k: &Keys, person: &Person, nonce: Option<String>) -> String {
        let now = nauth::clock::now();
        let mut claims = json!({
            "iss": "https://accounts.google.com", "aud": "google-id", "sub": person.account(false), "iat": now, "exp": now + 300,
            "email": person.email, "email_verified": person.verified, "name": "Ada Lovelace",
            "picture": "https://example.com/ada.png",
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(if person.wrong_nonce { "other".to_string() } else { nonce });
        }
        if let Some(hd) = &person.hd {
            claims["hd"] = json!(hd);
        }
        let kid = if person.unknown_kid { "rotated" } else { "good" };
        if person.forge { sign(&k.bad, kid, &claims) } else { sign(&k.good, kid, &claims) }
    }
    /// GitHub's answer with a new access token, and a refresh token when the person's tokens expire
    fn github_tokens(st: &mut IdpState, person: Person) -> Value {
        st.issued += 1;
        let access = format!("gho_{}", st.issued);
        st.tokens.insert(access.clone(), person.clone());
        match person.expiring {
            Some(expires_in) => {
                let refresh = format!("ghr_{}", st.issued);
                st.refresh.insert(refresh.clone(), person);
                json!({"access_token": access, "token_type": "bearer", "expires_in": expires_in,
                       "refresh_token": refresh, "refresh_token_expires_in": 15_897_600})
            }
            None => json!({"access_token": access, "token_type": "bearer"}),
        }
    }
    async fn token(State((st, k)): State<S>, Form(f): Form<BTreeMap<String, String>>) -> axum::response::Response {
        let delay = {
            let mut st = st.lock().unwrap();
            st.token_requests += 1;
            st.token_delay
        };
        tokio::time::sleep(delay).await;
        let mut st = st.lock().unwrap();
        if st.down {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let github = f.get("client_id").map(String::as_str) == Some("github-id");
        if f.get("grant_type").map(String::as_str) == Some("refresh_token") {
            st.refreshes += 1;
            let presented = f.get("refresh_token").cloned().unwrap_or_default();
            let secret_ok = f.get("client_secret").map(String::as_str) == Some("the-secret");
            return match (github, st.refresh.get(&presented).cloned().filter(|_| secret_ok)) {
                // GitHub's refresh tokens are used once, and the access token before goes with them
                (true, Some(person)) => {
                    st.refresh.remove(&presented);
                    st.tokens.clear();
                    axum::Json(github_tokens(&mut st, person)).into_response()
                }
                (true, None) => axum::Json(json!({"error": "bad_refresh_token"})).into_response(),
                (false, Some(person)) => {
                    let mut answer = json!({"access_token": "ya29", "id_token": id_token(&k, &person, None)});
                    if person.rotating {
                        st.refresh.remove(&presented);
                        st.issued += 1;
                        let next = format!("1//rt-{}", st.issued);
                        st.refresh.insert(next.clone(), person);
                        answer["refresh_token"] = json!(next);
                    }
                    axum::Json(answer).into_response()
                }
                (false, None) => {
                    (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response()
                }
            };
        }
        let Some((person, nonce, challenge)) = st.codes.remove(f.get("code").map_or("", String::as_str)) else {
            return (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"})))
                .into_response();
        };
        if f.get("client_secret").map(String::as_str) != Some("the-secret")
            || f.get("code_verifier").map(|v| s256(v)) != Some(challenge)
        {
            return (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"})))
                .into_response();
        }
        if github {
            return axum::Json(github_tokens(&mut st, person)).into_response();
        }
        let mut answer = json!({"access_token": "ya29", "id_token": id_token(&k, &person, Some(nonce))});
        if !person.no_refresh {
            st.issued += 1;
            let refresh = format!("1//rt-{}", st.issued);
            st.refresh.insert(refresh.clone(), person);
            answer["refresh_token"] = json!(refresh);
        }
        axum::Json(answer).into_response()
    }
    async fn emails(State((st, _)): State<S>, h: axum::http::HeaderMap) -> axum::response::Response {
        let delay = st.lock().unwrap().emails_delay;
        tokio::time::sleep(delay).await;
        let t = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
        if st.lock().unwrap().down {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        if let Some((status, body)) = st.lock().unwrap().emails_answer {
            return (axum::http::StatusCode::from_u16(status).unwrap(), body).into_response();
        }
        let Some(p) = st.lock().unwrap().tokens.get(&t).cloned() else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        axum::Json(json!([
            {"email": "old@example.org", "primary": false, "verified": true},
            {"email": p.email, "primary": true, "verified": p.verified},
        ]))
        .into_response()
    }
    async fn user(State((st, _)): State<S>, h: axum::http::HeaderMap) -> axum::response::Response {
        let t = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
        let mut st = st.lock().unwrap();
        st.users_fetched += 1;
        if st.down {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let Some(p) = st.tokens.get(&t) else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        let login = p.login.as_deref().unwrap_or("ada");
        let id: Value = p.account(true).parse::<u64>().map_or(Value::Null, Into::into);
        axum::Json(json!({"id": id, "login": login, "name": null, "avatar_url": "https://example.com/a.png"}))
            .into_response()
    }
    /// `/users/{login}/orgs`: the public memberships of the account that the token is for
    async fn public_orgs(
        State((st, _)): State<S>,
        h: axum::http::HeaderMap,
        axum::extract::Path(login): axum::extract::Path<String>,
        axum::extract::Query(q): axum::extract::Query<BTreeMap<String, String>>,
    ) -> axum::response::Response {
        let t = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
        let mut st = st.lock().unwrap();
        st.orgs_fetched += 1;
        let Some(p) = st.tokens.get(&t).cloned() else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        if login != p.login.as_deref().unwrap_or("ada") || q.contains_key("state") {
            return axum::http::StatusCode::NOT_FOUND.into_response();
        }
        if p.orgs_fail {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let (page, per): (usize, usize) = (q["page"].parse().unwrap(), q["per_page"].parse().unwrap());
        let items: Vec<Value> = p
            .public_orgs
            .iter()
            .skip((page - 1) * per)
            .take(per)
            .map(|login| json!({"login": login, "id": 1}))
            .collect();
        axum::Json(items).into_response()
    }
    async fn orgs(
        State((st, _)): State<S>,
        h: axum::http::HeaderMap,
        axum::extract::Query(q): axum::extract::Query<BTreeMap<String, String>>,
    ) -> axum::response::Response {
        let t = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
        let mut st = st.lock().unwrap();
        st.orgs_fetched += 1;
        let Some(p) = st.tokens.get(&t).cloned() else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        if p.orgs_fail || q.get("state").map(String::as_str) != Some("active") {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let (page, per): (usize, usize) = (q["page"].parse().unwrap(), q["per_page"].parse().unwrap());
        let items: Vec<Value> = p
            .orgs
            .iter()
            .skip((page - 1) * per)
            .take(per)
            .map(|(login, state)| json!({"state": state, "role": "member", "organization": {"login": login, "id": 1}}))
            .collect();
        axum::Json(items).into_response()
    }
    let app = axum::Router::new()
        .route("/github/user/memberships/orgs", get(orgs))
        .route("/github/users/{login}/orgs", get(public_orgs))
        .route("/google/certs", get(certs))
        .route("/token", post(token))
        .route("/github/user/emails", get(emails))
        .route("/github/user", get(user))
        .with_state((state.clone(), keys));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Idp { addr, state }
}

pub async fn site(idp: &Idp, signup: &str) -> Nauth {
    site_with(idp, signup, "").await
}

/// As [`site`], with `google` as further lines of `[login.google]`.
async fn site_with(idp: &Idp, signup: &str, google: &str) -> Nauth {
    site_full(idp, signup, google, "").await
}

/// As [`site_with`], with `github` as further lines of `[login.github]`.
pub async fn site_full(idp: &Idp, signup: &str, google: &str, github: &str) -> Nauth {
    site_behind(idp, signup, google, github, "").await
}

/// As [`site_full`], with `front` as further lines of `[upstream]`.
async fn site_behind(idp: &Idp, signup: &str, google: &str, github: &str, front: &str) -> Nauth {
    let up = upstream().await;
    let a = idp.addr;
    let extra = format!(
        "{signup}\n[login.google]\nclient_id = \"google-id\"\nauthorize_url = \"http://{a}/google/auth\"\n\
         token_url = \"http://{a}/token\"\nkeys_url = \"http://{a}/google/certs\"\n{google}\n\
         [login.github]\nclient_id = \"github-id\"\nauthorize_url = \"http://{a}/github/auth\"\n\
         token_url = \"http://{a}/token\"\napi_url = \"http://{a}/github\"\n{github}\n"
    );
    let env = BTreeMap::from([
        ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "the-secret".to_string()),
        ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "the-secret".to_string()),
    ]);
    nauth_with(&format!("url = \"http://{up}\"\n{front}"), &["open:/public/*"], &extra, env).await
}

pub fn set_cookie(r: &reqwest::Response, name: &str) -> Option<String> {
    r.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).find_map(|c| {
        let (k, rest) = c.split_once('=')?;
        (k == name).then(|| rest.split(';').next().unwrap_or("").to_string())
    })
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

pub struct Outcome {
    pub resp: reqwest::Response,
    pub session: Option<String>,
}

/// Starts a sign-in, plays the provider's part, and returns nauth's answer to the callback.
pub async fn sign_in(n: &Nauth, idp: &Idp, method: &str, person: Person, next: &str) -> Outcome {
    let start = client().get(n.url(&format!("/auth/login/{method}?next={next}"))).send().await.unwrap();
    provider_leg(n, idp, method, person, &start).await
}

/// Plays the provider's part after `start`, nauth's redirect to the provider, and returns nauth's answer to the
/// callback.
pub async fn provider_leg(n: &Nauth, idp: &Idp, method: &str, person: Person, start: &reqwest::Response) -> Outcome {
    provider_leg_as(n, idp, method, person, start, &client()).await
}

/// As [`provider_leg`], with `browser` to send the callback.
async fn provider_leg_as(
    n: &Nauth,
    idp: &Idp,
    method: &str,
    person: Person,
    start: &reqwest::Response,
    browser: &reqwest::Client,
) -> Outcome {
    assert_eq!(start.status(), 302);
    let state_cookie = set_cookie(start, "__Host-nauth-signin").unwrap();
    let loc = start.headers()["location"].to_str().unwrap().to_string();
    let q = query(&loc);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q.get("access_type").map(String::as_str), (method == "google").then_some("offline"));
    assert_eq!(q["redirect_uri"], n.url(&format!("/auth/login/{method}/callback")));
    let code = format!("code-{}", nauth::crypto::random_id().unwrap());
    idp.state
        .lock()
        .unwrap()
        .codes
        .insert(code.clone(), (person, q.get("nonce").cloned().unwrap_or_default(), q["code_challenge"].clone()));
    let cb = n.url(&format!("/auth/login/{method}/callback?code={code}&state={}", q["state"]));
    let resp = browser.get(cb).header("cookie", format!("__Host-nauth-signin={state_cookie}")).send().await.unwrap();
    let session = set_cookie(&resp, "__Host-nauth").filter(|s| !s.is_empty());
    Outcome { resp, session }
}

fn ada() -> Person {
    Person { email: "Ada@Example.com".into(), verified: true, hd: Some("example.com".into()), ..Person::default() }
}

#[tokio::test]
async fn google_sign_in_existing_user() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let u = n.ops().create_user(new_user("ada@example.com")).await.unwrap();
    let o = sign_in(&n, &idp, "google", ada(), "%2Fdocs%3Fa%3D1").await;
    assert_eq!(o.resp.status(), 302);
    assert_eq!(o.resp.headers()["location"], "/docs?a=1");
    let cookie_header = o
        .resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .find(|c| c.to_str().unwrap().starts_with("__Host-nauth="))
        .unwrap();
    let c = cookie_header.to_str().unwrap();
    for attr in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(c.contains(attr), "{c}");
    }
    let session = o.session.unwrap();
    assert!(session.starts_with("nauth_session_"));
    // the session works on the proxied site, and the upstream sees neither cookie nor key
    let r =
        client().get(n.url("/docs")).header("cookie", format!("__Host-nauth={session}; app=1")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert_eq!(echo["headers"]["cookie"][0], "app=1");
    assert!(echo["headers"]["nauth-jwt-assertion"][0].is_string());
    // the profile was filled in from Google
    let u = n.ops().current_user(&u.id).await.unwrap();
    assert_eq!(u.name.as_deref(), Some("Ada Lovelace"));
    n.shutdown().await;
}

/// What nauth logs in one test, with each span's attributes when it closes.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A session's record says which provider, browser and address it came from, and a long browser name is cut. The spans
/// of the sign-in and of the sign-out have the session's id.
#[tokio::test]
async fn a_session_records_its_sign_in() {
    let log = Log::default();
    let writer = log.clone();
    // for this thread only, on which the test's runtime also runs nauth
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_env_filter("nauth=info")
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .finish(),
    );
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let too_long = "x".repeat(300);
    let mut spans = Vec::new();
    for (method, agent, kept) in [("google", "Firefox/140", "Firefox/140"), ("github", &too_long, &too_long[..200])] {
        let start = client().get(n.url(&format!("/auth/login/{method}?next=%2F"))).send().await.unwrap();
        let browser =
            reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).user_agent(agent).build().unwrap();
        let session = provider_leg_as(&n, &idp, method, ada(), &start, &browser).await.session.unwrap();
        let key = nauth::gateway::keys::Key::parse(&session).unwrap();
        let (_, _, held) = nauth::gateway::credentials::session(&n.ops(), &key, true).await.unwrap().unwrap();
        let from = held.sign_in.unwrap();
        assert_eq!(
            (from.method.as_str(), from.user_agent.as_deref(), from.address.as_deref()),
            (method, Some(kept), Some("127.0.0.1"))
        );
        let r = client()
            .post(n.url("/auth/logout"))
            .header("sec-fetch-site", "same-origin")
            .header("cookie", format!("__Host-nauth={session}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303);
        spans.push((format!("/auth/login/{method}/callback"), key.id.clone()));
        spans.push(("/auth/logout".to_string(), key.id));
    }
    n.shutdown().await;
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    for (path, id) in spans {
        let has = |l: &str| l.contains("close") && l.contains(&path) && l.contains(&format!("session.id=\"{id}\""));
        assert!(log.lines().any(has), "the span of {path} has no {id}: {log}");
    }
}

/// The log of a refused sign-in has the user's id and not the address, the `error` of a callback is logged only when
/// it is an OAuth error code, and a failed request for a person's organizations does not name their GitHub login.
#[tokio::test]
async fn a_sign_in_is_logged_without_the_person_or_the_callers_text() {
    let log = Log::default();
    let writer = log.clone();
    // for this thread only, on which the test's runtime also runs nauth
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_env_filter("nauth=info")
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"pydantic\"]\n";
    let n = site_full(&idp, signup, "", "read_orgs = \"public\"\n").await;
    let public = |email: &str, orgs: &[&str]| Person {
        public_orgs: orgs.iter().map(|o| (*o).to_string()).collect(),
        ..member(email, &[("pydantic", "active"), ("zed", "active")])
    };
    // nobody invited Eve, who is in no organization of the rule
    let eve = Person { login: Some("eve-l".into()), ..public("eve@example.com", &["zed"]) };
    assert_eq!(sign_in(&n, &idp, "github", eve, "/").await.resp.status(), 403);
    // GitHub answers 500 for the list of Bea's organizations
    let bea = Person { login: Some("bea-l".into()), orgs_fail: true, ..public("bea@example.com", &["pydantic"]) };
    assert!(sign_in(&n, &idp, "github", bea, "/").await.session.is_none());
    // a callback with an error, which anyone who started a sign-in can send
    for error in ["access_denied", "forged%0Aline%20level=ERROR"] {
        let start = client().get(n.url("/auth/login/google?next=%2F")).send().await.unwrap();
        let cookie = set_cookie(&start, "__Host-nauth-signin").unwrap();
        let state = query(start.headers()["location"].to_str().unwrap())["state"].clone();
        let callback = n.url(&format!("/auth/login/google/callback?state={state}&error={error}"));
        let r = client().get(callback).header("cookie", format!("__Host-nauth-signin={cookie}")).send().await.unwrap();
        assert_eq!(r.status(), 200);
    }
    n.shutdown().await;
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let line = |text: &str| log.lines().find(|l| l.contains(text)).unwrap_or_else(|| panic!("no {text:?} in {log}"));
    let refused = line("sign-in refused");
    assert!(refused.contains(&format!("user={}", github_id_of("eve@example.com"))), "{refused}");
    assert!(refused.contains("signup.mode does not admit the person"), "{refused}");
    assert!(
        line("sign-in verification failed")
            .contains("GitHub answered 500 Internal Server Error to /users/{login}/orgs")
    );
    assert!(log.contains("error=\"access_denied\""), "{log}");
    assert!(log.contains("error=\"invalid\""), "{log}");
    for never in ["eve@example.com", "eve-l", "bea-l", "forged"] {
        assert!(!log.contains(never), "{never} is in the log: {log}");
    }
}

/// With `upstream.behind_proxy` a session's address is the one that the proxy gives, or else the connection's.
#[tokio::test]
async fn a_session_records_the_address_from_the_proxy() {
    let idp = idp().await;
    let front = "behind_proxy = \"x-forwarded-for\"\nproxy_addresses = [\"127.0.0.1\"]";
    let n = site_behind(&idp, "[signup]\nmode = \"open\"\n", "", "", front).await;
    for (sent, kept) in [("6.6.6.6, 203.0.113.7", "203.0.113.7"), ("unknown", "127.0.0.1")] {
        let start = client().get(n.url("/auth/login/google?next=%2F")).send().await.unwrap();
        let headers = [("x-forwarded-for".parse().unwrap(), sent.parse().unwrap())].into_iter().collect();
        let proxy = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .build()
            .unwrap();
        let session = provider_leg_as(&n, &idp, "google", ada(), &start, &proxy).await.session.unwrap();
        let key = nauth::gateway::keys::Key::parse(&session).unwrap();
        let (_, _, held) = nauth::gateway::credentials::session(&n.ops(), &key, true).await.unwrap().unwrap();
        assert_eq!(held.sign_in.unwrap().address.as_deref(), Some(kept), "{sent}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn invite_mode_refuses_strangers() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"invite\"\n").await;
    let o = sign_in(&n, &idp, "google", ada(), "/").await;
    assert_eq!(o.resp.status(), 403);
    assert!(o.session.is_none());
    assert_eq!(n.ops().list_users().await.unwrap(), vec![]);
    n.shutdown().await;
}

#[tokio::test]
async fn domains_mode() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"organizations\"\ngoogle_domains = [\"example.com\"]\n").await;
    // Google with the Workspace claim: created
    let o = sign_in(&n, &idp, "google", ada(), "/").await;
    assert!(o.session.is_some(), "{}", o.resp.text().await.unwrap());
    assert_eq!(n.ops().list_users().await.unwrap()[0].email, "ada@example.com");
    // the same domain without the hd claim (a personal account) is not
    let gmail = Person { email: "bob@example.com".into(), verified: true, hd: None, ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "google", gmail, "/").await.resp.status(), 403);
    // nor a Workspace domain not in the list
    let other =
        Person { email: "eve@other.com".into(), verified: true, hd: Some("other.com".into()), ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "google", other, "/").await.resp.status(), 403);
    // nor an hd that does not match the address
    let mismatch =
        Person { email: "eve@other.com".into(), verified: true, hd: Some("example.com".into()), ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "google", mismatch, "/").await.resp.status(), 403);
    // nor GitHub, which has no such claim
    let gh = Person { email: "carl@example.com".into(), verified: true, ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "github", gh, "/").await.resp.status(), 403);
    // The user the rule created must pass it at every sign-in: GitHub, and Google without the claim, are refused.
    let plain = || Person { email: "ada@example.com".into(), verified: true, ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "github", plain(), "/").await.resp.status(), 403);
    assert_eq!(sign_in(&n, &idp, "google", plain(), "/").await.resp.status(), 403);
    assert!(sign_in(&n, &idp, "google", ada(), "/").await.session.is_some());
    assert_eq!(n.ops().list_users().await.unwrap().len(), 1);
    // a user whom an invitation admitted is asked for no rule, with either provider
    add_user(&n, "dan@other.org").await;
    add_github_user(&n, "dan@other.org").await;
    let dan = || Person { email: "dan@other.org".into(), verified: true, ..Person::default() };
    assert!(sign_in(&n, &idp, "github", dan(), "/").await.session.is_some());
    assert!(sign_in(&n, &idp, "google", dan(), "/").await.session.is_some());
    assert_eq!(n.ops().current_user(&id_of("ada@example.com")).await.unwrap().invitation, None);
    n.shutdown().await;
}

/// A person on GitHub with those organization memberships, each as (login, state).
pub fn member(email: &str, orgs: &[(&str, &str)]) -> Person {
    let orgs = orgs.iter().map(|(login, state)| ((*login).to_string(), (*state).to_string())).collect();
    Person { email: email.into(), verified: true, orgs, ..Person::default() }
}

/// The claims of the identity JWT the upstream gets for a request with that session.
pub async fn claims(n: &Nauth, session: &str) -> Value {
    let r = client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    let jwt = echo["headers"]["nauth-jwt-assertion"][0].as_str().unwrap().to_string();
    serde_json::from_slice(&B64.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// With `login.github.read_orgs = "all"`, a GitHub sign-in asks for `read:org`, reads the person's active memberships,
/// keeps them on the user and lists them in the identity JWT. A member of an organization in `signup.github_orgs` gets
/// a user.
#[tokio::test]
async fn github_orgs() {
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"Pydantic\"]\n";
    let n = site_full(&idp, signup, "", "read_orgs = \"all\"\n").await;
    let r = client().get(n.url("/auth/login/github?next=%2F")).send().await.unwrap();
    assert_eq!(query(r.headers()["location"].to_str().unwrap())["scope"], "read:user user:email read:org");

    // a member is created, whatever the case of the name, and the organizations are sorted
    let ada = member("ada@example.com", &[("zed", "active"), ("PYDANTIC", "active"), ("waiting", "pending")]);
    let o = sign_in(&n, &idp, "github", ada, "/").await;
    let session = o.session.expect("a member is admitted");
    let orgs = |email: &'static str| {
        let ops = n.ops();
        async move { ops.current_user(&github_id_of(email)).await.unwrap().github_orgs }
    };
    assert_eq!(orgs("ada@example.com").await, Some(vec!["pydantic".to_string(), "zed".to_string()]));
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["pydantic", "zed"]));

    // no membership, another organization, an invitation not yet accepted, and a name that only starts the same
    for (email, memberships) in [
        ("none@example.com", &[][..]),
        ("other@example.com", &[("zed", "active")]),
        ("pending@example.com", &[("pydantic", "pending")]),
        ("prefix@example.com", &[("pydantic-labs", "active"), ("pydanti", "active")]),
    ] {
        let o = sign_in(&n, &idp, "github", member(email, memberships), "/").await;
        assert_eq!(o.resp.status(), 403, "{email}");
        assert!(o.session.is_none());
    }
    // Google says nothing about GitHub organizations
    let via_google = member("carl@example.com", &[("pydantic", "active")]);
    assert_eq!(sign_in(&n, &idp, "google", via_google, "/").await.resp.status(), 403);
    // when the memberships cannot be read, nobody signs in, not even an existing user
    let failing = Person { orgs_fail: true, ..member("ada@example.com", &[("pydantic", "active")]) };
    let o = sign_in(&n, &idp, "github", failing, "/").await;
    assert!(o.session.is_none() && o.resp.status() != 302);
    assert_eq!(n.ops().list_users().await.unwrap().len(), 1);

    // The user stays a member to keep signing in, and each sign-in replaces what the record lists.
    let both = member("ada@example.com", &[("pydantic", "active"), ("alpha", "active")]);
    let session = sign_in(&n, &idp, "github", both, "/").await.session.expect("still a member");
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["alpha", "pydantic"]));
    // After leaving, the sign-in is refused. The record says so, and the session and the token they still hold have
    // ended: nauth does not wait for the next check of the person to end them.
    let token = new_token(&n.ops(), &github_id_of("ada@example.com")).await.key;
    let with_token = async || client().get(n.url("/x")).bearer_auth(token.as_str()).send().await.unwrap().status();
    assert_eq!(with_token().await, 200);
    let o = sign_in(&n, &idp, "github", member("ada@example.com", &[("zed", "active")]), "/").await;
    assert_eq!(o.resp.status(), 403);
    assert!(o.session.is_none());
    assert_eq!(orgs("ada@example.com").await, Some(vec!["zed".to_string()]));
    let held = client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send().await.unwrap();
    assert_eq!(held.status(), 401);
    assert_eq!(with_token().await, 401);
    // a Google sign-in reads no organization, so it does not pass the rule either, and leaves the list as it is
    let google = Person { email: "ada@example.com".into(), verified: true, ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "google", google, "/").await.resp.status(), 403);
    assert_eq!(orgs("ada@example.com").await, Some(vec!["zed".to_string()]));
    // an invited user signs in as a member of nothing, and their organizations are still recorded
    add_github_user(&n, "dan@example.com").await;
    let o = sign_in(&n, &idp, "github", member("dan@example.com", &[]), "/").await;
    assert_eq!(claims(&n, &o.session.expect("an invited user")).await["github_orgs"], json!([]));
    n.shutdown().await;
}

/// With `login.github.read_orgs = "public"`, a GitHub sign-in asks for no further scope and reads only the
/// memberships the person shows on their profile, from `/users/{login}/orgs`. A private membership admits nobody.
#[tokio::test]
async fn github_orgs_public() {
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"Pydantic\"]\n";
    let n = site_full(&idp, signup, "", "read_orgs = \"public\"\n").await;
    let r = client().get(n.url("/auth/login/github?next=%2F")).send().await.unwrap();
    assert_eq!(query(r.headers()["location"].to_str().unwrap())["scope"], "read:user user:email");
    let public = |email: &str, orgs: &[&str]| Person {
        public_orgs: orgs.iter().map(|o| (*o).to_string()).collect(),
        // every membership is active, and only those above are public
        ..member(email, &[("pydantic", "active"), ("zed", "active")])
    };

    let o = sign_in(&n, &idp, "github", public("ada@example.com", &["zed", "PYDANTIC"]), "/").await;
    let session = o.session.expect("a public member is admitted");
    let stored = n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().github_orgs;
    assert_eq!(stored, Some(vec!["pydantic".to_string(), "zed".to_string()]));
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["pydantic", "zed"]));

    // a membership that is not public, and a public one of another organization
    for (email, orgs) in [("private@example.com", &[][..]), ("other@example.com", &["zed"])] {
        let o = sign_in(&n, &idp, "github", public(email, orgs), "/").await;
        assert_eq!(o.resp.status(), 403, "{email}");
        assert!(o.session.is_none());
    }
    // making the membership private ends the next sign-in, and the record then lists what is public
    let o = sign_in(&n, &idp, "github", public("ada@example.com", &["zed"]), "/").await;
    assert_eq!(o.resp.status(), 403);
    assert_eq!(
        n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().github_orgs,
        Some(vec!["zed".to_string()])
    );
    // a login may have a hyphen and an underscore
    let managed = Person { login: Some("Ada-L_corp".into()), ..public("eve@example.com", &["pydantic"]) };
    assert!(sign_in(&n, &idp, "github", managed, "/").await.session.is_some());
    // nobody signs in when the list cannot be read, or the login is not one to put in a path
    let users = n.ops().list_users().await.unwrap().len();
    let failing = Person { orgs_fail: true, ..public("bea@example.com", &["pydantic"]) };
    let o = sign_in(&n, &idp, "github", failing, "/").await;
    assert!(o.session.is_none() && o.resp.status() != 302);
    for login in ["", "ada/../x", "ada?x", "a d a", "ada%2f"] {
        let before = idp.state.lock().unwrap().orgs_fetched;
        let odd = Person { login: Some(login.into()), ..public("bea@example.com", &["pydantic"]) };
        let o = sign_in(&n, &idp, "github", odd, "/").await;
        assert!(o.session.is_none() && o.resp.status() != 302, "{login:?}");
        assert_eq!(idp.state.lock().unwrap().orgs_fetched, before, "{login:?}");
    }
    assert_eq!(n.ops().list_users().await.unwrap().len(), users);
    n.shutdown().await;
}

/// A person whom GitHub shows in none of `signup.github_orgs` is told how to change that, with a link to GitHub.
/// The page names the organizations only with `signup.show_organizations`. A Google sign-in gets the usual page.
#[tokio::test]
async fn github_orgs_refusal() {
    let idp = idp().await;
    let grant = "try again and click Grant next to the required organization.";
    let public = "make your membership public on the required organization's People page, then try again.";
    for (read_orgs, show, advice, link) in [
        ("all", false, grant, "https://github.com/settings/connections/applications/github-id"),
        ("all", true, grant, "https://github.com/settings/connections/applications/github-id"),
        ("public", false, public, "https://github.com/settings/organizations"),
    ] {
        let case = format!("{read_orgs} {show}");
        let signup = format!(
            "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"Pydantic\", \"acme\"]\nshow_organizations = {show}\n"
        );
        let n = site_full(&idp, &signup, "", &format!("read_orgs = \"{read_orgs}\"\n")).await;
        let o = sign_in(&n, &idp, "github", member("eve@example.com", &[("zed", "active")]), "/").await;
        assert_eq!(o.resp.status(), 403, "{case}");
        assert!(o.session.is_none(), "{case}");
        let html = o.resp.text().await.unwrap().replace("&#x27;", "'").replace("&#39;", "'").replace("&#x2f;", "/");
        let which = if show { " (<code>pydantic</code> or <code>acme</code>)" } else { "" };
        let message = format!(
            "GitHub didn't show that you belong to an organization that can sign in here{which}. \
             If you're a member, {advice}"
        );
        assert!(html.contains(&message), "{case}: {html}");
        assert_eq!(html.contains("pydantic"), show, "{case}");
        assert!(html.contains(&format!("href=\"{link}\"")), "{case}: {html}");

        let google = Person { email: "eve@example.com".into(), verified: true, ..Person::default() };
        let html = sign_in(&n, &idp, "google", google, "/").await.resp.text().await.unwrap();
        assert!(
            html.contains("Ask its administrator to invite you.") && !html.contains("github.com/settings"),
            "{case}: {html}"
        );
        n.shutdown().await;
    }
}

/// The memberships come 100 to a page. nauth reads every page up to the tenth, and refuses a person with more.
#[tokio::test]
async fn github_orgs_pages() {
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"last\"]\n";
    let n = site_full(&idp, signup, "", "read_orgs = \"all\"\n").await;
    let many = |count: usize| {
        let mut orgs: Vec<(String, String)> = (0..count - 1).map(|i| (format!("org-{i}"), "active".into())).collect();
        orgs.push(("last".into(), "active".into()));
        orgs
    };
    let fetched = || idp.state.lock().unwrap().orgs_fetched;
    for (email, count, pages, admitted) in [
        ("a@example.com", 99, 1, true),
        ("b@example.com", 100, 2, true),
        ("c@example.com", 150, 2, true),
        ("d@example.com", 999, 10, true),
        ("e@example.com", 1000, 10, false),
    ] {
        let before = fetched();
        let person = Person { email: email.into(), verified: true, orgs: many(count), ..Person::default() };
        let o = sign_in(&n, &idp, "github", person, "/").await;
        assert_eq!(o.session.is_some(), admitted, "{count}");
        assert_eq!(fetched() - before, pages, "{count}");
        if admitted {
            assert_eq!(n.ops().current_user(&github_id_of(email)).await.unwrap().github_orgs.unwrap().len(), count);
        }
    }
    n.shutdown().await;
}

/// Without `login.github.read_orgs`, nauth asks GitHub for no organization, keeps none, and sends the application
/// none, not even a list that a user's record holds from when the setting was on.
#[tokio::test]
async fn github_orgs_off() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let r = client().get(n.url("/auth/login/github?next=%2F")).send().await.unwrap();
    assert_eq!(query(r.headers()["location"].to_str().unwrap())["scope"], "read:user user:email");
    let o = sign_in(&n, &idp, "github", member("ada@example.com", &[("pydantic", "active")]), "/").await;
    let session = o.session.unwrap();
    assert_eq!(idp.state.lock().unwrap().orgs_fetched, 0);
    assert_eq!(n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().github_orgs, None);
    assert!(claims(&n, &session).await.get("github_orgs").is_none());

    let new = nauth::gateway::manage::NewUser {
        github_orgs: Some(vec!["pydantic".into()]),
        ..new_github_user("bob@example.com")
    };
    n.ops().create_user(new).await.unwrap();
    let o = sign_in(&n, &idp, "github", member("bob@example.com", &[]), "/").await;
    let c = claims(&n, &o.session.unwrap()).await;
    assert_eq!(c["email"], "bob@example.com");
    assert!(c.get("github_orgs").is_none(), "{c}");
    n.shutdown().await;
}

#[tokio::test]
async fn open_mode_needs_verified_email() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let unverified = Person { email: "x@y.com".into(), verified: false, ..Person::default() };
    assert_eq!(sign_in(&n, &idp, "github", unverified.clone(), "/").await.resp.status(), 403);
    assert_eq!(sign_in(&n, &idp, "google", unverified, "/").await.resp.status(), 403);
    let o =
        sign_in(&n, &idp, "github", Person { email: "x@y.com".into(), verified: true, ..Person::default() }, "/").await;
    assert!(o.session.is_some());
    let u = n.ops().current_user(&github_id_of("x@y.com")).await.unwrap();
    assert_eq!(u.name.as_deref(), Some("ada"));
    n.shutdown().await;
}

#[tokio::test]
async fn deactivated_user_refused() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    add_user(&n, "ada@example.com").await;
    n.ops().set_active(&id_of("ada@example.com"), false).await.unwrap();
    assert_eq!(sign_in(&n, &idp, "google", ada(), "/").await.resp.status(), 403);
    n.shutdown().await;
}

#[tokio::test]
async fn forged_or_replayed_responses_refused() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let forged = Person { forge: true, ..ada() };
    assert_eq!(sign_in(&n, &idp, "google", forged, "/").await.resp.status(), 400);
    let nonce = Person { wrong_nonce: true, ..ada() };
    assert_eq!(sign_in(&n, &idp, "google", nonce, "/").await.resp.status(), 400);

    // a callback without the sign-in cookie (another browser, or a forged link) is refused
    let start = client().get(n.url("/auth/login/google")).send().await.unwrap();
    let state = query(start.headers()["location"].to_str().unwrap())["state"].clone();
    let r = client().get(n.url(&format!("/auth/login/google/callback?code=x&state={state}"))).send().await.unwrap();
    assert_eq!(r.status(), 400);
    // nor with the cookie of a different sign-in
    let other = client().get(n.url("/auth/login/google")).send().await.unwrap();
    let other_cookie = set_cookie(&other, "__Host-nauth-signin").unwrap();
    let r = client()
        .get(n.url(&format!("/auth/login/google/callback?code=x&state={state}")))
        .header("cookie", format!("__Host-nauth-signin={other_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // nor a GitHub sign-in finished at the Google callback
    let gh = client().get(n.url("/auth/login/github")).send().await.unwrap();
    let gh_cookie = set_cookie(&gh, "__Host-nauth-signin").unwrap();
    let gh_state = query(gh.headers()["location"].to_str().unwrap())["state"].clone();
    let r = client()
        .get(n.url(&format!("/auth/login/google/callback?code=x&state={gh_state}")))
        .header("cookie", format!("__Host-nauth-signin={gh_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(n.ops().list_users().await.unwrap(), vec![]);
    n.shutdown().await;
}

#[tokio::test]
async fn next_cannot_leave_the_site() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    for bad in ["https%3A%2F%2Fevil.com", "%2F%2Fevil.com", "%2F%5Cevil.com"] {
        let o = sign_in(&n, &idp, "google", ada(), bad).await;
        assert_eq!(o.resp.headers()["location"], "/", "{bad}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn logout() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let session = sign_in(&n, &idp, "google", ada(), "/").await.session.unwrap();
    let cookie = format!("__Host-nauth={session}");
    // from another site: refused, session still works
    let r = client()
        .post(n.url("/auth/logout"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = client().post(n.url("/auth/logout")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 403, "no fetch metadata and no Origin");
    assert_eq!(client().get(n.url("/x")).header("cookie", &cookie).send().await.unwrap().status(), 200);
    // from the site: the session ends
    let r = client()
        .post(n.url("/auth/logout"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    // and the browser is sent to the sign-in page, which says so
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/auth/login?signed_out");
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert!(r.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let notice = "<p class=\"notice done\" role=\"status\">You have signed out.</p>";
    let html = client().get(n.url("/auth/login?signed_out")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains(notice) && html.contains("Continue with Google"), "{html}");
    // the parameter's value is not read, and the page has no notice without the parameter
    let html = client().get(n.url("/auth/login?signed_out=%3Cb%3Ezzqq")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains(notice) && !html.contains("zzqq"), "{html}");
    for other in ["/auth/login", "/auth/login?next=%2Fsigned_out"] {
        let html = client().get(n.url(other)).send().await.unwrap().text().await.unwrap();
        assert!(!html.contains("class=\"notice"), "{other}: {html}");
    }
    let r = client().get(n.url("/x")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 401);
    n.shutdown().await;
}

/// With `paths.prefix` set, nauth answers under it and the default ones go to the upstream.
#[tokio::test]
async fn configured_paths() {
    let idp = idp().await;
    let paths = "[paths]\nprefix = \"/team/sso\"\n";
    let n = site(&idp, paths).await;
    let ops = n.ops();
    ops.create_user(new_user("ada@example.com")).await.unwrap();
    let token = new_token(&ops, &id_of("ada@example.com")).await.key;

    let html = client().get(n.url("/team/sso/login?next=%2Fdocs")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("href=\"/team/sso/login/google?next=%2Fdocs\""), "{html}");
    // the page's files are at the configured path, and the OAuth endpoints are under the sign-in page's
    assert!(html.contains("href=\"/team/sso/static/nauth.css\""), "{html}");
    assert_eq!(client().get(n.url("/team/sso/static/nauth.css")).send().await.unwrap().status(), 200);
    assert_eq!(client().get(n.url("/team/sso/static/theme.css")).send().await.unwrap().status(), 404);
    assert_eq!(client().get(n.url("/team/sso/static/other.css")).send().await.unwrap().status(), 404);
    let meta: Value =
        client().get(n.url("/.well-known/oauth-authorization-server")).send().await.unwrap().json().await.unwrap();
    assert_eq!(meta["jwks_uri"], n.url("/.well-known/jwks.json"));
    assert_eq!(meta["authorization_endpoint"], n.url("/team/sso/login/oauth/authorize"));
    assert_eq!(meta["token_endpoint"], n.url("/team/sso/login/oauth/token"));
    assert_eq!(meta["registration_endpoint"], n.url("/team/sso/login/oauth/register"));
    assert_eq!(meta["revocation_endpoint"], n.url("/team/sso/login/oauth/revoke"));
    let r = client()
        .post(n.url("/team/sso/login/oauth/register"))
        .json(&json!({"redirect_uris": ["http://127.0.0.1/cb"]}))
        .send();
    assert_eq!(r.await.unwrap().status(), 201);
    let start = client().get(n.url("/team/sso/login/google")).send().await.unwrap();
    assert_eq!(start.status(), 302);
    let q = query(start.headers()["location"].to_str().unwrap());
    assert_eq!(q["redirect_uri"], n.url("/team/sso/login/google/callback"));
    let r = client()
        .get(n.url("/private"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["location"], "/team/sso/login?next=%2Fprivate");
    // a path to come back to is never one of nauth's own
    let r = client().get(n.url("/team/sso/login/google?next=%2Fteam%2Fsso%2Flogout")).send().await.unwrap();
    assert_eq!(r.status(), 302);

    let r = client().post(n.url("/team/sso/logout")).header("sec-fetch-site", "same-origin").send().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/team/sso/login?signed_out");
    let r = client().get(n.url("/team/sso/admin/tokens")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.status(), 401, "a user's token is no admin token");
    assert!(r.text().await.unwrap().contains("an admin's key"));

    // the default paths belong to the application now
    for (method, path) in [
        ("GET", "/auth/login"),
        ("GET", "/auth/admin/tokens"),
        ("POST", "/auth/logout"),
        ("GET", "/auth/static/nauth.css"),
        ("POST", "/auth/login/oauth/token"),
        ("GET", "/.nauth/static/nauth.css"),
    ] {
        let r = client().request(method.parse().unwrap(), n.url(path)).bearer_auth(&token).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let echo: Value = r.json().await.unwrap();
        assert_eq!(echo["uri"], path);
    }
    assert_eq!(client().get(n.url("/auth/login")).send().await.unwrap().status(), 401);
    n.shutdown().await;
}

/// A server for `pages.favicon`: a PNG, an HTML page, a PNG of exactly nauth's limit and one a byte over it.
async fn icons() -> std::net::SocketAddr {
    async fn png() -> impl IntoResponse {
        ([("content-type", "image/png")], b"\x89PNG-icon".to_vec())
    }
    async fn page() -> impl IntoResponse {
        ([("content-type", "text/html")], "<script>alert(1)</script>")
    }
    async fn big() -> impl IntoResponse {
        ([("content-type", "image/png")], vec![0u8; (1 << 20) + 1])
    }
    async fn full() -> impl IntoResponse {
        ([("content-type", "image/png")], vec![7u8; 1 << 20])
    }
    let app = axum::Router::new()
        .route("/icon.png", axum::routing::get(png))
        .route("/full.png", axum::routing::get(full))
        .route("/page", axum::routing::get(page))
        .route("/big.png", axum::routing::get(big));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

/// Every response from nauth's own endpoints has `nosniff`, including the errors axum makes itself.
#[tokio::test]
async fn endpoints_send_nosniff() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let get = |path: &str| client().get(n.url(path)).send();
    // axum's `Query` extractor refuses the repeated parameter
    let r = get("/auth/login/google?next=/a&next=/b").await.unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    for (path, status) in [("/.well-known/jwks.json", 200), ("/auth/login", 200), ("/auth/login/other", 404)] {
        let r = get(path).await.unwrap();
        assert_eq!(r.status(), status, "{path}");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff", "{path}");
    }
    // axum answers a method the route does not have
    let r = client().post(n.url("/auth/login")).send().await.unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    n.shutdown().await;
}

/// nauth fetches `pages.favicon` at start, links it from its pages and serves it under `paths.static` with
/// the type it was fetched with, to a request with no credential.
#[tokio::test]
async fn favicon() {
    let idp = idp().await;
    let icons = icons().await;
    let n = site(&idp, &format!("[pages]\nfavicon = \"http://{icons}/icon.png\"\n")).await;
    let html = client().get(n.url("/auth/login")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("<link rel=\"icon\" href=\"/auth/static/favicon.png\">"), "{html}");
    let r = client().get(n.url("/auth/static/favicon.png")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "image/png");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    // opened as a page of its own, the file can run no script
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("sandbox"), "{csp}");
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"\x89PNG-icon");
    // only the name its type gave it
    for other in ["favicon.ico", "favicon.svg", "favicon", "icon.png"] {
        assert_eq!(client().get(n.url(&format!("/auth/static/{other}"))).send().await.unwrap().status(), 404);
    }
}

/// A favicon of exactly 1 MiB, which arrives in several chunks, is the largest nauth takes.
#[tokio::test]
async fn favicon_at_the_limit() {
    let idp = idp().await;
    let icons = icons().await;
    let n = site(&idp, &format!("[pages]\nfavicon = \"http://{icons}/full.png\"\n")).await;
    let r = client().get(n.url("/auth/static/favicon.png")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.bytes().await.unwrap();
    assert_eq!(body.len(), 1 << 20);
    assert!(body.iter().all(|b| *b == 7));
}

/// The request to Google asks for the account chooser unless `login.google.select_account` is false, and the
/// request to GitHub never has a `prompt`.
#[tokio::test]
async fn google_select_account() {
    let idp = idp().await;
    for (google, prompt) in [
        ("", Some("select_account")),
        ("select_account = true", Some("select_account")),
        ("select_account = false", None),
    ] {
        let n = site_with(&idp, "", google).await;
        let r = client().get(n.url("/auth/login/google?next=%2F")).send().await.unwrap();
        assert_eq!(r.status(), 302);
        let q = query(r.headers()["location"].to_str().unwrap());
        assert_eq!(q.get("prompt").map(String::as_str), prompt, "{google:?}");
        assert_eq!(q["scope"], "openid email profile");
        let r = client().get(n.url("/auth/login/github?next=%2F")).send().await.unwrap();
        assert!(!query(r.headers()["location"].to_str().unwrap()).contains_key("prompt"));
        n.shutdown().await;
    }
}

/// A `pages.favicon` that is a public path is linked as it is: nauth fetches nothing and serves nothing for it.
#[tokio::test]
async fn favicon_path() {
    let idp = idp().await;
    let n = site(&idp, "[pages]\nfavicon = \"/public/icon.svg\"\n").await;
    let html = client().get(n.url("/auth/login")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("<link rel=\"icon\" href=\"/public/icon.svg\">"), "{html}");
    for name in ["icon.svg", "favicon.svg"] {
        assert_eq!(client().get(n.url(&format!("/auth/static/{name}"))).send().await.unwrap().status(), 404);
    }
}

/// A favicon nauth cannot use does not stop it from starting: its pages have no favicon and it serves none.
#[tokio::test]
async fn favicon_refused() {
    let idp = idp().await;
    let icons = icons().await;
    // not an image, larger than 1 MiB, a 404, and a port nothing listens on
    for url in [
        format!("http://{icons}/page"),
        format!("http://{icons}/big.png"),
        format!("http://{icons}/missing.png"),
        "http://127.0.0.1:1/icon.png".to_string(),
    ] {
        let n = site(&idp, &format!("[pages]\nfavicon = \"{url}\"\n")).await;
        let r = client().get(n.url("/auth/login")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{url}");
        assert!(!r.text().await.unwrap().contains("rel=\"icon\""), "{url}");
        for name in ["favicon.png", "favicon.ico", "favicon.svg"] {
            let status = client().get(n.url(&format!("/auth/static/{name}"))).send().await.unwrap().status();
            assert_eq!(status, 404, "{url} {name}");
        }
    }
}

#[tokio::test]
async fn login_page() {
    let idp = idp().await;
    let n = site(
        &idp,
        "[pages]\nname = \"Example <Co>\"\naccent = \"#ff0000\"\ntheme = \"dark\"\nsubheading = \"Staff only\"\n",
    )
    .await;
    let r = client().get(n.url("/auth/login?next=%2Fdocs")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'"));
    let html = r.text().await.unwrap();
    assert!(html.contains("<h1>Sign in to Example &lt;Co&gt;</h1>\n<p>Staff only</p>\n<hr>"), "{html}");
    // a `/` in an attribute is written as it is
    assert!(html.contains("href=\"/auth/login/google?next=%2Fdocs\""), "{html}");
    assert!(html.contains("href=\"/auth/login/github?next=%2Fdocs\""));
    assert!(!html.contains("&#x2f;"), "{html}");
    // one stylesheet, which ends with the accent color
    assert_eq!(html.matches("rel=\"stylesheet\"").count(), 1, "{html}");
    // the page loads no script and the CSP allows none; nauth serves none either
    assert!(!html.contains("<script"), "{html}");
    assert!(!csp.contains("script-src") && !csp.contains("unsafe-inline"));
    assert_eq!(client().get(n.url("/auth/static/nauth.js")).send().await.unwrap().status(), 404);
    assert!(html.contains("<html lang=\"en\" data-theme=\"dark\">"), "{html}");
    let css = client().get(n.url("/auth/static/nauth.css")).send().await.unwrap();
    assert_eq!(css.headers()["content-type"], "text/css; charset=utf-8");
    assert_eq!(css.headers()["x-content-type-options"], "nosniff");
    assert!(html.contains("Continue with Google") && html.contains("Continue with GitHub"), "{html}");
    let css = css.text().await.unwrap();
    assert!(css.ends_with(":root { --accent: #ff0000; }\n"), "{}", &css[css.len().saturating_sub(80)..]);
    assert_eq!(client().get(n.url("/auth/static/theme.css")).send().await.unwrap().status(), 404);
    assert_eq!(client().get(n.url("/auth/static/other.css")).send().await.unwrap().status(), 404);

    // already signed in: straight on
    n.ops().create_user(new_user("ada@example.com")).await.unwrap();
    let session = sign_in(&n, &idp, "google", ada(), "/").await.session.unwrap();
    let r = client()
        .get(n.url("/auth/login?next=%2Fdocs"))
        .header("cookie", format!("__Host-nauth={session}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/docs");
    n.shutdown().await;
}

/// Seals a sign-in state as nauth does, so a test can choose every field.
fn seal_signin(st: &Value) -> String {
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    secrets
        .encrypt(nauth::crypto::Purpose::SignInState, nauth::gateway::login::SIGNIN_COOKIE, st.to_string().as_bytes())
        .unwrap()
}

/// Finishes a sign-in at `method`'s callback with the given state cookie and `state` parameter. The provider
/// accepts the code, so only nauth's own checks can refuse it.
async fn finish(n: &Nauth, idp: &Idp, method: &str, st: &Value, state_param: &str) -> reqwest::Response {
    let code = format!("code-{}", nauth::crypto::random_id().unwrap());
    let nonce = st["nonce"].as_str().unwrap().to_string();
    let challenge = s256(st["verifier"].as_str().unwrap());
    idp.state.lock().unwrap().codes.insert(code.clone(), (ada(), nonce, challenge));
    client()
        .get(n.url(&format!("/auth/login/{method}/callback?code={code}&state={state_param}")))
        .header("cookie", format!("__Host-nauth-signin={}", seal_signin(st)))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn sign_in_state_checks() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    let now = nauth::clock::now();
    let st = |method: &str, exp: i64| json!({"method": method, "state": "the-state", "nonce": "n", "verifier": "v", "next": "/", "exp": exp});
    // the state nauth sets lasts ten minutes
    let start = client().get(n.url("/auth/login/google")).send().await.unwrap();
    let sealed = set_cookie(&start, "__Host-nauth-signin").unwrap();
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    let opened: Value = serde_json::from_slice(
        &secrets.decrypt(nauth::crypto::Purpose::SignInState, nauth::gateway::login::SIGNIN_COOKIE, &sealed).unwrap(),
    )
    .unwrap();
    let exp = opened["exp"].as_i64().unwrap();
    assert!((now + 595..=now + 605).contains(&exp), "{exp}");

    for method in ["google", "github"] {
        let r = finish(&n, &idp, method, &st(method, now + 60), "the-state").await;
        assert_eq!(r.status(), 302, "{method}: a state nauth would have made is accepted");
    }
    let refused = [
        ("expired", "google", st("google", now - 1), "the-state"),
        ("another state parameter", "google", st("google", now + 60), "other"),
        ("started with Google", "github", st("google", now + 60), "the-state"),
        ("started with GitHub", "google", st("github", now + 60), "the-state"),
    ];
    for (why, method, st, param) in refused {
        let r = finish(&n, &idp, method, &st, param).await;
        assert_eq!(r.status(), 400, "{why}");
        assert!(set_cookie(&r, "__Host-nauth").is_none_or(|c| c.is_empty()), "{why}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn google_keys_refetched_at_most_once_a_minute() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    for _ in 0..2 {
        let p = Person { unknown_kid: true, ..ada() };
        assert_eq!(sign_in(&n, &idp, "google", p, "/").await.resp.status(), 400);
    }
    assert_eq!(idp.state.lock().unwrap().certs_fetched, 1);
    n.shutdown().await;
}

#[tokio::test]
async fn sign_in_fills_in_only_what_is_missing() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let new = |email: &str, name: Option<&str>, picture: Option<&str>| nauth::gateway::manage::NewUser {
        name: name.map(Into::into),
        picture: picture.map(Into::into),
        ..new_user(email)
    };
    // a picture but no name: the name is filled in, the picture kept
    let u = n.ops().create_user(new("ada@example.com", None, Some("https://a.example/mine.png"))).await.unwrap();
    assert_eq!(sign_in(&n, &idp, "google", ada(), "/").await.resp.status(), 302);
    let u = n.ops().current_user(&u.id).await.unwrap();
    assert_eq!(u.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(u.picture.as_deref(), Some("https://a.example/mine.png"));
    // a name that is there is kept
    n.ops()
        .update_user(&u.id, |u| {
            u.name = Some("Countess".into());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(sign_in(&n, &idp, "google", ada(), "/").await.resp.status(), 302);
    assert_eq!(n.ops().current_user(&u.id).await.unwrap().name.as_deref(), Some("Countess"));
    n.shutdown().await;
}

/// A user whom the rule admitted is asked the rule of the `signup.mode` in force at each sign-in, so changing the
/// mode changes who of them may sign in. A user whom an invitation admitted is never asked.
#[tokio::test]
async fn signed_up_user_must_pass_the_current_rule() {
    use nauth::gateway::login::{Method, Refused, Verified};
    let config = |signup: &str| {
        let text = format!("[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n{signup}");
        let env = nauth::config::Env::from_map(BTreeMap::from([("NAUTH_GOOGLE_CLIENT_SECRET".into(), "s".into())]));
        nauth::config::Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap()
    };
    let open = config("[signup]\nmode = \"open\"\n");
    let invite = config("");
    let domains = config("[signup]\nmode = \"organizations\"\ngoogle_domains = [\"example.com\"]\n");
    let ops = nauth::gateway::manage::Ops::new(
        nauth::store::Store::memory(),
        Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()),
    );
    let person = |email: &str, hd: Option<&str>| Verified {
        user_id: id_of(email),
        email: email.into(),
        email_verified: true,
        hd: hd.map(str::to_string),
        ..Verified::default()
    };
    let (ada, bob) = (person("ada@example.com", Some("example.com")), person("bob@gmail.com", None));
    for v in [&ada, &bob] {
        assert!(admit(&ops, &open, Method::Google, v).await.unwrap().invitation.is_none());
    }
    let ada_at_github = Verified { user_id: github_id_of("ada@example.com"), ..ada.clone() };
    let added = new_user("carl@gmail.com");
    ops.create_user(added).await.unwrap();
    let carl = person("carl@gmail.com", None);
    let admitted = |r: Result<nauth::gateway::model::User, Refused>| match r {
        Ok(_) => true,
        Err(Refused::NotInvited(_)) => false,
        Err(e) => panic!("{e:?}"),
    };
    for (name, config, want) in
        [("open", &open, [true, true]), ("invite", &invite, [false, false]), ("organizations", &domains, [true, false])]
    {
        assert_eq!(admitted(admit(&ops, config, Method::Google, &ada).await), want[0], "{name}");
        assert_eq!(admitted(admit(&ops, config, Method::Google, &bob).await), want[1], "{name}");
        assert!(admitted(admit(&ops, config, Method::Google, &carl).await), "{name}");
        // GitHub has no Workspace claim, so only the open mode admits the same address there
        assert_eq!(admitted(admit(&ops, config, Method::Github, &ada_at_github).await), name == "open", "{name}");
    }
    // a refusal deactivates nobody
    assert!(ops.list_users().await.unwrap().iter().all(|u| u.active));
}

/// A sign-in that reads the organizations the user's record already lists writes nothing, and neither does one
/// that reads none, as with `read_orgs = "off"`. A sign-in that reads other organizations replaces the list.
#[tokio::test]
async fn unchanged_organizations_are_not_written_again() {
    use nauth::gateway::login::{Method, Verified};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n[signup]\nmode = \"open\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let ops = nauth::gateway::manage::Ops::new(
        nauth::store::Store::memory(),
        Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()),
    );
    let with = |orgs: Option<&[&str]>| Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        github_orgs: orgs.map(|o| o.iter().map(|s| (*s).to_string()).collect()),
        ..Verified::default()
    };
    let same = with(Some(&["pydantic"]));
    admit(&ops, &config, Method::Github, &same).await.unwrap();
    // once more, so that the cache holds the user
    admit(&ops, &config, Method::Github, &same).await.unwrap();
    // each write gives the record another version
    let path = nauth::gateway::model::User::path(&ops.current_user(&github_id_of("ada@example.com")).await.unwrap().id);
    let version = async || {
        let (_, version) = ops.store.get_fresh::<nauth::gateway::model::User>(&path).await.unwrap().unwrap();
        format!("{version:?}")
    };
    let unchanged = version().await;
    let user = admit(&ops, &config, Method::Github, &same).await.unwrap();
    assert_eq!(user.github_orgs, Some(vec!["pydantic".to_string()]));
    let user = admit(&ops, &config, Method::Github, &with(None)).await.unwrap();
    assert_eq!(user.github_orgs, Some(vec!["pydantic".to_string()]));
    assert_eq!(version().await, unchanged);

    let user = admit(&ops, &config, Method::Github, &with(Some(&["zed"]))).await.unwrap();
    assert_eq!(user.github_orgs, Some(vec!["zed".to_string()]));
    assert_ne!(version().await, unchanged);
    let user = admit(&ops, &config, Method::Github, &with(Some(&[]))).await.unwrap();
    assert_eq!(user.github_orgs, Some(vec![]));
}

/// An instance remembers for 5 seconds that there was no user with an id. One added elsewhere in that time is found by
/// a sign-in all the same, and refused when inactive.
#[tokio::test]
async fn user_added_elsewhere_is_found() {
    use nauth::gateway::login::{Method, Refused, Verified};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n[signup]\nmode = \"open\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        ..Verified::default()
    };
    for active in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        // two stores on one directory, as two instances have: each has its own cache
        let ops = |cache: u64| {
            let store = nauth::store::Store::open(&url, &[], std::time::Duration::from_secs(cache)).unwrap();
            nauth::gateway::manage::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
        };
        let (serving, other) = (ops(30), ops(0));
        let cached = async |ops: &nauth::gateway::manage::Ops| {
            ops.store.get::<nauth::gateway::model::User>(&nauth::gateway::model::User::path(&v.user_id)).await.unwrap()
        };
        assert!(cached(&serving).await.is_none());
        let added = other.create_user(new_github_user(&v.email)).await.unwrap();
        other.set_active(&added.id, active).await.unwrap();
        match admit(&serving, &config, Method::Github, &v).await {
            Ok(user) => assert!(active && user.id == added.id, "{user:?}"),
            Err(e) => assert!(!active && matches!(e, Refused::Inactive), "{e:?}"),
        }
        assert_eq!(other.list_users().await.unwrap().len(), 1);
    }
}

/// An instance caches a user for `lifetimes.cache`. A sign-in of one deactivated elsewhere in that time is refused.
#[tokio::test]
async fn user_deactivated_while_cached_is_refused() {
    use nauth::gateway::login::{Method, Refused, Verified};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        name: Some("Ada Lovelace".into()),
        ..Verified::default()
    };
    for deactivate in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        // two stores on one directory, as two instances have: each has its own cache
        let ops = |cache: u64| {
            let store = nauth::store::Store::open(&url, &[], std::time::Duration::from_secs(cache)).unwrap();
            nauth::gateway::manage::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
        };
        let (serving, other) = (ops(30), ops(0));
        let new = new_github_user(&v.email);
        let added = other.create_user(new).await.unwrap();
        let cached = async |ops: &nauth::gateway::manage::Ops| {
            ops.store.get::<nauth::gateway::model::User>(&nauth::gateway::model::User::path(&v.user_id)).await.unwrap()
        };
        // the serving instance caches the user, active and with no name
        assert!(cached(&serving).await.is_some_and(|u| u.active && u.name.is_none()));
        if deactivate {
            let off = other.update_user(&added.id, |u| {
                u.active = false;
                Ok(())
            });
            off.await.unwrap();
            assert!(cached(&serving).await.is_some_and(|u| u.active), "still cached");
        }
        match admit(&serving, &config, Method::Github, &v).await {
            Ok(user) => {
                assert!(!deactivate && user.active && user.name.as_deref() == Some("Ada Lovelace"), "{user:?}");
            }
            Err(e) => assert!(deactivate && matches!(e, Refused::Inactive), "{e:?}"),
        }
    }
}

/// A sign-in with nothing to fill in does not write the user record, so `updated` stays the time of the last change.
#[tokio::test]
async fn sign_in_with_nothing_to_fill_in_does_not_write_the_user() {
    use nauth::gateway::login::{Method, Verified};
    use nauth::gateway::model::User;
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let store = nauth::store::Store::memory();
    let ops = nauth::gateway::manage::Ops::new(store.clone(), Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()));
    let new = nauth::gateway::manage::NewUser {
        name: Some("Countess".into()),
        picture: Some("https://a.example/mine.png".into()),
        ..new_github_user("ada@example.com")
    };
    let user = ops.create_user(new).await.unwrap();
    let path = User::path(&user.id);
    let (mut stored, version) = store.get_fresh::<User>(&path).await.unwrap().unwrap();
    stored.updated = 1;
    store.update(&path, &stored, version).await.unwrap();
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        name: Some("Ada Lovelace".into()),
        picture: Some("https://idp.example/ada.png".into()),
        ..Verified::default()
    };
    assert_eq!(admit(&ops, &config, Method::Github, &v).await.unwrap().id, user.id);
    assert_eq!(store.get_fresh::<User>(&path).await.unwrap().unwrap().0, stored);
}

/// A site that asks a provider again after 1 second, and refuses a user 3 seconds after the last confirmation.
/// `config` is further TOML, and `github` further lines of `[login.github]`.
pub async fn site_rechecking(idp: &Idp, config: &str, github: &str) -> Nauth {
    site_full(idp, &format!("[lifetimes]\nrecheck = \"1s\"\nrecheck_limit = \"3s\"\n{config}"), "", github).await
}

/// What a sign-in with no provider tokens does with the person: [`nauth::gateway::login::admit`] without the link.
async fn admit(
    ops: &nauth::gateway::manage::Ops,
    config: &nauth::config::Config,
    method: nauth::gateway::login::Method,
    v: &nauth::gateway::login::Verified,
) -> Result<nauth::gateway::model::User, nauth::gateway::login::Refused> {
    nauth::gateway::login::admit(ops, config, method, v, None, None, &nauth::gateway::model::SignIn::default())
        .await
        .map(|admitted| {
            assert!(admitted.session.is_none());
            admitted.user
        })
}

/// How often a sign-in, the requests after it and a sign-out read the store: once, for a user and for a new person. The
/// requests and the sign-out find the record in the cache. Each writes the user's record once.
#[tokio::test]
async fn signing_in_and_out_uses_the_store_as_little_as_possible() {
    use nauth::gateway::login::{Method, ProviderTokens, Verified};
    use nauth::gateway::model::User;
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n[signup]\nmode = \"open\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let store = nauth::store::Store::memory();
    let ops = nauth::gateway::manage::Ops::new(store.clone(), Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()));
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        ..Verified::default()
    };
    let tokens = |access: &str| ProviderTokens { access: Some(access.into()), ..ProviderTokens::default() };
    // each writes the user with the session
    for (access, reads, puts) in [("first", 1, 1), ("second", 1, 1)] {
        let (before, puts_before) = (store.reads(), store.puts());
        let admitted = nauth::gateway::login::admit(
            &ops,
            &config,
            Method::Github,
            &v,
            None,
            Some(&tokens(access)),
            &nauth::gateway::model::SignIn::default(),
        )
        .await
        .unwrap();
        assert_eq!(store.puts() - puts_before, puts, "{access}");
        let (user, key) = (admitted.user, admitted.session.unwrap());
        let kept = ProviderTokens::open(&ops.secrets, &user.id, Method::Github, &user.link.as_ref().unwrap().sealed);
        assert_eq!(kept.unwrap().access.as_deref(), Some(access));
        assert!(nauth::clock::now() - user.link.as_ref().unwrap().checked < 60);
        // the first request finds what the sign-in wrote, in the one record that it needs
        let found = nauth::gateway::credentials::session(&ops, &key, false).await.unwrap().unwrap();
        assert_eq!(found.0, user);
        assert!(found.2.expires.is_some_and(|at| at > nauth::clock::now()));
        assert!(nauth::gateway::credentials::end_session(&ops, &key).await.unwrap().is_some());
        assert_eq!((store.reads() - before, store.puts() - puts_before), (reads, puts + 1), "{access}");
        let stored = store.get_fresh::<User>(&User::path(&user.id)).await.unwrap().unwrap().0;
        assert_eq!((stored.sessions.len(), stored.link), (0, user.link));
        assert_eq!(store.list("cred").await.unwrap().len() + store.list("index").await.unwrap().len(), 0);
    }
}

/// A session ends only for a caller that presents its secret.
#[tokio::test]
async fn only_the_holder_of_a_session_ends_it() {
    use nauth::gateway::keys::{Key, Kind};
    let ops = nauth::gateway::manage::Ops::new(
        nauth::store::Store::memory(),
        Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()),
    );
    let new = new_user("ada@example.com");
    let user = ops.create_user(new).await.unwrap();
    let key = issue(&ops, Kind::Session, &user.id, "", None).await;
    let mut wrong = Key::generate(Kind::Session, &ops.secrets).unwrap();
    // an id with no record, then the session's id with another secret
    assert!(nauth::gateway::credentials::end_session(&ops, &wrong).await.unwrap().is_none());
    wrong.id.clone_from(&key.id);
    assert!(nauth::gateway::credentials::end_session(&ops, &wrong).await.unwrap().is_none());
    assert!(nauth::gateway::credentials::end_session(&ops, &key).await.unwrap().is_some());
    assert!(nauth::gateway::credentials::end_session(&ops, &key).await.unwrap().is_none());
}

/// A user that a sign-in created and `signup.mode` no longer admits keeps the tokens they had, in a link that is now
/// refused: the tokens of a refused sign-in are not stored. The refusal gives the record a new `User::record`, which
/// ends the user's tokens and grants, and it ends their sessions.
#[tokio::test]
async fn a_refused_sign_in_stores_no_tokens() {
    use nauth::gateway::login::{Method, ProviderTokens, Refused, Verified};
    let config = |signup: &str| {
        let text = format!("[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n{signup}");
        let env = nauth::config::Env::from_map(BTreeMap::new());
        nauth::config::Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap()
    };
    let ops = nauth::gateway::manage::Ops::new(
        nauth::store::Store::memory(),
        Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()),
    );
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        ..Verified::default()
    };
    let tokens = |access: &str| ProviderTokens { access: Some(access.into()), ..ProviderTokens::default() };
    let open = config("[signup]\nmode = \"open\"\n");
    let user = nauth::gateway::login::admit(
        &ops,
        &open,
        Method::Github,
        &v,
        None,
        Some(&tokens("a")),
        &nauth::gateway::model::SignIn::default(),
    )
    .await
    .unwrap()
    .user;
    let e = nauth::gateway::login::admit(
        &ops,
        &config(""),
        Method::Github,
        &v,
        None,
        Some(&tokens("b")),
        &nauth::gateway::model::SignIn::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Refused::NotInvited(_)), "{e:?}");
    let refused = ops.current_user(&user.id).await.unwrap();
    let link = |u: &nauth::gateway::model::User| u.link.clone().unwrap();
    assert_eq!((link(&refused).sealed, link(&refused).refused), (link(&user).sealed, true));
    assert_ne!(refused.record, user.record);
    assert!(!user.sessions.is_empty() && refused.sessions.is_empty());
    assert_eq!(refused.revocations, user.revocations + 1);
    // a sign-in that the rule admits again makes the link good, with the new tokens
    let again = nauth::gateway::login::admit(
        &ops,
        &open,
        Method::Github,
        &v,
        None,
        Some(&tokens("c")),
        &nauth::gateway::model::SignIn::default(),
    )
    .await
    .unwrap();
    assert!(again.session.is_some());
    assert!(!link(&again.user).refused && link(&again.user).sealed != link(&user).sealed);
    assert_eq!(again.user.record, refused.record);
}

/// A sign-in that starts from a cached user does not bring back one who was deleted elsewhere since.
#[tokio::test]
async fn user_deleted_while_cached_is_not_signed_in() {
    use nauth::gateway::login::{Method, ProviderTokens, Refused, Verified};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let url = format!("file://{}", dir.path().display());
    // two stores on one directory, as two instances have: each has its own cache
    let ops = |cache: u64| {
        let store = nauth::store::Store::open(&url, &[], std::time::Duration::from_secs(cache)).unwrap();
        nauth::gateway::manage::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
    };
    let (serving, other) = (ops(30), ops(0));
    let v = Verified {
        user_id: github_id_of("ada@example.com"),
        email: "ada@example.com".into(),
        email_verified: true,
        ..Verified::default()
    };
    let new = new_github_user(&v.email);
    let added = other.create_user(new).await.unwrap();
    let path = nauth::gateway::model::User::path(&added.id);
    assert!(serving.store.get::<nauth::gateway::model::User>(&path).await.unwrap().is_some());
    other.delete_user(&added.id).await.unwrap();
    let tokens = ProviderTokens { access: Some("t".into()), ..ProviderTokens::default() };
    let v = Verified { github_orgs: Some(vec!["pydantic".into()]), name: Some("Ada".into()), ..v };
    let e = nauth::gateway::login::admit(
        &serving,
        &config,
        Method::Github,
        &v,
        None,
        Some(&tokens),
        &nauth::gateway::model::SignIn::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Refused::NotInvited(_)), "{e:?}");
    assert_eq!(other.list_users().await.unwrap(), vec![]);
}

/// The status of a request for a private path with that session cookie.
pub async fn with_session(n: &Nauth, session: &str) -> u16 {
    client()
        .get(n.url("/x"))
        .header("cookie", format!("__Host-nauth={session}"))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// The status of a request for a private path with that bearer token.
async fn with_token(n: &Nauth, token: &str) -> u16 {
    client().get(n.url("/x")).bearer_auth(token).send().await.unwrap().status().as_u16()
}

async fn add_user(n: &Nauth, email: &str) -> nauth::gateway::model::User {
    n.ops().create_user(new_user(email)).await.unwrap()
}

/// [`add_user`] at GitHub.
async fn add_github_user(n: &Nauth, email: &str) -> nauth::gateway::model::User {
    n.ops().create_user(new_github_user(email)).await.unwrap()
}

pub const AFTER_RECHECK: std::time::Duration = std::time::Duration::from_millis(1200);

/// Waits for the start of the next second. A confirmation is stored in whole seconds, so with a `recheck` of 1
/// second it is out of date from then, and one made then lasts for almost a second.
async fn next_second() {
    let into = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_millis();
    tokio::time::sleep(std::time::Duration::from_millis(u64::from(1020 - into))).await;
}

/// Once Google no longer accepts the refresh token kept at sign-in, as for a disabled account, the session and the
/// API token stop working and are revoked, and a token made afterwards does not work until the person signs in
/// again. A user who never signed in is not asked about.
#[tokio::test]
async fn google_refusal_ends_every_key() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let (ada, _bob) = (add_user(&n, "ada@example.com").await, add_user(&n, "bob@example.com").await);
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let token = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    let bobs = new_token(&n.ops(), &id_of("bob@example.com")).await.key;
    let link = n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().clone();
    assert!(!link.refused && !link.sealed.is_empty() && !link.sealed.contains("1//rt-"));

    // while Google confirms the account, nothing changes, and requests that arrive together ask Google once
    next_second().await;
    let together = futures_util::future::join_all((0..6).map(|_| with_session(&n, &session))).await;
    assert_eq!(together, [200; 6]);
    assert_eq!(with_token(&n, &token).await, 200);
    assert_eq!(idp.state.lock().unwrap().refreshes, 1);
    assert!(n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().checked >= link.checked);

    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (401, 401));
    assert_eq!(tokens_of(&n.ops(), Some(&ada.id)).await.len(), 0);
    assert_eq!(n.ops().sessions(&ada.id).await.unwrap().len(), 0);
    assert!(n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().refused);
    // the user is still active, and a new token does not get past the refusal
    let later = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    assert_eq!(with_token(&n, &later).await, 401);
    // Bob has no provider to ask
    assert_eq!(with_token(&n, &bobs).await, 200);

    // a sign-in gets a new refresh token, and the token made in between works
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!((with_session(&n, &session).await, with_token(&n, &later).await), (200, 200));
    n.shutdown().await;
}

pub fn ada_person() -> Person {
    Person { email: "ada@example.com".into(), verified: true, hd: Some("example.com".into()), ..Person::default() }
}

/// A user that a sign-in created is refused once Google's ID token no longer has the Workspace domain, or no
/// longer gives the address as verified. A user whom an invitation admitted only needs the address.
#[tokio::test]
async fn leaving_the_workspace_ends_access() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "[signup]\nmode = \"organizations\"\ngoogle_domains = [\"example.com\"]\n", "").await;
    add_user(&n, "carl@example.com").await;
    let carl = Person { email: "carl@example.com".into(), ..ada_person() };
    let ada = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let carl = sign_in(&n, &idp, "google", carl, "/").await.session.unwrap();
    for p in idp.state.lock().unwrap().refresh.values_mut() {
        p.hd = None;
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &ada).await, with_session(&n, &carl).await), (401, 200));
    for p in idp.state.lock().unwrap().refresh.values_mut() {
        p.verified = false;
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &carl).await, 401);
    n.shutdown().await;
}

/// While the provider answers 500, keys work until `lifetimes.recheck_limit` after the last confirmation. Then
/// they are refused but kept, and work again once the provider confirms the person.
#[tokio::test]
async fn an_outage_refuses_after_the_limit_and_revokes_nothing() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "cache = \"0s\"\n", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let bob_user = add_user(&n, "bob@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let bob = Person { email: "bob@example.com".into(), ..ada_person() };
    let bobs = sign_in(&n, &idp, "google", bob, "/").await.session.unwrap();
    let token = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    let bobs_token = new_token(&n.ops(), &id_of("bob@example.com")).await.key;
    idp.state.lock().unwrap().down = true;
    let before = idp.state.lock().unwrap().token_requests;
    tokio::time::sleep(AFTER_RECHECK).await;
    // Google is asked once for each person, and not again by their next requests
    for _ in 0..2 {
        assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (200, 200));
        assert_eq!(with_session(&n, &bobs).await, 200);
    }
    assert_eq!(idp.state.lock().unwrap().token_requests - before, 2);
    tokio::time::sleep(std::time::Duration::from_millis(2900)).await;
    let r = client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send().await.unwrap();
    assert_eq!((r.status().as_u16(), set_cookie(&r, "__Host-nauth")), (401, None), "the browser keeps the session");
    unavailable(&n, &token).await;
    let user = n.ops().current_user(&ada.id).await.unwrap();
    assert!(!user.link.as_ref().unwrap().refused);
    assert_eq!(tokens_of(&n.ops(), Some(&ada.id)).await.len(), 1);
    assert_eq!(n.ops().sessions(&ada.id).await.unwrap().len(), 1);
    // a person who signs out now has no session left that would work again after the outage
    let sign_out = client().post(n.url("/auth/logout")).header("cookie", format!("__Host-nauth={bobs}"));
    assert_eq!(sign_out.header("sec-fetch-site", "same-origin").send().await.unwrap().status(), 303);
    assert_eq!(n.ops().sessions(&bob_user.id).await.unwrap().len(), 0);
    // the outage does not hide that a user was deactivated: nauth needs no provider to say that the token is invalid,
    // also before the deactivation has deleted it
    unavailable(&n, &bobs_token).await;
    let (store, path) = (n.ops().store, nauth::gateway::model::User::path(&bob_user.id));
    let (mut bob, version) = store.get_fresh::<nauth::gateway::model::User>(&path).await.unwrap().unwrap();
    bob.active = false;
    store.update(&path, &bob, version).await.unwrap();
    assert_eq!(with_token(&n, &bobs_token).await, 401);
    idp.state.lock().unwrap().down = false;
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (200, 200));
    n.shutdown().await;
}

/// GitHub's organizations are read again at each check: the JWT lists the new ones, and a user that a sign-in
/// created is refused once none of them is in `signup.github_orgs`.
#[tokio::test]
async fn github_membership_is_read_again() {
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"acme\"]\n";
    let n = site_rechecking(&idp, signup, "read_orgs = \"all\"").await;
    let ada = member("ada@example.com", &[("acme", "active")]);
    let session = sign_in(&n, &idp, "github", ada, "/").await.session.unwrap();
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["acme"]));
    for p in idp.state.lock().unwrap().tokens.values_mut() {
        p.orgs.push(("Beta".into(), "active".into()));
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["acme", "beta"]));
    for p in idp.state.lock().unwrap().tokens.values_mut() {
        p.orgs.retain(|(login, _)| login != "acme");
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 401);
    let user = n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap();
    assert!(user.link.as_ref().unwrap().refused);
    assert_eq!(n.ops().sessions(&user.id).await.unwrap().len(), 0);
    n.shutdown().await;
}

/// A GitHub access token that expires is replaced with the refresh token, which GitHub accepts once: the second
/// check works only because the first one kept the new pair.
#[tokio::test]
async fn github_expiring_tokens_are_refreshed() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    add_github_user(&n, "ada@example.com").await;
    let ada = Person { expiring: Some(1), ..member("ada@example.com", &[]) };
    let session = sign_in(&n, &idp, "github", ada, "/").await.session.unwrap();
    for used in 1..=2 {
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!(with_session(&n, &session).await, 200);
        assert_eq!(idp.state.lock().unwrap().refreshes, used);
        assert_eq!(
            n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().link.as_ref().unwrap().rotating,
            None
        );
    }
    // while another instance is replacing the tokens, this one does not use the refresh token, and learns nothing
    let mark = |n: &Nauth| {
        let ops = n.ops();
        async move {
            let id = ops.current_user(&github_id_of("ada@example.com")).await.unwrap().id;
            let at = nauth::clock::now();
            ops.update_user_retrying(&id, |u| u.link.as_mut().unwrap().rotating = Some(at)).await.unwrap();
        }
    };
    mark(&n).await;
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    assert_eq!(idp.state.lock().unwrap().refreshes, 2);
    let user = n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap();
    assert!(user.link.as_ref().unwrap().rotating.is_some());
    // once the mark is gone, a refresh token GitHub no longer has is a refusal
    n.ops().update_user_retrying(&user.id, |u| u.link.as_mut().unwrap().rotating = None).await.unwrap();
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 401);
    n.shutdown().await;
}

/// Google gives a refresh token at the first consent only. A sign-in that brings none, for a user nauth holds no
/// usable one for, goes back to Google with `prompt=consent` and gives no session; with a usable one kept, the
/// sign-in goes through.
#[tokio::test]
async fn google_without_a_refresh_token_asks_for_consent() {
    let idp = idp().await;
    let n = site_with(&idp, "", "select_account = true").await;
    let ada = add_user(&n, "ada@example.com").await;
    let silent = || Person { no_refresh: true, ..ada_person() };
    let first = sign_in(&n, &idp, "google", silent(), "%2Fdocs").await;
    assert!(first.session.is_none());
    assert_eq!(first.resp.status(), 302);
    let again = query(first.resp.headers()["location"].to_str().unwrap());
    assert_eq!(again["prompt"], "select_account consent");
    assert!(n.ops().current_user(&ada.id).await.unwrap().link.is_none());
    assert_eq!(n.ops().sessions(&ada.id).await.unwrap().len(), 0);
    // still none after consent: an error, and no third trip
    let stuck = provider_leg(&n, &idp, "google", silent(), &first.resp).await;
    assert_eq!(stuck.resp.status(), 400);
    assert!(stuck.session.is_none());
    assert_eq!(set_cookie(&stuck.resp, "__Host-nauth-signin").as_deref(), Some(""));

    let first = sign_in(&n, &idp, "google", silent(), "%2Fdocs").await;
    let done = provider_leg(&n, &idp, "google", ada_person(), &first.resp).await;
    assert_eq!(done.resp.headers()["location"], "/docs");
    assert!(done.session.is_some());
    // now nauth holds a refresh token, and a sign-in without one is enough
    let kept = n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().sealed.clone();
    assert!(sign_in(&n, &idp, "google", silent(), "/").await.session.is_some());
    assert_eq!(n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().sealed, kept);
    n.shutdown().await;
}

/// A person who signs in with both providers is two users, also with one address, and neither has anything of the
/// other: a refusal by one provider ends only the keys of its user.
#[tokio::test]
async fn the_two_providers_have_their_own_users() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "[signup]\nmode = \"open\"\n", "").await;
    let google = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let github = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
    let (at_google, at_github) = (id_of("ada@example.com"), github_id_of("ada@example.com"));
    for (session, id) in [(&google, &at_google), (&github, &at_github)] {
        let c = claims(&n, session).await;
        assert_eq!((&c["sub"], &c["email"]), (&json!(id), &json!("ada@example.com")));
        assert_eq!(n.ops().sessions(id).await.unwrap().len(), 1);
    }
    let token = new_token(&n.ops(), &at_google).await.key;
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &google).await, with_token(&n, &token).await), (401, 401));
    assert_eq!(with_session(&n, &github).await, 200);
    n.shutdown().await;
}

/// A refresh token that Google replaces when it is used is kept in place of the one before: the second check
/// works only with the new one. A mark that an instance is replacing the tokens does not hold up Google, whose
/// refresh token can be used more than once.
#[tokio::test]
async fn google_refresh_token_replaced() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let person = Person { rotating: true, ..ada_person() };
    let session = sign_in(&n, &idp, "google", person, "/").await.session.unwrap();
    for used in 1..=2 {
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!(with_session(&n, &session).await, 200);
        assert_eq!(idp.state.lock().unwrap().refreshes, used);
    }
    let at = nauth::clock::now();
    n.ops().update_user_retrying(&ada.id, |u| u.link.as_mut().unwrap().rotating = Some(at)).await.unwrap();
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 401);
    n.shutdown().await;
}

/// While GitHub answers 500, nothing about the person is learnt, and their keys work.
#[tokio::test]
async fn github_outage_is_not_a_refusal() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    add_github_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
    idp.state.lock().unwrap().down = true;
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    assert!(!n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().link.as_ref().unwrap().refused);
    n.shutdown().await;
}

/// As [`site_rechecking`], but a user is refused only an hour after the last confirmation.
async fn site_rechecking_long(idp: &Idp) -> Nauth {
    site_full(idp, "[lifetimes]\nrecheck = \"1s\"\nrecheck_limit = \"1h\"\n", "", "").await
}

/// A check reads `/user` once, for the id of the account and the login that `read_orgs = "public"` needs. It asks for
/// the organizations without waiting for the email.
#[tokio::test]
async fn a_github_check_does_not_wait_for_each_answer() {
    for read_orgs in ["off", "all", "public"] {
        let idp = idp().await;
        let n = site_rechecking(&idp, "", &format!("read_orgs = \"{read_orgs}\"")).await;
        add_github_user(&n, "ada@example.com").await;
        let person = member("ada@example.com", &[("acme", "active")]);
        let session = sign_in(&n, &idp, "github", person, "/").await.session.unwrap();
        let before = {
            let mut st = idp.state.lock().unwrap();
            assert_eq!(st.users_fetched, 1, "{read_orgs}");
            st.emails_delay = std::time::Duration::from_millis(1000);
            st.orgs_fetched
        };
        tokio::time::sleep(AFTER_RECHECK).await;
        let during = async {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            idp.state.lock().unwrap().orgs_fetched - before
        };
        let (status, orgs) = tokio::join!(with_session(&n, &session), during);
        assert_eq!((status, orgs), (200, usize::from(read_orgs != "off")), "{read_orgs}");
        assert_eq!(idp.state.lock().unwrap().users_fetched, 2, "{read_orgs}");
        n.shutdown().await;
    }
}

/// A confirmation is kept in memory while the stored one is younger than half of `recheck_limit`: the check writes
/// nothing, and the next request does not ask again.
#[tokio::test]
async fn a_confirmation_is_not_written_while_the_stored_one_is_young() {
    let idp = idp().await;
    let n = site_full(&idp, "[lifetimes]\nrecheck = \"5s\"\nrecheck_limit = \"1h\"\n", "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let path = nauth::gateway::model::User::path(&ada.id);
    let ops = n.ops();
    let stored = async || ops.store.get_fresh::<Value>(&path).await.unwrap().unwrap().0;
    let before = stored().await;
    tokio::time::sleep(std::time::Duration::from_millis(6100)).await;
    let asked = idp.state.lock().unwrap().refreshes;
    for _ in 0..3 {
        assert_eq!(with_session(&n, &session).await, 200);
        assert_eq!(idp.state.lock().unwrap().refreshes, asked + 1);
    }
    assert_eq!(stored().await, before);
    n.shutdown().await;
}

/// Before nauth asks a provider it reads the user from the store. So one whom another instance deactivated is refused
/// then, although this instance has them in its cache.
#[tokio::test]
async fn a_recheck_finds_a_user_deactivated_elsewhere() {
    let idp = idp().await;
    let n = site_rechecking_long(&idp).await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!(with_session(&n, &session).await, 200);
    n.ops().update_user_retrying(&ada.id, |u| u.active = false).await.unwrap();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 401);
    n.shutdown().await;
}

/// A GitHub access token that has not expired is used as it is, and the refresh token is kept for later.
#[tokio::test]
async fn github_token_that_has_not_expired_is_not_refreshed() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let ada = add_github_user(&n, "ada@example.com").await;
    let person = Person { expiring: Some(3600), ..member("ada@example.com", &[]) };
    let session = sign_in(&n, &idp, "github", person, "/").await.session.unwrap();
    let before = n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().clone();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    assert_eq!(idp.state.lock().unwrap().refreshes, 0);
    let after = n.ops().current_user(&ada.id).await.unwrap().link.as_ref().unwrap().clone();
    assert_eq!(after.sealed, before.sealed);
    assert!(after.checked > before.checked);
    n.shutdown().await;
}

/// GitHub issues new tokens and then takes longer than nauth waits to say who the person is. The new tokens are
/// kept, so the next check does not present the used refresh token, which would read as GitHub refusing the person.
#[tokio::test]
async fn github_slow_after_a_refresh_keeps_the_new_tokens() {
    let idp = idp().await;
    let n = site_rechecking_long(&idp).await;
    add_github_user(&n, "ada@example.com").await;
    let ada = Person { expiring: Some(1), ..member("ada@example.com", &[]) };
    let session = sign_in(&n, &idp, "github", ada, "/").await.session.unwrap();
    idp.state.lock().unwrap().emails_delay = std::time::Duration::from_secs(12);
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    idp.state.lock().unwrap().emails_delay = std::time::Duration::ZERO;
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    assert_eq!(idp.state.lock().unwrap().refreshes, 2);
    assert!(!n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().link.as_ref().unwrap().refused);
    n.shutdown().await;
}

/// A client that disconnects during a check does not stop it. The new tokens are in the store, with the mark
/// removed, before GitHub says who the person is, and the check then confirms them.
#[tokio::test]
async fn a_client_that_disconnects_does_not_stop_the_check() {
    let idp = idp().await;
    let n = site_rechecking_long(&idp).await;
    add_github_user(&n, "ada@example.com").await;
    let ada = Person { expiring: Some(1), ..member("ada@example.com", &[]) };
    let session = sign_in(&n, &idp, "github", ada, "/").await.session.unwrap();
    // a confirmation is written when the stored one is older than half of the limit
    let user = n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap();
    let long_ago = nauth::clock::now() - 2000;
    let user = n.ops().update_user_retrying(&user.id, |u| u.link.as_mut().unwrap().checked = long_ago).await.unwrap();
    let before = user.link.as_ref().unwrap().clone();
    // the client leaves while the token endpoint is answering
    {
        let mut st = idp.state.lock().unwrap();
        st.token_delay = std::time::Duration::from_millis(600);
        st.emails_delay = std::time::Duration::from_millis(1500);
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    let left = client()
        .get(n.url("/x"))
        .header("cookie", format!("__Host-nauth={session}"))
        .timeout(std::time::Duration::from_millis(300))
        .send()
        .await;
    assert!(left.unwrap_err().is_timeout());
    let stored = async || {
        let id = n.ops().current_user(&github_id_of("ada@example.com")).await.unwrap().id;
        let path = nauth::gateway::model::User::path(&id);
        n.ops()
            .store
            .get_fresh::<nauth::gateway::model::User>(&path)
            .await
            .unwrap()
            .unwrap()
            .0
            .link
            .as_ref()
            .unwrap()
            .clone()
    };
    // GitHub has issued the new tokens and has not yet said who the person is
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    let during = stored().await;
    assert_ne!(during.sealed, before.sealed);
    assert_eq!((during.rotating, during.checked), (None, before.checked));
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(stored().await.checked > before.checked + 1000);
    {
        let mut st = idp.state.lock().unwrap();
        (st.token_delay, st.emails_delay) = Default::default();
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 200);
    n.shutdown().await;
}

/// Requests that wait while another asks a provider that does not answer use what that request learnt, and do not
/// ask again one after the other.
#[tokio::test]
async fn requests_wait_for_a_hanging_provider_once() {
    let idp = idp().await;
    let n = site_rechecking_long(&idp).await;
    add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let before = {
        let mut st = idp.state.lock().unwrap();
        st.token_delay = std::time::Duration::from_secs(60);
        st.token_requests
    };
    tokio::time::sleep(AFTER_RECHECK).await;
    let together = futures_util::future::join_all((0..4).map(|_| with_session(&n, &session))).await;
    assert_eq!(together, [200; 4]);
    assert_eq!(idp.state.lock().unwrap().token_requests - before, 1);
    n.shutdown().await;
}

/// Requests that wait while a provider refuses the person are refused too, though they read the user's record
/// before the refusal was written. The same goes for an outage past `lifetimes.recheck_limit`.
#[tokio::test]
async fn requests_that_wait_for_a_refusal_are_refused() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let before = {
        let mut st = idp.state.lock().unwrap();
        st.down = true;
        st.token_delay = std::time::Duration::from_millis(300);
        st.token_requests
    };
    tokio::time::sleep(std::time::Duration::from_millis(4100)).await;
    let together = futures_util::future::join_all((0..4).map(|_| with_session(&n, &session))).await;
    assert_eq!(together, [401; 4]);
    assert_eq!(idp.state.lock().unwrap().token_requests - before, 1);
    assert_eq!(n.ops().sessions(&ada.id).await.unwrap().len(), 1);
    {
        let mut st = idp.state.lock().unwrap();
        st.down = false;
        st.refresh.clear();
    }
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    let together = futures_util::future::join_all((0..4).map(|_| with_session(&n, &session))).await;
    assert_eq!(together, [401; 4]);
    assert_eq!(n.ops().sessions(&ada.id).await.unwrap().len(), 0);
    n.shutdown().await;
}

/// While an outage has lasted past `lifetimes.recheck_limit`, the token endpoint answers 503 and does not use up
/// the client's refresh token or code, so both work once the provider answers. A refresh token that was used
/// before still ends its grant, and a refused person gets `invalid_grant`.
#[tokio::test]
async fn an_outage_does_not_use_up_a_refresh_token_or_a_code() {
    use nauth::gateway::keys::Kind;
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    assert!(sign_in(&n, &idp, "google", ada_person(), "/").await.session.is_some());
    let registration = json!({"client_name": "c", "redirect_uris": ["http://127.0.0.1/cb"]});
    let r = client().post(n.url("/auth/login/oauth/register")).json(&registration).send().await.unwrap();
    let client_id = r.json::<Value>().await.unwrap()["client_id"].as_str().unwrap().to_string();
    let verifier = "v".repeat(43);
    let issue = async |kind: Kind| {
        let ops = n.ops();
        let key = common::issue(&ops, kind, &ada.id, &client_id, Some(std::time::Duration::from_secs(600))).await;
        if kind == Kind::Code {
            let stored = ops.store.get_fresh::<nauth::gateway::model::Grant>(&key.path()).await.unwrap();
            let (mut grant, version) = stored.unwrap();
            let code = grant.code.as_mut().unwrap();
            code.redirect_uri = Some("http://127.0.0.1/cb".into());
            code.challenge = Some(s256(&verifier));
            ops.store.update(&key.path(), &grant, version).await.unwrap();
        }
        key.reveal().as_str().to_string()
    };
    let grant = async |kind: Kind, key: &str| {
        let form = if kind == Kind::Code {
            vec![
                ("grant_type", "authorization_code"),
                ("code", key),
                ("redirect_uri", "http://127.0.0.1/cb"),
                ("code_verifier", verifier.as_str()),
                ("client_id", client_id.as_str()),
            ]
        } else {
            vec![("grant_type", "refresh_token"), ("refresh_token", key), ("client_id", client_id.as_str())]
        };
        let r = client().post(n.url("/auth/login/oauth/token")).form(&form).send().await.unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap())
    };
    let (code, first) = (issue(Kind::Code).await, issue(Kind::Refresh).await);
    let used = issue(Kind::Refresh).await;
    let (status, answer) = grant(Kind::Refresh, &used).await;
    assert_eq!(status, 200, "{answer}");
    let after_used = answer["refresh_token"].as_str().unwrap().to_string();

    idp.state.lock().unwrap().down = true;
    tokio::time::sleep(std::time::Duration::from_millis(4100)).await;
    for (kind, key) in [(Kind::Code, &code), (Kind::Refresh, &first)] {
        let (status, answer) = grant(kind, key).await;
        assert_eq!((status, &answer["error"]), (503, &json!("temporarily_unavailable")));
    }
    // the reuse is found during the outage
    let (status, answer) = grant(Kind::Refresh, &used).await;
    assert_eq!((status, &answer["error"]), (400, &json!("invalid_grant")));

    idp.state.lock().unwrap().down = false;
    tokio::time::sleep(AFTER_RECHECK).await;
    for (kind, key) in [(Kind::Code, &code), (Kind::Refresh, &first)] {
        let (status, answer) = grant(kind, key).await;
        assert_eq!(status, 200, "{answer}");
    }
    assert_eq!(grant(Kind::Refresh, &after_used).await.0, 400);

    let (code, last) = (issue(Kind::Code).await, issue(Kind::Refresh).await);
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    for (kind, key) in [(Kind::Code, &code), (Kind::Refresh, &last)] {
        let (status, answer) = grant(kind, key).await;
        assert_eq!((status, &answer["error"]), (400, &json!("invalid_grant")));
    }
    n.shutdown().await;
}

/// A named pipe in place of a record in the store. A read waits on it until this is dropped.
struct Unanswered(std::path::PathBuf);

impl Unanswered {
    fn new(record: std::path::PathBuf) -> Self {
        std::fs::remove_file(&record).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(&record).status().unwrap().success());
        Self(record)
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        // the readers get an empty record when the pipe is closed, and later ones find none; opening it for both
        // reading and writing does not wait
        let pipe = std::fs::OpenOptions::new().read(true).write(true).open(&self.0);
        let _ = std::fs::remove_file(&self.0);
        drop(pipe);
    }
}

/// When the store does not answer, a check of a user's or an admin's credential ends at `limits.store_timeout`.
#[tokio::test]
async fn a_check_does_not_wait_for_the_store_for_ever() {
    let idp = idp().await;
    let n = site_full(&idp, "[lifetimes]\ncache = \"0s\"\n[limits]\nstore_timeout = \"1s\"\n", "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let token = new_token(&n.ops(), &ada.id).await.key;
    let boss = admin(&n, "boss", nauth::admin::admins::Access::ReadOnly).await;
    assert_eq!(with_session(&n, &session).await, 200);
    let store = n.dir.path().join("store");
    let _user = Unanswered::new(store.join(nauth::gateway::model::User::path(&ada.id)));
    let began = std::time::Instant::now();
    let limit = std::time::Duration::from_secs(5);
    let checks = async { tokio::join!(with_session(&n, &session), unavailable(&n, &token)) };
    let (status, ()) = tokio::time::timeout(limit, checks).await.expect("the check goes on");
    assert_ne!(status, 200);
    let took = began.elapsed();
    assert!(took.as_millis() > 900 && took.as_secs() < 4, "{took:?}");

    let record = std::fs::read_dir(store.join("admins")).unwrap().next().unwrap().unwrap().path();
    let _admin = Unanswered::new(record);
    let began = std::time::Instant::now();
    let list = client().get(n.url("/auth/admin/users")).bearer_auth(boss.jwt()).send();
    let r = tokio::time::timeout(limit, list).await.expect("the check goes on").unwrap();
    let took = began.elapsed();
    assert_eq!(r.status(), 503);
    assert!(took.as_millis() > 900 && took.as_secs() < 4, "{took:?}");
}

/// Requests of one person whose recheck is due wait for each other. When the store does not answer the first, the
/// others do not each wait for the whole limit too.
#[tokio::test]
async fn requests_that_wait_for_a_recheck_share_a_failed_read() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "[limits]\nstore_timeout = \"1s\"\n", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!(with_session(&n, &session).await, 200);
    let _user = Unanswered::new(n.dir.path().join("store").join(nauth::gateway::model::User::path(&ada.id)));
    tokio::time::sleep(AFTER_RECHECK).await;
    let began = std::time::Instant::now();
    let requests = futures_util::future::join_all((0..6).map(|_| with_session(&n, &session)));
    let answers = tokio::time::timeout(std::time::Duration::from_secs(5), requests).await.expect("each waits");
    let took = began.elapsed();
    assert!(answers.iter().all(|status| *status != 200), "{answers:?}");
    assert!(took.as_millis() > 900 && took.as_secs() < 4, "{took:?}");
}

/// Checks that a request with that bearer token gets the 503 that lets a client keep the token.
async fn unavailable(n: &Nauth, token: &str) {
    let r = client().get(n.url("/x")).bearer_auth(token).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers().get("www-authenticate")), (503, None));
    assert_eq!(r.headers()["retry-after"], "10");
    assert_eq!(r.text().await.unwrap(), "temporarily unavailable\n");
}

/// While a record cannot be read, a token and a link get a 503, and a session the usual refusal without the
/// `Set-Cookie` that would delete it. A key that is known to be invalid gets what it always does.
#[tokio::test]
async fn a_store_error_does_not_say_that_a_key_is_invalid() {
    let idp = idp().await;
    let n = site_full(&idp, "[lifetimes]\ncache = \"0s\"\n", "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let token = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    let link = new_link(&n.ops(), &id_of("ada@example.com"), "/doc").await.key;
    let revoked = new_token(&n.ops(), &id_of("ada@example.com")).await;
    n.ops().revoke_token(&revoked.token.id).await.unwrap();
    let record = n.dir.path().join("store").join(nauth::gateway::model::User::path(&ada.id));
    let kept = std::fs::read(&record).unwrap();
    let with_cookie = |key: String| client().get(n.url("/x")).header("cookie", format!("__Host-nauth={key}")).send();
    let by_link = || client().get(n.url(&format!("/doc?auth={link}"))).send();

    std::fs::write(&record, "{").unwrap();
    let r = with_cookie(session.clone()).await.unwrap();
    assert_eq!((r.status().as_u16(), set_cookie(&r, "__Host-nauth")), (401, None));
    unavailable(&n, &token).await;
    assert_eq!(by_link().await.unwrap().status(), 503);
    // the controls
    let r = with_cookie("nauth_session_nonsense".into()).await.unwrap();
    assert_eq!((r.status().as_u16(), set_cookie(&r, "__Host-nauth").as_deref()), (401, Some("")));
    for invalid in ["nonsense", revoked.key.as_str()] {
        let r = client().get(n.url("/x")).bearer_auth(invalid).send().await.unwrap();
        assert_eq!(r.status(), 401);
        assert!(r.headers()["www-authenticate"].to_str().unwrap().contains("error=\"invalid_token\""));
        assert!(!r.headers().contains_key("retry-after"));
    }

    std::fs::write(&record, kept).unwrap();
    assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (200, 200));
    assert_eq!(by_link().await.unwrap().status(), 200);
    n.shutdown().await;
}

/// A refusal that cannot be written to the user's record still stops their keys, which are kept until it can be. A
/// confirmation that cannot be written stops nothing.
#[tokio::test]
async fn a_refusal_that_cannot_be_stored_still_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "read_orgs = \"all\"").await;
    let ada = add_github_user(&n, "ada@example.com").await;
    let person = member("ada@example.com", &[("acme", "active")]);
    let session = sign_in(&n, &idp, "github", person, "/").await.session.unwrap();
    let token = new_token(&n.ops(), &ada.id).await.key;
    for p in idp.state.lock().unwrap().tokens.values_mut() {
        p.orgs.push(("beta".into(), "active".into()));
    }
    let users = n.dir.path().join("store/users");
    let set_mode = |mode| std::fs::set_permissions(&users, std::fs::Permissions::from_mode(mode)).unwrap();
    set_mode(0o500);
    next_second().await;
    assert_eq!(claims(&n, &session).await["github_orgs"], json!(["acme"]));
    idp.state.lock().unwrap().tokens.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    let refused = (with_token(&n, &token).await, with_session(&n, &session).await);
    set_mode(0o700);
    assert_eq!(refused, (503, 401));
    let user = n.ops().current_user(&ada.id).await.unwrap();
    assert!(!user.link.as_ref().unwrap().refused && user.sessions.len() == 1, "nothing was written");
    assert_eq!(with_token(&n, &token).await, 401);
    assert!(n.ops().current_user(&ada.id).await.unwrap().link.unwrap().refused);
    n.shutdown().await;
}

/// A status that says nothing about the person deletes nothing. A 403 that is not a rate limit is a refusal.
#[tokio::test]
async fn an_unusual_answer_from_github_is_not_a_refusal() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    add_github_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
    let token = new_token(&n.ops(), &github_id_of("ada@example.com")).await.key;
    let limited = r#"{"message": "You have exceeded a secondary rate limit. Please wait."}"#;
    for answer in [(302, ""), (404, ""), (410, ""), (451, ""), (403, limited)] {
        idp.state.lock().unwrap().emails_answer = Some(answer);
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (200, 200), "{answer:?}");
        idp.state.lock().unwrap().emails_answer = None;
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (200, 200), "after {answer:?}");
    }
    idp.state.lock().unwrap().emails_answer = Some((403, r#"{"message": "Resource not accessible"}"#));
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &session).await, with_token(&n, &token).await), (401, 401));
    n.shutdown().await;
}

/// A token whose record could not be deleted when the provider refused the person does not work again: the refusal
/// gave the user a new `record`. The refusal and the next sign-in do not fail because of the record that is left.
#[tokio::test]
async fn a_refusal_ends_a_token_that_it_cannot_delete() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    let ada = add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let made = new_token(&n.ops(), &id_of("ada@example.com")).await;
    let record = n.dir.path().join("store").join(nauth::gateway::model::Token::path(&made.token.id));
    let kept = std::fs::read(&record).unwrap();
    // a directory in place of the record, so that deleting it fails
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir_all(record.join("x")).unwrap();
    idp.state.lock().unwrap().refresh.clear();
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &session).await, 401);
    let refused = n.ops().current_user(&ada.id).await.unwrap();
    assert!(refused.link.as_ref().unwrap().refused && refused.record != ada.record);

    std::fs::remove_dir_all(&record).unwrap();
    std::fs::write(&record, kept).unwrap();
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!((with_session(&n, &session).await, with_token(&n, &made.key).await), (200, 401));
    // the sign-in made no new `record`, and no list shows the token that is left
    assert_eq!(n.ops().current_user(&ada.id).await.unwrap().record, refused.record);
    assert_eq!(tokens_of(&n.ops(), Some(&ada.id)).await.len(), 0);
    let token = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!(with_token(&n, &token).await, 200);
    n.shutdown().await;
}

/// A sign-out that cannot end the session says so with a 503 and leaves the cookie, and works when it is sent again.
#[tokio::test]
async fn a_sign_out_that_fails_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let idp = idp().await;
    let n = site_full(&idp, "[lifetimes]\ncache = \"0s\"\n", "", "").await;
    add_user(&n, "ada@example.com").await;
    let session = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let users = n.dir.path().join("store/users");
    let set_mode = |mode| std::fs::set_permissions(&users, std::fs::Permissions::from_mode(mode)).unwrap();
    let sign_out = || {
        let request = client().post(n.url("/auth/logout")).header("cookie", format!("__Host-nauth={session}"));
        request.header("sec-fetch-site", "same-origin").send()
    };
    // no record can be written
    set_mode(0o500);
    let r = sign_out().await.unwrap();
    set_mode(0o700);
    assert_eq!((r.status().as_u16(), set_cookie(&r, "__Host-nauth")), (503, None));
    assert!(r.text().await.unwrap().contains("you are still signed in"));
    assert_eq!(with_session(&n, &session).await, 200);
    let r = sign_out().await.unwrap();
    assert_eq!((r.status().as_u16(), set_cookie(&r, "__Host-nauth").as_deref()), (303, Some("")));
    assert_eq!(with_session(&n, &session).await, 401);
    n.shutdown().await;
}

/// A `next` that does not fit in the sign-in cookie is replaced by `/`, so that the browser keeps the cookie.
#[tokio::test]
async fn a_long_next_does_not_break_the_sign_in() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    add_user(&n, "ada@example.com").await;
    for (length, kept) in [(2000, true), (3000, false), (6000, false)] {
        let next = format!("/{}", "a".repeat(length));
        let start = client().get(n.url(&format!("/auth/login/google?next={next}"))).send().await.unwrap();
        assert!(start.headers()["set-cookie"].len() <= 4096, "{length}");
        let done = provider_leg(&n, &idp, "google", ada_person(), &start).await;
        assert!(done.session.is_some());
        assert_eq!(done.resp.headers()["location"], if kept { next.as_str() } else { "/" });
    }
    n.shutdown().await;
}

/// `signup.google_domains` is asked only of a Google sign-in, and `signup.github_orgs` only of a GitHub one. A member
/// of an organization gets in with GitHub also when their address is in one of the domains, and stays in when their
/// Google account does not.
#[tokio::test]
async fn each_rule_is_for_its_provider() {
    let idp = idp().await;
    let signup = "[signup]\nmode = \"organizations\"\ngoogle_domains = [\"Example.com\"]\ngithub_orgs = [\"acme\"]\n";
    let n = site_rechecking(&idp, signup, "read_orgs = \"all\"").await;
    let acme = [("acme", "active")];
    let github = sign_in(&n, &idp, "github", member("Ada@Example.com", &acme), "/").await.session.unwrap();
    let google = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    assert_eq!(claims(&n, &github).await["sub"], json!(github_id_of("ada@example.com")));
    // the address alone admits nobody at GitHub, and the organization nobody at Google
    let refused = sign_in(&n, &idp, "github", member("bob@example.com", &[("zed", "active")]), "/").await;
    assert_eq!(refused.resp.status(), 403);
    let personal = Person { hd: None, ..member("ada@example.com", &acme) };
    assert_eq!(sign_in(&n, &idp, "google", personal, "/").await.resp.status(), 403);
    assert_eq!(n.ops().list_users().await.unwrap().len(), 2);

    // when Ada leaves the Workspace, only the Google user goes
    for p in idp.state.lock().unwrap().refresh.values_mut() {
        p.hd = None;
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &google).await, with_session(&n, &github).await), (401, 200));
    for p in idp.state.lock().unwrap().tokens.values_mut() {
        p.orgs.clear();
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!(with_session(&n, &github).await, 401);
    n.shutdown().await;
}

/// Several first sign-ins of one account at once, on two instances, make one user and all are let in.
#[tokio::test(flavor = "multi_thread")]
async fn first_sign_ins_at_once() {
    use nauth::gateway::login::{Method, Verified};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n[signup]\nmode = \"open\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = Arc::new(nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap());
    for round in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        let ops = || {
            let store = nauth::store::Store::open(&url, &[], std::time::Duration::from_secs(30)).unwrap();
            nauth::gateway::manage::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
        };
        let instances = [ops(), ops()];
        let sign_ins = (0..4).map(|i| {
            let (ops, config) = (instances[i % 2].clone(), config.clone());
            tokio::spawn(async move {
                let v = Verified {
                    user_id: "google:1".into(),
                    email: "ada@example.com".into(),
                    email_verified: true,
                    ..Verified::default()
                };
                admit(&ops, &config, Method::Google, &v).await.unwrap()
            })
        });
        let users = ops();
        for user in futures_util::future::join_all(sign_ins).await {
            assert_eq!(user.unwrap().record, users.current_user("google:1").await.unwrap().record, "{round}");
        }
        assert_eq!(users.list_users().await.unwrap().len(), 1, "{round}");
    }
}

/// The address of an account can change: the user is the same, at a sign-in and when the provider is asked again, and
/// the application gets the new address. It must still be verified.
#[tokio::test]
async fn a_changed_address_is_the_same_user() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "", "").await;
    for (method, user) in [("google", new_user("ada@example.com")), ("github", new_github_user("ada@example.com"))] {
        let id = n.ops().create_user(user).await.unwrap().id;
        let account = id.split_once(':').unwrap().1.to_string();
        let person = |email: &str| Person { id: Some(account.clone()), ..member(email, &[]) };
        let session = sign_in(&n, &idp, method, person("Ada@new.example"), "/").await.session.unwrap();
        let c = claims(&n, &session).await;
        assert_eq!((&c["sub"], &c["email"]), (&json!(id), &json!("ada@new.example")));
        let change = |f: &dyn Fn(&mut Person)| {
            let mut st = idp.state.lock().unwrap();
            let IdpState { refresh, tokens, .. } = &mut *st;
            refresh.values_mut().chain(tokens.values_mut()).for_each(f);
        };
        change(&|p| p.email = "ada@newer.example".into());
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!(claims(&n, &session).await["email"], "ada@newer.example");
        assert_eq!(n.ops().current_user(&id).await.unwrap().email, "ada@newer.example");
        change(&|p| p.verified = false);
        tokio::time::sleep(AFTER_RECHECK).await;
        assert_eq!(with_session(&n, &session).await, 401, "{method}");
        let unverified = Person { verified: false, ..person("ada@new.example") };
        assert_eq!(sign_in(&n, &idp, method, unverified, "/").await.resp.status(), 403);
    }
    assert_eq!(n.ops().list_users().await.unwrap().len(), 2);
    n.shutdown().await;
}

/// The kept tokens give another account when nauth asks again: the user's keys end, whatever the address is.
#[tokio::test]
async fn tokens_of_another_account_are_a_refusal() {
    let idp = idp().await;
    let n = site_rechecking(&idp, "[signup]\nmode = \"open\"\n", "").await;
    let google = sign_in(&n, &idp, "google", ada_person(), "/").await.session.unwrap();
    let github = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
    {
        let mut st = idp.state.lock().unwrap();
        let IdpState { refresh, tokens, .. } = &mut *st;
        refresh.values_mut().chain(tokens.values_mut()).for_each(|p| p.id = Some("999".into()));
    }
    tokio::time::sleep(AFTER_RECHECK).await;
    assert_eq!((with_session(&n, &google).await, with_session(&n, &github).await), (401, 401));
    n.shutdown().await;
}

/// An account whose id has not the form that the provider documents signs nobody in.
#[tokio::test]
async fn an_account_id_of_another_form_is_refused() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    for (method, id) in [("google", ""), ("google", "a/b"), ("google", "a:b"), ("github", "0"), ("github", "ada")] {
        let o = sign_in(&n, &idp, method, Person { id: Some(id.into()), ..ada_person() }, "/").await;
        assert!(o.session.is_none() && o.resp.status().as_u16() >= 400, "{method} {id:?}: {}", o.resp.status());
    }
    assert_eq!(n.ops().store.list("users").await.unwrap(), Vec::<String>::new());
    n.shutdown().await;
}

/// A person whose user was deleted signs up again as the same id, and nothing that the first user held works, on an
/// instance that has the first in its cache or not.
#[tokio::test]
async fn a_user_who_signs_up_again_gets_nothing_back() {
    use nauth::gateway::keys::Kind;
    let idp = idp().await;
    for cache in ["30s", "0s"] {
        let n = site(&idp, &format!("[lifetimes]\ncache = \"{cache}\"\n[signup]\nmode = \"open\"\n")).await;
        let ops = n.ops();
        let app = new_app(&ops, "app").await.client_id;
        let first = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
        let id = github_id_of("ada@example.com");
        let token = new_token(&ops, &id).await;
        let access = issue(&ops, Kind::Access, &id, &app, None).await;
        assert_eq!((with_session(&n, &first).await, with_token(&n, &token.key).await), (200, 200));
        assert_eq!(with_token(&n, access.reveal().as_str()).await, 200);
        // the records of the keys come back after the deletion, as when they were made during it
        let store = n.dir.path().join("store");
        let paths = [nauth::gateway::model::Token::path(&token.token.id), access.path()].map(|path| store.join(path));
        let kept = paths.each_ref().map(|path| std::fs::read(path).unwrap());
        ops.delete_user(&id).await.unwrap();
        let again = sign_in(&n, &idp, "github", member("ada@example.com", &[]), "/").await.session.unwrap();
        for (path, bytes) in paths.iter().zip(kept) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        assert_eq!(claims(&n, &again).await["sub"], json!(id));
        assert_eq!(with_session(&n, &first).await, 401, "{cache}");
        assert_eq!(with_token(&n, &token.key).await, 401, "{cache}");
        assert_eq!(with_token(&n, access.reveal().as_str()).await, 401, "{cache}");
        let new = new_token(&ops, &id).await.key;
        assert_eq!(with_token(&n, &new).await, 200, "{cache}");
        n.shutdown().await;
    }
}

/// A browser loading `path`.
async fn navigate(n: &Nauth, path: &str, cookie: Option<&str>) -> reqwest::Response {
    let r = client().get(n.url(path)).header("sec-fetch-mode", "navigate").header("sec-fetch-dest", "document");
    let r = if let Some(c) = cookie { r.header("cookie", format!("__Host-nauth={c}")) } else { r };
    r.send().await.unwrap()
}

/// With `site.login_page = false` a browser gets the message on a page, also for a key that does not work, and
/// anything else gets it as plain text. The message is escaped. An open path and a token work as before.
#[tokio::test]
async fn no_sign_in_page_for_a_browser() {
    let idp = idp().await;
    let extra = format!(
        "{NO_LOGIN_PAGE}[pages]\nunauthorized_message = \"Use <mcp> & a token\"\n\
         unauthorized_heading = \"Nothing <here>\"\n"
    );
    let n = site(&idp, &extra).await;
    for path in ["/private", "/", "/private?auth=nauth_link_nope"] {
        let r = navigate(&n, path, None).await;
        assert_eq!(r.status(), 401, "{path}");
        assert!(r.headers()["www-authenticate"].to_str().unwrap().starts_with("Bearer resource_metadata="));
        assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert!(r.headers().contains_key("content-security-policy"));
        let html = r.text().await.unwrap();
        assert!(html.contains("Use &lt;mcp&gt; &amp; a token"), "{html}");
        assert_eq!(html.matches("Nothing &lt;here&gt;").count(), 2, "the heading and the title: {html}");
        assert!(!html.contains("/auth/login"), "{html}");
    }
    let r = client().get(n.url("/private")).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.text().await.unwrap().as_str()), (401, "Use <mcp> & a token\n"));
    assert_eq!(navigate(&n, "/public/x", None).await.status(), 200);
    let u = n.ops().create_user(new_user("ada@example.com")).await.unwrap();
    let token = new_token(&n.ops(), &u.id).await;
    assert_eq!(client().get(n.url("/private")).bearer_auth(&token.key).send().await.unwrap().status(), 200);
    n.shutdown().await;
}

/// With `site.login_page = false` nobody signs in at `/auth/login`, whether signed in already or not, and a provider's
/// address starts a sign-in only from the buttons that nauth shows for an authorization request.
#[tokio::test]
async fn sign_in_page_off() {
    let idp = idp().await;
    let n = site(&idp, &format!("{NO_LOGIN_PAGE}[signup]\nmode = \"open\"\n")).await;
    let u = n.ops().create_user(new_user("ada@example.com")).await.unwrap();
    let hour = Some(std::time::Duration::from_secs(3600));
    let session = issue(&n.ops(), nauth::gateway::keys::Kind::Session, &u.id, "", hour).await.reveal().to_string();
    for (path, cookie) in [
        ("/auth/login", None),
        ("/auth/login", Some(session.as_str())),
        ("/auth/login?next=%2Fauth%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3Dx", None),
        ("/auth/login/google", None),
        ("/auth/login/github?next=%2Fprivate", None),
        ("/auth/login/google", Some(session.as_str())),
        ("/auth/login/google?next=%2Fauth%2Flogin%2Foauth%2Fauthorize", None),
        ("/auth/login/google?next=%2Fauth%2Flogin%2Foauth%2Fauthorize&request=", None),
        ("/auth/login/google?request=AAAA", None),
    ] {
        let r = navigate(&n, path, cookie).await;
        assert_eq!(r.status(), 404, "{path}");
        assert!(r.headers().get("set-cookie").is_none(), "{path}");
        assert!(!r.text().await.unwrap().contains("Continue with"), "{path}");
    }
    // what nauth sealed for another use, or with another secret, is not a link of its buttons
    let link = json!({"next": "/", "exp": nauth::clock::now() + 60}).to_string();
    let ours = nauth::crypto::Secrets::new(SECRET).unwrap();
    let other = nauth::crypto::Secrets::new("another secret that is long enough to use").unwrap();
    let start = nauth::gateway::login::START_CONTEXT;
    let seal = |secrets: &nauth::crypto::Secrets, context: &str| {
        secrets.encrypt(nauth::crypto::Purpose::SignInState, context, link.as_bytes()).unwrap()
    };
    for (sealed, status) in [
        (seal(&ours, nauth::gateway::login::SIGNIN_COOKIE), 404),
        (seal(&ours, nauth::gateway::oauth::CONSENT_CONTEXT), 404),
        (seal(&other, start), 404),
        (seal(&ours, start), 302),
    ] {
        assert_eq!(navigate(&n, &format!("/auth/login/google?request={sealed}"), None).await.status(), status);
    }
    // an invitation that does not work opens nothing, and the error page does not offer to sign in
    for path in ["/auth/login?invitation=x", "/auth/login/google?invitation=x"] {
        let r = navigate(&n, path, None).await;
        assert_eq!(r.status(), 403, "{path}");
        assert!(!r.text().await.unwrap().contains("Back to sign in"), "{path}");
    }
    n.shutdown().await;
}

/// With `site.login_page = false` a person can still sign in to allow an app, on the page at the address of the
/// authorization request, and with an invitation.
#[tokio::test]
async fn sign_in_for_an_app_or_an_invitation_only() {
    let idp = idp().await;
    let n = site(&idp, &format!("{NO_LOGIN_PAGE}[signup]\nmode = \"open\"\n")).await;
    let body = json!({"client_name": "Test", "redirect_uris": ["http://127.0.0.1:33418/callback"]});
    let r = client().post(n.url("/auth/login/oauth/register")).json(&body).send().await.unwrap();
    let app: Value = r.json().await.unwrap();
    let client_id = app["client_id"].as_str().unwrap();
    let challenge = nauth::crypto::pkce_challenge("a-verifier");
    let redirect = "http%3A%2F%2F127.0.0.1%3A33418%2Fcallback";
    let authorize = format!(
        "/auth/login/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={redirect}\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let provider_link = |html: &str| {
        let html = html.replace("&amp;", "&");
        let start = html.find("/auth/login/google?").unwrap_or_else(|| panic!("{html}"));
        html[start..].split('"').next().unwrap().to_string()
    };
    let r = navigate(&n, &authorize, None).await;
    assert_eq!(r.status(), 200);
    let link = provider_link(&r.text().await.unwrap());
    let start = navigate(&n, &link, None).await;
    let out = provider_leg(&n, &idp, "google", ada(), &start).await;
    assert_eq!(out.resp.headers()["location"], authorize);
    let r = navigate(&n, &authorize, out.session.as_deref()).await;
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("name=\"request\""), "the Allow page");

    // a button of a page that was open for too long goes back to the authorization request
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    let (purpose, context) = (nauth::crypto::Purpose::SignInState, nauth::gateway::login::START_CONTEXT);
    let mut sealed: Value =
        serde_json::from_slice(&secrets.decrypt(purpose, context, link.split_once('=').unwrap().1).unwrap()).unwrap();
    let left = sealed["exp"].as_i64().unwrap() - nauth::clock::now();
    assert!((590..=600).contains(&left), "{left}");
    sealed["exp"] = json!(nauth::clock::now() - 1);
    let old = secrets.encrypt(purpose, context, sealed.to_string().as_bytes()).unwrap();
    let r = navigate(&n, &format!("/auth/login/google?request={old}"), None).await;
    assert_eq!((r.status().as_u16(), r.headers()["location"].to_str().unwrap()), (302, authorize.as_str()));
    assert!(r.headers().get("set-cookie").is_none());

    let invited = new_invitation(&n.ops(), 1).await;
    let r = navigate(&n, &format!("/auth/login?invitation={}", invited.key), None).await;
    assert_eq!(r.status(), 200);
    let start = navigate(&n, &provider_link(&r.text().await.unwrap()), None).await;
    assert_eq!(start.status(), 302);
    n.shutdown().await;
}

/// With `site.login_page = false` a session works for the Allow page and not for the application: a private path is
/// refused, and an open one gets no identity and not the cookie.
#[tokio::test]
async fn no_session_for_the_application_without_a_login_page() {
    let idp = idp().await;
    for (extra, works) in [(NO_LOGIN_PAGE, false), ("", true)] {
        let n = site(&idp, extra).await;
        let u = n.ops().create_user(new_user("ada@example.com")).await.unwrap();
        let hour = Some(std::time::Duration::from_secs(3600));
        let session = issue(&n.ops(), nauth::gateway::keys::Kind::Session, &u.id, "", hour).await.reveal().to_string();
        assert_eq!(navigate(&n, "/private", Some(&session)).await.status(), if works { 200 } else { 401 });
        let cookie = format!("__Host-nauth={session}");
        let r = client().post(n.url("/private")).header("cookie", &cookie).send().await.unwrap();
        assert_eq!(r.status(), if works { 200 } else { 401 });
        let echo: Value = navigate(&n, "/public/x", Some(&session)).await.json().await.unwrap();
        assert_eq!(echo["headers"].get("nauth-jwt-assertion").is_some(), works, "{echo}");
        assert!(!echo.to_string().contains(&session), "{echo}");
        n.shutdown().await;
    }
}
