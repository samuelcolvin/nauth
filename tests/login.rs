//! Phase 3: signing in with a stubbed Google and GitHub, sessions, the sign-up modes, the pages.

mod common;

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
struct Person {
    email: String,
    verified: bool,
    hd: Option<String>,
    /// sign the ID token with a key the JWKS does not list
    forge: bool,
    /// put another nonce in the ID token
    wrong_nonce: bool,
}

#[derive(Default)]
struct IdpState {
    /// code -> (person, nonce, PKCE challenge)
    codes: HashMap<String, (Person, String, String)>,
    tokens: HashMap<String, Person>,
}

#[derive(Clone)]
struct Idp {
    addr: SocketAddr,
    state: Arc<Mutex<IdpState>>,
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
async fn idp() -> Idp {
    let state = Arc::new(Mutex::new(IdpState::default()));
    let keys = Arc::new(Keys {
        good: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
        bad: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
    });
    type S = (Arc<Mutex<IdpState>>, Arc<Keys>);

    async fn certs(State((_, k)): State<S>) -> impl IntoResponse {
        axum::Json(json!({"keys": [jwk(&k.good, "good")]}))
    }
    async fn token(State((st, k)): State<S>, Form(f): Form<BTreeMap<String, String>>) -> axum::response::Response {
        let mut st = st.lock().unwrap();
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
        if f.get("client_id").map(String::as_str) == Some("github-id") {
            let t = format!("gho_{}", st.tokens.len());
            st.tokens.insert(t.clone(), person);
            return axum::Json(json!({"access_token": t, "token_type": "bearer"})).into_response();
        }
        let now = nauth::model::now();
        let mut claims = json!({
            "iss": "https://accounts.google.com", "aud": "google-id", "sub": "g-1", "iat": now, "exp": now + 300,
            "email": person.email, "email_verified": person.verified, "name": "Ada Lovelace",
            "picture": "https://example.com/ada.png",
            "nonce": if person.wrong_nonce { "other".to_string() } else { nonce },
        });
        if let Some(hd) = &person.hd {
            claims["hd"] = json!(hd);
        }
        let id_token = if person.forge { sign(&k.bad, "good", &claims) } else { sign(&k.good, "good", &claims) };
        axum::Json(json!({"access_token": "ya29", "id_token": id_token})).into_response()
    }
    async fn emails(State((st, _)): State<S>, h: axum::http::HeaderMap) -> axum::response::Response {
        let t = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
        let Some(p) = st.lock().unwrap().tokens.get(&t).cloned() else {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        };
        axum::Json(json!([
            {"email": "old@example.org", "primary": false, "verified": true},
            {"email": p.email, "primary": true, "verified": p.verified},
        ]))
        .into_response()
    }
    async fn user() -> impl IntoResponse {
        axum::Json(json!({"login": "ada", "name": null, "avatar_url": "https://example.com/a.png"}))
    }
    let app = axum::Router::new()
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

async fn site(idp: &Idp, signup: &str) -> Nauth {
    let up = upstream().await;
    let a = idp.addr;
    let extra = format!(
        "{signup}\n[login.google]\nclient_id = \"google-id\"\nauthorize_url = \"http://{a}/google/auth\"\n\
         token_url = \"http://{a}/token\"\nkeys_url = \"http://{a}/google/certs\"\n\
         [login.github]\nclient_id = \"github-id\"\nauthorize_url = \"http://{a}/github/auth\"\n\
         token_url = \"http://{a}/token\"\napi_url = \"http://{a}/github\"\n"
    );
    let env = BTreeMap::from([
        ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "the-secret".to_string()),
        ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "the-secret".to_string()),
    ]);
    nauth_with(&format!("url = \"http://{up}\""), &["/public/"], &extra, env).await
}

fn set_cookie(r: &reqwest::Response, name: &str) -> Option<String> {
    r.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).find_map(|c| {
        let (k, rest) = c.split_once('=')?;
        (k == name).then(|| rest.split(';').next().unwrap_or("").to_string())
    })
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

struct Outcome {
    resp: reqwest::Response,
    session: Option<String>,
}

/// Starts a sign-in, plays the provider's part, and returns nauth's answer to the callback.
async fn sign_in(n: &Nauth, idp: &Idp, method: &str, person: Person, next: &str) -> Outcome {
    let start = client().get(n.url(&format!("/.nauth/login/{method}?next={next}"))).send().await.unwrap();
    assert_eq!(start.status(), 302);
    let state_cookie = set_cookie(&start, "__Host-nauth-signin").unwrap();
    let loc = start.headers()["location"].to_str().unwrap().to_string();
    let q = query(&loc);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], n.url(&format!("/.nauth/login/{method}/callback")));
    let code = format!("code-{}", nauth::keys::new_id().unwrap());
    idp.state
        .lock()
        .unwrap()
        .codes
        .insert(code.clone(), (person, q.get("nonce").cloned().unwrap_or_default(), q["code_challenge"].clone()));
    let cb = n.url(&format!("/.nauth/login/{method}/callback?code={code}&state={}", q["state"]));
    let resp = client().get(cb).header("cookie", format!("__Host-nauth-signin={state_cookie}")).send().await.unwrap();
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
    let u = n
        .ops()
        .create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: true, ..Default::default() })
        .await
        .unwrap();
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
    let u = n.ops().user(&u.id).await.unwrap().unwrap();
    assert_eq!(u.name.as_deref(), Some("Ada Lovelace"));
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
    let n = site(&idp, "[signup]\nmode = \"domains\"\ndomains = [\"example.com\"]\n").await;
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
    // but GitHub signs in an existing user with the same email
    let o = sign_in(
        &n,
        &idp,
        "github",
        Person { email: "ada@example.com".into(), verified: true, ..Person::default() },
        "/",
    )
    .await;
    assert!(o.session.is_some());
    assert_eq!(n.ops().list_users().await.unwrap().len(), 1);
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
    let u = n.ops().find_user("x@y.com").await.unwrap();
    assert_eq!(u.name.as_deref(), Some("ada"));
    n.shutdown().await;
}

#[tokio::test]
async fn deactivated_user_refused() {
    let idp = idp().await;
    let n = site(&idp, "[signup]\nmode = \"open\"\n").await;
    n.ops()
        .create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: false, ..Default::default() })
        .await
        .unwrap();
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
    let start = client().get(n.url("/.nauth/login/google")).send().await.unwrap();
    let state = query(start.headers()["location"].to_str().unwrap())["state"].clone();
    let r = client().get(n.url(&format!("/.nauth/login/google/callback?code=x&state={state}"))).send().await.unwrap();
    assert_eq!(r.status(), 400);
    // nor with the cookie of a different sign-in
    let other = client().get(n.url("/.nauth/login/google")).send().await.unwrap();
    let other_cookie = set_cookie(&other, "__Host-nauth-signin").unwrap();
    let r = client()
        .get(n.url(&format!("/.nauth/login/google/callback?code=x&state={state}")))
        .header("cookie", format!("__Host-nauth-signin={other_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // nor a GitHub sign-in finished at the Google callback
    let gh = client().get(n.url("/.nauth/login/github")).send().await.unwrap();
    let gh_cookie = set_cookie(&gh, "__Host-nauth-signin").unwrap();
    let gh_state = query(gh.headers()["location"].to_str().unwrap())["state"].clone();
    let r = client()
        .get(n.url(&format!("/.nauth/login/google/callback?code=x&state={gh_state}")))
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
        .post(n.url("/.nauth/logout"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = client().post(n.url("/.nauth/logout")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 403, "no fetch metadata and no Origin");
    assert_eq!(client().get(n.url("/x")).header("cookie", &cookie).send().await.unwrap().status(), 200);
    // from the site: the session ends
    let r = client()
        .post(n.url("/.nauth/logout"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert!(r.text().await.unwrap().contains("Signed out"));
    let r = client().get(n.url("/x")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn login_page() {
    let idp = idp().await;
    let n = site(&idp, "[pages]\nname = \"Example <Co>\"\naccent = \"#ff0000\"\n").await;
    let r = client().get(n.url("/.nauth/login?next=%2Fdocs")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'"));
    let html = r.text().await.unwrap();
    assert!(html.contains("Example &lt;Co&gt;"));
    // minijinja escapes `/` as `&#x2f;` inside attributes, which browsers decode
    let html_decoded = html.replace("&#x2f;", "/");
    assert!(html_decoded.contains("href=\"/.nauth/login/google?next=%2Fdocs\""), "{html}");
    assert!(html_decoded.contains("href=\"/.nauth/login/github?next=%2Fdocs\""));
    assert!(!html.contains("<script"));
    let css = client().get(n.url("/.nauth/static/theme.css")).send().await.unwrap().text().await.unwrap();
    assert!(css.contains("#ff0000"));
    assert_eq!(client().get(n.url("/.nauth/static/nauth.css")).send().await.unwrap().status(), 200);
    assert_eq!(client().get(n.url("/.nauth/static/other.css")).send().await.unwrap().status(), 404);

    // already signed in: straight on
    n.ops()
        .create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: true, ..Default::default() })
        .await
        .unwrap();
    let session = sign_in(&n, &idp, "google", ada(), "/").await.session.unwrap();
    let r = client()
        .get(n.url("/.nauth/login?next=%2Fdocs"))
        .header("cookie", format!("__Host-nauth={session}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/docs");
    n.shutdown().await;
}
