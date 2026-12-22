//! Signing in with a stubbed Google and GitHub, sessions, the sign-up modes, the pages.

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
    /// sign the ID token with a key id the JWKS does not list
    unknown_kid: bool,
}

#[derive(Default)]
struct IdpState {
    /// code -> (person, nonce, PKCE challenge)
    codes: HashMap<String, (Person, String, String)>,
    tokens: HashMap<String, Person>,
    /// how many times nauth fetched Google's keys
    certs_fetched: usize,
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

    async fn certs(State((st, k)): State<S>) -> impl IntoResponse {
        st.lock().unwrap().certs_fetched += 1;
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
        let kid = if person.unknown_kid { "rotated" } else { "good" };
        let id_token = if person.forge { sign(&k.bad, kid, &claims) } else { sign(&k.good, kid, &claims) };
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
    let start = client().get(n.url(&format!("/auth/login/{method}?next={next}"))).send().await.unwrap();
    assert_eq!(start.status(), 302);
    let state_cookie = set_cookie(&start, "__Host-nauth-signin").unwrap();
    let loc = start.headers()["location"].to_str().unwrap().to_string();
    let q = query(&loc);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], n.url(&format!("/auth/login/{method}/callback")));
    let code = format!("code-{}", nauth::keys::random_id().unwrap());
    idp.state
        .lock()
        .unwrap()
        .codes
        .insert(code.clone(), (person, q.get("nonce").cloned().unwrap_or_default(), q["code_challenge"].clone()));
    let cb = n.url(&format!("/auth/login/{method}/callback?code={code}&state={}", q["state"]));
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
    assert_eq!(r.status(), 200);
    assert!(r.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert!(r.text().await.unwrap().contains("Signed out"));
    let r = client().get(n.url("/x")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 401);
    n.shutdown().await;
}

/// With `[paths]` set, nauth answers at the new paths and the default ones go to the upstream.
#[tokio::test]
async fn configured_paths() {
    let idp = idp().await;
    let paths = "[paths]\nlogin = \"/signin\"\nadmin = \"/api/nauth-admin\"\nlogout = \"/signout\"\n\
                 static = \"/assets/nauth\"\n";
    let n = site(&idp, paths).await;
    let ops = n.ops();
    ops.create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: true, ..Default::default() })
        .await
        .unwrap();
    let token = ops.create_token("ada@example.com", "t", None).await.unwrap().key;

    let html = client().get(n.url("/signin?next=%2Fdocs")).send().await.unwrap().text().await.unwrap();
    let html = html.replace("&#x2f;", "/");
    assert!(html.contains("href=\"/signin/google?next=%2Fdocs\""), "{html}");
    // the page's files are at the configured path, and the OAuth endpoints are under paths.login
    assert!(html.contains("<script src=\"/assets/nauth/nauth.js\"></script>"), "{html}");
    assert!(html.contains("href=\"/assets/nauth/nauth.css\"") && html.contains("href=\"/assets/nauth/theme.css\""));
    for file in ["nauth.js", "nauth.css", "theme.css"] {
        let r = client().get(n.url(&format!("/assets/nauth/{file}"))).send().await.unwrap();
        assert_eq!(r.status(), 200, "{file}");
    }
    assert_eq!(client().get(n.url("/assets/nauth/other.css")).send().await.unwrap().status(), 404);
    let meta: Value =
        client().get(n.url("/.well-known/oauth-authorization-server")).send().await.unwrap().json().await.unwrap();
    assert_eq!(meta["jwks_uri"], n.url("/.well-known/jwks.json"));
    assert_eq!(meta["authorization_endpoint"], n.url("/signin/oauth/authorize"));
    assert_eq!(meta["token_endpoint"], n.url("/signin/oauth/token"));
    assert_eq!(meta["registration_endpoint"], n.url("/signin/oauth/register"));
    assert_eq!(meta["revocation_endpoint"], n.url("/signin/oauth/revoke"));
    let r =
        client().post(n.url("/signin/oauth/register")).json(&json!({"redirect_uris": ["http://127.0.0.1/cb"]})).send();
    assert_eq!(r.await.unwrap().status(), 201);
    let start = client().get(n.url("/signin/google")).send().await.unwrap();
    assert_eq!(start.status(), 302);
    let q = query(start.headers()["location"].to_str().unwrap());
    assert_eq!(q["redirect_uri"], n.url("/signin/google/callback"));
    let r = client()
        .get(n.url("/private"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["location"], "/signin?next=%2Fprivate");
    // a path to come back to is never one of nauth's own
    let r = client().get(n.url("/signin/google?next=%2Fsignout")).send().await.unwrap();
    assert_eq!(r.status(), 302);

    let r = client().post(n.url("/signout")).header("sec-fetch-site", "same-origin").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().replace("&#x2f;", "/").contains("href=\"/signin\""));
    let r = client().get(n.url("/api/nauth-admin/tokens")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.status(), 401, "a user's token is no admin token");
    assert!(r.text().await.unwrap().contains("nauth:admin"));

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

#[tokio::test]
async fn login_page() {
    let idp = idp().await;
    let n = site(&idp, "[pages]\nname = \"Example <Co>\"\naccent = \"#ff0000\"\n").await;
    let r = client().get(n.url("/auth/login?next=%2Fdocs")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'"));
    let html = r.text().await.unwrap();
    assert!(html.contains("Example &lt;Co&gt;"));
    // minijinja escapes `/` as `&#x2f;` inside attributes, which browsers decode
    let html_decoded = html.replace("&#x2f;", "/");
    assert!(html_decoded.contains("href=\"/auth/login/google?next=%2Fdocs\""), "{html}");
    assert!(html_decoded.contains("href=\"/auth/login/github?next=%2Fdocs\""));
    // the one script is nauth's own file; nothing inline
    assert_eq!(html.matches("<script").count(), 1);
    assert!(
        html.contains("<script src=\"/auth/static/nauth.js\"></script>")
            || html_decoded.contains("<script src=\"/auth/static/nauth.js\"></script>")
    );
    assert!(csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"));
    let js = client().get(n.url("/auth/static/nauth.js")).send().await.unwrap();
    assert_eq!(js.headers()["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(js.headers()["x-content-type-options"], "nosniff");
    assert!(html.contains("Continue with Google") && html.contains("Continue with GitHub"), "{html}");
    let css = client().get(n.url("/auth/static/theme.css")).send().await.unwrap().text().await.unwrap();
    assert!(css.contains("#ff0000"));
    assert_eq!(client().get(n.url("/auth/static/nauth.css")).send().await.unwrap().status(), 200);
    assert_eq!(client().get(n.url("/auth/static/other.css")).send().await.unwrap().status(), 404);

    // already signed in: straight on
    n.ops()
        .create_user(nauth::ops::NewUser { email: "ada@example.com".into(), active: true, ..Default::default() })
        .await
        .unwrap();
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
        .encrypt(nauth::crypto::Purpose::SignInState, nauth::login::SIGNIN_COOKIE, st.to_string().as_bytes())
        .unwrap()
}

/// Finishes a sign-in at `method`'s callback with the given state cookie and `state` parameter. The provider
/// accepts the code, so only nauth's own checks can refuse it.
async fn finish(n: &Nauth, idp: &Idp, method: &str, st: &Value, state_param: &str) -> reqwest::Response {
    let code = format!("code-{}", nauth::keys::random_id().unwrap());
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
    let now = nauth::model::now();
    let st = |method: &str, exp: i64| json!({"method": method, "state": "the-state", "nonce": "n", "verifier": "v", "next": "/", "exp": exp});
    // the state nauth sets lasts ten minutes
    let start = client().get(n.url("/auth/login/google")).send().await.unwrap();
    let sealed = set_cookie(&start, "__Host-nauth-signin").unwrap();
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    let opened: Value = serde_json::from_slice(
        &secrets.decrypt(nauth::crypto::Purpose::SignInState, nauth::login::SIGNIN_COOKIE, &sealed).unwrap(),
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
    let new = |email: &str, name: Option<&str>, picture: Option<&str>| nauth::ops::NewUser {
        email: email.into(),
        name: name.map(Into::into),
        picture: picture.map(Into::into),
        active: true,
        ..Default::default()
    };
    // a picture but no name: the name is filled in, the picture kept
    let u = n.ops().create_user(new("ada@example.com", None, Some("https://a.example/mine.png"))).await.unwrap();
    assert_eq!(sign_in(&n, &idp, "google", ada(), "/").await.resp.status(), 302);
    let u = n.ops().user(&u.id).await.unwrap().unwrap();
    assert_eq!(u.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(u.picture.as_deref(), Some("https://a.example/mine.png"));
    // a name set by an admin is kept
    n.ops()
        .update_user(&u.id, |u| {
            u.name = Some("Countess".into());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(sign_in(&n, &idp, "google", ada(), "/").await.resp.status(), 302);
    assert_eq!(n.ops().user(&u.id).await.unwrap().unwrap().name.as_deref(), Some("Countess"));
    n.shutdown().await;
}

/// An instance remembers an address it found unknown for 5 seconds. A user added elsewhere in that time is found
/// only when creating them is refused, and an inactive one must still be refused there.
#[tokio::test]
async fn user_found_after_a_refused_creation_must_be_active() {
    use nauth::login::{Method, Refused, Verified, admit};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n[signup]\nmode = \"open\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let v = Verified { email: "ada@example.com".into(), email_verified: true, ..Verified::default() };
    for active in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        // two stores on one directory, as two instances have: each has its own cache
        let ops = |cache: u64| {
            let store = nauth::store::Store::open(&url, &[], std::time::Duration::from_secs(cache)).unwrap();
            nauth::ops::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
        };
        let (serving, other) = (ops(30), ops(0));
        assert!(serving.user_by_email(&v.email).await.unwrap().is_none());
        let new = nauth::ops::NewUser { email: v.email.clone(), active, ..Default::default() };
        let added = other.create_user(new).await.unwrap();
        match admit(&serving, &config, Method::Github, &v).await {
            Ok(user) => assert!(active && user.id == added.id, "{user:?}"),
            Err(e) => assert!(!active && matches!(e, Refused::Inactive), "{e:?}"),
        }
        assert_eq!(other.list_users().await.unwrap().len(), 1);
    }
}

/// An instance caches a user for `lifetimes.cache`. One deactivated elsewhere in that time is found inactive only
/// when their name is filled in, which reads the record from the store, and must be refused there.
#[tokio::test]
async fn user_deactivated_while_cached_is_refused_when_their_name_is_filled_in() {
    use nauth::login::{Method, Refused, Verified, admit};
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let v = Verified {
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
            nauth::ops::Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
        };
        let (serving, other) = (ops(30), ops(0));
        let new = nauth::ops::NewUser { email: v.email.clone(), active: true, ..Default::default() };
        let added = other.create_user(new).await.unwrap();
        // the serving instance caches the user, active and with no name
        assert!(serving.user_by_email(&v.email).await.unwrap().is_some_and(|u| u.active && u.name.is_none()));
        if deactivate {
            let off = other.update_user(&added.id, |u| {
                u.active = false;
                Ok(())
            });
            off.await.unwrap();
            assert!(serving.user_by_email(&v.email).await.unwrap().is_some_and(|u| u.active), "still cached");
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
    use nauth::login::{Method, Verified, admit};
    use nauth::model::User;
    let text = "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n";
    let env = nauth::config::Env::from_map(BTreeMap::new());
    let config = nauth::config::Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let store = nauth::store::Store::memory();
    let ops = nauth::ops::Ops::new(store.clone(), Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()));
    let new = nauth::ops::NewUser {
        email: "ada@example.com".into(),
        name: Some("Countess".into()),
        picture: Some("https://a.example/mine.png".into()),
        active: true,
        ..Default::default()
    };
    let user = ops.create_user(new).await.unwrap();
    let path = User::path(&user.id);
    let (mut stored, version) = store.get_fresh::<User>(&path).await.unwrap().unwrap();
    stored.updated = 1;
    store.update(&path, &stored, version).await.unwrap();
    let v = Verified {
        email: "ada@example.com".into(),
        email_verified: true,
        name: Some("Ada Lovelace".into()),
        picture: Some("https://idp.example/ada.png".into()),
        ..Verified::default()
    };
    assert_eq!(admit(&ops, &config, Method::Github, &v).await.unwrap().id, user.id);
    assert_eq!(store.get_fresh::<User>(&path).await.unwrap().unwrap().0, stored);
}
