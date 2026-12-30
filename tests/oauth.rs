//! The OAuth server as an MCP client uses it, and the admin API.

mod common;

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::*;
use nauth::gateway::keys::Kind;
use nauth::gateway::manage::NewUser;
use nauth::gateway::model::Cred;
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";

async fn session(n: &Nauth, email: &str) -> String {
    let ops = n.ops();
    let u = match ops.user_by_email(email).await.unwrap() {
        Some(u) => u,
        None => ops.create_user(NewUser { email: email.into(), active: true, ..NewUser::default() }).await.unwrap(),
    };
    let cred = Cred { user_id: Some(u.id), ..Cred::default() };
    ops.issue(Kind::Session, cred, Some(std::time::Duration::from_secs(3600))).await.unwrap().reveal().to_string()
}

/// A WebSocket signed in by cookie must come from the site itself: SameSite=Lax still sends the cookie from a
/// sibling subdomain, and WebSockets are not covered by CORS.
#[tokio::test]
async fn cookie_websocket_needs_same_origin() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let s = session(&n, "ada@example.com").await;
    let connect = |origin: &'static str| {
        let mut req = format!("ws://127.0.0.1:{}/ws", n.addr.port()).into_client_request().unwrap();
        req.headers_mut().insert("cookie", format!("__Host-nauth={s}").parse().unwrap());
        req.headers_mut().insert("origin", origin.parse().unwrap());
        tokio_tungstenite::connect_async(req)
    };
    match connect("http://evil.127.0.0.1.nip.io").await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 403),
        other => panic!("a cross-origin WebSocket was not refused: {:?}", other.map(|(_, r)| r.status())),
    }
    let own: &'static str = Box::leak(n.origin.clone().into_boxed_str());
    let (_, resp) = connect(own).await.unwrap();
    assert_eq!(resp.status(), 101);
    n.shutdown().await;
}

/// SameSite=Lax sends the cookie with a form post from a sibling subdomain, so a cookie-authenticated request that
/// changes something must come from the site itself; one from no web page at all is let through.
#[tokio::test]
async fn cookie_posts_need_same_origin() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let s = session(&n, "ada@example.com").await;
    let post = |headers: &[(&str, &str)]| {
        let mut r = client().post(n.url("/echo")).header("cookie", format!("__Host-nauth={s}")).body("x");
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.send()
    };
    for refused in [
        vec![("sec-fetch-site", "same-site")],
        vec![("sec-fetch-site", "cross-site")],
        vec![("origin", "https://evil.example.com")],
    ] {
        assert_eq!(post(&refused).await.unwrap().status(), 403, "{refused:?}");
    }
    assert_eq!(post(&[("sec-fetch-site", "same-origin")]).await.unwrap().status(), 200);
    assert_eq!(post(&[("origin", n.origin.as_str())]).await.unwrap().status(), 200);
    assert_eq!(post(&[]).await.unwrap().status(), 200, "not from a web page");
    let r = client()
        .get(n.url("/echo"))
        .header("cookie", format!("__Host-nauth={s}"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "a link from another site still works");
    n.shutdown().await;
}

/// A response for a signed-in person is marked private unless the application says otherwise, so a shared cache
/// in front of nauth does not serve it to others.
#[tokio::test]
async fn authenticated_responses_are_private() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let s = session(&n, "ada@example.com").await;
    let r = client().get(n.url("/echo")).header("cookie", format!("__Host-nauth={s}")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "private");
    let r = client().get(n.url("/public/x")).send().await.unwrap();
    assert!(r.headers().get("cache-control").is_none(), "public responses are the application's to mark");
    n.shutdown().await;
}

async fn register(n: &Nauth) -> String {
    let r = client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"client_name": "Test <MCP>", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_post", "scope": "nauth:admin"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["token_endpoint_auth_method"], "none");
    assert!(v.get("client_secret").is_none());
    assert!(v.get("scope").is_none());
    v["client_id"].as_str().unwrap().to_string()
}

fn pkce() -> (String, String) {
    let verifier = B64.encode(nauth::crypto::random_bytes::<32>().unwrap());
    let challenge = nauth::crypto::pkce_challenge(&verifier);
    (verifier, challenge)
}

fn authorize_url(n: &Nauth, client_id: &str, challenge: &str, extra: &str) -> String {
    n.url(&format!(
        "/auth/login/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&state=st4te&code_challenge={challenge}&code_challenge_method=S256{extra}",
        urlencoding(REDIRECT)
    ))
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn hidden_request(html: &str) -> String {
    let start = html.find("name=\"request\" value=\"").unwrap() + "name=\"request\" value=\"".len();
    html[start..].split('"').next().unwrap().to_string()
}

fn query(loc: &str) -> HashMap<String, String> {
    url::Url::parse(loc).unwrap().query_pairs().into_owned().collect()
}

/// Runs authorize and consent; returns the code.
async fn code_for(n: &Nauth, client_id: &str, challenge: &str, session: &str) -> String {
    let r = client()
        .get(authorize_url(n, client_id, challenge, &format!("&resource={}", urlencoding(&n.url("/mcp")))))
        .header("cookie", format!("__Host-nauth={session}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let html = r.text().await.unwrap();
    assert!(html.contains("Test &lt;MCP&gt;"), "client name shown, escaped");
    assert!(html.contains("127.0.0.1:33418"), "redirect host shown");
    let req = hidden_request(&html);
    let r = client()
        .post(n.url("/auth/login/oauth/authorize"))
        .header("cookie", format!("__Host-nauth={session}"))
        .header("sec-fetch-site", "same-origin")
        .form(&[("request", req.as_str()), ("decision", "allow")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    assert!(loc.starts_with(REDIRECT));
    let q = query(&loc);
    assert_eq!(q["state"], "st4te");
    assert_eq!(q["iss"], n.origin);
    q["code"].clone()
}

async fn token(n: &Nauth, form: &[(&str, &str)]) -> (u16, Value) {
    let r = client().post(n.url("/auth/login/oauth/token")).form(form).send().await.unwrap();
    let status = r.status().as_u16();
    assert_eq!(r.headers()["cache-control"], "no-store");
    (status, r.json().await.unwrap())
}

async fn exchange(n: &Nauth, client_id: &str, code: &str, verifier: &str) -> (u16, Value) {
    token(
        n,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier),
            ("resource", &format!("{}/", n.origin)),
        ],
    )
    .await
}

async fn status_with(n: &Nauth, path: &str, bearer: &str) -> u16 {
    client().get(n.url(path)).bearer_auth(bearer).send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn discovery() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let as_meta: Value =
        client().get(n.url("/.well-known/oauth-authorization-server")).send().await.unwrap().json().await.unwrap();
    assert_eq!(as_meta["issuer"], n.origin);
    assert_eq!(as_meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(as_meta["jwks_uri"], n.url("/.well-known/jwks.json"));
    for p in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource/a/b",
    ] {
        let pr: Value = client().get(n.url(p)).send().await.unwrap().json().await.unwrap();
        assert_eq!(pr["resource"], n.origin, "{p}");
        assert_eq!(pr["authorization_servers"], json!([n.origin]));
    }
    assert_eq!(
        client().get(n.url("/.well-known/openid-configuration")).send().await.unwrap().status(),
        401,
        "the upstream's, private"
    );
    n.shutdown().await;
}

#[tokio::test]
async fn mcp_client_flow() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;

    // not signed in: to sign in, then back to the same authorize URL
    let (verifier, challenge) = pkce();
    let r = client().get(authorize_url(&n, &client_id, &challenge, "")).send().await.unwrap();
    assert_eq!(r.status(), 302);
    let loc = r.headers()["location"].to_str().unwrap();
    assert!(loc.starts_with("/auth/login?next=%2Fauth%2Flogin%2Foauth%2Fauthorize%3F"), "{loc}");

    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (st, t) = exchange(&n, &client_id, &code, &verifier).await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["expires_in"], 3600);
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh = t["refresh_token"].as_str().unwrap().to_string();
    assert!(access.starts_with("nauth_access_"));

    // the access token works on the site, as the user, through this client
    let r = client().post(n.url("/mcp")).bearer_auth(&access).body("{}").send().await.unwrap();
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    let jwt = echo["headers"]["nauth-jwt-assertion"][0].as_str().unwrap();
    let claims: Value = serde_json::from_slice(&B64.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(claims["nauth_via"], "oauth");
    assert_eq!(claims["client_id"], client_id);
    assert_eq!(claims["email"], "ada@example.com");
    // but not on nauth's admin API
    assert_eq!(status_with(&n, "/auth/admin/tokens", &access).await, 401);

    // the code is single use, and reusing it ends what it issued
    let (st, t) = exchange(&n, &client_id, &code, &verifier).await;
    assert_eq!((st, t["error"].as_str()), (400, Some("invalid_grant")));
    assert_eq!(status_with(&n, "/mcp", &access).await, 401, "code reuse revokes its tokens");

    // a fresh grant; refresh rotates
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (_, t) = exchange(&n, &client_id, &code, &verifier).await;
    let refresh1 = t["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh1, refresh);
    let (st, t2) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh1)]).await;
    assert_eq!(st, 200, "{t2}");
    let access2 = t2["access_token"].as_str().unwrap().to_string();
    let refresh2 = t2["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(status_with(&n, "/mcp", &access2).await, 200);
    // presenting the used refresh token again: the whole chain ends
    let (st, _) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh1)]).await;
    assert_eq!(st, 400);
    assert_eq!(status_with(&n, "/mcp", &access2).await, 401);
    let (st, _) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh2)]).await;
    assert_eq!(st, 400);
    n.shutdown().await;
}

#[tokio::test]
async fn code_checks() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let other = register(&n).await;
    let s = session(&n, "ada@example.com").await;

    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (wrong_verifier, _) = pkce();
    for (cid, redirect, v) in [
        (other.as_str(), REDIRECT, verifier.as_str()),
        (client_id.as_str(), "http://127.0.0.1:1/other", verifier.as_str()),
        (client_id.as_str(), REDIRECT, wrong_verifier.as_str()),
        (client_id.as_str(), REDIRECT, ""),
    ] {
        let (verifier2, challenge2) = pkce();
        let code2 = code_for(&n, &client_id, &challenge2, &s).await;
        let _ = verifier2;
        let (st, t) = token(
            &n,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", cid),
                ("code", &code2),
                ("redirect_uri", redirect),
                ("code_verifier", v),
            ],
        )
        .await;
        assert_eq!(st, 400, "{cid} {redirect} {v}: {t}");
    }
    // a resource that is not this site
    let (st, t) = token(
        &n,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", &verifier),
            ("resource", "https://evil.com/"),
        ],
    )
    .await;
    assert_eq!((st, t["error"].as_str()), (400, Some("invalid_target")));
    // a parameter twice
    let (st, _) = token(&n, &[("grant_type", "authorization_code"), ("grant_type", "authorization_code")]).await;
    assert_eq!(st, 400);
    n.shutdown().await;
}

#[tokio::test]
async fn authorize_refusals() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (_, challenge) = pkce();
    let cookie = format!("__Host-nauth={s}");
    // unknown client or unregistered redirect: an error page, never a redirect
    for url in [
        authorize_url(&n, "nauth_client_AAAAAAAAAAAAAAAAAAAAAA", &challenge, ""),
        authorize_url(&n, &client_id, &challenge, "")
            .replace(&urlencoding(REDIRECT), &urlencoding("https://evil.com/cb")),
    ] {
        let r = client().get(url).header("cookie", &cookie).send().await.unwrap();
        assert_eq!(r.status(), 400);
    }
    // with a good client and redirect, a malformed request is still a page, never a redirect: anyone can register
    // a client, and redirecting before the Allow page would make nauth an open redirector
    let plain = authorize_url(&n, &client_id, &challenge, "").replace("S256", "plain");
    let no_code = authorize_url(&n, &client_id, &challenge, "").replace("response_type=code", "response_type=token");
    for url in [
        authorize_url(&n, &client_id, &challenge, "&resource=https%3A%2F%2Fevil.com"),
        authorize_url(&n, &client_id, &challenge, "&scope=nauth%3Aadmin"),
        authorize_url(&n, &client_id, "short", ""),
        plain,
        no_code,
    ] {
        for c in [Some(&cookie), None] {
            let mut req = client().get(&url);
            if let Some(c) = c {
                req = req.header("cookie", c);
            }
            let r = req.send().await.unwrap();
            assert_eq!(r.status(), 400, "{url}");
            assert!(r.headers().get("location").is_none(), "{url}");
        }
    }

    // the consent form: from another site, from another session, or denied
    let html = client()
        .get(authorize_url(&n, &client_id, &challenge, ""))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let req = hidden_request(&html);
    let post = |cookie: String, site: &'static str, decision: &'static str| {
        client()
            .post(n.url("/auth/login/oauth/authorize"))
            .header("cookie", cookie)
            .header("sec-fetch-site", site)
            .form(&[("request", req.clone()), ("decision", decision.to_string())])
            .send()
    };
    assert_eq!(post(cookie.clone(), "cross-site", "allow").await.unwrap().status(), 403);
    let s2 = session(&n, "ada@example.com").await;
    assert_eq!(
        post(format!("__Host-nauth={s2}"), "same-origin", "allow").await.unwrap().status(),
        403,
        "another session"
    );
    let bob = session(&n, "bob@example.com").await;
    assert_eq!(
        post(format!("__Host-nauth={bob}"), "same-origin", "allow").await.unwrap().status(),
        403,
        "another person"
    );
    let r = post(cookie.clone(), "same-origin", "deny").await.unwrap();
    assert_eq!(query(r.headers()["location"].to_str().unwrap())["error"], "access_denied");
    // a tampered form
    let r = client()
        .post(n.url("/auth/login/oauth/authorize"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .form(&[("request", format!("{req}x")), ("decision", "allow".into())])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    n.shutdown().await;
}

/// The application's pages have the consent page's origin. A script in one of them must not be able to fetch the
/// page, read its form and submit it: both requests must be page loads when the browser says what they are.
#[tokio::test]
async fn consent_is_not_for_a_script_on_the_site() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (_, challenge) = pkce();
    let cookie = format!("__Host-nauth={s}");
    let get = |mode: &'static str, dest: &'static str| {
        client()
            .get(authorize_url(&n, &client_id, &challenge, ""))
            .header("cookie", &cookie)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", mode)
            .header("sec-fetch-dest", dest)
            .send()
    };
    // what `fetch` sends, with and without `mode: "same-origin"`, and a page in a frame
    for (mode, dest) in [("cors", "empty"), ("same-origin", "empty"), ("no-cors", "empty"), ("navigate", "iframe")] {
        let r = get(mode, dest).await.unwrap();
        assert_eq!(r.status(), 403, "{mode} {dest}");
        assert!(!r.text().await.unwrap().contains("name=\"request\""), "{mode} {dest}: the form was sent");
    }
    let r = get("navigate", "document").await.unwrap();
    assert_eq!(r.status(), 200);
    let req = hidden_request(&r.text().await.unwrap());

    let post = |mode: &'static str, dest: &'static str| {
        client()
            .post(n.url("/auth/login/oauth/authorize"))
            .header("cookie", &cookie)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", mode)
            .header("sec-fetch-dest", dest)
            .form(&[("request", req.as_str()), ("decision", "allow")])
            .send()
    };
    for (mode, dest) in [("cors", "empty"), ("same-origin", "empty"), ("navigate", "iframe")] {
        let r = post(mode, dest).await.unwrap();
        assert_eq!(r.status(), 403, "{mode} {dest}");
        assert!(r.headers().get("location").is_none(), "{mode} {dest}: a code was issued");
    }
    let r = post("navigate", "document").await.unwrap();
    assert_eq!(r.status(), 302);
    assert!(query(r.headers()["location"].to_str().unwrap()).contains_key("code"));
    n.shutdown().await;
}

#[tokio::test]
async fn registration_rules() {
    let up = upstream().await;
    let n = nauth_private(up, "[limits]\nregistered_clients = 2\n").await;
    let bad = [
        json!({"redirect_uris": []}),
        json!({"redirect_uris": ["http://example.com/cb"]}),
        json!({"redirect_uris": ["javascript:alert(1)"]}),
        json!({"redirect_uris": ["smb://files.example.com/share"]}),
        json!({"redirect_uris": ["mailto:a@example.com"]}),
        // on this site: the consent page would show the site's own host, and the code would go to the application
        json!({"redirect_uris": [format!("{}/callback", n.origin)]}),
        json!({"redirect_uris": [REDIRECT, format!("{}/", n.origin)]}),
        // a host that ends with a dot: this site's own host with one added is the same site to a browser
        json!({"redirect_uris": [format!("http://127.0.0.1.:{}/callback", n.addr.port())]}),
        json!({"redirect_uris": ["https://claude.ai./api/mcp/auth_callback"]}),
        json!({"redirect_uris": ["https://a.com/cb", 5]}),
        json!({"redirect_uris": ["https://a.com/cb"], "grant_types": ["client_credentials"]}),
        json!("x"),
    ];
    for b in bad {
        let r = client().post(n.url("/auth/login/oauth/register")).json(&b).send().await.unwrap();
        assert_eq!(r.status(), 400, "{b}");
    }
    register(&n).await;
    register(&n).await;
    let r = client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503, "the registered client limit");
    n.shutdown().await;
}

async fn admin_token(n: &Nauth) -> String {
    let (id, key) = admin(n, "ops").await;
    token_with_key(n, &id, &key).await
}

#[tokio::test]
async fn client_credentials_rules() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let c = n.ops().create_client("app", vec![]).await.unwrap();
    let id = c.record.client_id.clone();
    let with = |extra: &[(&'static str, &str)]| {
        let form = [("grant_type", "client_credentials"), ("client_id", &id), ("client_secret", &c.key)];
        let form = form.iter().filter(|(name, _)| !extra.iter().any(|(other, _)| other == name));
        form.chain(extra).map(|(name, value)| (*name, value.to_string())).collect::<Vec<_>>()
    };
    let ask = async |extra: &[(&'static str, &str)]| {
        let r = client().post(n.url("/auth/login/oauth/token")).form(&with(extra)).send().await.unwrap();
        let status = r.status().as_u16();
        let body: Value = r.json().await.unwrap();
        (status, body["error"].as_str().map(str::to_string), body)
    };
    // secret in the body works too, and an empty scope asks for nothing
    for extra in [&[][..], &[("scope", "")]] {
        let (st, _, v) = ask(extra).await;
        assert_eq!(st, 200, "{v}");
        assert!(v.get("refresh_token").is_none() && v.get("scope").is_none(), "{v}");
        assert_eq!(status_with(&n, "/x", v["access_token"].as_str().unwrap()).await, 200);
    }
    // wrong secret, empty secret, asking for a scope, the code grant
    for (extra, want) in [
        (&[("client_secret", "nauth_secret_AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAA")][..], (401, "invalid_client")),
        (&[("client_secret", "")], (401, "invalid_client")),
        (&[("scope", "nauth:admin")], (400, "invalid_scope")),
        (&[("scope", "openid")], (400, "invalid_scope")),
        (&[("grant_type", "authorization_code"), ("code", "x")], (400, "unauthorized_client")),
    ] {
        let (st, error, _) = ask(extra).await;
        assert_eq!((st, error.as_deref()), (want.0, Some(want.1)), "{extra:?}");
    }
    let (st, v) = token(&n, &[("grant_type", "client_credentials"), ("client_id", &id)]).await;
    assert_eq!((st, v["error"].as_str()), (401, Some("invalid_client")), "no secret at all");
    // a registered (public) client cannot use the grant
    let public = register(&n).await;
    let (st, _) = token(&n, &[("grant_type", "client_credentials"), ("client_id", &public)]).await;
    assert_eq!(st, 400);
    n.shutdown().await;
}

#[tokio::test]
async fn revocation() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let client_id = register(&n).await;
    let other = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (_, t) = exchange(&n, &client_id, &code, &verifier).await;
    let access = t["access_token"].as_str().unwrap();
    let refresh = t["refresh_token"].as_str().unwrap();
    let revoke = |cid: String, tok: String| {
        client().post(n.url("/auth/login/oauth/revoke")).form(&[("client_id", cid), ("token", tok)]).send()
    };
    // another client cannot revoke it (and learns nothing)
    assert_eq!(revoke(other.clone(), access.to_string()).await.unwrap().status(), 200);
    assert_eq!(status_with(&n, "/x", access).await, 200);
    // revoking the refresh token ends the chain
    assert_eq!(revoke(client_id.clone(), refresh.to_string()).await.unwrap().status(), 200);
    assert_eq!(status_with(&n, "/x", access).await, 401);
    assert_eq!(revoke(client_id.clone(), "garbage".into()).await.unwrap().status(), 200);
    n.shutdown().await;
}

#[tokio::test]
async fn deleting_a_client_or_user_ends_its_tokens() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (_, t) = exchange(&n, &client_id, &code, &verifier).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    assert_eq!(status_with(&n, "/x", &access).await, 200);
    n.ops().delete_client(&client_id).await.unwrap();
    assert_eq!(status_with(&n, "/x", &access).await, 401);

    let client_id = register(&n).await;
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let (_, t) = exchange(&n, &client_id, &code, &verifier).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh = t["refresh_token"].as_str().unwrap().to_string();
    let u = n.ops().find_user("ada@example.com").await.unwrap();
    n.ops()
        .update_user(&u.id, |u| {
            u.active = false;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(status_with(&n, "/x", &access).await, 401);
    let (st, _) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh)]).await;
    assert_eq!(st, 400);
    n.shutdown().await;
}

#[tokio::test]
async fn admin_api() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = admin_token(&n).await;
    let api = |method: reqwest::Method, path: &str| client().request(method, n.url(path)).bearer_auth(&t);
    // no token, a user's token, a links token: refused
    assert_eq!(client().get(n.url("/auth/admin/tokens")).send().await.unwrap().status(), 401);
    n.ops().create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let user_token = n
        .ops()
        .create_cred("ada@example.com", nauth::gateway::manage::NewCred::Token { name: "x", ttl: None })
        .await
        .unwrap()
        .key;
    assert_eq!(status_with(&n, "/auth/admin/tokens", &user_token).await, 401);

    // tokens
    let r = api(reqwest::Method::POST, "/auth/admin/tokens")
        .json(&json!({"user": "ada@example.com", "name": "ci", "expires": "30d"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let key = created["key"].as_str().unwrap().to_string();
    assert_eq!(status_with(&n, "/x", &key).await, 200);
    let list: Value = api(reqwest::Method::GET, "/auth/admin/tokens?user=ada@example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    assert!(!list.to_string().contains("hash"), "never the hash");
    let r = api(reqwest::Method::DELETE, &format!("/auth/admin/tokens/{}", created["id"].as_str().unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(status_with(&n, "/x", &key).await, 401);
    // a caller cannot choose a secret: an unknown field is just ignored, the key is nauth's
    let r = api(reqwest::Method::POST, "/auth/admin/tokens")
        .json(&json!({"user": "ada@example.com", "name": "x", "key": "nauth_token_mine"}))
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_ne!(v["key"], "nauth_token_mine");

    // clients: a links client that the application uses to make links
    let r = api(reqwest::Method::POST, "/auth/admin/clients")
        .json(&json!({"name": "app", "scopes": ["nauth:admin"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400, "an admin is made only with `nauth admins`");
    let c: Value = api(reqwest::Method::POST, "/auth/admin/clients")
        .json(&json!({"name": "app", "scopes": ["nauth:links"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = client()
        .post(n.url("/auth/admin/token"))
        .basic_auth(c["client_id"].as_str().unwrap(), c["client_secret"].as_str())
        .form(&[("grant_type", "client_credentials")])
        .send();
    let lt: Value = r.await.unwrap().json().await.unwrap();
    let links_token = lt["access_token"].as_str().unwrap().to_string();
    assert_eq!(status_with(&n, "/auth/admin/tokens", &links_token).await, 403);
    let r = client()
        .post(n.url("/auth/admin/links"))
        .bearer_auth(&links_token)
        .json(&json!({"user": "ada@example.com", "path": "/pages/r.md", "expires": "1h", "data": {"mode": "view"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let link: Value = r.json().await.unwrap();
    let url = link["url"].as_str().unwrap();
    assert!(url.starts_with(&n.url("/pages/r.md?auth=nauth_link_")));
    assert_eq!(client().get(url).send().await.unwrap().status(), 200);
    // a link with no lifetime given works for an hour
    let r = client()
        .post(n.url("/auth/admin/links"))
        .bearer_auth(&links_token)
        .json(&json!({"user": "ada@example.com", "path": "/x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let link = r.json::<Value>().await.unwrap()["link"].clone();
    assert_eq!(link["expires"].as_i64().unwrap() - link["created"].as_i64().unwrap(), 3600);
    let list: Value = api(reqwest::Method::GET, "/auth/admin/links").send().await.unwrap().json().await.unwrap();
    let kinds: Vec<&Value> = list["items"].as_array().unwrap().iter().map(|l| &l["kind"]).collect();
    assert_eq!(kinds, ["link", "link"]);
    for bad in [
        json!({"user": "ada@example.com", "path": "/x", "expires": "soon"}),
        json!({"user": "ada@example.com", "path": "/x", "expires": "8d"}),
        json!({"user": "ada@example.com", "path": "/../x", "expires": "1h"}),
        json!({"user": "ada@example.com", "path": "/auth/login/oauth/x", "expires": "1h"}),
    ] {
        let r = client().post(n.url("/auth/admin/links")).bearer_auth(&links_token).json(&bad).send().await.unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }

    // sessions
    let s = session(&n, "ada@example.com").await;
    let list: Value = api(reqwest::Method::GET, "/auth/admin/sessions?user=ada@example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let r = api(reqwest::Method::DELETE, "/auth/admin/sessions?user=ada@example.com").send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["revoked"], 1);
    assert_eq!(
        client().get(n.url("/x")).header("cookie", format!("__Host-nauth={s}")).send().await.unwrap().status(),
        401
    );

    // admins: no endpoint lists, creates or removes one, and one removed with the CLI's code loses its tokens
    let (second, second_key) = admin(&n, "second").await;
    for (method, path) in [
        (reqwest::Method::GET, "/auth/admin/admins"),
        (reqwest::Method::POST, "/auth/admin/admins"),
        (reqwest::Method::DELETE, "/auth/admin/admins/second"),
    ] {
        let r = api(method.clone(), path).json(&json!({"name": "third"})).send().await.unwrap();
        assert_eq!(r.status(), 404, "{method} {path}");
    }
    assert!(n.ops().find_admin("second").await.is_ok());
    assert!(n.ops().find_admin("third").await.is_err());
    let t2 = token_with_key(&n, &second, &second_key).await;
    assert_eq!(status_with(&n, "/auth/admin/tokens", &t2).await, 200);
    n.ops().delete_client(&second).await.unwrap();
    assert_eq!(status_with(&n, "/auth/admin/tokens", &t2).await, 401);

    // clients: an admin is not deleted through clients, and a deleted service client loses its tokens
    let (third, _) = admin(&n, "third").await;
    let delete_client = |id: &str| api(reqwest::Method::DELETE, &format!("/auth/admin/clients/{id}")).send();
    assert_eq!(delete_client(&third).await.unwrap().status(), 400);
    assert!(n.ops().find_admin("third").await.is_ok());
    assert_eq!(status_with(&n, "/auth/admin/tokens", &links_token).await, 403);
    assert_eq!(delete_client(c["client_id"].as_str().unwrap()).await.unwrap().status(), 204);
    assert_eq!(status_with(&n, "/auth/admin/tokens", &links_token).await, 401);
    assert_eq!(delete_client(c["client_id"].as_str().unwrap()).await.unwrap().status(), 404);

    // keys
    let before: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
    let r: Value = api(reqwest::Method::POST, "/auth/admin/keys/rotate").send().await.unwrap().json().await.unwrap();
    let after: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
    assert_eq!(before["keys"].as_array().unwrap().len() + 1, after["keys"].as_array().unwrap().len());
    let echo: Value = client().get(n.url("/x")).bearer_auth(&user_token).send().await.unwrap().json().await.unwrap();
    let jwt = echo["headers"]["nauth-jwt-assertion"][0].as_str().unwrap();
    assert_eq!(nauth::jwt::decode_header(jwt).unwrap().kid.unwrap(), r["kid"].as_str().unwrap());
    n.shutdown().await;
}

/// A refresh token from a full authorization.
async fn refresh_token_for(n: &Nauth, client_id: &str) -> String {
    let s = session(n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let code = code_for(n, client_id, &challenge, &s).await;
    let (status, v) = exchange(n, client_id, &code, &verifier).await;
    assert_eq!(status, 200, "{v}");
    v["refresh_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn token_endpoint_client_authentication() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let public = register(&n).await;
    let refresh = refresh_token_for(&n, &public).await;

    // a refresh token with the right id and a wrong secret is not one
    let (id, _) = refresh.split_at(refresh.len() - nauth::gateway::keys::SECRET_LEN);
    let wrong = format!("{id}{}", "B".repeat(nauth::gateway::keys::SECRET_LEN));
    let (status, v) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &public), ("refresh_token", &wrong)]).await;
    assert_eq!((status, v["error"].as_str()), (400, Some("invalid_grant")));

    // a public client that sends a secret is refused; an empty one counts as none
    let bogus = [("grant_type", "refresh_token"), ("client_id", public.as_str()), ("refresh_token", "x")];
    let (status, v) = token(&n, &[bogus.as_slice(), &[("client_secret", "s")]].concat()).await;
    assert_eq!((status, v["error"].as_str()), (401, Some("invalid_client")));
    let (status, v) = token(&n, &[bogus.as_slice(), &[("client_secret", "")]].concat()).await;
    assert_eq!((status, v["error"].as_str()), (400, Some("invalid_grant")));

    // the refresh token itself still works: the failures above revoked nothing
    let (status, _) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &public), ("refresh_token", &refresh)]).await;
    assert_eq!(status, 200);

    // Basic credentials and a different client_id in the body
    let admin = n.ops().create_client("svc", vec![]).await.unwrap();
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", admin.record.client_id, admin.key));
    for (body_id, want) in [(admin.record.client_id.as_str(), 200), (public.as_str(), 401)] {
        let r = client()
            .post(n.url("/auth/login/oauth/token"))
            .header("authorization", format!("Basic {basic}"))
            .form(&[("grant_type", "client_credentials"), ("client_id", body_id)])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), want, "{body_id}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn consent_request_expires() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (_, challenge) = pkce();
    let cookie = format!("__Host-nauth={s}");
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    let purpose = nauth::crypto::Purpose::SignInState;

    // the request on the page lasts ten minutes
    let r = client().get(authorize_url(&n, &client_id, &challenge, "")).header("cookie", &cookie).send().await.unwrap();
    let sealed = hidden_request(&r.text().await.unwrap());
    let mut req: Value =
        serde_json::from_slice(&secrets.decrypt(purpose, nauth::gateway::oauth::CONSENT_CONTEXT, &sealed).unwrap())
            .unwrap();
    let now = nauth::gateway::model::now();
    let exp = req["exp"].as_i64().unwrap();
    assert!((now + 595..=now + 605).contains(&exp), "{exp}");

    // the same request, expired, is refused before anything else is looked at
    req["exp"] = json!(now - 1);
    let expired = secrets.encrypt(purpose, nauth::gateway::oauth::CONSENT_CONTEXT, req.to_string().as_bytes()).unwrap();
    let r = client()
        .post(n.url("/auth/login/oauth/authorize"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .form(&[("request", expired.as_str()), ("decision", "allow")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("took too long"));
    n.shutdown().await;
}

#[tokio::test]
async fn authorize_only_for_registered_clients_and_real_challenges() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let s = session(&n, "ada@example.com").await;
    let cookie = format!("__Host-nauth={s}");
    let (_, challenge) = pkce();
    // a service client is never authorized through a browser, even with a redirect URI on its record
    let id = format!(
        "{}{}",
        nauth::gateway::model::CLIENT_PREFIX,
        n.ops().secrets.new_id(nauth::gateway::model::CLIENT_KIND).unwrap()
    );
    let service = nauth::gateway::model::Client {
        client_id: id.clone(),
        kind: nauth::gateway::model::ClientKind::Service,
        name: "svc".into(),
        redirect_uris: vec![REDIRECT.into()],
        scopes: vec![],
        secret_hash: None,
        public_key: None,
        created: nauth::gateway::model::now(),
        last_token_expires: None,
    };
    n.ops().store.create(&nauth::gateway::model::Client::path(&id), &service).await.unwrap();
    let r = client().get(authorize_url(&n, &id, &challenge, "")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.headers().get("location").is_none());

    // 43 characters that are not base64url are not a challenge
    let client_id = register(&n).await;
    let r = client()
        .get(authorize_url(&n, &client_id, &"!".repeat(43), ""))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.headers().get("location").is_none());
    n.shutdown().await;
}

#[tokio::test]
async fn registration_limits() {
    let up = upstream().await;
    let n = nauth_private(up, "[limits]\nregistered_clients = 1\n").await;
    let long = format!("https://a.com/{}", "x".repeat(500));
    let r = client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"redirect_uris": [REDIRECT], "client_uri": long, "logo_uri": "https://a.com/logo.png"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let id = r.json::<Value>().await.unwrap()["client_id"].as_str().unwrap().to_string();
    let c = n.ops().client(&id).await.unwrap().unwrap();
    let stored = serde_json::to_string(&c).unwrap();
    assert!(!stored.contains("a.com"), "URLs nobody checks are not kept: {stored}");

    let r = client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503, "the cap counts the registration this instance just made");
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "temporarily_unavailable");
    // the count was listed once, for the first registration, and not again
    let reads = n.ops().store.reads();
    client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"redirect_uris": [REDIRECT]}))
        .send()
        .await
        .unwrap();
    assert_eq!(n.ops().store.reads(), reads);
    n.shutdown().await;
}

#[tokio::test]
async fn code_bound_to_its_client_and_redirect() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let a = register(&n).await;
    let b = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let attempts = [(b.as_str(), REDIRECT), (a.as_str(), "http://127.0.0.1:33418/other")];
    for (client_id, redirect) in attempts {
        let (verifier, challenge) = pkce();
        let code = code_for(&n, &a, &challenge, &s).await;
        let (status, v) = token(
            &n,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", &code),
                ("redirect_uri", redirect),
                ("code_verifier", &verifier),
            ],
        )
        .await;
        assert_eq!((status, v["error"].as_str()), (400, Some("invalid_grant")), "{client_id} {redirect}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn tokens_record_resource_and_client_last_use() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let public = register(&n).await;
    let path = nauth::gateway::model::Client::path(&public);
    let set_last = |last: i64| {
        let ops = n.ops();
        let path = path.clone();
        async move {
            let (mut c, v) = ops.store.get_fresh::<nauth::gateway::model::Client>(&path).await.unwrap().unwrap();
            c.last_token_expires = Some(last);
            ops.store.update(&path, &c, v).await.unwrap();
        }
    };
    let last = || async { ops.client(&public).await.unwrap().unwrap().last_token_expires.unwrap() };
    let thirty_days = 30 * 24 * 3600;

    // a later expiry already recorded is kept; an earlier one is moved on
    let far = nauth::gateway::model::now() + 100 * 24 * 3600;
    set_last(far).await;
    let refresh = refresh_token_for(&n, &public).await;
    assert_eq!(last().await, far);
    set_last(1).await;
    let (status, v) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &public), ("refresh_token", &refresh)]).await;
    assert_eq!(status, 200);
    let now = nauth::gateway::model::now();
    assert!((now + thirty_days - 5..=now + thirty_days).contains(&last().await));

    // both tokens carry the resource the client asked for
    for k in [&v["access_token"], &v["refresh_token"]] {
        assert_eq!(grant_of(&n, k).await.0.resource.as_deref(), Some(n.url("/mcp").as_str()));
    }
    let refresh = v["refresh_token"].as_str().unwrap().to_string();

    // a record less than a day behind is not written again
    let recent = nauth::gateway::model::now() + thirty_days - 23 * 3600;
    set_last(recent).await;
    let (status, _) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &public), ("refresh_token", &refresh)]).await;
    assert_eq!((status, last().await), (200, recent));

    // the registration of a service client is never removed for want of use, so its record is left as it is
    let svc = ops.create_client("svc", vec![]).await.unwrap();
    let (status, _) = token(&n, &client_credentials(&svc)).await;
    assert_eq!(status, 200);
    assert_eq!(ops.client(&svc.record.client_id).await.unwrap().unwrap().last_token_expires, None);
    n.shutdown().await;
}

/// The grant that a code, an access token or a refresh token is of, as the store has it, and its path.
async fn grant_of(n: &Nauth, key: &Value) -> (nauth::gateway::model::Grant, String) {
    let path = nauth::gateway::keys::Key::parse(key.as_str().unwrap()).unwrap().path();
    (n.ops().store.get_fresh(&path).await.unwrap().unwrap().0, path)
}

/// The form of a client credentials request.
fn client_credentials(c: &nauth::gateway::manage::Created<nauth::gateway::model::Client>) -> [(&'static str, &str); 3] {
    [("grant_type", "client_credentials"), ("client_id", &c.record.client_id), ("client_secret", &c.key)]
}

/// Of many exchanges of one code or one refresh token at once, one succeeds. The others show that somebody else has
/// the token, so the grant ends, with the tokens that the first exchange gave.
#[tokio::test]
async fn a_token_exchanged_twice_at_once_ends_its_grant() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let refresh = refresh_token_for(&n, &client_id).await;
    let refresh_form = [("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh)];
    let codes = futures_util::future::join_all((0..8).map(|_| exchange(&n, &client_id, &code, &verifier))).await;
    let refreshes = futures_util::future::join_all((0..8).map(|_| token(&n, &refresh_form))).await;
    for answers in [codes, refreshes] {
        let (won, lost): (Vec<_>, Vec<_>) = answers.into_iter().partition(|(status, _)| *status == 200);
        assert_eq!(won.len(), 1, "{lost:?}");
        assert!(lost.iter().all(|(status, v)| *status == 400 && v["error"] == "invalid_grant"), "{lost:?}");
        assert_eq!(status_with(&n, "/x", won[0].1["access_token"].as_str().unwrap()).await, 401);
        let next = won[0].1["refresh_token"].as_str().unwrap();
        let (status, _) =
            token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", next)]).await;
        assert_eq!(status, 400);
    }
    assert_eq!(n.ops().store.list("grants").await.unwrap(), Vec::<String>::new());
    n.shutdown().await;
}

/// With the default cache, a refresh token that another instance issued works at once, though this instance has the
/// grant's record from before. The one it replaced ends the grant.
#[tokio::test]
async fn a_refresh_token_issued_elsewhere_works_at_once() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let old = refresh_token_for(&n, &client_id).await;
    let ops = n.ops();
    let old_key = nauth::gateway::keys::Key::parse(&old).unwrap();
    let new = nauth::gateway::keys::Key::generate_for(Kind::Refresh, old_key.owner(), &ops.secrets).unwrap();
    let (mut grant, version) =
        ops.store.get_fresh::<nauth::gateway::model::Grant>(&old_key.path()).await.unwrap().unwrap();
    let hour = std::time::Duration::from_hours(1);
    grant.refresh = Some((new.own_id().to_string(), ops.held(&new, Some(hour))));
    ops.store.update(&old_key.path(), &grant, version).await.unwrap();
    let refresh = async |key: &str| {
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", key)]).await
    };
    let (status, v) = refresh(&new.reveal()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(status_with(&n, "/x", v["access_token"].as_str().unwrap()).await, 200);
    // the id of the used one with another secret is no refresh token, at either endpoint
    let wrong = format!(
        "{}{}",
        &old[..old.len() - nauth::gateway::keys::SECRET_LEN],
        "B".repeat(nauth::gateway::keys::SECRET_LEN)
    );
    let (status, unknown) = refresh(&wrong).await;
    assert_eq!((status, &unknown["error_description"]), (400, &json!("unknown refresh token")));
    let form = [("client_id", client_id.as_str()), ("token", wrong.as_str())];
    client().post(n.url("/auth/login/oauth/revoke")).form(&form).send().await.unwrap();
    assert_eq!(status_with(&n, "/x", v["access_token"].as_str().unwrap()).await, 200);
    let (status, reused) = refresh(&old).await;
    assert_eq!((status, &reused["error_description"]), (400, &json!("the refresh token was already used")));
    assert_eq!(status_with(&n, "/x", v["access_token"].as_str().unwrap()).await, 401);
    assert_eq!(refresh(v["refresh_token"].as_str().unwrap()).await.0, 400);
    n.shutdown().await;
}

/// A user whose grants were ended by another instance gets no new tokens from this one, although it has the user from
/// before in its cache and the grants' records are still there.
#[tokio::test]
async fn an_exchange_reads_the_user_from_the_store() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let refresh = refresh_token_for(&n, &client_id).await;
    let code = code_for(&n, &client_id, &challenge, &s).await;
    let ops = n.ops();
    let id = ops.find_user("ada@example.com").await.unwrap().id;
    ops.update_user_retrying(&id, nauth::gateway::model::User::end_sessions).await.unwrap();
    let r = client().get(n.url("/x")).header("cookie", format!("__Host-nauth={s}")).send().await.unwrap();
    assert_eq!(r.status(), 200, "the user is in the cache");
    let refreshed =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh)]).await;
    // the first exchange put the user as they are now in the cache, so the code gets another instance's change
    ops.update_user_retrying(&id, nauth::gateway::model::User::end_sessions).await.unwrap();
    for (status, v) in [refreshed, exchange(&n, &client_id, &code, &verifier).await] {
        assert_eq!((status, &v["error_description"]), (400, &json!("the user can no longer sign in")));
    }
    n.shutdown().await;
}

/// A refresh token works only for the client it was issued to. Another client's attempt leaves it as it was.
#[tokio::test]
async fn a_refresh_token_is_bound_to_its_client() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let (owner, other) = (register(&n).await, register(&n).await);
    let refresh = refresh_token_for(&n, &owner).await;
    let form = |id| [("grant_type", "refresh_token"), ("client_id", id), ("refresh_token", refresh.as_str())];
    let (status, v) = token(&n, &form(other.as_str())).await;
    let want = json!("the refresh token was not issued to this client");
    assert_eq!((status, &v["error_description"]), (400, &want));
    assert_eq!(token(&n, &form(owner.as_str())).await.0, 200);
    n.shutdown().await;
}

/// An expired refresh token is refused, and does not end the grant as a used one does.
#[tokio::test]
async fn an_expired_refresh_token_is_refused() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let client_id = register(&n).await;
    let refresh = json!(refresh_token_for(&n, &client_id).await);
    let (mut grant, path) = grant_of(&n, &refresh).await;
    grant.refresh.as_mut().unwrap().1.expires = Some(nauth::gateway::model::now());
    let (_, version) = n.ops().store.get_fresh::<Value>(&path).await.unwrap().unwrap();
    n.ops().store.update(&path, &grant, version).await.unwrap();
    let form =
        [("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", refresh.as_str().unwrap())];
    for _ in 0..2 {
        let (status, v) = token(&n, &form).await;
        assert_eq!((status, &v["error_description"]), (400, &json!("the refresh token has expired")));
    }
    assert_eq!(grant_of(&n, &refresh).await.0, grant);
    n.shutdown().await;
}

/// Revoking an access token leaves the rest of its grant. A client credentials token has no refresh token, and its
/// grant's record goes with it. A grant is listed once, and an administrator ends it by that id.
#[tokio::test]
async fn revoking_an_access_token_and_a_grant() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let refresh = refresh_token_for(&n, &client_id).await;
    let (status, v) =
        token(&n, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh)]).await;
    assert_eq!(status, 200);
    let access = v["access_token"].as_str().unwrap();
    let revoke = async |form: &[(&str, &str)]| {
        client().post(n.url("/auth/login/oauth/revoke")).form(form).send().await.unwrap().status().as_u16()
    };
    // the right id with a wrong secret revokes nothing
    for key in [access, v["refresh_token"].as_str().unwrap()] {
        let (id, _) = key.split_at(key.len() - nauth::gateway::keys::SECRET_LEN);
        let wrong = format!("{id}{}", "B".repeat(nauth::gateway::keys::SECRET_LEN));
        assert_eq!(revoke(&[("client_id", &client_id), ("token", &wrong)]).await, 200);
        assert_eq!(status_with(&n, "/x", access).await, 200);
    }
    assert_eq!(revoke(&[("client_id", &client_id), ("token", access)]).await, 200);
    assert_eq!(status_with(&n, "/x", access).await, 401);
    let form = [("grant_type", "refresh_token"), ("client_id", client_id.as_str())];
    let last = ("refresh_token", v["refresh_token"].as_str().unwrap());
    let (status, v) = token(&n, &[form.as_slice(), &[last]].concat()).await;
    assert_eq!(status, 200, "{v}");

    let svc = n.ops().create_client("svc", vec![]).await.unwrap();
    let (_, service) = token(&n, &client_credentials(&svc)).await;
    let path = grant_of(&n, &service["access_token"]).await.1;
    let (id, secret) = (svc.record.client_id.as_str(), svc.key.as_str());
    let service = service["access_token"].as_str().unwrap();
    assert_eq!(revoke(&[("client_id", id), ("client_secret", secret), ("token", service)]).await, 200);
    assert!(n.ops().store.get_fresh::<Value>(&path).await.unwrap().is_none());

    let listed = n.ops().sessions("ada@example.com").await.unwrap();
    let grants: Vec<_> = listed.iter().filter(|c| c.kind == "grant").collect();
    assert_eq!((grants.len(), grants[0].client_id.as_deref()), (1, Some(client_id.as_str())));
    let admin = admin_token(&n).await;
    let delete = async |kind: &str| {
        let url = n.url(&format!("/auth/admin/sessions/{kind}/{}", grants[0].id));
        client().delete(url).bearer_auth(&admin).send().await.unwrap().status().as_u16()
    };
    assert_eq!((delete("session").await, delete("access").await), (404, 404));
    assert_eq!((delete("grant").await, delete("grant").await), (204, 404));
    // a session, by its id
    let left = n.ops().sessions("ada@example.com").await.unwrap();
    let session = left.iter().find(|c| c.kind == "session").unwrap();
    let url = n.url(&format!("/auth/admin/sessions/session/{}", session.id));
    assert_eq!(client().delete(url).bearer_auth(&admin).send().await.unwrap().status(), 204);
    assert_eq!(n.ops().sessions("ada@example.com").await.unwrap().len(), left.len() - 1);
    assert_eq!(status_with(&n, "/x", v["access_token"].as_str().unwrap()).await, 401);
    n.shutdown().await;
}

/// A link's key is in the URL, which is what a shared cache stores a response under. A response the application
/// marks `public` would be served to that URL after the link expires or is revoked.
#[tokio::test]
async fn link_responses_stay_out_of_shared_caches() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let s = session(&n, "ada@example.com").await;
    let (ttl, max) = (std::time::Duration::from_mins(1), std::time::Duration::from_hours(24));
    let paths = nauth::config::Paths::default();
    let link = n
        .ops()
        .create_cred(
            "ada@example.com",
            nauth::gateway::manage::NewCred::Link(nauth::gateway::manage::NewLink {
                path: "/cacheable",
                prefix: false,
                methods: vec![],
                data: None,
                ttl: Some(ttl),
                max,
                paths: &paths,
            }),
        )
        .await
        .unwrap();
    let r = client().get(n.url(&format!("/cacheable?auth={}", link.key))).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "private");
    assert_eq!(r.headers()["referrer-policy"], "no-referrer");
    // with a session the application's own Cache-Control is kept, as the README says
    let r = client().get(n.url("/cacheable")).header("cookie", format!("__Host-nauth={s}")).send().await.unwrap();
    assert_eq!(r.headers()["cache-control"], "public, max-age=3600");
    n.shutdown().await;
}

/// The `Set-Cookie` that clears a stale session must not be stored with a cacheable public response: a cache that
/// kept it would sign out everyone it served the response to.
#[tokio::test]
async fn clearing_a_stale_cookie_is_not_cached() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let r = client().get(n.url("/public/cacheable")).send().await.unwrap();
    assert_eq!(r.headers()["cache-control"], "public, max-age=3600");
    assert!(r.headers().get("set-cookie").is_none());
    let r = client().get(n.url("/public/cacheable")).header("cookie", "__Host-nauth=stale").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["set-cookie"].to_str().unwrap().starts_with("__Host-nauth=; Max-Age=0"));
    assert_eq!(r.headers()["cache-control"], "no-store");
    n.shutdown().await;
}

/// The admin API checks the token before it reads the body, so a caller with no token cannot make nauth buffer one.
#[tokio::test]
async fn admin_api_reads_no_body_without_a_token() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let post = |path: &str| client().post(n.url(path)).header("content-type", "application/json").body("{not json");
    for path in ["/auth/admin/users", "/auth/admin/tokens", "/auth/admin/clients", "/auth/admin/links"] {
        assert_eq!(post(path).send().await.unwrap().status(), 401, "{path}");
    }
    n.ops().create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let user_token = n
        .ops()
        .create_cred("ada@example.com", nauth::gateway::manage::NewCred::Token { name: "x", ttl: None })
        .await
        .unwrap()
        .key;
    assert_eq!(post("/auth/admin/tokens").bearer_auth(&user_token).send().await.unwrap().status(), 401);
    // with an admin's token the body is read, and refused for what it is
    let t = admin_token(&n).await;
    assert_eq!(post("/auth/admin/tokens").bearer_auth(&t).send().await.unwrap().status(), 400);
    // a path under the admin prefix that is no route is still a 404
    assert_eq!(client().get(n.url("/auth/admin/nothing")).send().await.unwrap().status(), 404);
    n.shutdown().await;
}

/// A code is made in a session. Revoking the user's sessions must end a code that has not been exchanged yet, or
/// whoever held the session could still turn it into tokens.
#[tokio::test]
async fn revoking_sessions_ends_a_code_not_yet_exchanged() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (verifier, challenge) = pkce();
    let code = code_for(&n, &client_id, &challenge, &s).await;
    assert_eq!(n.ops().revoke_sessions("ada@example.com").await.unwrap(), 2, "the session and the code");
    let (status, body) = exchange(&n, &client_id, &code, &verifier).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
    n.shutdown().await;
}

/// Allowing a client reads the session from the store, not from the cache: with the default cache of 30 seconds,
/// a session that another instance revoked would otherwise still issue a code.
#[tokio::test]
async fn consent_needs_a_session_the_store_still_has() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let client_id = register(&n).await;
    let s = session(&n, "ada@example.com").await;
    let (_, challenge) = pkce();
    let cookie = format!("__Host-nauth={s}");
    // showing the page puts the session in this instance's cache
    let r = client().get(authorize_url(&n, &client_id, &challenge, "")).header("cookie", &cookie).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let sealed = hidden_request(&r.text().await.unwrap());
    // `n.ops()` writes to the store as another instance or the CLI would
    n.ops().revoke_sessions("ada@example.com").await.unwrap();
    let r = client()
        .post(n.url("/auth/login/oauth/authorize"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .form(&[("request", sealed.as_str()), ("decision", "allow")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.headers().get("location").is_none());
    n.shutdown().await;
}

/// The largest registration nauth accepts, ten redirect URIs of 2000 bytes, fits in the body limit of its
/// endpoints.
#[tokio::test]
async fn largest_registration_fits_the_body_limit() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let uris: Vec<String> = (0..10).map(|i| format!("https://a.example/{i}{}", "x".repeat(2000 - 19))).collect();
    assert!(uris.iter().all(|u| u.len() == 2000));
    let body = json!({"client_name": "n".repeat(100), "redirect_uris": uris});
    assert!(body.to_string().len() > 20_000);
    let r = client().post(n.url("/auth/login/oauth/register")).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 201);
    n.shutdown().await;
}

/// A client with a key proves who it is with an assertion, at the token and the revocation endpoint, and in no other way.
#[tokio::test]
async fn clients_with_a_key() {
    use nauth::admin::assertion::{PrivateKey, TYPE};
    use nauth::gateway::model::{ClientKind, now};
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let ops = n.ops();
    let key = PrivateKey::generate().unwrap();
    let c = ops.create_key_client(ClientKind::Service, "app", vec![], key.public()).await.unwrap();
    let id = c.client_id.as_str();
    let grant = ("grant_type", "client_credentials");
    let sign = |audience: &str, at: i64| key.sign(id, audience, at).unwrap();
    let good = || sign(&n.origin, now());
    let endpoint = n.url("/auth/login/oauth/token");

    for audience in [n.origin.as_str(), &format!("{}/", n.origin), &endpoint] {
        let signed = sign(audience, now());
        let form = [grant, ("client_assertion_type", TYPE), ("client_assertion", &signed)];
        let (st, v) = token(&n, &form).await;
        assert_eq!(st, 200, "{audience}: {v}");
        assert_eq!(token(&n, &[&form[..], &[("client_id", id)]].concat()).await.0, 200, "with its id");
    }

    let secret = ops.create_client("secret", vec![]).await.unwrap();
    let secret_id = secret.record.client_id.as_str();
    let public = register(&n).await;
    let other = PrivateKey::generate().unwrap();
    let assertion = |signed: String| vec![("client_assertion_type", TYPE.to_string()), ("client_assertion", signed)];
    let and = |mut form: Vec<(&'static str, String)>, name: &'static str, value: &str| {
        form.push((name, value.to_string()));
        form
    };
    let refused = [
        ("no assertion", vec![("client_id", id.to_string())]),
        ("a secret", vec![("client_id", id.to_string()), ("client_secret", secret.key.clone())]),
        ("another server", assertion(sign("https://evil.example", now()))),
        ("another endpoint", assertion(sign(&n.url("/auth/login/oauth/authorize"), now()))),
        ("expired", assertion(sign(&n.origin, now() - 130))),
        ("too far ahead", assertion(sign(&n.origin, now() + 3700))),
        ("another key", assertion(other.sign(id, &n.origin, now()).unwrap())),
        ("a client with a secret", assertion(key.sign(secret_id, &n.origin, now()).unwrap())),
        ("a client with nothing", assertion(key.sign(&public, &n.origin, now()).unwrap())),
        ("an unknown client", assertion(key.sign("nauth_client_x", &n.origin, now()).unwrap())),
        ("the id of another client", and(assertion(good()), "client_id", secret_id)),
        ("a secret too", and(assertion(good()), "client_secret", &secret.key)),
        ("not a JWT", assertion("x".into())),
        ("no type", vec![("client_assertion", good())]),
        ("only the type", vec![("client_id", id.to_string()), ("client_assertion_type", TYPE.to_string())]),
        ("another type", vec![("client_assertion", good()), ("client_assertion_type", format!("{TYPE}x"))]),
    ];
    // the same rules at both endpoints
    let form = and(assertion(good()), "grant_type", "client_credentials");
    let r = client().post(&endpoint).form(&form).send().await.unwrap();
    let live = r.json::<Value>().await.unwrap()["access_token"].as_str().unwrap().to_string();
    for path in ["/auth/login/oauth/token", "/auth/login/oauth/revoke"] {
        for (why, form) in &refused {
            let form = and(and(form.clone(), "grant_type", "client_credentials"), "token", &live);
            let r = client().post(n.url(path)).form(&form).send().await.unwrap();
            assert_eq!(r.status(), 401, "{path}: {why}");
            assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_client", "{path}: {why}");
        }
        // Basic credentials that are right, beside an assertion that is right
        let form = and(and(assertion(good()), "grant_type", "client_credentials"), "token", &live);
        let r = client().post(n.url(path)).basic_auth(secret_id, Some(&secret.key)).form(&form).send().await.unwrap();
        assert_eq!(r.status(), 401, "{path}");
    }
    assert_eq!(status_with(&n, "/x", &live).await, 200, "the token is still live");
    let form = and(assertion(good()), "token", &live);
    assert_eq!(client().post(n.url("/auth/login/oauth/revoke")).form(&form).send().await.unwrap().status(), 200);
    assert_eq!(status_with(&n, "/x", &live).await, 401);

    n.shutdown().await;
}

/// Nothing that an MCP client or the person signing in is shown names a scope of nauth's own. A client asks for every
/// scope it is told of, and nauth refuses these.
#[tokio::test]
async fn nauths_scopes_are_not_shown() {
    let n = nauth_private(upstream().await, "").await;
    let s = session(&n, "ada@example.com").await;
    let client_id = register(&n).await;
    let (_, challenge) = pkce();
    let authorize = authorize_url(&n, &client_id, &challenge, "");
    for url in [
        n.url("/.well-known/oauth-authorization-server"),
        n.url("/.well-known/oauth-protected-resource"),
        n.url("/mcp"),
        authorize,
    ] {
        let r = client().get(&url).header("accept", "*/*");
        let r = if url.contains("/authorize?") { r.header("cookie", format!("__Host-nauth={s}")) } else { r };
        let r = r.send().await.unwrap();
        let (status, headers) = (r.status(), format!("{:?}", r.headers()));
        let body = r.text().await.unwrap();
        assert_eq!(status, if url.ends_with("/mcp") { 401 } else { 200 }, "{url}");
        for text in [headers, body] {
            assert!(!text.contains("nauth:") && !text.contains("scopes_supported"), "{url}: {text}");
        }
    }
    n.shutdown().await;
}
