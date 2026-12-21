//! Credentials on proxied requests, the identity JWT, public paths.

mod common;

use common::*;
use nauth::keys::Kind;
use nauth::model::Cred;
use nauth::ops::NewUser;
use serde_json::Value;

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

async fn user(n: &Nauth, email: &str) -> nauth::model::User {
    n.ops()
        .create_user(NewUser { email: email.into(), name: Some("Ada".into()), active: true, ..NewUser::default() })
        .await
        .unwrap()
}

async fn token(n: &Nauth, email: &str) -> String {
    n.ops().create_token(email, "test", None).await.unwrap().key
}

async fn get(n: &Nauth, path: &str, bearer: Option<&str>) -> reqwest::Response {
    let mut r = client().get(n.url(path));
    if let Some(b) = bearer {
        r = r.bearer_auth(b);
    }
    r.send().await.unwrap()
}

async fn verify(n: &Nauth, jwt: &str) -> Value {
    let jwks: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
    let kid = nauth::jwt::decode_header(jwt).unwrap().kid.unwrap();
    let k = jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid.as_str()).unwrap();
    let expect = nauth::jwt::Expect { issuers: &[&n.origin], audience: &n.origin, leeway: 0 };
    nauth::jwt::verify(jwt, k["n"].as_str().unwrap(), k["e"].as_str().unwrap(), &expect, nauth::model::now()).unwrap()
}

fn jwt_of(echo: &Value) -> Option<String> {
    echo["headers"]["nauth-jwt-assertion"][0].as_str().map(str::to_string)
}

#[tokio::test]
async fn token_reaches_upstream_as_user() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let u = user(&n, "ada@example.com").await;
    let t = token(&n, "ada@example.com").await;
    let r = get(&n, "/private", Some(&t)).await;
    assert_eq!(r.status(), 200);
    let echo: Value = r.json().await.unwrap();
    assert!(echo["headers"].get("authorization").is_none(), "the key reached the upstream");
    let claims = verify(&n, &jwt_of(&echo).unwrap()).await;
    assert_eq!(claims["sub"], u.id);
    assert_eq!(claims["email"], "ada@example.com");
    assert_eq!(claims["name"], "Ada");
    assert_eq!(claims["nauth_via"], "token");
    assert_eq!(claims["client_id"], "nauth-token");
    n.shutdown().await;
}

#[tokio::test]
async fn anonymous() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    // public: proxied with no identity
    let echo: Value = get(&n, "/public/x", None).await.json().await.unwrap();
    assert!(jwt_of(&echo).is_none());
    let echo: Value = get(&n, "/healthz", None).await.json().await.unwrap();
    assert_eq!(echo["uri"], "/healthz");
    // `/healthz` is exact or a directory, never a prefix of another name
    assert_eq!(get(&n, "/healthzz", None).await.status(), 401);
    assert_eq!(get(&n, "/public", None).await.status(), 401);

    // private, an API client: 401 pointing at the protected resource metadata
    let r = get(&n, "/private?x=1", None).await;
    assert_eq!(r.status(), 401);
    let www = r.headers()["www-authenticate"].to_str().unwrap().to_string();
    assert_eq!(www, format!("Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"", n.origin));

    // private, a browser loading a page: to sign in, with the path to come back to
    let r = client()
        .get(n.url("/private/page?x=1"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/auth/login?next=%2Fprivate%2Fpage%3Fx%3D1");
    // a fetch from a page is not a navigation
    let r = client()
        .get(n.url("/private"))
        .header("sec-fetch-mode", "cors")
        .header("sec-fetch-dest", "empty")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn bad_credentials_refused_everywhere() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    user(&n, "ada@example.com").await;
    let good = token(&n, "ada@example.com").await;
    let (id, secret) = good.strip_prefix("nauth_token_").unwrap().split_once('.').unwrap();
    let mut flipped = secret.to_string();
    let last = if flipped.ends_with('A') { "Q" } else { "A" };
    flipped.replace_range(flipped.len() - 1.., last);
    let wrong_secret = format!("nauth_token_{id}.{}", "B".repeat(42) + "A");
    // issued by this secret but never stored, and one this secret did not issue
    let unknown = nauth::keys::Key::generate(Kind::Token, &n.ops().secrets).unwrap().reveal().to_string();
    let forged = nauth::keys::Key::generate(Kind::Token, &nauth::crypto::Secrets::new(&"x".repeat(40)).unwrap())
        .unwrap()
        .reveal()
        .to_string();
    let as_session = format!("nauth_session_{id}.{secret}");
    for bad in ["garbage", "nauth_token_x.y", &wrong_secret, &unknown, &forged, &as_session, &format!("{good}x")] {
        for path in ["/private", "/public/x"] {
            let r = get(&n, path, Some(bad)).await;
            assert_eq!(r.status(), 401, "{bad} on {path}");
            assert!(r.headers()["www-authenticate"].to_str().unwrap().contains("error=\"invalid_token\""));
        }
    }
    // a token is not accepted as a link, nor as a session cookie
    assert_eq!(get(&n, &format!("/private?auth={good}"), None).await.status(), 401);
    let r = client().get(n.url("/private")).header("cookie", format!("__Host-nauth={good}")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn bearer_and_auth_parameter_together_refused() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    user(&n, "ada@example.com").await;
    let t = token(&n, "ada@example.com").await;
    assert_eq!(get(&n, "/private?auth=x", Some(&t)).await.status(), 400);
    assert_eq!(get(&n, "/private?auth=x&auth=y", None).await.status(), 400);
    n.shutdown().await;
}

#[tokio::test]
async fn revocation_and_deactivation() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let u = user(&n, "ada@example.com").await;
    let t1 = token(&n, "ada@example.com").await;
    let t2 = token(&n, "ada@example.com").await;
    assert_eq!(get(&n, "/private", Some(&t1)).await.status(), 200);
    let id = nauth::keys::Key::parse(&t1).unwrap().id;
    assert!(n.ops().revoke(Kind::Token, &id).await.unwrap());
    assert_eq!(get(&n, "/private", Some(&t1)).await.status(), 401);
    assert_eq!(get(&n, "/private", Some(&t2)).await.status(), 200);
    n.ops()
        .update_user(&u.id, |u| {
            u.active = false;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(get(&n, "/private", Some(&t2)).await.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn user_made_inactive_elsewhere_refused() {
    // as when another instance changed the record: the check reads `active` itself
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let u = user(&n, "ada@example.com").await;
    let t = token(&n, "ada@example.com").await;
    assert_eq!(get(&n, "/private", Some(&t)).await.status(), 200);
    let ops = n.ops();
    ops.store.put(&nauth::model::User::path(&u.id), &nauth::model::User { active: false, ..u.clone() }).await.unwrap();
    assert_eq!(get(&n, "/private", Some(&t)).await.status(), 401);
    ops.store.delete(&nauth::model::User::path(&u.id)).await.unwrap();
    assert_eq!(get(&n, "/private", Some(&t)).await.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn only_document_navigations_redirect() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let nav = |mode: &'static str, dest: &'static str| {
        client().get(n.url("/private")).header("sec-fetch-mode", mode).header("sec-fetch-dest", dest).send()
    };
    assert_eq!(nav("navigate", "document").await.unwrap().status(), 302);
    assert_eq!(nav("navigate", "iframe").await.unwrap().status(), 401);
    assert_eq!(nav("no-cors", "document").await.unwrap().status(), 401);
    let r = client()
        .post(n.url("/private"))
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "a form post is not sent to sign in");
    n.shutdown().await;
}

#[tokio::test]
async fn expired_token_refused() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let u = user(&n, "ada@example.com").await;
    let cred = Cred { user_id: Some(u.id), ..Cred::default() };
    let key = n.ops().issue(Kind::Token, cred, Some(std::time::Duration::from_secs(1))).await.unwrap();
    let k = key.reveal().to_string();
    assert_eq!(get(&n, "/private", Some(&k)).await.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(get(&n, "/private", Some(&k)).await.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn links_bound_to_path_and_method() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let u = user(&n, "ada@example.com").await;
    let cred = Cred {
        user_id: Some(u.id),
        path: Some("/pages/report.md".into()),
        data: Some(serde_json::json!({"artifact": "r1", "mode": "view"})),
        ..Cred::default()
    };
    let k =
        n.ops().issue(Kind::Link, cred, Some(std::time::Duration::from_secs(600))).await.unwrap().reveal().to_string();
    let r = get(&n, &format!("/pages/report.md?a=1&auth={k}&b=2"), None).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["referrer-policy"], "no-referrer");
    let echo: Value = r.json().await.unwrap();
    assert_eq!(echo["uri"], "/pages/report.md?a=1&b=2", "the key is removed before the upstream");
    let claims = verify(&n, &jwt_of(&echo).unwrap()).await;
    assert_eq!(claims["nauth_via"], "link");
    assert_eq!(claims["nauth_link"]["artifact"], "r1");
    assert_eq!(get(&n, &format!("/pages/other.md?auth={k}"), None).await.status(), 401);
    // `;auth=` is an auth parameter to some upstreams: refused, never forwarded
    assert_eq!(get(&n, &format!("/pages/report.md?a=1;auth={k}"), None).await.status(), 401);
    assert_eq!(get(&n, &format!("/pages/report.md/x?auth={k}"), None).await.status(), 401);
    let r = client().post(n.url(&format!("/pages/report.md?auth={k}"))).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // not usable as a bearer token
    assert_eq!(get(&n, "/pages/report.md", Some(&k)).await.status(), 401);
    n.shutdown().await;
}

#[tokio::test]
async fn stale_session_cookie_is_cleared_not_fatal() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let unknown = nauth::keys::Key::generate(Kind::Session, &n.ops().secrets).unwrap().reveal().to_string();
    let r = client().get(n.url("/public/x")).header("cookie", format!("__Host-nauth={unknown}")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["set-cookie"].to_str().unwrap().starts_with("__Host-nauth=; Max-Age=0"));
    n.shutdown().await;
}

#[tokio::test]
async fn jwks_from_loopback_with_any_host() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let host = format!("127.0.0.1:{}", n.addr.port());
    let r = raw(n.addr, b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(status_line(&r).contains("200"), "{r}");
    let r = raw(
        n.addr,
        format!("GET /auth/login/oauth/nothing HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(status_line(&r).contains("404"), "{r}");
    n.shutdown().await;
}

#[tokio::test]
async fn store_shared_by_two_instances() {
    // a second nauth on the same store and secret signs with the same key
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let jwks1: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
    let ops = n.ops();
    let signer = nauth::identity::Signer::load(
        ops.store.clone(),
        ops.secrets.clone(),
        n.origin.clone(),
        std::time::Duration::from_secs(60),
        std::time::Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(signer.jwks().await, jwks1);
    n.shutdown().await;
}
