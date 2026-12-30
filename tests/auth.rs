//! Credentials on proxied requests, the identity JWT, public paths.
//!
//! The modules at the end test `keys`, `crypto`, `jwt` and `identity` through their public functions, with no nauth
//! running. They call aws-lc, which miri cannot run, and `make miri` runs only the tests in `src`.

mod common;

use common::*;
use nauth::gateway::keys::Kind;
use nauth::gateway::manage::NewUser;
use nauth::gateway::model::Cred;
use serde_json::Value;

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

async fn user(n: &Nauth, email: &str) -> nauth::gateway::model::User {
    n.ops()
        .create_user(NewUser { email: email.into(), name: Some("Ada".into()), active: true, ..NewUser::default() })
        .await
        .unwrap()
}

async fn token(n: &Nauth, email: &str) -> String {
    n.ops().create_cred(email, nauth::gateway::manage::NewCred::Token { name: "test", ttl: None }).await.unwrap().key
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
    let expect = nauth::jwt::Expect { issuers: &[&n.origin], audiences: &[&n.origin], leeway: 0 };
    nauth::jwt::verify(jwt, k["n"].as_str().unwrap(), k["e"].as_str().unwrap(), &expect, nauth::gateway::model::now())
        .unwrap()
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
    // the claim is for a link's data only, whatever a token's record holds
    let cred = nauth::gateway::model::Cred {
        user_id: Some(u.id),
        data: Some(serde_json::json!({"a": 1})),
        ..Default::default()
    };
    let t = n.ops().issue(nauth::gateway::keys::Kind::Token, cred, None).await.unwrap();
    let echo: Value = get(&n, "/private", Some(&t.reveal())).await.json().await.unwrap();
    let claims = verify(&n, &jwt_of(&echo).unwrap()).await;
    assert_eq!((claims["nauth_via"].as_str(), claims.get("nauth_link")), (Some("token"), None));
    n.shutdown().await;
}

/// `auth:` before `open:/*` makes part of an open site private, however the path is spelled, and a token opens it.
#[tokio::test]
async fn a_private_part_of_an_open_site() {
    let up = upstream().await;
    let access = ["open:/account/public/*", "auth:/account/*", "auth:/bill*", "open:/*"];
    let n = nauth_with(&format!("url = \"http://{up}\""), &access, "", std::collections::BTreeMap::new()).await;
    for path in ["/", "/x", "/accounts", "/account/public", "/account/public/x"] {
        let r = get(&n, path, None).await;
        assert_eq!(r.status(), 200, "{path}");
        assert!(jwt_of(&r.json().await.unwrap()).is_none(), "{path}");
    }
    user(&n, "ada@example.com").await;
    let t = token(&n, "ada@example.com").await;
    for path in ["/account", "/account/x", "/%61ccount/x", "/Account/x", "/account;a=1/x", "/bill", "/Bills/x"] {
        assert_eq!(get(&n, path, None).await.status(), 401, "{path}");
        assert_eq!(get(&n, path, Some(&t)).await.status(), 200, "{path}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn anonymous() {
    let up = upstream().await;
    let n = nauth_private(up, "").await;
    // open: proxied with no identity
    let echo: Value = get(&n, "/public/x", None).await.json().await.unwrap();
    assert!(jwt_of(&echo).is_none());
    let echo: Value = get(&n, "/healthz", None).await.json().await.unwrap();
    assert_eq!(echo["uri"], "/healthz");
    // `open:/healthz` is for that path only, and `open:/public/*` for what is under it
    assert_eq!(get(&n, "/healthz/deep", None).await.status(), 401);
    assert_eq!(get(&n, "/healthzz", None).await.status(), 401);
    assert_eq!(get(&n, "/public", None).await.status(), 200);
    assert_eq!(get(&n, "/publicity", None).await.status(), 401);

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
    assert_eq!(r.headers()["content-length"], "0", "nauth's own responses say their length");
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
    let (id, secret) = good.strip_prefix("nauth_token_").unwrap().split_at(nauth::gateway::keys::ID_LEN);
    let mut flipped = secret.to_string();
    let last = if flipped.ends_with('A') { "Q" } else { "A" };
    flipped.replace_range(flipped.len() - 1.., last);
    let wrong_secret = format!("nauth_token_{id}{}", "B".repeat(42) + "A");
    // issued by this secret but never stored, and one this secret did not issue
    let unknown = nauth::gateway::keys::Key::generate(Kind::Token, &n.ops().secrets).unwrap().reveal().to_string();
    let forged =
        nauth::gateway::keys::Key::generate(Kind::Token, &nauth::crypto::Secrets::new(&"x".repeat(40)).unwrap())
            .unwrap()
            .reveal()
            .to_string();
    let as_session = format!("nauth_session_{id}{secret}");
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
    let id = nauth::gateway::keys::Key::parse(&t1).unwrap().id;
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
    let path = nauth::gateway::model::User::path(&u.id);
    let (stored, version) = ops.store.get_fresh::<nauth::gateway::model::User>(&path).await.unwrap().unwrap();
    ops.store.update(&path, &nauth::gateway::model::User { active: false, ..stored }, version).await.unwrap();
    assert_eq!(get(&n, "/private", Some(&t)).await.status(), 401);
    ops.store.delete(&nauth::gateway::model::User::path(&u.id)).await.unwrap();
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
    let r = nav("navigate", "document").await.unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/auth/login?next=%2Fprivate");
    // what a fetch or XHR, a stylesheet, an image, a script and a frame send, and a mode without a navigation
    let subresources = [
        ("cors", "empty"),
        ("same-origin", "empty"),
        ("no-cors", "style"),
        ("no-cors", "image"),
        ("no-cors", "script"),
        ("cors", "script"),
        ("navigate", "iframe"),
        ("navigate", "frame"),
        ("navigate", "empty"),
        ("no-cors", "document"),
        ("no-cors", "iframe"),
    ];
    for (mode, dest) in subresources {
        let r = nav(mode, dest).await.unwrap();
        assert_eq!(r.status(), 401, "{mode} {dest}");
        assert!(!r.headers().contains_key("location"), "{mode} {dest}");
        assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8", "{mode} {dest}");
        assert_eq!(r.text().await.unwrap(), "unauthorized\n", "{mode} {dest}");
    }
    // only one of the two headers
    assert_eq!(
        client().get(n.url("/private")).header("sec-fetch-mode", "navigate").send().await.unwrap().status(),
        401
    );
    assert_eq!(
        client().get(n.url("/private")).header("sec-fetch-dest", "document").send().await.unwrap().status(),
        401
    );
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

/// `pages.unauthorized_message` is the body of every 401 from the proxy, whether the credential is absent or refused.
#[tokio::test]
async fn unauthorized_text_from_config() {
    let up = upstream().await;
    let n = nauth_private(up, "[pages]\nunauthorized_message = \"<b>Sign in</b> at /, then retry\"\n").await;
    let cookie = format!("__Host-nauth={}", "a".repeat(90));
    for r in [
        client().get(n.url("/private")).send().await.unwrap(),
        client()
            .get(n.url("/private"))
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .send()
            .await
            .unwrap(),
        client().get(n.url("/private")).header("cookie", cookie).send().await.unwrap(),
        get(&n, "/private", Some("nauth_token_nope")).await,
        get(&n, "/public/x", Some("nauth_token_nope")).await,
    ] {
        assert_eq!(r.status(), 401);
        assert!(r.headers()["www-authenticate"].to_str().unwrap().starts_with("Bearer resource_metadata="));
        assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
        // the text is the operator's and may look like markup, which a browser must not read as HTML
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.text().await.unwrap(), "<b>Sign in</b> at /, then retry\n");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn expired_token_refused() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let u = user(&n, "ada@example.com").await;
    let cred = Cred { user_id: Some(u.id), ..Cred::default() };
    // times are whole seconds, and a key expires once the clock reaches `expires`. With a lifetime of 1s the
    // key is already expired when the second changes between issuing it and the first request; with 2s it is
    // good for at least one whole second, and expired after three.
    let key = n.ops().issue(Kind::Token, cred, Some(std::time::Duration::from_secs(2))).await.unwrap();
    let k = key.reveal().to_string();
    assert_eq!(get(&n, "/private", Some(&k)).await.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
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
    let unknown = nauth::gateway::keys::Key::generate(Kind::Session, &n.ops().secrets).unwrap().reveal().to_string();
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
    let signer = nauth::gateway::identity::Signer::load(
        ops.store.clone(),
        ops.secrets.clone(),
        n.origin.clone(),
        std::time::Duration::from_secs(60),
    )
    .await
    .unwrap();
    assert_eq!(signer.jwks().await, jwks1);
    n.shutdown().await;
}

/// `nauth::gateway::keys`: credential ids and parsing.
mod keys {
    use nauth::crypto::Secrets;
    use nauth::gateway::keys::*;

    fn secrets() -> Secrets {
        Secrets::new(nauth::cli::TEST_SECRET).unwrap()
    }

    #[test]
    fn ids() {
        let s = secrets();
        let id = s.new_id("token").unwrap();
        assert_eq!((id.len(), ID_LEN), (32, 32));
        assert!(valid_id(&id));
        assert_ne!(id, s.new_id("token").unwrap());
        // letters and digits only, in the random part and in the tag
        for _ in 0..50 {
            let id = s.new_id("token").unwrap();
            assert!(id.bytes().all(|b| b.is_ascii_alphanumeric()), "{id}");
        }
        let punctuated = [format!("{}-", &id[1..]), format!("_{}", &id[1..]), format!("{}.{}", &id[..15], &id[16..])];
        for bad in ["", "abc", &id[1..], &format!("{id}A"), &id.replace(|_| true, "/"), "../../../../etc/passwd.."] {
            assert!(!valid_id(bad), "{bad}");
        }
        for bad in &punctuated {
            assert!(!valid_id(bad) && !s.id_issued("token", bad), "{bad}");
        }
        // a character that is not ASCII, at the place where the id is split
        let wide = format!("{}é{}", &id[..20], &id[22..]);
        assert_eq!(wide.len(), ID_LEN);
        assert!(!valid_id(&wide) && !s.id_issued("token", &wide));
        assert_eq!(random_id().unwrap().len(), 22);
    }

    #[test]
    fn only_issued_ids_pass() {
        let s = secrets();
        let id = s.new_id("token").unwrap();
        assert!(s.id_issued("token", &id));
        assert!(!s.id_issued("link", &id), "the kind is part of the tag");
        assert!(!Secrets::new("another secret that is long enough to use").unwrap().id_issued("token", &id));
        // any change to the id, in its random part or its tag
        for i in [0, 10, ID_LEN - 1] {
            let mut b = id.clone().into_bytes();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            assert!(!s.id_issued("token", std::str::from_utf8(&b).unwrap()), "changed at {i}");
        }
        assert!(!s.id_issued("token", &random_id().unwrap()), "an untagged id");
        // the random part and the tag of two ids, exchanged
        let other = s.new_id("token").unwrap();
        assert!(!s.id_issued("token", &format!("{}{}", &id[..21], &other[21..])));
        assert!(!s.id_issued("token", "not an id!"));
    }

    #[test]
    fn debug_redacts_secret() {
        let k = Key::generate(Kind::Token, &secrets()).unwrap();
        let d = format!("{k:?}");
        assert!(d.contains(&k.id));
        assert!(!d.contains(k.secret.as_str()));
        assert!(d.contains("redacted"));
    }

    #[test]
    fn round_trip() {
        let s = secrets();
        for kind in Kind::ALL {
            let k = Key::generate(kind, &s).unwrap();
            let shown = k.reveal();
            assert_eq!(shown.as_str(), format!("nauth_{kind}_{}{}", k.id, k.secret.as_str()));
            // the kind's separators are the only characters that are not letters or digits
            let rest = &shown[format!("nauth_{kind}_").len()..];
            // a key that is kept in its owner's record names the owner first
            let owner = match kind {
                Kind::Session => 22,
                Kind::Access | Kind::Refresh | Kind::Code => ID_LEN,
                Kind::Token | Kind::Link | Kind::Admin | Kind::Secret => 0,
            };
            assert_eq!((k.owner().len(), k.own_id().len(), rest.len()), (owner, ID_LEN, owner + ID_LEN + SECRET_LEN));
            assert!(rest.bytes().all(|b| b.is_ascii_alphanumeric()), "{rest}");
            let p = Key::parse(&shown).unwrap();
            assert_eq!(p, k);
            assert!(p.issued(&s));
            // the id of a refresh token is issued for its secret, so it says nothing without it
            assert_eq!(kind.issued(&s, &p.id), kind != Kind::Refresh);
            let other = Key { secret: Key::generate(kind, &s).unwrap().secret, ..p.clone() };
            assert_eq!(other.issued(&s), kind != Kind::Refresh);
            let path = match kind {
                Kind::Session => format!("users/{}.json", session_user(&k.id).unwrap()),
                Kind::Access | Kind::Refresh | Kind::Code => format!("grants/{}.json", k.owner()),
                Kind::Token | Kind::Link | Kind::Admin | Kind::Secret => format!("cred/{kind}/{}.json", k.id),
            };
            assert_eq!(p.path(), path);
        }
    }

    /// The tag covers the owner: a key's own id does not work with another owner, nor for another kind.
    #[test]
    fn an_id_is_issued_for_one_owner_and_kind() {
        let s = secrets();
        for kind in [Kind::Session, Kind::Refresh] {
            let (a, b) = (Key::generate(kind, &s).unwrap(), Key::generate(kind, &s).unwrap());
            assert!(!kind.issued(&s, &format!("{}{}", a.owner(), b.own_id())));
            assert!(!kind.issued(&s, a.own_id()));
            assert!(!Key { id: format!("{}{}", b.owner(), a.own_id()), ..a.clone() }.issued(&s));
            assert!(!Key { id: a.own_id().into(), ..a }.issued(&s));
        }
        let access = Key::generate(Kind::Access, &s).unwrap();
        assert!(!Kind::Refresh.issued(&s, &access.id));
        // a session names its user
        let user = "0197c3a2-7d1e-7c53-b1a4-6f0e2d9b8a11";
        let key = Key::for_session(user, &s).unwrap().unwrap();
        assert_eq!(session_user(&key.id).as_deref(), Some(user));
        assert!(Key::for_session("ada", &s).unwrap().is_none());
        // only the grant is shown of a refresh token
        let refresh = Key::generate(Kind::Refresh, &s).unwrap();
        assert!(!format!("{refresh:?}").contains(refresh.own_id()));
        // the fields are public, so an id can be of any length
        let short = Key { id: "x".into(), ..refresh };
        assert_eq!(format!("{short:?}"), "Key(nauth_refresh_<redacted>)");
    }

    #[test]
    fn refused() {
        let good = Key::generate(Kind::Token, &secrets()).unwrap().reveal().to_string();
        assert!(Key::parse(&good).is_some());
        let bad = [
            String::new(),
            "nauth_".into(),
            good.replace("nauth_token_", "nauth_bogus_"),
            good.replace("nauth_", "nouth_"),
            // nothing separates the id from the secret
            format!("{}.{}", &good[..good.len() - SECRET_LEN], &good[good.len() - SECRET_LEN..]),
            format!("{}.{}", &good[..good.len() - SECRET_LEN], &good[good.len() - SECRET_LEN + 1..]),
            format!("{good}x"),
            good[..good.len() - 1].to_string(),
            format!(" {good}"),
            good.replacen('_', "+", 3),
        ];
        for b in bad {
            assert!(Key::parse(&b).is_none(), "{b:?}");
        }
    }

    /// A secret is letters and digits only, when generated and when parsed.
    #[test]
    fn secret_characters() {
        let s = secrets();
        for _ in 0..50 {
            let k = Key::generate(Kind::Token, &s).unwrap();
            assert_eq!(k.secret.len(), SECRET_LEN);
            assert!(k.secret.bytes().all(|b| b.is_ascii_alphanumeric()), "{}", k.secret.as_str());
        }
        let k = Key::generate(Kind::Token, &s).unwrap();
        let with = |c: &str| format!("nauth_token_{}{c}{}", k.id, &k.secret[1..]);
        assert!(Key::parse(&with("a")).is_some());
        for bad in ["-", "_", "=", ".", "+", "/", " ", "é", "%"] {
            assert!(Key::parse(&with(bad)).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn debug_redacts() {
        let k = Key::generate(Kind::Session, &secrets()).unwrap();
        assert!(!format!("{k:?}").contains(k.secret.as_str()));
    }
}

/// `nauth::gateway::auth`, without a server.
mod holder {
    use std::sync::Arc;
    use std::time::Duration;

    use nauth::crypto::Secrets;
    use nauth::gateway::auth::Auth;
    use nauth::gateway::manage::{NewUser, Ops};
    use nauth::gateway::model::User;
    use nauth::gateway::recheck::Inactive;
    use nauth::store::Store;

    /// A grant works while its number of revocations is the user's. When it has a higher number than the cached user,
    /// it was made after this instance read the user, whose record is then read again, once.
    #[tokio::test]
    async fn a_grant_works_until_the_users_grants_are_ended() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let open = |cache| {
            let store = Store::open(&format!("file://{}", dir.path().display()), &[], cache).unwrap();
            Ops::new(store, secrets.clone())
        };
        let (ops, other) = (open(Duration::from_secs(30)), open(Duration::ZERO));
        let minute = Duration::from_secs(60);
        let signer =
            nauth::gateway::identity::Signer::load(ops.store.clone(), secrets.clone(), "https://a".into(), minute);
        let auth = Auth { ops: ops.clone(), signer: Arc::new(signer.await.unwrap()), recheck: None };
        let new = NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() };
        let id = other.create_user(new).await.unwrap().id;
        // whether a grant works, and how many reads that took
        let holder = async |made: u64, fresh: bool| {
            let before = ops.store.reads();
            let works = match auth.holder(&id, Some(made), fresh).await {
                Ok(user) => user.id == id,
                Err(Inactive::Ended) => false,
                Err(e) => panic!("{e:?}"),
            };
            (works, ops.store.reads() - before)
        };
        assert_eq!(holder(0, false).await, (true, 1));
        assert_eq!(holder(0, false).await, (true, 0));
        other.update_user_retrying(&id, User::end_sessions).await.unwrap();
        // a grant made since then, on another instance
        assert_eq!(holder(1, false).await, (true, 1));
        assert_eq!(holder(1, false).await, (true, 0));
        assert_eq!(holder(0, false).await, (false, 0));
        assert_eq!(holder(2, false).await, (false, 1));
        assert_eq!(holder(2, true).await, (false, 1));
        assert_eq!(holder(1, true).await, (true, 1));
    }
}

/// `nauth::crypto`: key derivation, HMACs, encryption and PKCE.
mod crypto {
    use aws_lc_rs::aead;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use nauth::crypto::*;

    #[test]
    fn debug_redacts() {
        assert_eq!(format!("{:?}", s()), "Secrets(..)");
    }

    /// The index name is the SHA-256 of the address in lower-case hex, with no key in it.
    #[test]
    fn email_index_is_an_unkeyed_hash() {
        use nauth::crypto::email_index;
        // the digest `printf ada@example.com | shasum -a 256` gives
        assert_eq!(email_index("ada@example.com"), "b5fc85e55755f9e0d030a10ab4429b6b2944855f9a0d60077fe832becbc41d72");
        assert_ne!(email_index("ada@example.com"), email_index("bob@example.com"));
        let name = email_index("");
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{name}");
    }

    #[test]
    fn random() {
        let a = random_bytes::<16>().unwrap();
        assert_ne!(a, random_bytes::<16>().unwrap());
        assert_ne!(a, [0; 16]);
        let t = random_token().unwrap();
        assert_eq!(t.len(), TOKEN_LEN);
        assert_ne!(t, random_token().unwrap());
        // letters and digits only, and every one of the 62 turns up in 200 tokens
        let many: String = (0..200).map(|_| random_token().unwrap()).collect();
        assert_eq!(many.len(), 200 * TOKEN_LEN);
        assert!(many.bytes().all(|b| b.is_ascii_alphanumeric()), "{many}");
        assert_eq!(many.bytes().collect::<std::collections::BTreeSet<_>>().len(), 62);
    }

    #[test]
    fn constant_time_eq() {
        assert!(eq("abc", "abc"));
        assert!(!eq("abc", "abd"));
        assert!(!eq("abc", "ab"));
        assert!(eq("", ""));
    }

    #[test]
    fn truncated_ciphertext() {
        let a = s();
        let sealed = a.encrypt(Purpose::SignInState, "c", b"x").unwrap();
        let raw = B64.decode(&sealed).unwrap();
        for n in [0, 1, aead::NONCE_LEN - 1, aead::NONCE_LEN, aead::NONCE_LEN + 1, raw.len() - 1] {
            assert!(a.decrypt(Purpose::SignInState, "c", &B64.encode(&raw[..n])).is_err(), "{n}");
        }
    }

    fn s() -> Secrets {
        Secrets::new("a test secret that is long enough to use").unwrap()
    }

    #[test]
    fn hash_round_trip() {
        let s = s();
        let h = s.hash_secret("token", "abc", "sekrit");
        assert!(s.verify_secret("token", "abc", "sekrit", &h));
        assert!(!s.verify_secret("token", "abc", "sekriT", &h));
        assert!(!s.verify_secret("token", "abd", "sekrit", &h), "bound to the id");
        assert!(!s.verify_secret("session", "abc", "sekrit", &h), "bound to the kind");
        assert!(!s.verify_secret("token", "abc", "sekrit", "not base64!"));
    }

    #[test]
    fn different_roots_differ() {
        let a = s().hash_secret("t", "i", "x");
        let b = Secrets::new("another secret that is long enough to use").unwrap().hash_secret("t", "i", "x");
        assert_ne!(a, b);
    }

    #[test]
    fn encrypt_round_trip() {
        let s = s();
        let c = s.encrypt(Purpose::SignInState, "ctx", b"hello").unwrap();
        assert_eq!(&*s.decrypt(Purpose::SignInState, "ctx", &c).unwrap(), b"hello");
        assert!(s.decrypt(Purpose::SignInState, "other", &c).is_err(), "context is bound");
        assert!(s.decrypt(Purpose::SigningKey, "ctx", &c).is_err(), "purpose is bound");
        assert!(s.decrypt(Purpose::SignInState, "ctx", "AAAA").is_err());
        let mut tampered = c.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(s.decrypt(Purpose::SignInState, "ctx", std::str::from_utf8(&tampered).unwrap()).is_err());
    }

    /// Sign-in state is sealed with AES-256-GCM-SIV: anyone can ask for one, as often as they like, and with
    /// AES-GCM two sealed under the same random nonce would give away the authentication key. A signing key, which
    /// the store holds, stays AES-256-GCM, so that a store written by an earlier version still opens.
    #[test]
    fn sign_in_state_is_sealed_with_gcm_siv() {
        use aws_lc_rs::hkdf;
        struct Len32;
        impl hkdf::KeyType for Len32 {
            fn len(&self) -> usize {
                32
            }
        }
        let open = |algorithm: &'static aead::Algorithm, label: &'static [u8], context: &str, sealed: &str| {
            let prk =
                hkdf::Salt::new(hkdf::HKDF_SHA256, b"nauth v1").extract(b"a test secret that is long enough to use");
            let mut key = [0u8; 32];
            prk.expand(&[label], Len32).unwrap().fill(&mut key).unwrap();
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, &key).unwrap());
            let raw = B64.decode(sealed).unwrap();
            let (nonce, ciphertext) = raw.split_at(aead::NONCE_LEN);
            let mut buf = ciphertext.to_vec();
            let nonce = aead::Nonce::try_assume_unique_for_key(nonce).unwrap();
            key.open_in_place(nonce, aead::Aad::from(context.as_bytes()), &mut buf).map(|plain| plain.to_vec())
        };
        let state = s().encrypt(Purpose::SignInState, "ctx", b"hello").unwrap();
        assert_eq!(open(&aead::AES_256_GCM_SIV, b"nauth sign-in state siv", "ctx", &state).unwrap(), b"hello");
        assert!(open(&aead::AES_256_GCM, b"nauth sign-in state siv", "ctx", &state).is_err());
        // not the key an earlier version used with AES-256-GCM
        assert!(open(&aead::AES_256_GCM_SIV, b"nauth sign-in state", "ctx", &state).is_err());
        let signing = s().encrypt(Purpose::SigningKey, "kid", b"hello").unwrap();
        assert_eq!(open(&aead::AES_256_GCM, b"nauth signing key encryption", "kid", &signing).unwrap(), b"hello");
    }

    #[test]
    fn email_index_hashes_the_address_as_given() {
        // the caller normalizes: two addresses that normalize differently must not share an index entry
        let s = nauth::crypto::email_index;
        let norm = |e: &str| nauth::gateway::manage::normalize_email(e).unwrap();
        assert_eq!(s(&norm("Ada@Example.com ")), s("ada@example.com"));
        assert_ne!(s(&norm("\u{c9}ric@x.com")), s(&norm("\u{e9}ric@x.com")));
        assert_ne!(s(&norm("\u{212a}ate@x.com")), s(&norm("kate@x.com")));
        assert_ne!(s("Ada@example.com"), s("ada@example.com"));
    }

    #[test]
    fn pkce_rfc7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}

/// `nauth::jwt`: JWT verification.
mod jwt {
    use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use serde_json::Value;
    use serde_json::json;

    use nauth::jwt::*;

    const NOW: i64 = 1_800_000_000;

    fn sign(k: &RsaKeyPair, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
        let mut sig = vec![0; k.public_modulus_len()];
        k.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", B64.encode(sig))
    }

    #[test]
    fn checks() {
        let k = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let p: PublicKeyComponents<Vec<u8>> = k.public_key().into();
        let (n, e) = (B64.encode(&p.n), B64.encode(&p.e));
        let header = json!({"alg": "RS256", "kid": "k1"});
        let good = json!({"iss": "https://i", "aud": "app", "sub": "s", "exp": NOW + 10});
        let expect = Expect { issuers: &["https://i", "i"], audiences: &["app"], leeway: 60 };
        let check = |h: &Value, c: &Value| verify(&sign(&k, h, c), &n, &e, &expect, NOW);

        assert_eq!(check(&header, &good).unwrap()["sub"], "s");
        assert_eq!(decode_header(&sign(&k, &header, &good)).unwrap().kid.as_deref(), Some("k1"));
        let with = |k: &str, v: Value| {
            let mut c = good.clone();
            c[k] = v;
            c
        };
        assert!(check(&header, &with("exp", json!(NOW - 30))).is_ok(), "within the leeway");
        assert!(check(&header, &with("aud", json!(["x", "app"]))).is_ok());
        assert!(check(&header, &with("iss", json!("i"))).is_ok());
        let refused = [
            ("expired", header.clone(), with("exp", json!(NOW - 61))),
            ("exp not a number", header.clone(), with("exp", json!("soon"))),
            ("not valid yet", header.clone(), with("nbf", json!(NOW + 61))),
            ("issuer", header.clone(), with("iss", json!("https://evil"))),
            ("audience", header.clone(), with("aud", json!("other"))),
            ("audience list", header.clone(), with("aud", json!(["other"]))),
            ("no sub", header.clone(), with("sub", Value::Null)),
            ("alg", json!({"alg": "HS256"}), good.clone()),
            ("crit", json!({"alg": "RS256", "kid": "k1", "crit": ["x"], "x": 1}), good.clone()),
            ("crit, empty", json!({"alg": "RS256", "kid": "k1", "crit": []}), good.clone()),
        ];
        for (why, h, c) in refused {
            assert!(check(&h, &c).is_err(), "{why}");
        }

        let token = sign(&k, &header, &good);
        let split: Vec<&str> = token.split('.').collect();
        let (h, s) = (split[0], split[2]);
        let forged = format!("{h}.{}.{s}", B64.encode(with("sub", json!("other")).to_string()));
        assert!(verify(&forged, &n, &e, &expect, NOW).is_err(), "a changed payload");
        let none = format!("{}.{}.", B64.encode(json!({"alg": "none"}).to_string()), B64.encode(good.to_string()));
        assert!(verify(&none, &n, &e, &expect, NOW).is_err(), "alg none");
        assert!(verify(&format!("{token}.x"), &n, &e, &expect, NOW).is_err(), "four parts");
        let other = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        assert!(verify(&sign(&other, &header, &good), &n, &e, &expect, NOW).is_err(), "another key");
    }
}

/// `nauth::gateway::identity`: the identity JWT and signing key rotation.
mod identity {
    use std::sync::Arc;
    use std::time::Duration;

    use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
    use aws_lc_rs::signature::{KeyPair, RsaKeyPair};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use nauth::crypto::Secrets;
    use nauth::gateway::identity::*;
    use nauth::gateway::model::{SigningKey, SigningKeys, User, now};
    use nauth::jwt::decode_header;
    use nauth::store::Store;

    fn user() -> User {
        User {
            id: "0197c3a2-7d1e-7c53-b1a4-6f0e2d9b8a11".into(),
            email: "ada@example.com".into(),
            name: Some("Ada".into()),
            given_name: None,
            family_name: None,
            picture: None,
            github_orgs: None,
            signed_up: false,
            providers: std::collections::BTreeMap::new(),
            active: true,
            sessions: std::collections::BTreeMap::new(),
            revocations: 0,
            created: 0,
            updated: 0,
        }
    }

    fn verify(jwks: &serde_json::Value, token: &str, iss: &str) -> serde_json::Value {
        let kid = nauth::jwt::decode_header(token).unwrap().kid.unwrap();
        let k = jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid.as_str()).unwrap();
        let expect = nauth::jwt::Expect { issuers: &[iss], audiences: &[iss], leeway: 0 };
        nauth::jwt::verify(
            token,
            k["n"].as_str().unwrap(),
            k["e"].as_str().unwrap(),
            &expect,
            nauth::gateway::model::now(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn sign_verify_rotate() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let iss = "https://app.example.com";
        let s = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60)).await.unwrap();
        let id = Identity { user: Some(user()), client_id: "nauth-session".into(), via: Via::Session, link: None };
        let t = s.sign(&id).await.unwrap();
        let header = decode_header(&t).unwrap();
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        let c = verify(&s.jwks().await, &t, iss);
        assert_eq!(c["sub"], user().id);
        assert_eq!(c["email"], "ada@example.com");
        assert_eq!(c["email_verified"], true);
        assert_eq!(c["nauth_via"], "session");
        assert!(c.get("nauth_link").is_none());
        assert_eq!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap(), 60);

        // a second instance loads the same key, it does not make another
        let s2 = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60)).await.unwrap();
        assert_eq!(s2.jwks().await["keys"].as_array().unwrap().len(), 1);

        let new_kid = rotate(&store, &secrets, Duration::from_secs(60), Duration::from_secs(30)).await.unwrap();
        let t2 = s.sign(&id).await.unwrap();
        assert_eq!(decode_header(&t2).unwrap().kid.unwrap(), new_kid);
        let jwks = s.jwks().await;
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 2, "the old key stays until its JWTs expire");
        verify(&jwks, &t, iss);
        verify(&jwks, &t2, iss);
        assert_eq!(remove_retired(&store).await.unwrap(), 0);
        // a store that has lost the keys does not stop the ones loaded from signing
        store.delete(SigningKeys::PATH).await.unwrap();
        assert_eq!(decode_header(&s.sign(&id).await.unwrap()).unwrap().kid.unwrap(), new_kid);
    }

    /// Signing reads the store only as often as the cache of the keys' record says, and then uses a rotation made
    /// elsewhere. A record with no active key, or with one that another secret made, changes nothing.
    #[tokio::test]
    async fn a_rotation_elsewhere_is_used_once_the_cache_is_old() {
        let dir = tempfile::tempdir().unwrap();
        let open = |cache| Store::open(&format!("file://{}", dir.path().display()), &[], cache).unwrap();
        let ttl = Duration::from_secs(1);
        let (store, other) = (open(ttl), open(Duration::ZERO));
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let minute = Duration::from_secs(60);
        let s = Signer::load(store.clone(), secrets.clone(), "https://a".into(), minute).await.unwrap();
        let id = Identity { user: None, client_id: "c".into(), via: Via::Oauth, link: None };
        let kid = async || decode_header(&s.sign(&id).await.unwrap()).unwrap().kid.unwrap();
        tokio::time::sleep(ttl).await;
        let (first, reads) = (kid().await, store.reads());
        assert_eq!((kid().await, store.reads()), (first.clone(), reads));

        let second = rotate(&other, &secrets, minute, ttl).await.unwrap();
        tokio::time::sleep(ttl).await;
        assert_eq!((kid().await, store.reads()), (second.clone(), reads + 1));
        assert_eq!(s.records().await.first().map(|k| k.kid.clone()), Some(second.clone()));

        let change = async |change: &dyn Fn(&mut SigningKey)| {
            let (mut keys, version) = other.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
            keys.keys.iter_mut().for_each(change);
            other.update(SigningKeys::PATH, &keys, version).await.unwrap();
            tokio::time::sleep(ttl).await;
        };
        // a retired key that cannot be opened does not stop a new one from being used
        change(&|key| {
            if key.retire_after.is_some() {
                key.private_sealed = "garbage".into();
            }
        })
        .await;
        let before = now();
        let second = rotate(&other, &secrets, minute, Duration::from_secs(20)).await.unwrap();
        let after = now();
        let (keys, _) = other.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
        // the key before it stays for the lifetime of a JWT, the cache and a minute
        let retired = keys.keys.iter().filter_map(|k| k.retire_after).max().unwrap();
        assert!((before + 140..=after + 140).contains(&retired), "{}", retired - before);
        tokio::time::sleep(ttl).await;
        assert_eq!(kid().await, second);

        change(&|key| key.retire_after = Some(now() + 3600)).await;
        assert_eq!(kid().await, second);
        change(&|key| (key.retire_after, key.private_sealed) = (None, "garbage".into())).await;
        assert_eq!(kid().await, second);
    }

    /// Two rotations at once both add their key, and two instances that start at once make one.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_changes_of_the_keys_are_all_kept() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let minute = Duration::from_secs(60);
        let load = || Signer::load(store.clone(), secrets.clone(), "https://a".into(), minute);
        let (a, b) = tokio::join!(load(), load());
        let kid = async |s: Signer| s.records().await.remove(0).kid;
        assert_eq!(kid(a.unwrap()).await, kid(b.unwrap()).await);
        let (a, b) = tokio::join!(rotate(&store, &secrets, minute, minute), rotate(&store, &secrets, minute, minute));
        let (keys, _) = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
        assert_eq!(keys.keys.len(), 3);
        for kid in [a.unwrap(), b.unwrap()] {
            assert!(keys.keys.iter().any(|k| k.kid == kid));
        }
        assert_eq!(keys.keys.iter().filter(|k| k.retire_after.is_none()).count(), 1);
        // a retired key is removed when its time has passed
        let (mut keys, version) = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
        keys.keys.iter_mut().filter(|k| k.retire_after.is_some()).for_each(|k| k.retire_after = Some(now()));
        store.update(SigningKeys::PATH, &keys, version).await.unwrap();
        assert_eq!(remove_retired(&store).await.unwrap(), 2);
        assert_eq!(remove_retired(&store).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn client_credentials_have_no_person() {
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let s =
            Signer::load(Store::memory(), secrets, "https://a.example".into(), Duration::from_secs(60)).await.unwrap();
        let id = Identity { user: None, client_id: "nauth_client_x".into(), via: Via::Oauth, link: None };
        let c = verify(&s.jwks().await, &s.sign(&id).await.unwrap(), "https://a.example");
        assert_eq!(c["sub"], "nauth_client_x");
        assert!(c.get("email").is_none());
    }

    /// Someone who can write the store cannot get a key of their own into the JWKS.
    #[tokio::test]
    async fn jwks_comes_from_the_private_keys() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        let iss = "https://a.example";
        let s = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60)).await.unwrap();
        let real = s.jwks().await["keys"][0].clone();
        // a planted key: retired (so it is never used to sign), its own n and e, a sealed key that is not nauth's
        let theirs = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let p: PublicKeyComponents<Vec<u8>> = theirs.public_key().into();
        let planted = SigningKey {
            kid: "planted".into(),
            created: now(),
            n: B64.encode(&p.n),
            e: B64.encode(&p.e),
            private_sealed: "garbage".into(),
            retire_after: Some(now() + 3600),
        };
        let (mut keys, v) = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
        // and the active key's n changed to theirs
        keys.keys[0].n = B64.encode(&p.n);
        keys.keys.push(planted);
        store.update(SigningKeys::PATH, &keys, v).await.unwrap();
        let keys = s.jwks().await["keys"].as_array().unwrap().clone();
        assert_eq!(keys, vec![real]);
    }

    #[tokio::test]
    async fn wrong_secret_cannot_open_key() {
        let store = Store::memory();
        let a = Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap());
        Signer::load(store.clone(), a, "https://a".into(), Duration::from_secs(60)).await.unwrap();
        let b = Arc::new(Secrets::new("another secret that is long enough to be used").unwrap());
        assert!(Signer::load(store, b, "https://a".into(), Duration::from_secs(60)).await.is_err());
    }
}
