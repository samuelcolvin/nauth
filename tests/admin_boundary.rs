//! The boundary between the admin API and the application behind nauth: no client, token or endpoint of one works at
//! the other.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use nauth::assertion::{PrivateKey, TYPE};
use nauth::keys::Kind;
use nauth::model::{Client, ClientKind, Cred, now};
use nauth::ops::{NewCred, NewUser};
use reqwest::Method;
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";
const OAUTH: &str = "/auth/login/oauth/token";
const ADMIN: &str = "/auth/admin/token";

/// Every operation of the admin API that needs a token.
const ROUTES: [(&str, &str); 19] = [
    ("GET", "/users"),
    ("POST", "/users"),
    ("PATCH", "/users?user=x"),
    ("DELETE", "/users?user=x"),
    ("GET", "/tokens"),
    ("POST", "/tokens"),
    ("DELETE", "/tokens/x"),
    ("GET", "/clients"),
    ("POST", "/clients"),
    ("DELETE", "/clients/x"),
    ("GET", "/sessions?user=x"),
    ("DELETE", "/sessions?user=x"),
    ("DELETE", "/sessions/grant/x"),
    ("GET", "/links"),
    ("POST", "/links"),
    ("DELETE", "/links/x"),
    ("GET", "/keys"),
    ("POST", "/keys/rotate"),
    ("DELETE", "/token"),
];

async fn status_with(n: &Nauth, path: &str, bearer: &str) -> u16 {
    client().get(n.url(path)).bearer_auth(bearer).send().await.unwrap().status().as_u16()
}

/// Posts a form, and returns the status, the `error` and the access token of the answer.
async fn ask(n: &Nauth, path: &str, form: &[(&str, &str)]) -> (u16, String, String) {
    let r = client().post(n.url(path)).form(form).send().await.unwrap();
    let status = r.status().as_u16();
    let body: Value = r.json().await.unwrap();
    assert!(body.get("scope").is_none(), "{body}");
    let text = |name: &str| body[name].as_str().unwrap_or_default().to_string();
    (status, text("error"), text("access_token"))
}

/// The form of a client that signs its assertion with `key`, for `audience`.
fn signed(id: &str, key: &PrivateKey, audience: &str) -> [(&'static str, String); 3] {
    [
        ("grant_type", "client_credentials".into()),
        ("client_assertion_type", TYPE.into()),
        ("client_assertion", key.sign(id, audience, now()).unwrap()),
    ]
}

fn as_str<'a>(form: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    form.iter().map(|(name, value)| (*name, value.as_str())).collect()
}

#[tokio::test]
async fn each_client_has_one_token_endpoint() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let ops = n.ops();
    let key = PrivateKey::generate().unwrap();
    let client_with = async |kind, name: &str, scopes: &[&str]| {
        let scopes = scopes.iter().map(ToString::to_string).collect();
        ops.create_key_client(kind, name, scopes, key.public()).await.unwrap().client_id
    };
    let admin = client_with(ClientKind::Admin, "ops", &[]).await;
    let links = client_with(ClientKind::Service, "links", &["nauth:links"]).await;
    let users = client_with(ClientKind::Service, "users", &["nauth:users"]).await;
    let service = client_with(ClientKind::Service, "service", &[]).await;
    let clients = [(&admin, ADMIN, OAUTH), (&links, ADMIN, OAUTH), (&users, ADMIN, OAUTH), (&service, OAUTH, ADMIN)];
    for (id, own, other) in clients {
        for audience in [n.origin.clone(), format!("{}/", n.origin), n.url(own)] {
            let form = signed(id, &key, &audience);
            assert_eq!(ask(&n, own, &as_str(&form)).await.0, 200, "{own} {audience}");
        }
        let form = signed(id, &key, &n.origin);
        let (status, error, token) = ask(&n, other, &as_str(&form)).await;
        assert_eq!((status, error.as_str(), token.as_str()), (400, "unauthorized_client", ""), "{other}");
        // an assertion that names one endpoint is for that one only
        let form = signed(id, &key, &n.url(other));
        assert_eq!(ask(&n, own, &as_str(&form)).await.0, 401, "{own}");
    }

    let form = signed(&admin, &key, &n.origin);
    let form = as_str(&form);
    for (extra, want) in [(("scope", ""), 200), (("scope", "nauth:links"), 400), (("client_id", &service), 401)] {
        assert_eq!(ask(&n, ADMIN, &[&form[..], &[extra]].concat()).await.0, want, "{extra:?}");
    }
    let (status, error, _) = ask(&n, ADMIN, &form[1..]).await;
    assert_eq!((status, error.as_str()), (400, "invalid_request"));
    let (status, error, _) = ask(&n, ADMIN, &[&form[1..], &[("grant_type", "refresh_token")]].concat()).await;
    assert_eq!((status, error.as_str()), (400, "unsupported_grant_type"));
    // the revocation endpoint is the OAuth server's too
    assert_eq!(ask(&n, "/auth/login/oauth/revoke", &[&form[..], &[("token", "x")]].concat()).await.0, 400);

    // a client that registered itself, which only names itself, also when a record says it may use the admin API
    let r = client()
        .post(n.url("/auth/login/oauth/register"))
        .json(&json!({"redirect_uris": ["https://client.example/cb"], "scope": "nauth:links", "kind": "admin"}))
        .send();
    let public = r.await.unwrap().json::<Value>().await.unwrap()["client_id"].as_str().unwrap().to_string();
    let form = [("grant_type", "client_credentials"), ("client_id", public.as_str())];
    assert_eq!(ask(&n, ADMIN, &form).await.0, 400);
    let path = Client::path(&public);
    let (record, version) = ops.store.get_fresh::<Client>(&path).await.unwrap().unwrap();
    assert!(record.kind == ClientKind::Dynamic && !record.for_admin_api());
    let forged = Client { kind: ClientKind::Admin, ..record };
    ops.store.update(&path, &forged, version).await.unwrap();
    assert_eq!(ask(&n, ADMIN, &form).await.0, 400);

    // an admin with a secret, as nauth once made them
    let old = ops.create_client("old", vec!["nauth:links".into()]).await.unwrap();
    let id = old.record.client_id.clone();
    let form = [("grant_type", "client_credentials"), ("client_id", id.as_str()), ("client_secret", old.key.as_str())];
    assert_eq!(ask(&n, ADMIN, &form).await.0, 200, "a service client");
    assert_eq!(ask(&n, ADMIN, &form[..2]).await.0, 401, "without its secret");
    let path = Client::path(&id);
    let (_, version) = ops.store.get_fresh::<Client>(&path).await.unwrap().unwrap();
    ops.store.update(&path, &Client { kind: ClientKind::Admin, ..old.record }, version).await.unwrap();
    assert_eq!(ask(&n, ADMIN, &form).await.0, 401, "an admin");
    n.shutdown().await;
}

#[tokio::test]
async fn no_token_works_on_the_other_side() {
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    let app = axum::Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        std::future::ready("app")
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let key = PrivateKey::generate().unwrap();
    let scopes = vec!["nauth:links".into()];
    let links = ops.create_key_client(ClientKind::Service, "links", scopes, key.public()).await.unwrap().client_id;
    let scopes = vec!["nauth:users".into()];
    let users = ops.create_key_client(ClientKind::Service, "users", scopes, key.public()).await.unwrap().client_id;
    let service = ops.create_client("service", vec![]).await.unwrap().record.client_id;
    let (admin, admin_key) = admin(&n, "ops").await;

    // the admin API's tokens at the application, on a private and on an open path
    let admin_token = token_with_key(&n, &admin, &admin_key).await;
    let links_token = token_with_key(&n, &links, &key).await;
    let users_token = token_with_key(&n, &users, &key).await;
    // a client of the admin API may have a token of the OAuth server from an earlier version
    let old = async |id: &str| {
        let cred = Cred { client_id: Some(id.into()), ..Cred::default() };
        ops.issue(Kind::Access, cred, None).await.unwrap().reveal().to_string()
    };
    for token in [&admin_token, &links_token, &users_token, &old(&admin).await, &old(&links).await, &old(&users).await]
    {
        for path in ["/x", "/public/x"] {
            assert_eq!(status_with(&n, path, token).await, 401, "{path} {}", &token[..14]);
            let url = format!("{}?auth={token}", n.url(path));
            assert_eq!(client().get(url).send().await.unwrap().status(), 401, "{path} {}", &token[..14]);
        }
        let r = client().get(n.url("/x")).header("cookie", format!("__Host-nauth={token}"));
        assert_eq!(r.send().await.unwrap().status(), 401);
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);

    // the application's tokens at the admin API
    ops.create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let ada = ops.user_by_email("ada@example.com").await.unwrap().unwrap().id;
    let cred = || Cred { user_id: Some(ada.clone()), client_id: Some(admin.clone()), ..Cred::default() };
    let made = async |kind| ops.issue(kind, cred(), None).await.unwrap().reveal().to_string();
    let service = old(&service).await;
    assert_eq!(status_with(&n, "/x", &service).await, 200);
    let user = ops.create_cred("ada@example.com", NewCred::Token { name: "x", ttl: None }).await.unwrap().key;
    let ended = {
        let cred = Cred { client_id: Some(admin.clone()), ..Cred::default() };
        ops.issue(Kind::Admin, cred, Some(std::time::Duration::ZERO)).await.unwrap().reveal().to_string()
    };
    let without_a_client = ops.issue(Kind::Admin, Cred::default(), None).await.unwrap().reveal().to_string();
    let refused = [
        ("no token", String::new()),
        ("a service client's", service),
        ("a user's", user),
        ("a session", made(Kind::Session).await),
        ("a user's from an admin's client", made(Kind::Access).await),
        ("an expired one", ended),
        ("one of no client", without_a_client),
        ("another secret", format!("{}{}", &admin_token[..admin_token.len() - 43], "A".repeat(43))),
    ];
    // a body that the route can parse, so a refusal is for the token and not for the body
    let body = |method: &str, path: &str| match (method, path) {
        ("POST", "/users") => json!({"email": "eve@example.com"}),
        ("PATCH", _) => json!({"active": false}),
        ("POST", "/tokens") => json!({"user": "ada@example.com", "name": "x"}),
        ("POST", "/clients") => json!({"name": "x"}),
        ("POST", "/links") => json!({"user": "ada@example.com", "path": "/x"}),
        _ => Value::Null,
    };
    let status = async |token: &str, method: &str, path: &str| {
        let url = n.url(&format!("/auth/admin{path}"));
        let r = client().request(method.parse::<Method>().unwrap(), url).bearer_auth(token).json(&body(method, path));
        let r = r.send().await.unwrap();
        // the answer to an admin can name a user, an error too
        let kept_out = r.headers().get("cache-control").is_some_and(|v| v == "no-store");
        assert!(r.status() == 204 || kept_out, "{method} {path}: {}", r.status());
        r.status().as_u16()
    };
    for (why, token) in &refused {
        for (method, path) in ROUTES {
            assert_eq!(status(token, method, path).await, 401, "{why}: {method} {path}");
        }
    }
    // a client with one scope does nothing else, and `x` is no user and no link
    for (method, path) in ROUTES.iter().filter(|route| **route != ("DELETE", "/token")) {
        let for_links = matches!((*method, *path), ("POST", "/links") | ("DELETE", "/links/x"));
        for (token, may) in [(&links_token, for_links), (&users_token, path.starts_with("/users"))] {
            let got = status(token, method, path).await;
            assert_eq!(got == 403, !may, "{method} {path}: {got}");
        }
    }
    let link = json!({"user": "ada@example.com", "path": "/doc"});
    let r = client().post(n.url("/auth/admin/links")).bearer_auth(&links_token).json(&link).send().await.unwrap();
    assert_eq!(r.status(), 201);

    // a token ends itself and no other, and a client's tokens end with the client
    let second = token_with_key(&n, &admin, &admin_key).await;
    assert_eq!(status(&admin_token, "DELETE", "/token").await, 204);
    assert_eq!(status(&admin_token, "GET", "/users").await, 401);
    assert_eq!(status(&second, "GET", "/users").await, 200);
    ops.delete_client(&admin).await.unwrap();
    assert_eq!(status(&second, "GET", "/users").await, 401);
    // the sweep deletes the expired one
    let before = ops.store.list("cred/admin").await.unwrap().len();
    nauth::sweep::sweep(&ops, now() + 1, 0).await.unwrap();
    assert_eq!(ops.store.list("cred/admin").await.unwrap().len(), before - 1);
    n.shutdown().await;
}

/// A `nauth:links` client revokes the links it created. Any other link is a 404 to it, as one that does not exist is.
#[tokio::test]
async fn a_client_revokes_only_its_own_links() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let ops = n.ops();
    let ada = NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() };
    let ada_id = ops.create_user(ada).await.unwrap().id;
    let key = PrivateKey::generate().unwrap();
    let mut tokens = Vec::new();
    for (name, scopes) in
        [("a", &["nauth:links"][..]), ("b", &["nauth:links"]), ("both", &["nauth:links", "nauth:users"])]
    {
        let scopes = scopes.iter().map(ToString::to_string).collect();
        let c = ops.create_key_client(ClientKind::Service, name, scopes, key.public()).await.unwrap();
        tokens.push((c.client_id.clone(), token_with_key(&n, &c.client_id, &key).await));
    }
    let (admin, admin_key) = admin(&n, "ops").await;
    tokens.push((admin.clone(), token_with_key(&n, &admin, &admin_key).await));
    let make = async |(id, token): &(String, String)| {
        let link = json!({"user": "ada@example.com", "path": "/doc"});
        let r = client().post(n.url("/auth/admin/links")).bearer_auth(token).json(&link).send().await.unwrap();
        let made = r.json::<Value>().await.unwrap();
        assert_eq!(made["link"]["client_id"], json!(id));
        (made["link"]["id"].as_str().unwrap().to_string(), made["url"].as_str().unwrap().to_string())
    };
    let revoke = async |(_, token): &(String, String), id: &str| {
        let r = client().delete(n.url(&format!("/auth/admin/links/{id}"))).bearer_auth(token).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let works = async |url: &str| client().get(url).send().await.unwrap().status() == 200;

    let [a, b, both, admin] = &tokens[..] else { panic!() };
    let missing = revoke(a, "x").await;
    assert_eq!(missing.0, 404);
    for other in [b, both, admin] {
        let (id, url) = make(other).await;
        assert_eq!(revoke(a, &id).await, missing);
        assert!(works(&url).await);
        assert_eq!(revoke(other, &id).await.0, 204);
        assert!(!works(&url).await);
        assert_eq!(revoke(other, &id).await.0, 404);
    }
    let (id, url) = make(a).await;
    assert_eq!(revoke(admin, &id).await.0, 204, "an admin revokes any link");
    assert!(!works(&url).await);
    // a link from before nauth recorded who made it is for an admin to revoke, and so is a key of another kind
    let cred =
        |client_id| Cred { user_id: Some(ada_id.clone()), client_id, path: Some("/doc".into()), ..Cred::default() };
    let old = ops.issue(Kind::Link, cred(None), None).await.unwrap();
    let token = ops.issue(Kind::Token, cred(Some(a.0.clone())), None).await.unwrap();
    for id in [&old.id, &token.id] {
        assert_eq!(revoke(a, id).await.0, 404);
    }
    assert_eq!(revoke(admin, &old.id).await.0, 204);
    n.shutdown().await;
}
