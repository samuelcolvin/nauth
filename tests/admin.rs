//! The admin API's user endpoints and the pages of its listings, against a running nauth.

mod common;

use common::*;
use nauth::keys::Kind;
use nauth::model::{ClientKind, Cred, ProviderLink};
use nauth::ops::{NewCred, NewUser};
use reqwest::Method;
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

/// An access token of a new client with this scope.
async fn token(n: &Nauth, kind: ClientKind, scope: &str) -> String {
    let c = n.ops().create_client(kind, scope, vec![scope.into()]).await.unwrap();
    let r = client()
        .post(n.url("/auth/login/oauth/token"))
        .basic_auth(&c.record.client_id, Some(&c.key))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    r.json::<Value>().await.unwrap()["access_token"].as_str().unwrap().to_string()
}

/// Calls the admin API, and returns the status and the JSON body, or null when it is not JSON.
async fn call(n: &Nauth, token: &str, method: Method, path: &str, query: &[(&str, &str)], body: Value) -> (u16, Value) {
    let mut url = url::Url::parse(&n.url(&format!("/auth/admin{path}"))).unwrap();
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    let mut request = client().request(method, url).bearer_auth(token);
    if !body.is_null() {
        request = request.json(&body);
    }
    let r = request.send().await.unwrap();
    (r.status().as_u16(), serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or_default())
}

#[tokio::test]
async fn users() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = token(&n, ClientKind::Admin, "nauth:admin").await;
    // characters that a path or a query could be read differently with
    let email = "a/b+c&d%2f@example.com";
    let (st, made) = call(&n, &t, Method::POST, "/users", &[], json!({"email": email, "name": "Ada"})).await;
    assert_eq!((st, &made["email"], &made["name"], &made["active"]), (201, &json!(email), &json!("Ada"), &json!(true)));
    assert_eq!(made["signed_up"], false);
    let id = made["id"].as_str().unwrap().to_string();
    let (st, v) = call(&n, &t, Method::POST, "/users", &[], json!({"email": email})).await;
    assert_eq!((st, v["error"].is_string()), (409, true));
    assert_eq!(call(&n, &t, Method::POST, "/users", &[], json!({"email": "nobody"})).await.0, 400);
    let (st, bob) =
        call(&n, &t, Method::POST, "/users", &[], json!({"email": "bob@example.com", "active": false})).await;
    assert_eq!((st, &bob["active"]), (201, &json!(false)));
    // only a sign-in may set these
    for field in ["signed_up", "providers", "github_orgs", "id"] {
        let (st, _) = call(&n, &t, Method::POST, "/users", &[], json!({"email": "x@example.com", field: null})).await;
        assert_eq!(st, 422, "{field}");
    }
    assert_eq!(n.ops().list_users().await.unwrap().len(), 2);

    for who in [email, &id] {
        let (st, v) = call(&n, &t, Method::GET, "/users", &[("user", who)], Value::Null).await;
        assert_eq!((st, &v["id"]), (200, &json!(id)));
    }
    assert_eq!(call(&n, &t, Method::GET, "/users", &[("user", "x@example.com")], Value::Null).await.0, 404);
    let both = [("user", email), ("page", "1")];
    assert_eq!(call(&n, &t, Method::GET, "/users", &both, Value::Null).await.0, 400);

    // without a user, nothing changes
    assert_eq!(call(&n, &t, Method::PATCH, "/users", &[], json!({"active": false})).await.0, 400);
    assert_eq!(call(&n, &t, Method::DELETE, "/users", &[], Value::Null).await.0, 400);
    assert!(n.ops().find_user(&id).await.unwrap().active);

    // deactivating ends everything the user holds
    let ops = n.ops();
    let key = ops.create_cred(&id, NewCred::Token { name: "x", ttl: None }).await.unwrap().key;
    let cred = Cred { user_id: Some(id.clone()), ..Cred::default() };
    let session = ops.issue(Kind::Session, cred, None).await.unwrap().reveal().to_string();
    let with_session = || client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send();
    assert_eq!(client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status(), 200);
    assert_eq!(with_session().await.unwrap().status(), 200);
    let (st, v) = call(&n, &t, Method::PATCH, "/users", &[("user", email)], json!({"active": false})).await;
    assert_eq!((st, &v["active"]), (200, &json!(false)));
    let (st, v) = call(&n, &t, Method::PATCH, "/users", &[("user", &id)], json!({"active": true})).await;
    assert_eq!((st, &v["active"]), (200, &json!(true)));
    assert_eq!(client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status(), 401);
    assert_eq!(with_session().await.unwrap().status(), 401);
    let missing = [("user", "x@example.com")];
    assert_eq!(call(&n, &t, Method::PATCH, "/users", &missing, json!({"active": false})).await.0, 404);

    assert_eq!(call(&n, &t, Method::DELETE, "/users", &[("user", email)], Value::Null).await, (204, Value::Null));
    assert_eq!(call(&n, &t, Method::DELETE, "/users", &[("user", email)], Value::Null).await.0, 404);
    assert_eq!(n.ops().list_users().await.unwrap().len(), 1);
    n.shutdown().await;
}

/// A user's record holds hashes of sessions and the provider's tokens, and no answer has them.
#[tokio::test]
async fn users_are_shown_without_secrets() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = token(&n, ClientKind::Admin, "nauth:admin").await;
    let ops = n.ops();
    let u = ops
        .create_user_with(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }, |u| {
            let link = ProviderLink { sealed: "zzqq-sealed".into(), checked: 5, ..ProviderLink::default() };
            u.providers.insert("google".into(), link);
            Ok(())
        })
        .await
        .unwrap();
    let cred = Cred { user_id: Some(u.id.clone()), ..Cred::default() };
    ops.issue(Kind::Session, cred, None).await.unwrap();
    let hash = ops.find_user(&u.id).await.unwrap().sessions.into_values().next().unwrap().hash;
    let who = [("user", u.id.as_str())];
    for (method, query, body) in [
        (Method::GET, &[][..], Value::Null),
        (Method::GET, &who[..], Value::Null),
        (Method::PATCH, &who[..], json!({"active": true})),
    ] {
        let (st, v) = call(&n, &t, method, "/users", query, body).await;
        let text = v.to_string();
        assert_eq!(st, 200, "{text}");
        assert!(text.contains(r#""google":{"checked":5,"refused":false}"#), "{text}");
        assert!(!text.contains("zzqq") && !text.contains(&hash) && !text.contains("sessions"), "{text}");
    }
    n.shutdown().await;
}

#[tokio::test]
async fn user_endpoints_need_an_admin() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    ops.create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let user = ops.create_cred("ada@example.com", NewCred::Token { name: "x", ttl: None }).await.unwrap().key;
    let links = token(&n, ClientKind::Service, "nauth:links").await;
    let ada = [("user", "ada@example.com")];
    for (t, want) in [("", 401), (user.as_str(), 401), (links.as_str(), 403)] {
        for (method, query, body) in [
            (Method::GET, &[][..], Value::Null),
            (Method::POST, &[][..], json!({"email": "eve@example.com"})),
            (Method::PATCH, &ada[..], json!({"active": false})),
            (Method::DELETE, &ada[..], Value::Null),
        ] {
            assert_eq!(call(&n, t, method.clone(), "/users", query, body).await.0, want, "{method}");
        }
    }
    let users = ops.list_users().await.unwrap();
    assert!(users.len() == 1 && users[0].active);
    n.shutdown().await;
}

#[tokio::test]
async fn pages() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = token(&n, ClientKind::Admin, "nauth:admin").await;
    let ops = n.ops();
    for i in 0..53 {
        let email = format!("u{i}@example.com");
        ops.create_user(NewUser { email, active: true, ..NewUser::default() }).await.unwrap();
    }
    for name in ["a", "b", "c"] {
        ops.create_cred("u0@example.com", NewCred::Token { name, ttl: None }).await.unwrap();
    }
    ops.create_cred("u1@example.com", NewCred::Token { name: "d", ttl: None }).await.unwrap();
    ops.create_client(ClientKind::Service, "svc", vec![]).await.unwrap();

    let get = |path: &'static str, query: &'static [(&str, &str)]| call(&n, &t, Method::GET, path, query, Value::Null);
    let len = |v: &Value| v["items"].as_array().unwrap().len();
    let (st, first) = get("/users", &[]).await;
    assert_eq!((st, len(&first), &first["page"], &first["pages"]), (200, 50, &json!(1), &json!(2)));
    assert_eq!(first["next"], first["items"][49]["id"]);
    let (_, second) = get("/users", &[("page", "2")]).await;
    assert_eq!((len(&second), &second["items"][0]["email"]), (3, &json!("u50@example.com")));
    assert!(second.get("next").is_none(), "{second}");
    let (_, rest) =
        call(&n, &t, Method::GET, "/users", &[("after", first["next"].as_str().unwrap())], Value::Null).await;
    assert_eq!(rest["items"], second["items"]);
    assert!(rest.get("page").is_none() && rest.get("pages").is_none(), "{rest}");
    assert_eq!(len(&get("/users", &[("limit", "500")]).await.1), 53);

    let (_, all) = get("/tokens", &[]).await;
    let (_, one) = get("/tokens", &[("user", "u0@example.com"), ("limit", "2")]).await;
    assert_eq!((len(&all), len(&one), &one["pages"]), (4, 2, &json!(2)));
    assert_eq!(len(&get("/links", &[]).await.1), 0);
    let (_, clients) = get("/clients", &[]).await;
    assert_eq!((len(&clients), &clients["items"][0]["name"]), (1, &json!("svc")));

    for bad in [
        &[("limit", "0")][..],
        &[("limit", "501")],
        &[("page", "0")],
        &[("page", "-1")],
        &[("page", "1"), ("after", "x")],
        &[("pages", "2")],
    ] {
        for path in ["/users", "/tokens", "/links", "/clients"] {
            assert_eq!(get(path, bad).await.0, 400, "{path} {bad:?}");
        }
    }
    assert_eq!(get("/clients", &[("user", "u0@example.com")]).await.0, 400);
    n.shutdown().await;
}
