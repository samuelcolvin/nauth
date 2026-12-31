//! The admin API's user endpoints and the pages of its listings, against a running nauth.

use crate::common;

use common::*;
use nauth::admin::admins::Access;
use nauth::gateway::keys::Kind;
use nauth::gateway::model::ProviderLink;
use reqwest::Method;
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

/// Calls the admin API as `admin`, and returns the status and the JSON body, or null when it is not JSON.
async fn call(
    n: &Nauth,
    by: &TestAdmin,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Value,
) -> (u16, Value) {
    call_api(n, &by.jwt(), method, path, query, body).await
}

/// The users of the API. No request adds one.
#[tokio::test]
async fn users() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let id = n.ops().create_user(new_github_user("ada@example.com")).await.unwrap().id;
    n.ops().create_user(new_user("bob@example.com")).await.unwrap();
    for body in [json!({"id": "github:1", "email": "a@b.com"}), json!({"github_username": "eve"})] {
        assert_eq!(call(&n, &t, Method::POST, "/users", &[], body).await.0, 405);
    }
    let (st, v) = call(&n, &t, Method::GET, "/users", &[("user", &id)], Value::Null).await;
    assert_eq!(
        (st, &v["id"], &v["provider"], &v["email"]),
        (200, &json!(id), &json!("github"), &json!("ada@example.com"))
    );
    assert_eq!((&v["active"], &v["checked"], &v["refused"]), (&json!(true), &Value::Null, &json!(false)));
    assert_eq!(v["invitation"], "gone");
    assert!(v.get("record").is_none() && v.get("sessions").is_none(), "{v}");
    assert_eq!(call(&n, &t, Method::GET, "/users", &[("user", "github:1")], Value::Null).await.0, 404);
    let both = [("user", id.as_str()), ("page", "1")];
    assert_eq!(call(&n, &t, Method::GET, "/users", &both, Value::Null).await.0, 400);

    // without a user, nothing changes
    assert_eq!(call(&n, &t, Method::PATCH, "/users", &[], json!({"active": false})).await.0, 400);
    assert_eq!(call(&n, &t, Method::DELETE, "/users", &[], Value::Null).await.0, 400);
    assert!(n.ops().current_user(&id).await.unwrap().active);

    // deactivating ends everything the user holds
    let ops = n.ops();
    let key = new_token(&ops, &id).await.key;
    let session = issue(&ops, Kind::Session, &id, "", None).await.reveal().to_string();
    let with_session = || client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send();
    assert_eq!(client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status(), 200);
    assert_eq!(with_session().await.unwrap().status(), 200);
    let who = [("user", id.as_str())];
    let (st, v) = call(&n, &t, Method::PATCH, "/users", &who, json!({"active": false})).await;
    assert_eq!((st, &v["active"]), (200, &json!(false)));
    let (st, v) = call(&n, &t, Method::PATCH, "/users", &who, json!({"active": true})).await;
    assert_eq!((st, &v["active"]), (200, &json!(true)));
    assert_eq!(client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status(), 401);
    assert_eq!(with_session().await.unwrap().status(), 401);
    let missing = [("user", "github:1")];
    assert_eq!(call(&n, &t, Method::PATCH, "/users", &missing, json!({"active": false})).await.0, 404);

    assert_eq!(call(&n, &t, Method::DELETE, "/users", &who, Value::Null).await, (204, Value::Null));
    assert_eq!(call(&n, &t, Method::DELETE, "/users", &who, Value::Null).await.0, 404);
    assert_eq!(n.ops().list_users().await.unwrap().len(), 1);
    n.shutdown().await;
}

/// No request names a user by anything but the whole id: not by the email address or the username, which can be another
/// person's later, and not by the account's number alone.
#[tokio::test]
async fn a_user_is_named_by_the_whole_id() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ops = n.ops();
    let u = nauth::gateway::manage::NewUser { id: "github:7".into(), ..new_user("ada@example.com") };
    ops.create_user(u).await.unwrap();
    issue(&ops, Kind::Session, "github:7", "", None).await;
    new_token(&ops, "github:7").await;
    let before = ops.store.list("").await.unwrap();
    for who in ["ada@example.com", "ada", "7", "GitHub:7", "github:07", "google:7x@", ""] {
        let query = [("user", who)];
        for (method, path, body) in [
            (Method::GET, "/users", Value::Null),
            (Method::PATCH, "/users", json!({"active": false})),
            (Method::DELETE, "/users", Value::Null),
            (Method::GET, "/tokens", Value::Null),
            (Method::GET, "/sessions", Value::Null),
            (Method::DELETE, "/sessions", Value::Null),
        ] {
            let (st, v) = call(&n, &t, method.clone(), path, &query, body).await;
            assert_eq!(st, 400, "{method} {path} {who:?}: {v}");
            assert!(v["error"].as_str().unwrap().contains("is not a user's id"), "{v}");
        }
        let token = json!({"user": who, "send": "header", "name": "x"});
        assert_eq!(call(&n, &t, Method::POST, "/tokens", &[], token).await.0, 400, "{who:?}");
    }
    assert_eq!(ops.store.list("").await.unwrap(), before);
    assert_eq!(ops.current_user("github:7").await.unwrap().sessions.len(), 1);
    n.shutdown().await;
}

/// A user's record holds hashes of sessions and the provider's tokens, and no answer has them.
#[tokio::test]
async fn users_are_shown_without_secrets() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ops = n.ops();
    let link = ProviderLink { sealed: "zzqq-sealed".into(), checked: 5, ..ProviderLink::default() };
    let new = nauth::gateway::manage::NewUser { link: Some(link), ..new_user("ada@example.com") };
    let u = ops.create_user(new).await.unwrap();
    issue(&ops, Kind::Session, &u.id, "", None).await;
    let hash = ops.current_user(&u.id).await.unwrap().sessions.into_values().next().unwrap().hash;
    let who = [("user", u.id.as_str())];
    for (method, query, body) in [
        (Method::GET, &[][..], Value::Null),
        (Method::GET, &who[..], Value::Null),
        (Method::PATCH, &who[..], json!({"active": true})),
    ] {
        let (st, v) = call(&n, &t, method, "/users", query, body).await;
        let text = v.to_string();
        assert_eq!(st, 200, "{text}");
        assert!(text.contains(r#""checked":5"#) && text.contains(r#""refused":false"#), "{text}");
        for secret in ["zzqq", &hash, "sessions", &u.record] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    n.shutdown().await;
}

#[tokio::test]
async fn pages() {
    let up = upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ops = n.ops();
    for i in 0..53 {
        let email = format!("u{i}@example.com");
        ops.create_user(new_user(&email)).await.unwrap();
    }
    for user in ["u0@example.com", "u0@example.com", "u0@example.com", "u1@example.com"] {
        new_token(&ops, &id_of(user)).await;
    }

    let get = |path: &'static str, query: &'static [(&str, &str)]| call(&n, &t, Method::GET, path, query, Value::Null);
    let len = |v: &Value| v["items"].as_array().unwrap().len();
    let (st, first) = get("/users", &[]).await;
    assert_eq!((st, len(&first), &first["page"], &first["pages"]), (200, 50, &json!(1), &json!(2)));
    let last = first["items"][49]["id"].as_str().unwrap();
    assert_eq!(first["next"], nauth::gateway::user_id::store_key(last));
    let (_, second) = get("/users", &[("page", "2")]).await;
    assert_eq!(len(&second), 3);
    let shown = [&first, &second].map(|v| v["items"].as_array().unwrap().clone()).concat();
    let ids: std::collections::BTreeSet<_> = shown.iter().map(|u| u["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 53);
    assert!(second.get("next").is_none(), "{second}");
    let (_, rest) =
        call(&n, &t, Method::GET, "/users", &[("after", first["next"].as_str().unwrap())], Value::Null).await;
    assert_eq!(rest["items"], second["items"]);
    assert!(rest.get("page").is_none() && rest.get("pages").is_none(), "{rest}");
    assert_eq!(len(&get("/users", &[("limit", "500")]).await.1), 53);

    let (_, all) = get("/tokens", &[]).await;
    let (_, one) = get("/tokens", &[("user", "google:u0.example.com"), ("limit", "2")]).await;
    assert_eq!((len(&all), len(&one), &one["pages"]), (4, 2, &json!(2)));

    for bad in [
        &[("limit", "0")][..],
        &[("limit", "501")],
        &[("page", "0")],
        &[("page", "-1")],
        &[("page", "1"), ("after", "x")],
        &[("pages", "2")],
    ] {
        for path in ["/users", "/tokens", "/sessions"] {
            assert_eq!(get(path, bad).await.0, 400, "{path} {bad:?}");
        }
    }
    assert_eq!(get("/sessions", &[("user", "google:u0.example.com"), ("limit", "2")]).await.0, 400);
    n.shutdown().await;
}

#[tokio::test]
async fn tokens() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ada = new_user("ada@example.com");
    let ada = n.ops().create_user(ada).await.unwrap().id;
    let post = |body: Value| call(&n, &t, Method::POST, "/tokens", &[], body);
    let status = async |key: &str, path: &str| {
        client().get(n.url(path)).bearer_auth(key).send().await.unwrap().status().as_u16()
    };

    let body = json!({"user": ada, "send": "header", "name": "ci", "expires": "30d"});
    let (st, made) = post(body).await;
    let (key, token) = (made["key"].as_str().unwrap(), &made["token"]);
    assert_eq!(st, 201);
    assert_eq!((&token["paths"], &token["send"], &token["name"]), (&json!(["/*"]), &json!("header"), &json!("ci")));
    assert_eq!(token["created_by"], json!({"id": t.id, "name": "ops"}));
    assert_eq!(token["expires"].as_i64().unwrap() - token["created"].as_i64().unwrap(), 30 * 24 * 3600);
    assert!(made.get("url").is_none(), "{made}");
    assert_eq!(status(key, "/x").await, 200);

    // one that is for some paths
    let body = json!({"user": ada, "send": "header", "name": "api", "paths": ["/api/*", "/x"]});
    let api = post(body).await.1;
    let api_key = api["key"].as_str().unwrap();
    for (path, want) in [("/api/a", 200), ("/x", 200), ("/x/a", 401), ("/y", 401)] {
        assert_eq!(status(api_key, path).await, want, "{path}");
    }

    // links: one for its page, and one for a directory of which it opens a page
    let body = json!({"user": ada, "send": "url", "page": "/docs/a.md", "data": {"mode": "view"}});
    let (st, link) = post(body).await;
    let url = link["url"].as_str().unwrap();
    assert_eq!((st, url), (201, format!("{}?auth={}", n.url("/docs/a.md"), link["key"].as_str().unwrap()).as_str()));
    assert_eq!((&link["token"]["paths"], &link["token"]["data"]), (&json!(["/docs/a.md"]), &json!({"mode": "view"})));
    assert_eq!(link["token"]["expires"].as_i64().unwrap() - link["token"]["created"].as_i64().unwrap(), 3600);
    let get = async |url: &str| client().get(url).send().await.unwrap().status().as_u16();
    assert_eq!((get(url).await, get(&url.replace("a.md", "b.md")).await), (200, 401));
    let body = json!({"user": ada, "send": "url", "page": "/docs/a.md", "paths": ["/docs/*"], "expires": "10m"});
    let wide = post(body).await.1;
    let url = wide["url"].as_str().unwrap();
    assert_eq!((get(url).await, get(&url.replace("a.md", "b.md")).await), (200, 200));

    for (body, want) in [
        (json!({"send": "header"}), "a token needs a name"),
        (json!({"send": "header", "name": "x", "page": "/x"}), "only a link has a page"),
        (json!({"send": "header", "name": "x", "data": {}}), "only a link has data"),
        (json!({"send": "header", "name": "x", "paths": []}), "at least one path"),
        (json!({"send": "header", "name": "x", "paths": ["x"]}), "path \"x\""),
        (json!({"send": "header", "name": "x", "paths": ["/auth/*"]}), "nauth's own"),
        (json!({"send": "header", "name": "x", "expires": "soon"}), "soon"),
        (json!({"send": "url"}), "needs the page"),
        (json!({"send": "url", "page": "/x", "expires": "8d"}), "must expire within"),
        (json!({"send": "url", "page": "/../x"}), "page"),
        (json!({"send": "url", "page": "/auth/login"}), "nauth's own"),
        (json!({"send": "url", "page": "/x", "paths": ["/y"]}), "not one of its paths"),
    ] {
        let mut body = body;
        body["user"] = json!(ada);
        let (st, v) = post(body.clone()).await;
        assert!(st == 400 && v["error"].as_str().unwrap().contains(want), "{body}: {st} {v}");
    }
    // how a token is sent is not guessed, and a field that nauth does not know is not dropped
    for body in [
        json!({"user": ada, "name": "x"}),
        json!({"user": ada, "name": "x", "send": "cookie"}),
        json!({"user": ada, "name": "x", "send": "header", "key": "nauth_token_mine"}),
        json!({"user": ada, "name": "x", "send": "header", "methods": ["GET"]}),
    ] {
        assert_eq!(post(body.clone()).await.0, 422, "{body}");
    }
    assert_eq!(post(json!({"user": "github:1", "send": "header", "name": "x"})).await.0, 404);

    let (_, list) = call(&n, &t, Method::GET, "/tokens", &[("user", &ada)], Value::Null).await;
    let text = list.to_string();
    assert_eq!(list["items"].as_array().unwrap().len(), 4, "{text}");
    assert!(!text.contains("hash") && !text.contains("nauth_token_") && !text.contains("nauth_link_"), "{text}");
    let path = format!("/tokens/{}", token["id"].as_str().unwrap());
    let delete = || call(&n, &t, Method::DELETE, &path, &[], Value::Null);
    assert_eq!((delete().await.0, status(key, "/x").await, delete().await.0), (204, 401, 404));
    n.shutdown().await;
}

/// The sessions of one user are a list and those of everyone are pages of users. One session or OAuth grant is ended by
/// its id, and a token is not ended there.
#[tokio::test]
async fn sessions() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ops = n.ops();
    let app = new_app(&ops, "an app").await.client_id;
    let mut users = Vec::new();
    for i in 0..3 {
        let email = format!("u{i}@example.com");
        let user = ops.create_user(new_user(&email)).await.unwrap();
        issue(&ops, Kind::Session, &user.id, "", None).await;
        users.push(user.id);
    }
    // the pages are in the order of the hashes of the ids
    users.sort_by_key(|id| nauth::gateway::user_id::store_key(id));
    let session = issue(&ops, Kind::Session, &users[0], "", None).await;
    let access = issue(&ops, Kind::Access, &users[0], &app, None).await;
    let get = |query: Vec<(&'static str, String)>| {
        let (n, t) = (&n, &t);
        async move {
            let query: Vec<_> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (st, v) = call(n, t, Method::GET, "/sessions", &query, Value::Null).await;
            assert_eq!(st, 200, "{v}");
            v
        }
    };
    let one = get(vec![("user", users[0].clone())]).await;
    let one = one.as_array().unwrap();
    assert_eq!(one.len(), 3);
    let grant = one.iter().find(|s| s["kind"] == "grant").unwrap();
    assert_eq!((&grant["app_name"], &grant["client_id"]), (&json!("an app"), &json!(app)));
    let shown = one.iter().find(|s| s["id"] == json!(session.id)).unwrap();
    assert_eq!((&shown["method"], &shown["user_id"]), (&json!("google"), &json!(users[0])));
    assert!(shown["email"].as_str().unwrap().ends_with("@example.com"));

    let page = get(vec![("limit", "2".into())]).await;
    assert_eq!((page["items"].as_array().unwrap().len(), &page["pages"]), (4, &json!(2)));
    let rest = get(vec![("after", page["next"].as_str().unwrap().into())]).await;
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert_eq!(rest["items"][0]["user_id"], json!(users[2]));

    let delete = async |id: &str| call(&n, &t, Method::DELETE, &format!("/sessions/{id}"), &[], Value::Null).await.0;
    let token = new_token(&ops, &users[0]).await;
    assert_eq!((delete("x").await, delete(&token.token.id).await, delete(&access.id).await), (404, 404, 404));
    assert_eq!((delete(&session.id).await, delete(&session.id).await), (204, 404));
    assert_eq!((delete(access.owner()).await, delete(access.owner()).await), (204, 404));
    let left = ops.sessions(&users[0]).await.unwrap();
    assert_eq!((left.len(), left[0].kind), (1, "session"));
    let query = [("user", users[0].as_str())];
    let (st, v) = call(&n, &t, Method::DELETE, "/sessions", &query, Value::Null).await;
    assert_eq!((st, v), (200, json!({"revoked": 1})));
    // the token is not a session, and still works
    assert_eq!(client().get(n.url("/x")).bearer_auth(&token.key).send().await.unwrap().status(), 200);
    n.shutdown().await;
}

/// An admin cannot give a token a name of any length. The limit counts characters and not bytes.
#[tokio::test]
async fn names_are_not_too_long() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    n.ops().create_user(new_user("ada@example.com")).await.unwrap();
    for (length, status) in [(200, 201), (201, 400)] {
        let name = "é".repeat(length);
        let token = json!({"user": id_of("ada@example.com"), "send": "header", "name": name});
        assert_eq!(call(&n, &t, Method::POST, "/tokens", &[], token).await.0, status, "{length}");
    }
    n.shutdown().await;
}

/// The key that `POST /keys/rotate` makes signs the next identity JWT, and the retired one stays in the JWKS.
#[tokio::test]
async fn keys() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let ada = new_user("ada@example.com");
    n.ops().create_user(ada).await.unwrap();
    let key = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    let jwks = async || {
        let v: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
        v["keys"].as_array().unwrap().len()
    };
    let before = jwks().await;
    let (st, mut rotated) = call(&n, &t, Method::POST, "/keys/rotate", &[], Value::Null).await;
    assert_eq!((st, jwks().await), (200, before + 1));
    // the list shows the key that signs first, also when several were made in one second
    for _ in 0..3 {
        rotated = call(&n, &t, Method::POST, "/keys/rotate", &[], Value::Null).await.1;
        let (_, list) = call(&n, &t, Method::GET, "/keys", &[], Value::Null).await;
        assert_eq!(list[0]["kid"], rotated["kid"]);
    }
    let echo: Value = client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().json().await.unwrap();
    let jwt = echo["headers"]["nauth-jwt-assertion"][0].as_str().unwrap();
    assert_eq!(nauth::jwt::decode_header(jwt).unwrap().kid.unwrap(), rotated["kid"].as_str().unwrap());
    n.shutdown().await;
}
