//! The boundary between the admin side and the gateway side, and between a read-only admin and the rest: no credential
//! of one works at the other, and a read-only admin changes nothing.

use crate::common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use nauth::admin::admins::Access;
use nauth::admin::caller::{Caller, Gate, protect};
use nauth::admin::signing::PrivateKey;
use nauth::clock::now;
use nauth::gateway::keys::Kind;
use nauth::gateway::manage::Ops;
use reqwest::Method;
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

/// Every operation of the admin API. `{}` is the id of something of the kind that the operation is for.
const ROUTES: [(&str, &str); 15] = [
    ("GET", "/users"),
    ("PATCH", "/users?user=google:ada.example.com"),
    ("DELETE", "/users?user=google:ada.example.com"),
    ("GET", "/tokens"),
    ("POST", "/tokens"),
    ("DELETE", "/tokens/{}"),
    ("GET", "/invitations"),
    ("POST", "/invitations"),
    ("DELETE", "/invitations/{}"),
    ("GET", "/sessions"),
    ("GET", "/sessions?user=google:ada.example.com"),
    ("DELETE", "/sessions?user=google:ada.example.com"),
    ("DELETE", "/sessions/{}"),
    ("GET", "/keys"),
    ("POST", "/keys/rotate"),
];

/// A body that the route can parse, so that a refusal is for the caller and not for the body.
fn body(method: &str, path: &str) -> Value {
    match (method, path) {
        ("PATCH", _) => json!({"active": false}),
        ("POST", "/invitations") => json!({"uses": 2}),
        ("POST", "/tokens") => json!({"user": "google:ada.example.com", "send": "header", "name": "x"}),
        _ => Value::Null,
    }
}

/// Every file of the store and what is in it, apart from the lock.
fn snapshot(n: &Nauth) -> BTreeMap<String, Vec<u8>> {
    fn walk(dir: &std::path::Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|name| name != ".lock") {
                out.insert(path.display().to_string(), std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(&n.dir.path().join("store"), &mut out);
    out
}

/// An upstream that counts its requests.
async fn counting_upstream() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    let app = axum::Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        std::future::ready("app")
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (up, reached)
}

async fn ada(ops: &Ops) -> String {
    let new = new_user("ada@example.com");
    ops.create_user(new).await.unwrap().id
}

/// An admin's JWT gets nothing from the application or the OAuth server, by any way of sending it.
#[tokio::test]
async fn an_admin_never_reaches_the_application() {
    let (up, reached) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let app = new_app(&ops, "app").await.client_id;
    let admin = admin(&n, "ops", Access::ReadWrite).await;
    // for the admin API, and for what a token of the application would name
    for audience in [admin.api.clone(), n.origin.clone(), n.url("/auth/login/oauth/token")] {
        let jwt = admin.key.sign(&admin.id, &audience, now()).unwrap();
        for path in ["/x", "/public/x"] {
            let r = client().get(n.url(path)).bearer_auth(&jwt).send().await.unwrap();
            assert_eq!(r.status(), 401, "{path} {audience}");
            let r = client().get(format!("{}?auth={jwt}", n.url(path))).send().await.unwrap();
            assert_eq!(r.status(), 401, "{path} {audience}");
        }
        let cookie = format!("__Host-nauth={jwt}");
        assert_eq!(client().get(n.url("/x")).header("cookie", cookie).send().await.unwrap().status(), 401);

        for grant in ["client_credentials", "authorization_code", "refresh_token"] {
            let assertion = ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            for form in [
                vec![("client_id", admin.id.as_str()), assertion, ("client_assertion", &jwt)],
                vec![assertion, ("client_assertion", &jwt)],
                vec![("client_id", &app), assertion, ("client_assertion", &jwt)],
                vec![("client_id", &admin.id)],
                vec![("client_id", &admin.id), ("client_secret", &jwt)],
            ] {
                let form = [&form[..], &[("grant_type", grant), ("code", &jwt), ("refresh_token", &jwt)]].concat();
                let r = client().post(n.url("/auth/login/oauth/token")).form(&form).send().await.unwrap();
                assert_eq!(r.status(), 401, "{grant} {form:?}");
                assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_client");
            }
            let form = [("grant_type", grant), ("client_id", &app)];
            let r = client().post(n.url("/auth/login/oauth/token")).bearer_auth(&jwt).form(&form).send().await.unwrap();
            assert_eq!(r.status(), 401, "{grant}");
        }
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    n.shutdown().await;
}

/// The admin API refuses everything but a JWT that an admin signed for it, on every route, with one answer.
#[tokio::test]
async fn only_an_admins_jwt_is_accepted() {
    let (up, _) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let user = ada(&ops).await;
    let app = new_app(&ops, "app").await.client_id;
    let admin = admin(&n, "ops", Access::ReadWrite).await;
    let removed = common::admin(&n, "removed", Access::ReadWrite).await;
    let gone = removed.jwt();
    assert_eq!(call_api(&n, &gone, Method::GET, "/users", &[], Value::Null).await.0, 200);
    admins(&ops).remove("removed").await.unwrap();

    let sign = |id: &str, audience: &str, at: i64| admin.key.sign(id, audience, at).unwrap();
    let good = admin.jwt();
    let (signed, signature) = good.rsplit_once('.').unwrap();
    let hour = Some(Duration::from_hours(1));
    let mut refused = vec![
        ("nothing", String::new()),
        ("not a JWT", "x".into()),
        ("a removed admin", gone),
        ("another key", PrivateKey::generate().unwrap().sign(&admin.id, &admin.api, now()).unwrap()),
        ("no signature", format!("{signed}.")),
        ("half a signature", format!("{signed}.{}", &signature[..signature.len() / 2])),
        ("an expired one", sign(&admin.id, &admin.api, now() - 91)),
        ("one that lives too long", sign(&admin.id, &admin.api, now() + 40)),
        ("for the application", sign(&admin.id, &n.origin, now())),
        ("for another site", sign(&admin.id, "https://other.example/auth/admin", now())),
        ("of a name", sign("ops", &admin.api, now())),
        ("of a user", sign(&user, &admin.api, now())),
        ("of an id never issued", sign(&"A".repeat(32), &admin.api, now())),
        ("of an id with no record", sign(&ops.secrets.new_id("admin").unwrap(), &admin.api, now())),
        ("of an app", sign(&app, &admin.api, now())),
        ("the user's id with an admin's key", sign(&format!("../users/{user}"), &admin.api, now())),
        ("a header token", new_token(&ops, &user).await.key),
        ("a link", new_link(&ops, &user, "/x").await.key),
    ];
    // the identity JWT is RS256 too, and signed by nauth itself
    let identity_signer = nauth::gateway::identity::Signer::load(
        ops.store.clone(),
        ops.secrets.clone(),
        n.origin.clone(),
        Duration::from_secs(60),
    );
    let identity = nauth::gateway::identity::Identity {
        user: ops.current_user(&user).await.unwrap(),
        client_id: "nauth-session".into(),
        via: nauth::gateway::identity::Via::Session,
        credential_id: String::new(),
        link: None,
    };
    refused.push(("the identity JWT", identity_signer.await.unwrap().sign(&identity).await.unwrap()));
    for kind in [Kind::Session, Kind::Access, Kind::Refresh, Kind::Code] {
        refused.push((kind.as_str(), issue(&ops, kind, &user, &app, hour).await.reveal().to_string()));
    }
    let before = snapshot(&n);
    for (why, bearer) in &refused {
        for (method, path) in ROUTES {
            let url = n.url(&format!("/auth/admin{path}"));
            let r = client().request(method.parse().unwrap(), &url).bearer_auth(bearer).json(&body(method, path));
            let r = r.send().await.unwrap();
            assert_eq!(r.status(), 401, "{why}: {method} {path}");
            assert_eq!(r.headers()["cache-control"], "no-store");
            assert_eq!(r.headers()["www-authenticate"], "Bearer error=\"invalid_token\"");
            let text = r.text().await.unwrap();
            assert_eq!(text, r#"{"error":"a JWT signed with an admin's key is required"}"#, "{why}");
        }
    }
    assert!(snapshot(&n) == before, "a refused request changed the store");

    // the good JWT, sent in every other way
    let users = n.url("/auth/admin/users");
    let get = || client().get(&users);
    for (why, r) in [
        ("two headers", get().header("authorization", format!("Bearer {good}")).header("authorization", "Bearer x")),
        ("basic", get().basic_auth(&admin.id, Some(&good))),
        ("no scheme", get().header("authorization", &good)),
        ("a cookie", get().header("cookie", format!("__Host-nauth={good}"))),
        ("the query", client().get(format!("{users}?auth={good}"))),
    ] {
        assert_eq!(r.send().await.unwrap().status(), 401, "{why}");
    }
    assert_eq!(get().header("authorization", format!("bearer {good}")).send().await.unwrap().status(), 200);
    n.shutdown().await;
}

/// A read-only admin gets every `GET`, and a 403 for every other method, with nothing changed. A read-write admin gets
/// every route. No `GET` changes the store or shows a secret.
#[tokio::test]
async fn a_read_only_admin_only_reads() {
    let (up, _) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let user = ada(&ops).await;
    let app = new_app(&ops, "app").await.client_id;
    let (reader, writer) = (admin(&n, "r", Access::ReadOnly).await, admin(&n, "w", Access::ReadWrite).await);
    let hour = Some(Duration::from_hours(1));
    let (token, link) = (new_token(&ops, &user).await, new_link(&ops, &user, "/x").await);
    let session = issue(&ops, Kind::Session, &user, "", hour).await;
    let access = issue(&ops, Kind::Access, &user, &app, hour).await;
    // a marker whose record is gone, which a listing leaves out and does not tidy
    let gone = new_token(&ops, &user).await.token.id;
    ops.store.delete(&nauth::gateway::model::Token::path(&gone)).await.unwrap();

    let invitation = new_invitation(&ops, 1).await;

    let secrets = [token.key.as_str(), &link.key, &session.reveal(), &access.reveal(), &invitation.key].map(|key| {
        let (id, secret) = key.split_at(key.len() - nauth::gateway::keys::SECRET_LEN);
        assert!(id.starts_with("nauth_"));
        secret.to_string()
    });
    let hashes: Vec<String> = snapshot(&n)
        .into_values()
        .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .flat_map(|record| {
            let sessions = record["sessions"].as_object().into_iter().flatten().map(|(_, held)| held["hash"].clone());
            sessions.chain([record["hash"].clone()]).collect::<Vec<_>>()
        })
        .filter_map(|hash| hash.as_str().map(str::to_string))
        .collect();
    assert_eq!(hashes.len(), 4);

    let before = snapshot(&n);
    let fill = |path: &str| match path.split('/').nth(1) {
        Some("tokens") => path.replace("{}", &token.token.id),
        Some("invitations") => path.replace("{}", &invitation.invitation.id),
        _ => path.replace("{}", &session.id),
    };
    let send = async |jwt: String, method: &str, path: &str| {
        let url = n.url(&format!("/auth/admin{}", fill(path)));
        let r = client().request(method.parse().unwrap(), url).bearer_auth(jwt).json(&body(method, path));
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    for (method, path) in ROUTES {
        let (status, text) = send(reader.jwt(), method, path).await;
        assert_eq!(status, if method == "GET" { 200 } else { 403 }, "{method} {path}: {text}");
        for secret in secrets.iter().chain(&hashes) {
            assert!(!text.contains(secret.as_str()), "{method} {path} shows a secret");
        }
        assert!(!text.contains("private"), "{method} {path}: {text}");
        // methods that a route does not have, too
        for method in ["PUT", "HEAD", "OPTIONS", "PURGE"] {
            assert_eq!(send(reader.jwt(), method, path).await.0, 403, "{method} {path}");
        }
    }
    assert!(snapshot(&n) == before, "a read-only admin changed the store");

    // the same requests of a read-write admin are made: last what ends the user
    let mut routes = ROUTES;
    routes.sort_by_key(|(method, path)| match (*method, path.contains("?user")) {
        ("DELETE", true) if path.starts_with("/users") => 3,
        ("DELETE", true) => 2,
        ("PATCH", _) => 1,
        _ => 0,
    });
    for (method, path) in routes {
        let (status, text) = send(writer.jwt(), method, path).await;
        assert!((200..300).contains(&status), "{method} {path}: {status} {text}");
    }
    n.shutdown().await;
}

/// A route that is added later is refused to a read-only admin without its handler running, unless it is a `GET`.
#[tokio::test]
async fn a_new_route_is_protected() {
    use tower::ServiceExt as _;
    let store = nauth::store::Store::memory();
    let secrets = Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap());
    let all = nauth::admin::admins::Admins::new(store.clone(), secrets.clone());
    let key = PrivateKey::generate().unwrap();
    let (reader, writer) = (
        all.add("r", Access::ReadOnly, key.public()).await.unwrap(),
        all.add("w", Access::ReadWrite, key.public()).await.unwrap(),
    );
    let ran = Arc::new(AtomicUsize::new(0));
    let count = ran.clone();
    let handler = move |axum::Extension(by): axum::Extension<Caller>| {
        count.fetch_add(1, Ordering::SeqCst);
        std::future::ready(by.0.name.clone())
    };
    let routes = axum::Router::new().route("/made-up", axum::routing::any(handler));
    let audience = "https://a.example/auth/admin".to_string();
    let protected =
        protect(routes, Gate { store, secrets, audience: audience.clone(), store_timeout: Duration::from_secs(10) });
    let send = async |id: Option<&str>, method: &str| {
        let mut r = http::Request::builder().method(method).uri("/made-up");
        if let Some(id) = id {
            r = r.header("authorization", format!("Bearer {}", key.sign(id, &audience, now()).unwrap()));
        }
        let r = protected.clone().oneshot(r.body(axum::body::Body::empty()).unwrap()).await.unwrap();
        (r.status().as_u16(), ran.swap(0, Ordering::SeqCst))
    };
    for method in ["POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANYTHING", "get"] {
        assert_eq!(send(Some(&reader.id), method).await, (403, 0), "{method}");
        assert_eq!(send(Some(&writer.id), method).await, (200, 1), "{method}");
        assert_eq!(send(None, method).await, (401, 0), "{method}");
    }
    assert_eq!(send(Some(&reader.id), "GET").await, (200, 1));
    assert_eq!(send(None, "GET").await, (401, 0));
}

/// A change that an admin began is finished when the admin's connection closes: one that stopped half way could leave a
/// user inactive with tokens that still exist, and nothing in the log.
#[tokio::test]
async fn a_change_is_finished_without_its_client() {
    use tower::ServiceExt as _;
    let store = nauth::store::Store::memory();
    let secrets = Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap());
    let key = PrivateKey::generate().unwrap();
    let all = nauth::admin::admins::Admins::new(store.clone(), secrets.clone());
    let id = all.add("w", Access::ReadWrite, key.public()).await.unwrap().id;
    // the handler says that it has begun, and ends when it is told to
    let (begun, go_on, ended) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let steps = (begun.clone(), go_on.clone(), ended.clone());
    let handler = move || {
        let (begun, go_on, ended) = steps.clone();
        async move {
            begun.notify_one();
            go_on.notified().await;
            ended.notify_one();
        }
    };
    let routes = axum::Router::new().route("/slow", axum::routing::post(handler));
    let audience = "https://a.example/auth/admin".to_string();
    let jwt = key.sign(&id, &audience, now()).unwrap();
    let request = http::Request::post("/slow").header("authorization", format!("Bearer {jwt}"));
    let request = request.body(axum::body::Body::empty()).unwrap();
    let answer =
        protect(routes, Gate { store, secrets, audience, store_timeout: Duration::from_secs(10) }).oneshot(request);
    tokio::select! {
        r = answer => panic!("answered before the change ended: {r:?}"),
        () = begun.notified() => {}
    }
    // the future of the request is dropped now, as the server does when the connection closes
    go_on.notify_one();
    let limit = std::time::Duration::from_secs(5);
    tokio::time::timeout(limit, ended.notified()).await.expect("the change stopped with its client");
}

/// The admin API has nothing for admins and gives no credential for itself.
#[tokio::test]
async fn admins_are_not_in_the_api() {
    let (up, reached) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let admin = admin(&n, "ops", Access::ReadWrite).await;
    let new = json!({"name": "eve", "access": "read-write", "public_key": admin.key.public()});
    let before = snapshot(&n);
    for path in ["", "/", "/admins", "/admin", "/token", "/clients", "/links", "/apps", "/services"] {
        for path in [path.to_string(), format!("{path}/{}", admin.id)] {
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                let (status, _) = call_api(&n, &admin.jwt(), method.parse().unwrap(), &path, &[], new.clone()).await;
                assert!(status == 404 || status == 400, "{method} {path}: {status}");
            }
        }
    }
    assert!(snapshot(&n) == before, "the store changed");
    // a path under the prefix that nauth does not have never reaches the application, whoever asks
    ada(&n.ops()).await;
    let token = new_token(&n.ops(), &id_of("ada@example.com")).await.key;
    for path in ["/auth", "/auth/", "/auth/other", "/auth/admin/other", "/auth/login/other"] {
        assert_eq!(client().get(n.url(path)).bearer_auth(&token).send().await.unwrap().status(), 404, "{path}");
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    n.shutdown().await;
}

/// The application gets no request without a user, except on an open path, also from a grant of an earlier version that
/// was a client's own.
#[tokio::test]
async fn there_is_no_caller_without_a_user() {
    let (up, reached) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let app = new_app(&ops, "app").await.client_id;
    for form in [&[("client_id", app.as_str())][..], &[("client_id", &app), ("scope", "x")], &[]] {
        let form = [form, &[("grant_type", "client_credentials")]].concat();
        let r = client().post(n.url("/auth/login/oauth/token")).form(&form).send().await.unwrap();
        let status = r.status().as_u16();
        let error = r.json::<Value>().await.unwrap()["error"].as_str().unwrap().to_string();
        let want = if form.len() == 1 { (401, "invalid_client") } else { (400, "unsupported_grant_type") };
        assert_eq!((status, error.as_str()), want, "{form:?}");
    }
    let nobody = issue(&ops, Kind::Access, "", &app, None).await;
    // as the earlier version wrote it, with no `user_id`
    let path = nobody.path();
    let (mut record, version) = ops.store.get_fresh::<Value>(&path).await.unwrap().unwrap();
    record.as_object_mut().unwrap().remove("user_id").unwrap();
    ops.store.update(&path, &record, version).await.unwrap();
    for path in ["/x", "/public/x"] {
        let r = client().get(n.url(path)).bearer_auth(&*nobody.reveal()).send().await.unwrap();
        assert_eq!(r.status(), 401, "{path}");
    }
    assert_eq!(client().get(n.url("/x")).send().await.unwrap().status(), 401);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    assert_eq!(client().get(n.url("/public/x")).send().await.unwrap().status(), 200);
    n.shutdown().await;
}

/// Deactivating a user ends every kind of credential they have.
#[tokio::test]
async fn deactivating_ends_every_credential() {
    let (up, _) = counting_upstream().await;
    let n = nauth_private(up, NO_CACHE).await;
    let ops = n.ops();
    let user = ada(&ops).await;
    let app = new_app(&ops, "app").await.client_id;
    let hour = Some(Duration::from_hours(1));
    let token = new_token(&ops, &user).await.key;
    let link = new_link(&ops, &user, "/x").await.key;
    let session = issue(&ops, Kind::Session, &user, "", hour).await.reveal().to_string();
    let access = issue(&ops, Kind::Access, &user, &app, hour).await.reveal().to_string();
    let refresh = issue(&ops, Kind::Refresh, &user, &app, hour).await.reveal().to_string();
    let statuses = async || {
        let get = |url: String| client().get(url);
        let mut out = Vec::new();
        for r in [
            get(n.url("/x")).bearer_auth(&token),
            get(n.url("/x")).bearer_auth(&access),
            get(format!("{}?auth={link}", n.url("/x"))),
            get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")),
        ] {
            out.push(r.send().await.unwrap().status().as_u16());
        }
        out
    };
    assert_eq!(statuses().await, [200; 4]);
    let admin = admin(&n, "ops", Access::ReadWrite).await;
    let who = [("user", user.as_str())];
    let off = json!({"active": false});
    assert_eq!(call_api(&n, &admin.jwt(), Method::PATCH, "/users", &who, off).await.0, 200);
    assert_eq!(statuses().await, [401; 4]);
    let on = json!({"active": true});
    assert_eq!(call_api(&n, &admin.jwt(), Method::PATCH, "/users", &who, on).await.0, 200);
    assert_eq!(statuses().await, [401; 4], "activating brings nothing back");
    let form = [("grant_type", "refresh_token"), ("client_id", &app), ("refresh_token", &refresh)];
    let r = client().post(n.url("/auth/login/oauth/token")).form(&form).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.json::<Value>().await.unwrap()["error"].as_str()), (400, Some("invalid_grant")));
    n.shutdown().await;
}
