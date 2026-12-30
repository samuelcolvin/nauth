//! What nauth logs of the changes that admins make. One test in its own binary, because it owns the global log
//! subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use nauth::keys::Kind;
use nauth::model::Cred;
use nauth::ops::{Created, Listing, NewCred};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_change_is_logged_once() {
    let cap = Capture::default();
    let w = cap.clone();
    tracing_subscriber::fmt().with_env_filter("nauth=info").with_writer(move || w.clone()).with_ansi(false).init();
    let up = upstream().await;
    let n = nauth_private(up, "[lifetimes]\ncache = \"0s\"\n").await;
    let ops = n.ops();
    let token = async |c: &Created<nauth::model::Client>| {
        let r = client()
            .post(n.url("/auth/admin/token"))
            .basic_auth(&c.record.client_id, Some(&c.key))
            .form(&[("grant_type", "client_credentials")])
            .send();
        r.await.unwrap().json::<Value>().await.unwrap()["access_token"].as_str().unwrap().to_string()
    };
    let (admin, admin_key) = admin(&n, "zz-admin").await;
    let app = ops.create_client("app", vec!["nauth:links".into()]).await.unwrap();
    let (admin_token, app_token) = (token_with_key(&n, &admin, &admin_key).await, token(&app).await);
    let call = async |t: &str, method: Method, path: &str, body: Value| {
        let r = client().request(method, n.url(&format!("/auth/admin{path}"))).bearer_auth(t).json(&body);
        let r = r.send().await.unwrap();
        (r.status().as_u16(), serde_json::from_slice::<Value>(&r.bytes().await.unwrap()).unwrap_or_default())
    };
    // the changes logged since the last call, without the time and the span
    let logged = || {
        let text = String::from_utf8(std::mem::take(&mut *cap.0.lock().unwrap())).unwrap();
        let of = |line: &str| line.split_once("a client made a change ").map(|(_, fields)| fields.to_string());
        (text.lines().filter_map(of).collect::<Vec<_>>(), text)
    };
    let by = format!("client={admin}");
    let mut secrets = vec![app.key.clone(), admin_token.clone(), app_token.clone()];
    let mut everything = String::new();
    let mut expect = |want: Vec<String>| {
        let (changes, text) = logged();
        assert_eq!(changes, want, "{text}");
        everything.push_str(&text);
    };
    let id = |v: &Value, field: &str| v[field].as_str().unwrap().to_string();
    let t = admin_token.as_str();
    expect(vec![]);

    let (_, ada) = call(t, Method::POST, "/users", json!({"email": "ada@example.com"})).await;
    let ada = id(&ada, "id");
    expect(vec![format!("{by} change=\"create user\" id=\"{ada}\"")]);
    let user = format!("/users?user={ada}");

    let (_, made) = call(t, Method::POST, "/tokens", json!({"user": "ada@example.com", "name": "ci"})).await;
    secrets.push(id(&made, "key"));
    expect(vec![format!("{by} change=\"create token\" id=\"{}\" user=\"{ada}\"", id(&made, "id"))]);
    call(t, Method::DELETE, &format!("/tokens/{}", id(&made, "id")), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke token\" id=\"{}\"", id(&made, "id"))]);

    let link = json!({"user": "ada@example.com", "path": "/doc"});
    let (_, made) = call(t, Method::POST, "/links", link.clone()).await;
    secrets.push(id(&made, "key"));
    expect(vec![format!("{by} change=\"create link\" id=\"{}\" user=\"{ada}\"", id(&made["link"], "id"))]);
    call(t, Method::DELETE, &format!("/links/{}", id(&made["link"], "id")), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke link\" id=\"{}\"", id(&made["link"], "id"))]);
    // the application's own links are not an admin's changes
    let (st, made) = call(&app_token, Method::POST, "/links", link).await;
    assert_eq!(st, 201);
    secrets.push(id(&made, "key"));
    let own = format!("/links/{}", id(&made["link"], "id"));
    assert_eq!(call(&app_token, Method::DELETE, &own, Value::Null).await.0, 204);
    expect(vec![]);
    // what a client that manages users does is
    let staff = ops.create_client("staff", vec!["nauth:users".into()]).await.unwrap();
    let staff_token = token(&staff).await;
    let (_, eve) = call(&staff_token, Method::POST, "/users", json!({"email": "eve@example.com"})).await;
    let eve = id(&eve, "id");
    call(&staff_token, Method::DELETE, &format!("/users?user={eve}"), Value::Null).await;
    let staff_id = &staff.record.client_id;
    expect(vec![
        format!("client={staff_id} change=\"create user\" id=\"{eve}\""),
        format!("client={staff_id} change=\"delete user\" id=\"{eve}\""),
    ]);
    secrets.extend([staff.key.clone(), staff_token]);

    let (_, made) = call(t, Method::POST, "/clients", json!({"name": "svc"})).await;
    secrets.push(id(&made, "client_secret"));
    expect(vec![format!("{by} change=\"create client\" id=\"{}\"", id(&made, "client_id"))]);
    call(t, Method::DELETE, &format!("/clients/{}", id(&made, "client_id")), Value::Null).await;
    expect(vec![format!("{by} change=\"delete client\" id=\"{}\"", id(&made, "client_id"))]);

    let cred = || Cred { user_id: Some(ada.clone()), client_id: Some(app.record.client_id.clone()), ..Cred::default() };
    let session = ops.issue(Kind::Session, cred(), None).await.unwrap();
    let access = ops.issue(Kind::Access, cred(), None).await.unwrap();
    secrets.extend([session.reveal().to_string(), access.reveal().to_string()]);
    call(t, Method::DELETE, &format!("/sessions/session/{}", session.id), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke session\" id=\"{}\"", session.id)]);
    call(t, Method::DELETE, &format!("/sessions/grant/{}", access.owner()), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke grant\" id=\"{}\"", access.owner())]);
    let (st, _) = call(t, Method::DELETE, "/sessions?user=ada@example.com", Value::Null).await;
    assert_eq!(st, 200);
    expect(vec![format!("{by} change=\"revoke sessions\" id=\"{ada}\"")]);

    let (_, made) = call(t, Method::POST, "/keys/rotate", Value::Null).await;
    expect(vec![format!("{by} change=\"rotate keys\" id=\"{}\"", id(&made, "kid"))]);

    // a read, a change that is refused and one that finds nothing
    call(t, Method::GET, "/users", Value::Null).await;
    call(t, Method::GET, "/tokens", Value::Null).await;
    assert_eq!(call(&app_token, Method::DELETE, &user, Value::Null).await.0, 403);
    assert_eq!(call(t, Method::POST, "/users", json!({"email": "ada@example.com"})).await.0, 409);
    assert_eq!(call(t, Method::DELETE, "/tokens/none", Value::Null).await.0, 404);
    assert_eq!(call(t, Method::DELETE, "/users?user=nobody@example.com", Value::Null).await.0, 404);
    expect(vec![]);

    call(t, Method::PATCH, &user, json!({"active": false})).await;
    expect(vec![format!("{by} change=\"deactivate user\" id=\"{ada}\"")]);
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    expect(vec![format!("{by} change=\"activate user\" id=\"{ada}\"")]);

    // a client that goes away while the change waits for the store: the change is made, and logged
    let held = ops.create_cred(&ada, NewCred::Token { name: "ci", ttl: None }).await.unwrap();
    secrets.push(held.key.clone());
    let store = n.dir.path().join("store");
    let lock = std::fs::OpenOptions::new().append(true).open(store.join(".lock")).unwrap();
    lock.lock().unwrap();
    let mut connection = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let request = format!(
        "PATCH /auth/admin{user} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {t}\r\n\
         Content-Type: application/json\r\nContent-Length: 16\r\nExpect: 100-continue\r\n\r\n",
        n.addr
    );
    connection.write_all(request.as_bytes()).await.unwrap();
    // the server asks for the body once the change's own task reads it
    let mut answer = [0; 25];
    connection.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 100 Continue\r\n\r\n");
    connection.write_all(b"{\"active\":false}").await.unwrap();
    drop(connection);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(ops.find_user(&ada).await.unwrap().active, "the change waits for the lock");
    drop(lock);
    for _ in 0..100 {
        if String::from_utf8_lossy(&cap.0.lock().unwrap()).contains("a client made a change") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    expect(vec![format!("{by} change=\"deactivate user\" id=\"{ada}\"")]);
    assert!(ops.list_creds(Kind::Token, Some(&ada), &Listing::default()).await.unwrap().items.is_empty());
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    expect(vec![format!("{by} change=\"activate user\" id=\"{ada}\"")]);

    // a change that the store stops part way: a directory in place of the token's record cannot be deleted as a file
    let made = ops.create_cred(&ada, NewCred::Token { name: "ci", ttl: None }).await.unwrap();
    secrets.push(made.key.clone());
    let record = store.join(nauth::keys::record_path(Kind::Token, &made.record.id));
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir_all(record.join("x")).unwrap();
    let by_email = "/users?user=ada@example.com";
    assert_eq!(call(t, Method::PATCH, by_email, json!({"active": false})).await.0, 500);
    assert!(!ops.find_user(&ada).await.unwrap().active);
    let (changes, text) = logged();
    assert!(changes.is_empty(), "{text}");
    let failed = format!("may be partly made {by} change=\"deactivate user\" id=\"{ada}\"");
    assert!(text.contains(&failed) && !text.contains("ada@"), "{text}");
    // the user is not activated while their token cannot be deleted
    assert_eq!(call(t, Method::PATCH, by_email, json!({"active": true})).await.0, 500);
    assert!(!ops.find_user(&ada).await.unwrap().active);
    std::fs::remove_dir_all(&record).unwrap();
    logged();

    // a user whose record cannot be read: each change is recorded as failed, and without the email that named the user
    let (record, aside) = (store.join(format!("users/{ada}.json")), n.dir.path().join("user"));
    std::fs::rename(&record, &aside).unwrap();
    std::fs::write(&record, "{").unwrap();
    for (method, path, change) in [
        (Method::PATCH, by_email, "deactivate user"),
        (Method::DELETE, by_email, "delete user"),
        (Method::DELETE, "/sessions?user=ada@example.com", "revoke sessions"),
    ] {
        assert_eq!(call(t, method, path, json!({"active": false})).await.0, 500, "{change}");
        let (_, text) = logged();
        assert!(text.contains(&format!("may be partly made {by} change=\"{change}\"")), "{text}");
        assert!(!text.contains("ada@"), "{text}");
    }
    std::fs::remove_file(&record).unwrap();
    std::fs::rename(&aside, &record).unwrap();

    // links that cannot be stored, because a file is where their directory was: only the admin's is recorded
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    logged();
    let (links, aside) = (store.join("cred/link"), n.dir.path().join("aside"));
    std::fs::rename(&links, &aside).unwrap();
    std::fs::write(&links, "").unwrap();
    let link = json!({"user": ada, "path": "/doc"});
    assert_eq!(call(t, Method::POST, "/links", link.clone()).await.0, 500);
    let (_, text) = logged();
    assert!(text.contains(&format!("may be partly made {by} change=\"create link\"")), "{text}");
    assert_eq!(call(&app_token, Method::POST, "/links", link).await.0, 500);
    let (_, text) = logged();
    assert!(!text.contains("may be partly made"), "{text}");
    std::fs::remove_file(&links).unwrap();
    std::fs::rename(&aside, &links).unwrap();

    call(t, Method::DELETE, &user, Value::Null).await;
    expect(vec![format!("{by} change=\"delete user\" id=\"{ada}\"")]);
    n.shutdown().await;

    assert!(!everything.contains("ada@") && !everything.contains("auth="), "{everything}");
    for key in &secrets {
        assert!(!everything.contains(&key[key.len() - nauth::keys::SECRET_LEN..]), "a key's secret was logged");
    }
}
