//! What nauth logs of the changes that admins make. One test in its own binary, because it owns the global log
//! subscriber.

use crate::common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use nauth::admin::admins::Access;
use nauth::gateway::keys::Kind;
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
    let app = new_app(&ops, "app").await.client_id;
    let writer = admin(&n, "zz-admin", Access::ReadWrite).await;
    let reader = admin(&n, "reader", Access::ReadOnly).await;
    let call = async |by: &TestAdmin, method: Method, path: &str, body: Value| {
        call_api(&n, &by.jwt(), method, path, &[], body).await
    };
    // the changes logged since the last call, without the time and the span
    let logged = || {
        let text = String::from_utf8(std::mem::take(&mut *cap.0.lock().unwrap())).unwrap();
        let of = |line: &str| line.split_once("an admin made a change ").map(|(_, fields)| fields.to_string());
        (text.lines().filter_map(of).collect::<Vec<_>>(), text)
    };
    let by = format!("admin={}", writer.id);
    let mut secrets = Vec::new();
    let mut everything = String::new();
    let mut expect = |want: Vec<String>| {
        let (changes, text) = logged();
        assert_eq!(changes, want, "{text}");
        everything.push_str(&text);
    };
    let id = |v: &Value, field: &str| v[field].as_str().unwrap().to_string();
    let t = &writer;
    expect(vec![]);

    let ada = ops.create_user(new_github_user("ada@example.com")).await.unwrap().id;
    let (_, made) = call(t, Method::POST, "/invitations", json!({})).await;
    let url = id(&made, "url");
    secrets.push(url.split_once("invitation=").unwrap().1.to_string());
    let invitation = id(&made["invitation"], "id");
    expect(vec![format!("{by} change=\"create invitation\" id=\"{invitation}\"")]);
    call(t, Method::DELETE, &format!("/invitations/{invitation}"), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke invitation\" id=\"{invitation}\"")]);
    let user = format!("/users?user={ada}");

    for body in
        [json!({"user": ada, "send": "header", "name": "ci"}), json!({"user": ada, "send": "url", "page": "/doc"})]
    {
        let (_, made) = call(t, Method::POST, "/tokens", body).await;
        secrets.push(id(&made, "key"));
        let token = id(&made["token"], "id");
        expect(vec![format!("{by} change=\"create token\" id=\"{token}\" user=\"{ada}\"")]);
        call(t, Method::DELETE, &format!("/tokens/{token}"), Value::Null).await;
        expect(vec![format!("{by} change=\"revoke token\" id=\"{token}\"")]);
    }

    let session = issue(&ops, Kind::Session, &ada, "", None).await;
    let access = issue(&ops, Kind::Access, &ada, &app, None).await;
    secrets.extend([session.reveal().to_string(), access.reveal().to_string()]);
    call(t, Method::DELETE, &format!("/sessions/{}", session.id), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke session\" id=\"{}\"", session.id)]);
    call(t, Method::DELETE, &format!("/sessions/{}", access.owner()), Value::Null).await;
    expect(vec![format!("{by} change=\"revoke session\" id=\"{}\"", access.owner())]);
    let (st, _) = call(t, Method::DELETE, &format!("/sessions?user={ada}"), Value::Null).await;
    assert_eq!(st, 200);
    expect(vec![format!("{by} change=\"revoke sessions\" id=\"{ada}\"")]);

    let (_, made) = call(t, Method::POST, "/keys/rotate", Value::Null).await;
    expect(vec![format!("{by} change=\"rotate keys\" id=\"{}\"", id(&made, "kid"))]);

    // a read, a change that is refused and one that finds nothing
    call(t, Method::GET, "/users", Value::Null).await;
    call(t, Method::GET, "/tokens", Value::Null).await;
    assert_eq!(call(&reader, Method::DELETE, &user, Value::Null).await.0, 403);
    assert_eq!(call(t, Method::POST, "/invitations", json!({"uses": 0})).await.0, 400);
    assert_eq!(call(t, Method::DELETE, "/tokens/none", Value::Null).await.0, 404);
    assert_eq!(call(t, Method::DELETE, "/users?user=github:1", Value::Null).await.0, 404);
    expect(vec![]);

    call(t, Method::PATCH, &user, json!({"active": false})).await;
    expect(vec![format!("{by} change=\"deactivate user\" id=\"{ada}\"")]);
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    expect(vec![format!("{by} change=\"activate user\" id=\"{ada}\"")]);

    // a client that goes away while the change waits for the store: the change is made, and logged
    let held = new_token(&ops, &ada).await;
    secrets.push(held.key.clone());
    let store = n.dir.path().join("store");
    let lock = std::fs::OpenOptions::new().append(true).open(store.join(".lock")).unwrap();
    lock.lock().unwrap();
    let mut connection = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let request = format!(
        "PATCH /auth/admin{user} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: 16\r\nExpect: 100-continue\r\n\r\n",
        n.addr,
        t.jwt()
    );
    connection.write_all(request.as_bytes()).await.unwrap();
    // the server asks for the body once the change's own task reads it
    let mut answer = [0; 25];
    connection.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 100 Continue\r\n\r\n");
    connection.write_all(b"{\"active\":false}").await.unwrap();
    drop(connection);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(ops.current_user(&ada).await.unwrap().active, "the change waits for the lock");
    drop(lock);
    for _ in 0..100 {
        if String::from_utf8_lossy(&cap.0.lock().unwrap()).contains("an admin made a change") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    expect(vec![format!("{by} change=\"deactivate user\" id=\"{ada}\"")]);
    assert!(tokens_of(&ops, Some(&ada)).await.is_empty());
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    expect(vec![format!("{by} change=\"activate user\" id=\"{ada}\"")]);

    // A token that the store does not delete: a directory in place of its record cannot be deleted as a file. The
    // write to the user's record has ended the token, so the change is made, and what is left is only logged.
    let made = new_token(&ops, &ada).await;
    secrets.push(made.key.clone());
    let record = store.join(nauth::gateway::model::Token::path(&made.token.id));
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir_all(record.join("x")).unwrap();
    assert_eq!(call(t, Method::PATCH, &user, json!({"active": false})).await.0, 200);
    assert!(!ops.current_user(&ada).await.unwrap().active);
    let (changes, text) = logged();
    assert_eq!(changes, vec![format!("{by} change=\"deactivate user\" id=\"{ada}\"")]);
    assert!(text.contains("deleting a user's tokens and grants failed") && !text.contains("ada@"), "{text}");
    assert_eq!(call(t, Method::PATCH, &user, json!({"active": true})).await.0, 200);
    assert!(ops.current_user(&ada).await.unwrap().active);
    std::fs::remove_dir_all(&record).unwrap();
    logged();

    // a user whose record cannot be read: each change is recorded as failed
    let (record, aside) = (store.join(nauth::gateway::model::User::path(&ada)), n.dir.path().join("user"));
    std::fs::rename(&record, &aside).unwrap();
    std::fs::write(&record, "{").unwrap();
    for (method, path, change) in [
        (Method::PATCH, &user, "deactivate user"),
        (Method::DELETE, &user, "delete user"),
        (Method::DELETE, &format!("/sessions?user={ada}"), "revoke sessions"),
    ] {
        assert_eq!(call(t, method, path, json!({"active": false})).await.0, 500, "{change}");
        let (_, text) = logged();
        assert!(text.contains(&format!("may be partly made {by} change=\"{change}\"")), "{text}");
        assert!(!text.contains("ada@"), "{text}");
    }
    std::fs::remove_file(&record).unwrap();
    std::fs::rename(&aside, &record).unwrap();

    // a link that cannot be stored, because a file is where the directory of the tokens was
    call(t, Method::PATCH, &user, json!({"active": true})).await;
    logged();
    let (links, aside) = (store.join("tokens"), n.dir.path().join("aside"));
    std::fs::rename(&links, &aside).unwrap();
    std::fs::write(&links, "").unwrap();
    let link = json!({"user": ada, "send": "url", "page": "/doc"});
    assert_eq!(call(t, Method::POST, "/tokens", link).await.0, 500);
    let (_, text) = logged();
    assert!(text.contains(&format!("may be partly made {by} change=\"create token\"")), "{text}");
    std::fs::remove_file(&links).unwrap();
    std::fs::rename(&aside, &links).unwrap();

    call(t, Method::DELETE, &user, Value::Null).await;
    expect(vec![format!("{by} change=\"delete user\" id=\"{ada}\"")]);
    n.shutdown().await;

    assert!(!everything.contains("ada@") && !everything.contains("auth="), "{everything}");
    for key in &secrets {
        assert!(
            !everything.contains(&key[key.len() - nauth::gateway::keys::SECRET_LEN..]),
            "a key's secret was logged"
        );
    }
}
