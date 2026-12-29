//! What nauth logs of the changes that admins make. One test in its own binary, because it owns the global log
//! subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use nauth::keys::Kind;
use nauth::model::{ClientKind, Cred};
use nauth::ops::Created;
use reqwest::Method;
use serde_json::{Value, json};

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
            .post(n.url("/auth/login/oauth/token"))
            .basic_auth(&c.record.client_id, Some(&c.key))
            .form(&[("grant_type", "client_credentials")])
            .send();
        r.await.unwrap().json::<Value>().await.unwrap()["access_token"].as_str().unwrap().to_string()
    };
    let admin = ops.create_client(ClientKind::Admin, "zz-admin", vec!["nauth:admin".into()]).await.unwrap();
    let app = ops.create_client(ClientKind::Service, "app", vec!["nauth:links".into()]).await.unwrap();
    let (admin_token, app_token) = (token(&admin).await, token(&app).await);
    let call = async |t: &str, method: Method, path: &str, body: Value| {
        let r = client().request(method, n.url(&format!("/auth/admin{path}"))).bearer_auth(t).json(&body);
        let r = r.send().await.unwrap();
        (r.status().as_u16(), serde_json::from_slice::<Value>(&r.bytes().await.unwrap()).unwrap_or_default())
    };
    // the changes logged since the last call, without the time and the span
    let logged = || {
        let text = String::from_utf8(std::mem::take(&mut *cap.0.lock().unwrap())).unwrap();
        let of = |line: &str| line.split_once("an admin made a change ").map(|(_, fields)| fields.to_string());
        (text.lines().filter_map(of).collect::<Vec<_>>(), text)
    };
    let by = format!("admin={}", admin.record.client_id);
    let mut secrets = vec![admin.key.clone(), app.key.clone(), admin_token.clone(), app_token.clone()];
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
    expect(vec![]);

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
    call(t, Method::DELETE, &user, Value::Null).await;
    expect(vec![format!("{by} change=\"delete user\" id=\"{ada}\"")]);
    n.shutdown().await;

    assert!(!everything.contains("ada@") && !everything.contains("auth="), "{everything}");
    for key in &secrets {
        assert!(!everything.contains(&key[key.len() - nauth::keys::SECRET_LEN..]), "a key's secret was logged");
    }
}
