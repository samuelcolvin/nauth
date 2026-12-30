//! Security checklist: secrets never appear in what nauth logs. One test in its own binary, because it owns the
//! global log subscriber.

use crate::common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use nauth::gateway::keys::{Key, Kind};
use nauth::gateway::manage::NewUser;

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
async fn keys_never_logged() {
    let cap = Capture::default();
    let w = cap.clone();
    tracing_subscriber::fmt()
        .with_env_filter("nauth=trace")
        .with_writer(move || w.clone())
        .with_ansi(false)
        // a span is written with its attributes when it closes; without this only events are
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .init();

    let up = upstream().await;
    let n = nauth_private(up, "").await;
    let ops = n.ops();
    let u =
        ops.create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let app = new_app(&ops, "app").await.client_id;
    let token = new_token(&ops, "ada@example.com").await;
    let link = new_link(&ops, &u.id, "/doc").await;
    let session = issue(&ops, Kind::Session, &u.id, "", None).await;
    let access = issue(&ops, Kind::Access, &u.id, &app, None).await;
    let admin = admin(&n, "ops", nauth::admin::admins::Access::ReadWrite).await;
    let jwt = admin.jwt();
    // what the span of a request says of its credential: the id that a list shows, and not the secret
    let of_grant = format!("session.id=\"{}\"", access.owner());
    let ids = [
        format!("nauth.credential.id=\"{}\"", token.token.id),
        format!("nauth.credential.id=\"{}\"", link.token.id),
        format!("session.id=\"{}\"", session.id),
        of_grant,
        format!("nauth.admin.id=\"{}\"", admin.id),
        format!("enduser.id=\"{}\"", u.id),
    ];
    let (token, link) = (token.key, link.key);
    let (session, access) = (session.reveal().to_string(), access.reveal().to_string());
    let bad = Key::generate(Kind::Token, &ops.secrets).unwrap().reveal().to_string();

    client().get(n.url("/x")).bearer_auth(&token).send().await.unwrap();
    client().get(n.url(&format!("/doc?auth={link}"))).send().await.unwrap();
    client().get(n.url(&format!("/other?auth={link}"))).send().await.unwrap();
    client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send().await.unwrap();
    client().get(n.url("/x")).bearer_auth(&access).send().await.unwrap();
    client().get(n.url("/x")).bearer_auth(&bad).send().await.unwrap();
    client().get(n.url("/x")).bearer_auth(&jwt).send().await.unwrap();
    assert_eq!(client().get(n.url("/auth/admin/users")).bearer_auth(&jwt).send().await.unwrap().status(), 200);
    assert_eq!(client().get(n.url("/auth/admin/users")).bearer_auth(&token).send().await.unwrap().status(), 401);
    client()
        .post(n.url("/auth/login/oauth/token"))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", &bad)])
        .send()
        .await
        .unwrap();
    n.shutdown().await;

    let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    for path in ["/x", "/doc", "/other", "/auth/login/oauth/token"] {
        assert!(logs.contains(&format!("url.path={path} ")), "no span of {path} was captured: {logs}");
    }
    for id in &ids {
        assert!(logs.contains(id.as_str()), "no span has {id}: {logs}");
    }
    assert!(!logs.contains(jwt.rsplit('.').next().unwrap()), "an admin's signature was logged");
    for k in [&token, &link, &session, &access, &bad] {
        let secret = &k[k.len() - nauth::gateway::keys::SECRET_LEN..];
        assert!(!logs.contains(secret), "a key's secret was logged");
    }
    assert!(!logs.contains("auth=nauth_link_"), "a link URL was logged");
    assert!(!logs.contains(common::SECRET), "NAUTH_SECRET was logged");
}
