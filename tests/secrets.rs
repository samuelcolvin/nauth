//! Security checklist: secrets never appear in what nauth logs. One test in its own binary, because it owns the
//! global log subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use nauth::keys::{Key, Kind};
use nauth::model::Cred;
use nauth::ops::NewUser;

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
    let token =
        ops.create_cred("ada@example.com", nauth::ops::NewCred::Token { name: "t", ttl: None }).await.unwrap().key;
    let link = ops
        .create_cred(
            &u.id,
            nauth::ops::NewCred::Link(nauth::ops::NewLink {
                path: "/doc",
                prefix: false,
                methods: vec![],
                data: None,
                ttl: None,
                max: std::time::Duration::from_secs(600),
                paths: &nauth::config::Paths::default(),
            }),
        )
        .await
        .unwrap()
        .key;
    let session = ops
        .issue(Kind::Session, Cred { user_id: Some(u.id.clone()), ..Cred::default() }, None)
        .await
        .unwrap()
        .reveal()
        .to_string();
    let bad = Key::generate(Kind::Token, &ops.secrets).unwrap().reveal().to_string();

    client().get(n.url("/x")).bearer_auth(&token).send().await.unwrap();
    client().get(n.url(&format!("/doc?auth={link}"))).send().await.unwrap();
    client().get(n.url(&format!("/other?auth={link}"))).send().await.unwrap();
    client().get(n.url(&format!("/a;b?auth={link}"))).send().await.unwrap();
    client().get(n.url("/x")).header("cookie", format!("__Host-nauth={session}")).send().await.unwrap();
    client().get(n.url("/x")).bearer_auth(&bad).send().await.unwrap();
    client()
        .post(n.url("/auth/login/oauth/token"))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", &bad)])
        .send()
        .await
        .unwrap();
    n.shutdown().await;

    let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    // the response to an ambiguous path does not name the setting that refuses it, so the log does
    assert!(logs.lines().any(|l| l.contains(" WARN ") && l.contains("site.ambiguous_path_error")), "{logs}");
    for path in ["/x", "/doc", "/other", "/auth/login/oauth/token"] {
        assert!(logs.contains(&format!("url.path={path} ")), "no span of {path} was captured: {logs}");
    }
    for k in [&token, &link, &session, &bad] {
        let secret = &k[k.len() - nauth::keys::SECRET_LEN..];
        assert!(!logs.contains(secret), "a key's secret was logged");
    }
    assert!(!logs.contains("auth=nauth_link_"), "a link URL was logged");
    assert!(!logs.contains(common::SECRET), "NAUTH_SECRET was logged");
}
