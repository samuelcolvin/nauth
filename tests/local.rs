//! The listener on loopback that nauth gives the processes of `upstream.command`: what it serves, and when it stops.

use crate::common;
use crate::proxy::{child_command, wait_json};

use std::time::Duration;

use common::*;
use nauth::admin::admins::Access;
use nauth::admin::signing::PrivateKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The addresses of the JWKS and the admin API that nauth gave the application.
async fn given(n: &Nauth) -> (String, String) {
    let env = wait_json(&n.url("/public/x")).await["env"].take();
    (env["NAUTH_JWKS_URL"].as_str().unwrap().into(), env["NAUTH_ADMIN_URL"].as_str().unwrap().into())
}

/// The status of a `GET`, with this bearer credential if there is one.
async fn status(url: &str, bearer: Option<&str>) -> u16 {
    let request = client().get(url);
    let request = if let Some(bearer) = bearer { request.bearer_auth(bearer) } else { request };
    request.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn serves_the_jwks_and_the_admin_api_and_nothing_else() {
    let n = nauth(&child_command(), "").await;
    let (jwks, api) = given(&n).await;
    let local = jwks.strip_suffix("/.well-known/jwks.json").unwrap();
    assert_eq!(api, format!("{local}/auth/admin"));
    assert!(local.starts_with("http://127.0.0.1:") && local != n.origin, "{local}");

    let keys: Value = client().get(&jwks).send().await.unwrap().json().await.unwrap();
    let public: Value = client().get(n.url("/.well-known/jwks.json")).send().await.unwrap().json().await.unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    assert_eq!(keys, public);

    // an address on this machine allows nothing: the admin API needs the JWT of an admin, signed for the site's API
    let users = format!("{api}/users");
    let root = admin(&n, "root", Access::ReadWrite).await;
    assert_eq!(status(&users, None).await, 401);
    let stranger = PrivateKey::generate().unwrap().sign(&root.id, &root.api, nauth::clock::now()).unwrap();
    assert_eq!(status(&users, Some(&stranger)).await, 401);
    let for_local = root.key.sign(&root.id, &api, nauth::clock::now()).unwrap();
    assert_eq!(status(&users, Some(&for_local)).await, 401);
    assert_eq!(status(&users, Some(&root.jwt())).await, 200);
    let invite = |jwt: String| client().post(format!("{api}/invitations")).bearer_auth(jwt).json(&json!({"uses": 1}));
    let invited = invite(root.jwt()).send().await.unwrap();
    assert_eq!(invited.status(), 201);
    // the link is for a person, so it is on the site
    let invited: Value = invited.json().await.unwrap();
    assert!(invited["url"].as_str().unwrap().starts_with(&n.origin), "{invited}");
    let reader = admin(&n, "reader", Access::ReadOnly).await;
    assert_eq!(status(&users, Some(&reader.jwt())).await, 200);
    assert_eq!(invite(reader.jwt()).send().await.unwrap().status(), 403);

    // `site.access` opens every path, and none of them reaches the application from here
    for path in [
        "/",
        "/public/x",
        "/auth/login",
        "/auth/login/oauth/token",
        "/auth/logout",
        "/auth/static/nauth.css",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource",
    ] {
        assert_eq!(status(&format!("{local}{path}"), Some(&root.jwt())).await, 404, "{path}");
    }
    assert_eq!(status(&format!("{local}/auth//admin/users"), Some(&root.jwt())).await, 400);
    n.shutdown().await;
}

/// With `upstream.behind_proxy` the site refuses this machine, and the local listener does not.
#[tokio::test]
async fn answers_behind_a_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("urls");
    // the site answers nobody here, so the application writes down what it was given; `mv` makes the file whole at once
    let script =
        format!("echo $NAUTH_JWKS_URL $NAUTH_ADMIN_URL > '{0}.new'; mv '{0}.new' '{0}'; exec sleep 60", file.display());
    let front = "behind_proxy = \"x-forwarded-for\"\nproxy_addresses = [\"10.0.0.0/8\"]";
    let n = nauth(&format!("command = [\"sh\", \"-c\", \"{script}\"]\n{front}"), "").await;
    while !file.exists() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let urls = std::fs::read_to_string(&file).unwrap();
    let (jwks, api) = urls.trim().split_once(' ').unwrap();
    let root = admin(&n, "root", Access::ReadOnly).await;
    assert_eq!(status(&n.url("/.well-known/jwks.json"), None).await, 403);
    assert_eq!(status(&n.url("/auth/admin/users"), Some(&root.jwt())).await, 403);
    assert_eq!(status(jwks, None).await, 200);
    assert_eq!(status(&format!("{api}/users"), Some(&root.jwt())).await, 200);
    n.shutdown().await;
}

/// The application can call nauth while it answers a request: when the site has no place left, and after nauth was told
/// to stop.
#[tokio::test]
async fn answers_while_the_application_finishes_a_request() {
    let n = nauth(&child_command(), "[limits]\nconcurrency = 1\n").await;
    let (jwks, _) = given(&n).await;
    let url = n.url("/slow");
    let slow = tokio::spawn(async move { status(&url, None).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(status(&n.url("/public/x"), None).await, 503);
    assert_eq!(status(&jwks, None).await, 200);
    n.stop.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(tokio::net::TcpStream::connect(n.addr).await.is_err(), "the site still accepts connections");
    assert_eq!(status(&jwks, None).await, 200);
    assert!(!slow.is_finished());
    assert_eq!(slow.await.unwrap(), 200);
    n.shutdown().await;
    assert!(client().get(&jwks).send().await.is_err(), "the local listener outlived the application");
}

/// `limits.concurrency` also limits the requests to the local listener, whose places the site does not use.
#[tokio::test]
async fn has_a_limit_of_its_own() {
    let n = nauth(&child_command(), "[limits]\nconcurrency = 1\n").await;
    let (jwks, api) = given(&n).await;
    let root = admin(&n, "root", Access::ReadWrite).await;
    let (host, path) = api.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let body = json!({"uses": 1}).to_string();
    let request = format!(
        "POST /{path}/invitations HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        root.jwt(),
        body.len()
    );
    let mut held = tokio::net::TcpStream::connect(host).await.unwrap();
    held.write_all(request.as_bytes()).await.unwrap();
    // nauth sends this when it starts to read the body, so the request has the only place until the body arrives
    let mut started = [0; 25];
    held.read_exact(&mut started).await.unwrap();
    assert_eq!(&started, b"HTTP/1.1 100 Continue\r\n\r\n");

    assert_eq!(status(&jwks, None).await, 503);
    assert_eq!(status(&n.url("/public/x"), None).await, 200);

    held.write_all(body.as_bytes()).await.unwrap();
    let mut answer = String::new();
    held.read_to_string(&mut answer).await.unwrap();
    assert!(status_line(&answer).contains("201"), "{answer}");
    // the place is free again
    assert_eq!(status(&jwks, None).await, 200);
    n.shutdown().await;
}
