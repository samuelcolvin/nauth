//! The commands that call the admin API: the real binary against a real nauth, or against a server that answers wrongly.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use common::*;
use nauth::assertion::PrivateKey;
use nauth::ops::{Listing, NewCred, NewUser};
use serde_json::{Value, json};

const NO_CACHE: &str = "[lifetimes]\ncache = \"0s\"\n";

/// Runs `nauth` in `dir` with only these variables set.
async fn run(dir: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nauth"));
    command.args(args).current_dir(dir).env_clear().env("NO_COLOR", "1").envs(env.iter().copied());
    tokio::task::spawn_blocking(move || command.output().unwrap()).await.unwrap()
}

/// Runs a command that calls the admin API, with no configuration and no `NAUTH_SECRET`.
async fn remote(dir: &Path, args: &[&str]) -> Output {
    run(dir, &[], args).await
}

/// Runs `nauth admins` where `n`'s store and secret are.
async fn admins(n: &Nauth, dir: &Path, args: &[&str]) -> Output {
    let store = format!("file://{}", n.dir.path().join("store").display());
    let args = [&["--site-url", &n.origin, "--store", &store, "admins"], args].concat();
    run(dir, &[("NAUTH_SECRET", &n.env_secret)], &args).await
}

fn out(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

/// The JSON that a command which succeeded printed, with nothing on stderr.
#[track_caller]
fn printed(o: &Output) -> Value {
    assert!(o.status.success() && err(o).is_empty(), "{}{}", out(o), err(o));
    serde_json::from_str(&out(o)).unwrap_or_else(|e| panic!("{e}: {}", out(o)))
}

/// The text that a command which succeeded printed, with nothing on stderr.
#[track_caller]
fn said(o: &Output) -> String {
    assert!(o.status.success() && err(o).is_empty(), "{}{}", out(o), err(o));
    out(o).trim_end().to_string()
}

/// Checks that a command failed with nothing on stdout, and that its error has `text`.
#[track_caller]
fn refused(o: &Output, text: &str) {
    assert_eq!((o.status.code(), out(o).as_str()), (Some(1), ""), "{}", err(o));
    assert!(err(o).contains(text), "{}", err(o));
}

/// A nauth without a cache, and a directory with the key of an admin of it.
async fn with_key() -> (Nauth, tempfile::TempDir) {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let dir = tempfile::tempdir().unwrap();
    let o = admins(&n, dir.path(), &["add", "ops"]).await;
    assert!(o.status.success(), "{}", err(&o));
    (n, dir)
}

#[tokio::test]
async fn admins_add_writes_a_key_file() {
    let (n, dir) = with_key().await;
    let path = dir.path().join(".nauth_key.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let key: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!((&key["url"], &key["name"]), (&json!(n.origin), &json!("ops")));
    assert_eq!(key["admin_path"], "/auth/admin");
    let count = async || n.ops().list_clients().await.unwrap().len();

    // a file that is there is kept, and no admin is made for it
    let o = admins(&n, dir.path(), &["add", "second"]).await;
    refused(&o, ".nauth_key.json already exists");
    assert_eq!((std::fs::read_to_string(&path).unwrap(), count().await), (text, 1));
    // a name that is taken leaves no file
    let o = admins(&n, dir.path(), &["add", "ops", "--key-file", "other.json"]).await;
    refused(&o, "an admin named ops already exists");
    assert!(!dir.path().join("other.json").exists());
    let o = admins(&n, dir.path(), &["add", "x", "--key-file", "none/other.json"]).await;
    refused(&o, "cannot create none/other.json");
    // the access token would be sent without encryption
    let o = run(
        dir.path(),
        &[("NAUTH_SECRET", &n.env_secret)],
        &["--site-url", "http://app.example.com", "admins", "add", "x", "--key-file", "other.json"],
    )
    .await;
    refused(&o, "must be https");
    assert!(!dir.path().join("other.json").exists());
    assert_eq!(count().await, 1);

    // what is printed names the file and not the secret
    let o = admins(&n, dir.path(), &["add", "second", "--key-file", "other.json"]).await;
    let second: Value = serde_json::from_slice(&std::fs::read(dir.path().join("other.json")).unwrap()).unwrap();
    let id = second["client_id"].as_str().unwrap();
    assert_eq!(said(&o), format!("wrote the key of second ({id}) for {} to other.json", n.origin));
    // and with - only the key
    let third = printed(&admins(&n, dir.path(), &["add", "third", "--key-file", "-"]).await);
    assert!(!dir.path().join("-").exists());
    std::fs::write(dir.path().join("third.json"), third.to_string()).unwrap();
    for file in [".nauth_key.json", "other.json", "third.json"] {
        let o = remote(dir.path(), &["users", "list", "--key-file", file, "--json"]).await;
        assert_eq!((o.status.code(), out(&o).trim()), (Some(0), "[]"), "{file}: {}", err(&o));
        // only the last was written by something that does not know it is a secret
        assert_eq!(err(&o).contains("run chmod 600"), file == "third.json", "{}", err(&o));
    }

    let list = printed(&admins(&n, dir.path(), &["list", "--json"]).await);
    let names: Vec<_> = list.as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 3);
    let table = said(&admins(&n, dir.path(), &["list"]).await);
    assert!(table.starts_with("NAME") && table.contains(id), "{table}");
    // a removed admin's key stops working
    assert_eq!(said(&admins(&n, dir.path(), &["remove", "second"]).await), "removed second");
    let o = remote(dir.path(), &["--key-file", "other.json"]).await;
    assert!(!o.status.success(), "the flag belongs to the commands that use it");
    refused(&remote(dir.path(), &["users", "--key-file", "other.json", "list"]).await, "refused the key in other.json");
    n.shutdown().await;
}

/// Every command, with neither the configuration nor the secret. None leaves its access token in the store.
#[tokio::test]
async fn commands() {
    let (n, dir) = with_key().await;
    let dir = dir.path();
    let ops = n.ops();
    let email = "ada+x@example.com";
    let ada = printed(&remote(dir, &["users", "add", email, "--name", "Ada"]).await);
    assert_eq!((&ada["email"], &ada["name"], &ada["active"]), (&json!(email), &json!("Ada"), &json!(true)));
    let id = ada["id"].as_str().unwrap();
    assert_eq!(printed(&remote(dir, &["users", "add", "bob@example.com", "--inactive"]).await)["active"], false);
    refused(&remote(dir, &["users", "add", email]).await, "already exists");
    assert_eq!(printed(&remote(dir, &["users", "show", email]).await)["id"], id);
    let table = said(&remote(dir, &["users", "list"]).await);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 3, "{table}");
    assert!(lines[0].split_whitespace().eq(["ID", "EMAIL", "NAME", "ACTIVE", "CREATED"]), "{table}");
    assert!(lines[1].starts_with(&format!("{id}  {email}")) && lines[1].contains("  yes  "), "{table}");
    assert_eq!(printed(&remote(dir, &["users", "deactivate", email]).await)["active"], false);
    assert_eq!(printed(&remote(dir, &["users", "activate", email]).await)["active"], true);

    let token = printed(&remote(dir, &["tokens", "create", email, "--name", "ci", "--expires", "1d"]).await);
    let (key, token_id) = (token["key"].as_str().unwrap(), token["id"].as_str().unwrap());
    assert_eq!(token["expires"].as_i64().unwrap() - token["created"].as_i64().unwrap(), 86400);
    assert_eq!(client().get(n.url("/x")).bearer_auth(key).send().await.unwrap().status(), 200);
    let list = printed(&remote(dir, &["tokens", "list", "--user", email, "--json"]).await);
    assert_eq!((&list[0]["id"], list.as_array().unwrap().len()), (&json!(token_id), 1));
    let of_bob = printed(&remote(dir, &["tokens", "list", "--user", "bob@example.com", "--json", "--all"]).await);
    assert_eq!(of_bob, json!([]));
    assert_eq!(said(&remote(dir, &["tokens", "revoke", key]).await), format!("revoked {token_id}"));
    refused(&remote(dir, &["tokens", "revoke", token_id]).await, "no such key");

    let args = ["links", "create", email, "/doc", "--expires", "30m", "--prefix", "--method", "GET"];
    let link = printed(&remote(dir, &[&args[..], &["--data", r#"{"mode": "view"}"#]].concat()).await);
    let link_id = link["link"]["id"].as_str().unwrap();
    assert_eq!(client().get(link["url"].as_str().unwrap()).send().await.unwrap().status(), 200);
    assert_eq!((&link["link"]["prefix"], &link["link"]["methods"]), (&json!(true), &json!(["GET"])));
    assert_eq!(link["link"]["data"], json!({"mode": "view"}));
    refused(&remote(dir, &["links", "create", email, "/doc", "--data", "{"]).await, "--data: ");
    let table = said(&remote(dir, &["links", "list"]).await);
    assert!(table.contains(link_id) && table.contains("/doc"), "{table}");
    assert_eq!(said(&remote(dir, &["links", "revoke", link_id]).await), format!("revoked {link_id}"));

    let svc = printed(&remote(dir, &["clients", "add", "svc", "--links"]).await);
    assert_eq!(svc["scopes"], json!(["nauth:links"]));
    assert_eq!(printed(&remote(dir, &["clients", "add", "plain"]).await)["scopes"], json!([]));
    assert_eq!(printed(&remote(dir, &["clients", "add", "staff", "--users"]).await)["scopes"], json!(["nauth:users"]));
    let both = printed(&remote(dir, &["clients", "add", "both", "--users", "--links"]).await);
    assert_eq!(both["scopes"], json!(["nauth:links", "nauth:users"]));
    let client_id = svc["client_id"].as_str().unwrap();
    let table = said(&remote(dir, &["clients", "list"]).await);
    assert!(table.contains(client_id) && !table.contains("ops"), "{table}");
    assert_eq!(said(&remote(dir, &["clients", "remove", client_id]).await), format!("removed {client_id}"));
    let secret = svc["client_secret"].as_str().unwrap();
    refused(&remote(dir, &["clients", "remove", secret]).await, "not a client id");

    let cred = nauth::model::Cred { user_id: Some(id.into()), ..Default::default() };
    ops.issue(nauth::keys::Kind::Session, cred, None).await.unwrap();
    assert_eq!(printed(&remote(dir, &["sessions", "list", email, "--json"]).await)[0]["kind"], "session");
    assert!(said(&remote(dir, &["sessions", "list", email]).await).contains("session  "));
    assert_eq!(said(&remote(dir, &["sessions", "revoke", email]).await), "revoked 1");

    let kid = said(&remote(dir, &["keys", "rotate"]).await).strip_prefix("now signing with ").unwrap().to_string();
    assert!(!kid.is_empty() && said(&remote(dir, &["keys", "list"]).await).contains(&kid));
    assert_eq!(printed(&remote(dir, &["keys", "list", "--json"]).await).as_array().unwrap().len(), 2);

    assert_eq!(said(&remote(dir, &["users", "remove", email]).await), format!("removed {email}"));
    refused(&remote(dir, &["users", "show", email]).await, "not found");
    assert_eq!(ops.store.list("grants").await.unwrap(), Vec::<String>::new(), "an access token was left");
    n.shutdown().await;
}

#[tokio::test]
async fn pages() {
    let (n, dir) = with_key().await;
    let ops = n.ops();
    // one more than the API gives at once
    let total = 501;
    for i in 0..total {
        let email = format!("u{i}@example.com");
        ops.create_user(NewUser { email, active: true, ..NewUser::default() }).await.unwrap();
    }
    let rows = |o: &Output| out(o).lines().count() - 1;
    let first = remote(dir.path(), &["users", "list"]).await;
    assert_eq!((rows(&first), err(&first).trim()), (50, "page 1 of 11; use --page 2 or --all"));
    let last = remote(dir.path(), &["users", "list", "--page", "11"]).await;
    assert_eq!((rows(&last), err(&last).trim()), (1, "page 11 of 11"));
    let all = printed(&remote(dir.path(), &["users", "list", "--all", "--json"]).await);
    let mut emails: Vec<_> = all.as_array().unwrap().iter().map(|u| u["email"].to_string()).collect();
    emails.sort();
    emails.dedup();
    assert_eq!((all.as_array().unwrap().len(), emails.len()), (total, total));
    for args in [&["--page", "0"][..], &["--page", "1", "--all"]] {
        assert_eq!(remote(dir.path(), &[&["users", "list"], args].concat()).await.status.code(), Some(2), "{args:?}");
    }
    n.shutdown().await;
}

/// A client can register itself under any name, which must not reach the terminal as it is.
#[tokio::test]
async fn a_name_cannot_control_the_terminal() {
    let (n, dir) = with_key().await;
    n.ops().create_client("a\u{1b}[2Jb", vec![]).await.unwrap();
    assert!(said(&remote(dir.path(), &["clients", "list"]).await).contains("a\u{fffd}[2Jb"));
    let o = remote(dir.path(), &["clients", "list", "--json"]).await;
    assert!(!out(&o).contains('\u{1b}'));
    assert_eq!(printed(&o)[0]["name"], "a\u{1b}[2Jb");
    n.shutdown().await;
}

/// The key file has the paths, because the commands do not read `[paths]`.
#[tokio::test]
async fn paths_that_are_not_the_default() {
    let paths = "[paths]\nlogin = \"/signin\"\nadmin = \"/ops/api\"\n";
    let n = nauth_private(upstream().await, &format!("{NO_CACHE}{paths}")).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nauth.toml"), paths).unwrap();
    assert!(admins(&n, dir.path(), &["add", "ops"]).await.status.success());
    assert_eq!(printed(&remote(dir.path(), &["users", "list", "--json"]).await), json!([]));
    n.shutdown().await;
}

/// A flag that these commands would ignore is an error, and `NAUTH_CONFIG` is not.
#[tokio::test]
async fn configuration_is_not_read() {
    let (n, dir) = with_key().await;
    for (flag, value) in
        [("--store", "file:///tmp/x"), ("--config", "x.toml"), ("--site-url", "https://x.example.com"), ("-e", "x.env")]
    {
        let long = if flag == "-e" { "--env-file" } else { flag };
        refused(&remote(dir.path(), &[flag, value, "users", "list"]).await, &format!("{long} has no effect"));
        refused(&remote(dir.path(), &["users", "list", flag, value]).await, &format!("{long} has no effect"));
    }
    let o = run(dir.path(), &[("NAUTH_CONFIG", "missing.toml")], &["users", "list", "--json"]).await;
    assert_eq!(printed(&o), json!([]));
    n.shutdown().await;
}

#[tokio::test]
async fn key_files_that_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".nauth_key.json");
    let list = async || remote(dir.path(), &["users", "list"]).await;
    refused(&list().await, "there is no admin key at .nauth_key.json; create one with `nauth admins add NAME`");
    let key = json!({
        "url": "https://app.example.com", "admin_path": "/auth/admin", "name": "ops",
        "client_id": "nauth_client_x", "private_key": PEM.as_str(),
    });
    let with = |field: &str, value: &str| {
        let mut key = key.clone();
        key[field] = json!(value);
        key.to_string()
    };
    for (text, want) in [
        (String::new(), "is not an admin key"),
        (with("other", "x"), "is not an admin key"),
        (with("private_key", "x").replace("\"x\"", "[\"zzqq\"]"), "is not an admin key"),
        (with("private_key", "zzqq"), "private_key is not a PEM private key"),
        (with("url", "http://app.example.com"), "must be https"),
        (with("url", "https://app.example.com/x"), "must be an origin"),
        (with("admin_path", "@evil.example.com"), "is not a path"),
        // the files of an earlier version had this
        (with("oauth_path", "/auth/login/oauth"), "is not an admin key"),
        (with("admin_path", "/a/../b"), "is not a path"),
        (with("admin_path", "/a?b"), "is not a path"),
    ] {
        std::fs::write(&path, &text).unwrap();
        let o = list().await;
        refused(&o, want);
        assert!(!err(&o).contains("zzqq"), "{}", err(&o));
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    refused(&list().await, "cannot read .nauth_key.json");
}

/// The method and URL of each request that a [`fake`] server got.
type Seen = Arc<Mutex<Vec<String>>>;

/// A server that gives an access token and answers everything else with `answer`, and a directory with a key for it.
async fn fake<F>(answer: F) -> (Seen, tempfile::TempDir)
where
    F: Fn(&str) -> axum::response::Response + Clone + Send + Sync + 'static,
{
    let seen = Seen::default();
    let requests = seen.clone();
    let app = Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
        let request = format!("{method} {uri}");
        requests.lock().unwrap().push(request.clone());
        let r = match request.as_str() {
            "POST /a/token" => axum::Json(json!({"access_token": "t", "expires_in": 3600})).into_response(),
            "DELETE /a/token" => StatusCode::NO_CONTENT.into_response(),
            _ => answer(&request),
        };
        std::future::ready(r)
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), &url, "/a");
    (seen, dir)
}

/// The private key in the key files that [`write_key`] makes.
static PEM: LazyLock<String> = LazyLock::new(|| PrivateKey::generate().unwrap().to_pem().unwrap().to_string());

/// Writes a key file that only its owner can read.
fn write_key(dir: &Path, url: &str, admin_path: &str) {
    let key = json!({
        "url": url, "admin_path": admin_path, "name": "ops", "client_id": "c",
        "private_key": PEM.as_str(),
    });
    let path = dir.join(".nauth_key.json");
    std::fs::write(&path, key.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A whole key is in no URL: its id is taken out before the request, and what is not a key or an id is not sent.
#[tokio::test]
async fn a_secret_is_not_sent_in_a_url() {
    let (seen, dir) = fake(|_| StatusCode::NO_CONTENT.into_response()).await;
    let secrets = nauth::crypto::Secrets::new(SECRET).unwrap();
    let key = |kind| nauth::keys::Key::generate(kind, &secrets).unwrap();
    let (token, link) = (key(nauth::keys::Kind::Token), key(nauth::keys::Kind::Link));
    assert!(remote(dir.path(), &["tokens", "revoke", &token.reveal()]).await.status.success());
    assert!(remote(dir.path(), &["links", "revoke", &link.reveal()]).await.status.success());
    let sent = std::mem::take(&mut *seen.lock().unwrap());
    let want = [format!("DELETE /a/tokens/{}", token.id), format!("DELETE /a/links/{}", link.id)];
    let around = |request: &str| ["POST /a/token".to_string(), request.to_string(), "DELETE /a/token".to_string()];
    assert_eq!(sent, [around(&want[0]), around(&want[1])].concat());

    let cut = &token.reveal()[..80];
    for args in [
        ["tokens", "revoke", &link.reveal()],
        ["tokens", "revoke", cut],
        ["tokens", "revoke", "../users"],
        ["tokens", "revoke", ""],
        ["clients", "remove", "../users"],
    ] {
        let o = remote(dir.path(), &args).await;
        refused(&o, "that is not");
        assert!(!err(&o).contains(args[2]) || args[2].is_empty(), "{}", err(&o));
    }
    // the token is revoked although the command failed
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent, ["POST /a/token", "DELETE /a/token"].repeat(5));
}

/// When a later part of the listing fails, or does not come after the one before it, nothing is printed.
#[tokio::test]
async fn a_listing_is_printed_whole_or_not_at_all() {
    let part = |id: &str, next: &str| axum::Json(json!({"items": [{"id": id}], "next": next})).into_response();
    let (seen, dir) = fake(move |request| {
        if request.ends_with("after=") {
            part("a", "a")
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "internal error"}))).into_response()
        }
    })
    .await;
    refused(&remote(dir.path(), &["users", "list", "--all"]).await, "internal error");
    assert!(seen.lock().unwrap().contains(&"GET /a/users?limit=500&after=a".to_string()));
    let (_, dir) = fake(move |_| part("a", "a")).await;
    refused(&remote(dir.path(), &["users", "list", "--all"]).await, "not as nauth's admin API does");
}

#[tokio::test]
async fn answers_that_are_not_nauths() {
    let html = || (StatusCode::BAD_GATEWAY, "<html>").into_response();
    let (_, dir) = fake(move |_| html()).await;
    let o = remote(dir.path(), &["users", "list"]).await;
    refused(&o, "answered 502 Bad Gateway, and not as nauth's admin API does");
    // an older nauth without the endpoint, one that lists without pages, and a page that is no page
    for (status, body) in [(StatusCode::NOT_FOUND, json!({})), (StatusCode::OK, json!([])), (StatusCode::OK, json!({}))]
    {
        let answer = move |_: &str| (status, axum::Json(body.clone())).into_response();
        let (_, dir) = fake(answer).await;
        for args in [&["users", "list"][..], &["users", "list", "--all"]] {
            refused(&remote(dir.path(), args).await, "not as nauth's admin API does");
        }
    }
    // a redirect is not followed, since the token would go with it
    let (seen, dir) = fake(|_| axum::response::Redirect::temporary("/a/elsewhere").into_response()).await;
    refused(&remote(dir.path(), &["users", "list"]).await, "answered 307");
    assert!(!seen.lock().unwrap().iter().any(|r| r.contains("elsewhere")));

    // the token endpoint: not there, and no server at all
    let key = std::fs::read_to_string(dir.path().join(".nauth_key.json")).unwrap();
    let url = serde_json::from_str::<Value>(&key).unwrap()["url"].as_str().unwrap().to_string();
    write_key(dir.path(), &url, "/p");
    refused(&remote(dir.path(), &["users", "list"]).await, "answered 307");
    write_key(dir.path(), "http://127.0.0.1:1", "/a");
    let o = remote(dir.path(), &["users", "remove", "a@b.com"]).await;
    refused(&o, "http://127.0.0.1:1: ");
    assert!(!err(&o).contains("may have been made"), "{}", err(&o));
}

/// The name of an admin and the path of the key are printed without the characters that control a terminal.
#[tokio::test]
async fn admins_add_prints_no_control_characters() {
    let (n, dir) = with_key().await;
    let o = admins(&n, dir.path(), &["add", "a\u{1b}[31mb", "--key-file", "k\u{1b}[2J.json"]).await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).starts_with("wrote the key of a") && !out(&o).contains('\u{1b}'), "{:?}", out(&o));
}

/// Only a 200 with a token and no error is a token.
#[tokio::test]
async fn answers_of_the_token_endpoint() {
    for (status, body, want) in [
        (200, json!({}), "answered 200 OK, and not as nauth's admin API does"),
        (500, json!({"access_token": "t"}), "answered 500 Internal Server Error, and not as"),
        (200, json!({"access_token": "t", "error": "server_error"}), "gave no access token: \"server_error\""),
        (503, json!({"error": "temporarily_unavailable"}), "gave no access token: \"temporarily_unavailable\""),
        (401, json!({"error": "invalid_client"}), "refused the key in .nauth_key.json"),
        (400, json!({"error": "unauthorized_client"}), "refused the key in .nauth_key.json"),
    ] {
        let answer = move |_: &str| (StatusCode::from_u16(status).unwrap(), axum::Json(body.clone())).into_response();
        let (seen, dir) = fake(answer).await;
        let key = std::fs::read_to_string(dir.path().join(".nauth_key.json")).unwrap();
        let url = serde_json::from_str::<Value>(&key).unwrap()["url"].as_str().unwrap().to_string();
        // the fake server gives a token only under /a
        write_key(dir.path(), &url, "/p");
        refused(&remote(dir.path(), &["users", "list"]).await, want);
        assert_eq!(*seen.lock().unwrap(), ["POST /p/token"], "{want}");
    }
}

/// A connection that closes without an answer leaves it open whether the change was made. A read changes nothing.
#[tokio::test]
async fn no_answer_to_a_change() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let len = stream.read(&mut request).await.unwrap();
            if request[..len].starts_with(b"POST /a/token") {
                let head = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 21\r\n\r\n";
                stream.write_all(format!("{head}{{\"access_token\": \"t\"}}").as_bytes()).await.unwrap();
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), &url, "/a");
    let o = remote(dir.path(), &["users", "remove", "a@b.com"]).await;
    refused(&o, "the change may have been made");
    assert!(err(&o).contains("the access token of this command was not revoked"), "{}", err(&o));
    let o = remote(dir.path(), &["users", "list"]).await;
    assert!(!o.status.success() && !err(&o).contains("may have been made"), "{}", err(&o));
    let o = remote(dir.path(), &["clients", "add", "x", "--private-key", "x.pem"]).await;
    refused(&o, "the key is kept in x.pem");
    assert!(PrivateKey::from_pem(&std::fs::read_to_string(dir.path().join("x.pem")).unwrap()).is_ok());
}

/// The commands use the running nauth, so what they revoke stops working there at once although it is cached.
#[tokio::test]
async fn a_revocation_reaches_the_cache() {
    let n = nauth_private(upstream().await, "").await;
    let dir = tempfile::tempdir().unwrap();
    assert!(admins(&n, dir.path(), &["add", "ops"]).await.status.success());
    let ops = n.ops();
    ops.create_user(NewUser { email: "ada@example.com".into(), active: true, ..NewUser::default() }).await.unwrap();
    let key = ops.create_cred("ada@example.com", NewCred::Token { name: "ci", ttl: None }).await.unwrap().key;
    let status = async || client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status();
    assert_eq!(status().await, 200);
    assert!(remote(dir.path(), &["tokens", "revoke", &key]).await.status.success());
    assert_eq!(status().await, 401);
    let left = ops.list_creds(nauth::keys::Kind::Token, None, &Listing::default()).await.unwrap();
    assert!(left.items.is_empty());
    n.shutdown().await;
}

/// A key file that names another server gives that server nothing it can use: the assertion it gets is refused by the
/// nauth that the key is for.
#[tokio::test]
async fn a_wrong_server_gets_nothing_to_use() {
    let (n, dir) = with_key().await;
    let got = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let forms = got.clone();
    let app = Router::new().fallback(move |headers: axum::http::HeaderMap, body: String| {
        forms.lock().unwrap().push((format!("{headers:?}"), body));
        std::future::ready((StatusCode::UNAUTHORIZED, axum::Json(json!({"error": "invalid_client"}))))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let path = dir.path().join(".nauth_key.json");
    let mut key: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    key["url"] = json!(url);
    std::fs::write(&path, key.to_string()).unwrap();
    refused(&remote(dir.path(), &["users", "list"]).await, "refused the key in .nauth_key.json");

    let (headers, form) = got.lock().unwrap().pop().unwrap();
    assert!(!headers.contains("authorization") && !form.contains("PRIVATE"), "{headers} {form}");
    let replayed = client()
        .post(n.url("/auth/admin/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .unwrap();
    assert_eq!(replayed.status(), 401);
    n.shutdown().await;
}

/// `clients add --private-key` writes a PEM file whose key gets a token, and the client has no secret.
#[tokio::test]
async fn a_client_with_a_private_key() {
    let (n, dir) = with_key().await;
    let add = async |name: &str, file: &str| {
        remote(dir.path(), &["clients", "add", name, "--links", "--private-key", file]).await
    };
    let o = add("app", "app.pem").await;
    assert!(!out(&o).contains("PRIVATE"));
    let made = printed(&o);
    assert_eq!((made.get("client_secret"), &made["scopes"]), (None, &json!(["nauth:links"])));
    let path = dir.path().join("app.pem");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let key = PrivateKey::from_pem(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let token = token_with_key(&n, made["client_id"].as_str().unwrap(), &key).await;
    assert!(token.starts_with("nauth_admin_"), "{token}");

    // no client is made when the file cannot be, and no file is left when the client cannot be
    let clients = async || n.ops().list_clients().await.unwrap().len();
    let before = clients().await;
    refused(&add("second", "app.pem").await, "app.pem already exists");
    refused(&add(" ", "other.pem").await, "a client needs a name");
    assert!(!dir.path().join("other.pem").exists());
    assert_eq!(clients().await, before);

    // the API takes only a key that cannot be forged
    let mut public = json!(key.public());
    public["e"] = json!("AQ");
    let admin_key: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join(".nauth_key.json")).unwrap()).unwrap();
    let admin = PrivateKey::from_pem(admin_key["private_key"].as_str().unwrap()).unwrap();
    let token = token_with_key(&n, admin_key["client_id"].as_str().unwrap(), &admin).await;
    let r = client()
        .post(n.url("/auth/admin/clients"))
        .bearer_auth(token)
        .json(&json!({"name": "x", "public_key": public}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(clients().await, before);
    n.shutdown().await;
}

/// What a server answers with, and the name of a removed admin, cannot control the terminal either.
#[tokio::test]
async fn answers_cannot_control_the_terminal() {
    const TEXT: &str = "a\u{1b}]52;c;eA==\u{7}\u{9b}2J\u{202e}b\nc";
    let (_, dir) = fake(|request| {
        let (status, body) = match request {
            "POST /a/keys/rotate" => (StatusCode::OK, json!({"kid": TEXT})),
            "DELETE /a/sessions?user=x" => (StatusCode::OK, json!({"revoked": TEXT})),
            _ => (StatusCode::BAD_REQUEST, json!({"error": TEXT})),
        };
        (status, axum::Json(body)).into_response()
    })
    .await;
    let clean = "a\u{fffd}]52;c;eA==\u{fffd}\u{fffd}2J\u{fffd}b\u{fffd}c";
    refused(&remote(dir.path(), &["users", "show", "x"]).await, clean);
    assert_eq!(said(&remote(dir.path(), &["keys", "rotate"]).await), format!("now signing with {clean}"));
    let revoked = said(&remote(dir.path(), &["sessions", "revoke", "x"]).await);
    assert!(!revoked.contains(|c: char| c.is_control() || c == '\u{202e}'), "{revoked:?}");

    let n = nauth_private(upstream().await, NO_CACHE).await;
    admin(&n, "a\u{1b}[2Jb").await;
    assert_eq!(said(&admins(&n, dir.path(), &["remove", "a\u{1b}[2Jb"]).await), "removed a\u{fffd}[2Jb");
    // the error has the argument in it
    refused(&admins(&n, dir.path(), &["remove", "a\u{1b}[2Jb"]).await, "a\u{fffd}[2Jb");
    n.shutdown().await;
}

/// The private key is kept when the client may have been created, and deleted when the server says that it was not.
#[tokio::test]
async fn a_key_is_kept_when_its_client_may_exist() {
    for (status, body, kept) in [
        (500, "{\"error\": \"internal error\"}", true),
        (502, "<html>", true),
        (502, "{}", true),
        (400, "{\"error\": \"no\"}", false),
    ] {
        let (_, dir) = fake(move |_| (StatusCode::from_u16(status).unwrap(), body).into_response()).await;
        let o = remote(dir.path(), &["clients", "add", "x", "--private-key", "x.pem"]).await;
        refused(&o, if kept { "the key is kept in x.pem" } else { "ERROR: no\n" });
        assert_eq!(dir.path().join("x.pem").exists(), kept, "{status} {body}");
        // without a key there is none to mention
        let o = remote(dir.path(), &["clients", "add", "x"]).await;
        assert!(!o.status.success() && !err(&o).contains("the key is kept"), "{}", err(&o));
    }
}
