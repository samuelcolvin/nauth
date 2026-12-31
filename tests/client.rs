//! The commands that call the admin API: the real binary against a real nauth, or against a server that answers
//! wrongly.

use crate::common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use common::*;
use nauth::admin::admins::Access;
use nauth::admin::signing::PrivateKey;
use nauth::gateway::keys::Kind;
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
async fn admins_command(n: &Nauth, dir: &Path, args: &[&str]) -> Output {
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
    let o = admins_command(&n, dir.path(), &["add", "ops"]).await;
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
    let count = async || admins(&n.ops()).list().await.unwrap().len();

    // a file that is there is kept, and no admin is made for it
    let o = admins_command(&n, dir.path(), &["add", "second"]).await;
    refused(&o, ".nauth_key.json already exists");
    assert_eq!((std::fs::read_to_string(&path).unwrap(), count().await), (text, 1));
    // a name that is taken leaves no file
    let o = admins_command(&n, dir.path(), &["add", "ops", "--key-file", "other.json"]).await;
    refused(&o, "an admin named ops already exists");
    assert!(!dir.path().join("other.json").exists());
    let o = admins_command(&n, dir.path(), &["add", "x", "--key-file", "none/other.json"]).await;
    refused(&o, "cannot create none/other.json");
    // the requests of the admin would be sent without encryption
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
    let o = admins_command(&n, dir.path(), &["add", "second", "--key-file", "other.json"]).await;
    let second: Value = serde_json::from_slice(&std::fs::read(dir.path().join("other.json")).unwrap()).unwrap();
    let id = second["id"].as_str().unwrap();
    assert_eq!(said(&o), format!("wrote the key of second ({id}) for {} to other.json", n.origin));
    // and with - only the key
    let third = printed(&admins_command(&n, dir.path(), &["add", "third", "--key-file", "-"]).await);
    assert!(!dir.path().join("-").exists());
    std::fs::write(dir.path().join("third.json"), third.to_string()).unwrap();
    for file in [".nauth_key.json", "other.json", "third.json"] {
        let o = remote(dir.path(), &["users", "list", "--key-file", file, "--json"]).await;
        assert_eq!((o.status.code(), out(&o).trim()), (Some(0), "[]"), "{file}: {}", err(&o));
        // only the last was written by something that does not know it is a secret
        assert_eq!(err(&o).contains("run chmod 600"), file == "third.json", "{}", err(&o));
    }

    let list = printed(&admins_command(&n, dir.path(), &["list", "--json"]).await);
    let names: Vec<_> = list.as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 3);
    assert_eq!(list[0]["access"], "read-write");
    let table = said(&admins_command(&n, dir.path(), &["list"]).await);
    assert!(table.starts_with("NAME") && table.contains(id), "{table}");
    // a removed admin's key stops working
    assert_eq!(said(&admins_command(&n, dir.path(), &["remove", "second"]).await), "removed second");
    let o = remote(dir.path(), &["--key-file", "other.json"]).await;
    assert!(!o.status.success(), "the flag belongs to the commands that use it");
    refused(&remote(dir.path(), &["users", "--key-file", "other.json", "list"]).await, "refused the key in other.json");
    n.shutdown().await;
}

/// Every command, with neither the configuration nor the secret. None leaves anything of its own in the store.
#[tokio::test]
async fn commands() {
    let (n, dir) = with_key().await;
    let dir = dir.path();
    let ops = n.ops();
    let id = ops.create_user(new_github_user("ada@example.com")).await.unwrap().id;
    let bob = ops.create_user(new_user("bob@example.com")).await.unwrap().id;
    let (id, bob) = (id.as_str(), bob.as_str());
    assert_eq!(remote(dir, &["users", "add", "eve"]).await.status.code(), Some(2), "only a sign-in adds a user");
    assert_eq!(printed(&remote(dir, &["users", "show", id]).await)["id"], id);
    let table = said(&remote(dir, &["users", "list"]).await);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 3, "{table}");
    assert!(lines[0].split_whitespace().eq(["ID", "PROVIDER", "EMAIL", "NAME", "ACTIVE", "CREATED"]), "{table}");
    let row = lines.iter().find(|line| line.starts_with(id)).unwrap();
    assert!(row.contains("  github  ") && row.contains("  yes  "), "{table}");

    refused(&remote(dir, &["users", "show", "ada@example.com"]).await, "is not a user's id");
    assert_eq!(printed(&remote(dir, &["users", "deactivate", id]).await)["active"], false);
    assert_eq!(printed(&remote(dir, &["users", "activate", id]).await)["active"], true);

    let made = printed(&remote(dir, &["tokens", "create", id, "--name", "ci", "--expires", "1d"]).await);
    let (key, token) = (made["key"].as_str().unwrap(), &made["token"]);
    let token_id = token["id"].as_str().unwrap();
    assert_eq!(token["expires"].as_i64().unwrap() - token["created"].as_i64().unwrap(), 86400);
    assert_eq!(client().get(n.url("/x")).bearer_auth(key).send().await.unwrap().status(), 200);
    let list = printed(&remote(dir, &["tokens", "list", "--user", id, "--json"]).await);
    assert_eq!((&list[0]["id"], list.as_array().unwrap().len()), (&json!(token_id), 1));
    let of_bob = printed(&remote(dir, &["tokens", "list", "--user", bob, "--json", "--all"]).await);
    assert_eq!(of_bob, json!([]));
    assert_eq!(said(&remote(dir, &["tokens", "revoke", key]).await), format!("revoked {token_id}"));
    refused(&remote(dir, &["tokens", "revoke", token_id]).await, "nothing has this id");

    let args = ["tokens", "create", id, "--link", "/doc", "--expires", "30m", "--path", "/doc", "--path", "/img/*"];
    let link = printed(&remote(dir, &[&args[..], &["--data", r#"{"mode": "view"}"#]].concat()).await);
    let (link, url) = (&link["token"], link["url"].as_str().unwrap());
    let link_id = link["id"].as_str().unwrap();
    for (url, want) in [(url.to_string(), 200), (url.replace("/doc", "/img/a"), 200), (url.replace("/doc", "/b"), 401)]
    {
        assert_eq!(client().get(&url).send().await.unwrap().status(), want, "{url}");
    }
    assert_eq!((&link["paths"], &link["send"]), (&json!(["/doc", "/img/*"]), &json!("url")));
    assert_eq!(link["data"], json!({"mode": "view"}));
    refused(&remote(dir, &["tokens", "create", id, "--link", "/doc", "--data", "{"]).await, "--data: ");
    let table = said(&remote(dir, &["tokens", "list"]).await);
    assert!(table.contains(link_id) && table.contains("/img/*") && table.contains("  ops  "), "{table}");
    assert_eq!(said(&remote(dir, &["tokens", "revoke", link_id]).await), format!("revoked {link_id}"));

    let made = printed(&remote(dir, &["invitations", "create"]).await);
    let (invitation, url) = (&made["invitation"], made["url"].as_str().unwrap());
    let invitation_id = invitation["id"].as_str().unwrap();
    assert_eq!((&invitation["uses"], &invitation["used"], &invitation["used_by"]), (&json!(1), &json!(0), &json!([])));
    assert_eq!(invitation["expires"].as_i64().unwrap() - invitation["created"].as_i64().unwrap(), 7 * 86400);
    assert!(url.starts_with(&n.url("/auth/login?invitation=nauth_invitation_")), "{url}");
    let made = printed(&remote(dir, &["invitations", "create", "--uses", "100", "--expires", "12h"]).await);
    assert_eq!(made["invitation"]["uses"], 100);
    for uses in ["0", "-1", "101", "99999999999"] {
        let o = remote(dir, &["invitations", "create", "--uses", uses]).await;
        assert!(o.status.code() == Some(2) && err(&o).contains("is not in 1..=100"), "{uses}: {}", err(&o));
    }
    refused(&remote(dir, &["invitations", "create", "--expires", "0d"]).await, "must be more than zero");
    let key = nauth::gateway::keys::Key::parse(url.split_once("invitation=").unwrap().1).unwrap();
    assert!(nauth::gateway::credentials::take_use(&ops, &key, "google:7", None).await.unwrap());
    let o = remote(dir, &["invitations", "list"]).await;
    let table = said(&o);
    let row = table.lines().find(|line| line.starts_with(invitation_id)).unwrap();
    assert!(table.starts_with("ID") && row.contains("  1     1     google:7  ops  "), "{table}");
    assert!(!table.contains(key.secret.as_str()));
    // the whole key, of which only the id is sent
    let whole = key.reveal();
    assert_eq!(said(&remote(dir, &["invitations", "revoke", &whole]).await), format!("revoked {invitation_id}"));
    refused(&remote(dir, &["invitations", "revoke", invitation_id]).await, "nothing has this id");
    assert_eq!(printed(&remote(dir, &["invitations", "list", "--json"]).await).as_array().unwrap().len(), 1);

    let app = new_app(&ops, "an app").await.client_id;
    let session = issue(&ops, Kind::Session, id, "", None).await;
    let access = issue(&ops, Kind::Access, id, &app, None).await;
    for args in [&["sessions", "list", id][..], &["sessions", "list"], &["sessions", "list", "--all"]] {
        let shown = printed(&remote(dir, &[args, &["--json"]].concat()).await);
        let mut kinds: Vec<_> = shown.as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
        kinds.sort_unstable();
        assert_eq!(kinds, ["grant", "session"], "{args:?}");
        let table = said(&remote(dir, args).await);
        assert!(table.contains(id) && table.contains("an app") && table.contains(session.id.as_str()), "{table}");
    }
    let ended = remote(dir, &["sessions", "revoke", "--id", access.owner()]).await;
    assert_eq!(said(&ended), format!("revoked {}", access.owner()));
    refused(&remote(dir, &["sessions", "revoke", "--id", "../users"]).await, "not an id");
    // one or the other, so that a mistake does not end every session
    for args in [&["sessions", "revoke"][..], &["sessions", "revoke", id, "--id", &session.id]] {
        assert_eq!(remote(dir, args).await.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(said(&remote(dir, &["sessions", "revoke", id]).await), "revoked 1");

    let kid = said(&remote(dir, &["keys", "rotate"]).await).strip_prefix("now signing with ").unwrap().to_string();
    assert!(!kid.is_empty() && said(&remote(dir, &["keys", "list"]).await).contains(&kid));
    assert_eq!(printed(&remote(dir, &["keys", "list", "--json"]).await).as_array().unwrap().len(), 2);

    assert_eq!(said(&remote(dir, &["users", "remove", id]).await), format!("removed {id}"));
    refused(&remote(dir, &["users", "show", id]).await, "not found");
    for left in ["tokens", "grants"] {
        assert_eq!(ops.store.list(left).await.unwrap(), Vec::<String>::new(), "{left}");
    }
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
        ops.create_user(new_user(&email)).await.unwrap();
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
    let ops = n.ops();
    let ada = new_user("ada@example.com");
    let id = ops.create_user(ada).await.unwrap().id;
    let app = new_app(&ops, "a\u{1b}[2Jb").await.client_id;
    issue(&ops, Kind::Access, &id, &app, None).await;
    assert!(said(&remote(dir.path(), &["sessions", "list"]).await).contains("a\u{fffd}[2Jb"));
    let o = remote(dir.path(), &["sessions", "list", "--json"]).await;
    assert!(!out(&o).contains('\u{1b}'));
    assert_eq!(printed(&o)[0]["app_name"], "a\u{1b}[2Jb");
    n.shutdown().await;
}

/// The key file has the path of the admin API, because the commands do not read `[paths]`.
#[tokio::test]
async fn paths_that_are_not_the_default() {
    let paths = "[paths]\nprefix = \"/ops/sso\"\n";
    let n = nauth_private(upstream().await, &format!("{NO_CACHE}{paths}")).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nauth.toml"), paths).unwrap();
    assert!(admins_command(&n, dir.path(), &["add", "ops"]).await.status.success());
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
        "id": "x1", "private_key": PEM.as_str(),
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
        (with("client_id", "nauth_client_x"), "is not an admin key"),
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

/// A server that answers every request with `answer`, and a directory with a key for it.
async fn fake<F>(answer: F) -> (Seen, tempfile::TempDir)
where
    F: Fn(&str) -> axum::response::Response + Clone + Send + Sync + 'static,
{
    let seen = Seen::default();
    let requests = seen.clone();
    let app = Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
        let request = format!("{method} {uri}");
        requests.lock().unwrap().push(request.clone());
        std::future::ready(answer(&request))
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
        "url": url, "admin_path": admin_path, "name": "ops", "id": "c",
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
    let key = |kind| nauth::gateway::keys::Key::generate(kind, &secrets).unwrap();
    let (token, link) = (key(Kind::Token), key(Kind::Link));
    for key in [&token, &link] {
        assert!(remote(dir.path(), &["tokens", "revoke", &key.reveal()]).await.status.success());
        assert_eq!(std::mem::take(&mut *seen.lock().unwrap()), [format!("DELETE /a/tokens/{}", key.id)]);
    }

    let cut = &token.reveal()[..80];
    for id in [cut, "../users", "a/b", "a?b", ""] {
        let o = remote(dir.path(), &["tokens", "revoke", id]).await;
        refused(&o, "that is not an id");
        assert!(!err(&o).contains(id) || id.is_empty(), "{}", err(&o));
    }
    assert!(seen.lock().unwrap().is_empty());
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
    // a redirect is not followed, since the admin's JWT would go with it
    let (seen, dir) = fake(|_| axum::response::Redirect::temporary("/a/elsewhere").into_response()).await;
    refused(&remote(dir.path(), &["users", "list"]).await, "answered 307");
    assert!(!seen.lock().unwrap().iter().any(|r| r.contains("elsewhere")));

    // a refused key, and no server at all
    let refuse = |_: &str| (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": "x"}))).into_response();
    let (_, dir) = fake(refuse).await;
    refused(&remote(dir.path(), &["users", "list"]).await, "refused the key in .nauth_key.json");
    write_key(dir.path(), "http://127.0.0.1:1", "/a");
    let o = remote(dir.path(), &["users", "remove", "a@b.com"]).await;
    refused(&o, "http://127.0.0.1:1: ");
    assert!(!err(&o).contains("may have been made"), "{}", err(&o));
}

/// The name of an admin and the path of the key are printed without the characters that control a terminal.
#[tokio::test]
async fn admins_add_prints_no_control_characters() {
    let (n, dir) = with_key().await;
    let o = admins_command(&n, dir.path(), &["add", "a\u{1b}[31mb", "--key-file", "k\u{1b}[2J.json"]).await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).starts_with("wrote the key of a") && !out(&o).contains('\u{1b}'), "{:?}", out(&o));
}

/// A connection that closes without an answer leaves it open whether the change was made. A read changes nothing.
#[tokio::test]
async fn no_answer_to_a_change() {
    use tokio::io::AsyncReadExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), &url, "/a");
    let o = remote(dir.path(), &["users", "remove", "a@b.com"]).await;
    refused(&o, "the change may have been made");
    let o = remote(dir.path(), &["users", "list"]).await;
    assert!(!o.status.success() && !err(&o).contains("may have been made"), "{}", err(&o));
}

/// The commands use the running nauth, so what they revoke stops working there at once although it is cached.
#[tokio::test]
async fn a_revocation_reaches_the_cache() {
    let n = nauth_private(upstream().await, "").await;
    let dir = tempfile::tempdir().unwrap();
    assert!(admins_command(&n, dir.path(), &["add", "ops"]).await.status.success());
    let ops = n.ops();
    ops.create_user(new_user("ada@example.com")).await.unwrap();
    let key = new_token(&ops, &id_of("ada@example.com")).await.key;
    let status = async || client().get(n.url("/x")).bearer_auth(&key).send().await.unwrap().status();
    assert_eq!(status().await, 200);
    assert!(remote(dir.path(), &["tokens", "revoke", &key]).await.status.success());
    assert_eq!(status().await, 401);
    assert!(tokens_of(&ops, None).await.is_empty());
    n.shutdown().await;
}

/// A key file that names another server gives that server nothing it can use: the JWT it gets is refused by the nauth
/// that the key is for.
#[tokio::test]
async fn a_wrong_server_gets_nothing_to_use() {
    let (n, dir) = with_key().await;
    let got = Arc::new(Mutex::new(Vec::<String>::new()));
    let sent = got.clone();
    let app = Router::new().fallback(move |headers: axum::http::HeaderMap| {
        sent.lock().unwrap().push(headers["authorization"].to_str().unwrap().to_string());
        std::future::ready((StatusCode::OK, axum::Json(json!({"items": [], "page": 1, "pages": 1}))))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let path = dir.path().join(".nauth_key.json");
    let mut key: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let list = async || remote(dir.path(), &["users", "list", "--json"]).await;
    assert_eq!(printed(&list().await), json!([]));
    key["url"] = json!(url);
    std::fs::write(&path, key.to_string()).unwrap();
    assert_eq!(printed(&list().await), json!([]));

    let authorization = got.lock().unwrap().pop().unwrap();
    assert!(authorization.starts_with("Bearer ey"), "{authorization}");
    let replayed = client().get(n.url("/auth/admin/users")).header("authorization", authorization).send();
    assert_eq!(replayed.await.unwrap().status(), 401);
    n.shutdown().await;
}

/// `admins add --read-only` makes an admin whose changes are refused with a reason.
#[tokio::test]
async fn a_read_only_admin() {
    let n = nauth_private(upstream().await, NO_CACHE).await;
    let dir = tempfile::tempdir().unwrap();
    assert!(admins_command(&n, dir.path(), &["add", "auditor", "--read-only"]).await.status.success());
    let list = printed(&admins_command(&n, dir.path(), &["list", "--json"]).await);
    assert_eq!((&list[0]["access"], list[0].get("public_key")), (&json!("read-only"), None));
    assert_eq!(printed(&remote(dir.path(), &["users", "list", "--json"]).await), json!([]));
    refused(&remote(dir.path(), &["invitations", "create"]).await, "read-only");
    assert_eq!(n.ops().store.list("invitations").await.unwrap(), Vec::<String>::new());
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
    admin(&n, "a\u{1b}[2Jb", Access::ReadWrite).await;
    assert_eq!(said(&admins_command(&n, dir.path(), &["remove", "a\u{1b}[2Jb"]).await), "removed a\u{fffd}[2Jb");
    // the error has the argument in it
    refused(&admins_command(&n, dir.path(), &["remove", "a\u{1b}[2Jb"]).await, "a\u{fffd}[2Jb");
    n.shutdown().await;
}
