//! The rules about which side of nauth may use what, checked on the source files. `AGENTS.md` has the rules and the
//! reasons. If a change needs one relaxed, that is for the maintainer to decide.

use std::path::{Path, PathBuf};

/// The Rust files under `dir`, each with its text without comments.
fn sources(dir: &str) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                let code = text.lines().filter(|line| !line.trim_start().starts_with("//"));
                out.push((path, code.collect::<Vec<_>>().join("\n")));
            }
        }
    }
    assert!(out.len() > 3, "{dir} was not found");
    out
}

/// Every place where `code` names the module `name`, as the text from there.
fn uses<'a>(code: &'a str, name: &str) -> Vec<&'a str> {
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(name)
        .filter(|(at, _)| !code[..*at].ends_with(is_name) && !code[at + name.len()..].starts_with(is_name))
        .map(|(at, _)| &code[at..])
        .collect()
}

#[test]
fn the_gateway_uses_nothing_of_the_admin_side() {
    for (path, code) in sources("src/gateway") {
        // `admin` is also a word in messages and names, so a path to the module is looked for
        for path_to in ["admin::", "::admin", "super::super"] {
            assert!(!code.contains(path_to), "{} has {path_to}", path.display());
        }
    }
}

#[test]
fn the_admin_side_uses_only_manage() {
    for (path, code) in sources("src/admin") {
        assert!(!code.contains("super::super"), "{}", path.display());
        for text in uses(&code, "gateway") {
            assert!(text.starts_with("gateway::manage"), "{}: {}", path.display(), text.lines().next().unwrap());
        }
        // what `manage` uses of the gateway is not a way around the rule
        for other in ["manage::credentials", "manage::Key", "manage::Kind", "use crate::*", "use crate::{"] {
            assert!(!code.contains(other), "{} has {other}", path.display());
        }
        // and nothing here parses or makes a user's credential
        for text in ["nauth_session", "nauth_token", "nauth_link", "nauth_access", "reveal("] {
            assert!(!code.contains(text), "{} has {text}", path.display());
        }
        assert!(uses(&code, "Key").is_empty(), "{} uses Key", path.display());
    }
}

/// `gateway::manage` takes ids: no function in it takes a credential, or a request to find one in.
#[test]
fn manage_takes_no_credential() {
    let sources = sources("src/gateway");
    let (_, code) = sources.iter().find(|(path, _)| path.ends_with("manage.rs")).unwrap();
    for signature in code.split("pub async fn ").chain(code.split("pub fn ")).skip(1) {
        let signature = signature.split('{').next().unwrap();
        for of in ["Key", "HeaderMap", "Request", "secret:"] {
            assert!(!signature.contains(&format!(" {of}")) && !signature.contains(&format!("&{of}")), "{signature}");
        }
    }
}

/// Only `nauth admins` changes an admin: the functions that do are in one type, which the API and the check of a caller
/// do not use.
#[test]
fn only_the_command_line_changes_admins() {
    for (path, code) in sources("src") {
        let name = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().display().to_string();
        let may = ["src/admin/admins.rs", "src/cli.rs"].contains(&name.as_str());
        assert!(may || uses(&code, "Admins").is_empty(), "{name} uses Admins");
        // the directory of the records, which `reset-secret` empties
        let may = ["src/admin/admins.rs", "src/reset.rs"].contains(&name.as_str());
        assert!(may || (uses(&code, "ADMINS").is_empty() && !code.contains("admins/")), "{name} names the records");
    }
    let sources = sources("src/admin");
    let (_, code) = sources.iter().find(|(path, _)| path.ends_with("admins.rs")).unwrap();
    // outside `Admins` there is only the read that the check of a caller makes
    let (outside, _) = code.split_once("impl Admins").unwrap();
    for change in ["create", "update", "delete"] {
        assert!(!outside.contains(&format!("store.{change}")), "{change}");
    }
}

/// No route or handler names an admin as what it is about, and there is no token endpoint on the admin side.
#[test]
fn the_api_has_no_route_for_admins() {
    let sources = sources("src/admin");
    let (_, code) = sources.iter().find(|(path, _)| path.ends_with("api.rs")).unwrap();
    let routes: Vec<&str> = code.split(".route(").skip(1).map(|r| r.split('"').nth(1).unwrap()).collect();
    let want = [
        "{admin}/users",
        "{admin}/tokens",
        "{admin}/tokens/{{id}}",
        "{admin}/invitations",
        "{admin}/invitations/{{id}}",
        "{admin}/sessions",
        "{admin}/sessions/{{id}}",
        "{admin}/keys",
        "{admin}/keys/rotate",
    ];
    assert_eq!(routes, want, "a new route needs a place in ROUTES of tests/admin_boundary.rs too");
    assert!(code.contains("protect(routes, gate)\n}"), "the check of the caller is the last step");
}
