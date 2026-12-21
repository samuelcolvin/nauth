//! The configuration files under `examples/` parse.

use std::collections::BTreeMap;
use std::path::Path;

use nauth::config::{Config, Env, MASK, NOT_SET, Upstream};

fn load(name: &str, env: &[&str]) -> Config {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples").join(name);
    let env = Env::from_map(env.iter().map(|k| ((*k).to_string(), "x".repeat(40))).collect::<BTreeMap<_, _>>());
    Config::load(&path, &env, &nauth::config::Overrides::default()).unwrap()
}

/// The name and value of each line of the setup.
fn pairs(c: &Config) -> Vec<(String, String)> {
    c.setup().into_iter().map(|s| (s.name, s.value)).collect()
}

#[test]
fn quick_start() {
    let c = load("nauth.toml", &["NAUTH_SECRET"]);
    assert!(matches!(c.upstream, Some(Upstream::Command { processes: 2, .. })));
}

/// `nauth.full.toml` sets every setting, so nothing in the setup is left unset, and each default it states is the
/// one nauth uses when the setting is left out.
#[test]
fn full() {
    let secrets = ["NAUTH_SECRET", "NAUTH_GOOGLE_CLIENT_SECRET", "NAUTH_GITHUB_CLIENT_SECRET", "NAUTH_LOGFIRE_TOKEN"];
    let full = pairs(&load("nauth.full.toml", &secrets));
    for (key, value) in &full {
        assert_ne!(value, NOT_SET, "{key}");
        assert_ne!(value, "(none)", "{key}");
    }
    let minimal = "[site]\nurl = \"https://app.example.com\"\n[store]\nurl = \"s3://my-bucket/nauth\"\n";
    let defaults = pairs(&Config::parse(minimal, Path::new("nauth.toml"), &Env::default()).unwrap());
    let sections = ["lifetimes.", "tracing.", "limits.", "paths."];
    let mut compared = 0;
    for (key, value) in &defaults {
        if key == "site.listen" || sections.iter().any(|s| key.starts_with(s)) {
            assert!(full.contains(&(key.clone(), value.clone())), "{key} is {value} by default");
            compared += 1;
        }
    }
    assert_eq!(compared, 18);
    assert!(full.contains(&("upstream.processes".into(), "1".into())));
    assert!(full.contains(&("pages.accent".into(), "#4f46e5".into())));
    assert!(full.contains(&("otel.headers.Authorization".into(), MASK.into())));
}
