//! The configuration and env files under `examples/` parse.

use std::collections::BTreeMap;
use std::path::Path;

use nauth::config::{Config, Env, NOT_SET, Upstream};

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

/// `nauth.full.toml` sets every setting and every secret. Without the two settings that replace another, it loads
/// with no variable, nothing in the setup is left unset, and each default it states is the one nauth uses when the
/// setting is left out.
#[test]
fn full() {
    // the file lists `site.port` and `upstream.url` beside the settings they replace, which nauth refuses
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/nauth.full.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(Config::parse(&text, &path, &Env::default()).is_err());
    let alternatives = ["port = 8080", "url = \"http://127.0.0.1:9000\""];
    let kept: Vec<&str> = text.lines().filter(|line| !alternatives.contains(line)).collect();
    assert_eq!(kept.len() + 2, text.lines().count());
    let config = Config::parse(&kept.join("\n"), &path, &Env::default()).unwrap();
    let secrets = ["secret", "store.secret_access_key", "login.google.client_secret"];
    for name in secrets {
        assert!(config.file_secrets().iter().any(|s| s == name), "{name} in {:?}", config.file_secrets());
    }
    let full = pairs(&config);
    for (key, value) in &full {
        assert_ne!(value, NOT_SET, "{key}");
        assert_ne!(value, "(none)", "{key}");
    }
    let minimal = "[site]\nurl = \"https://app.example.com\"\n[store]\nurl = \"s3://my-bucket/nauth\"\n";
    let defaults = pairs(&Config::parse(minimal, Path::new("nauth.toml"), &Env::default()).unwrap());
    let sections = ["lifetimes.", "limits.", "paths."];
    let mut compared = 0;
    for (key, value) in &defaults {
        if key == "site.listen" || key == "otel.incoming_traceparent" || sections.iter().any(|s| key.starts_with(s)) {
            assert!(full.contains(&(key.clone(), value.clone())), "{key} is {value} by default");
            compared += 1;
        }
    }
    assert_eq!(compared, 17);
    assert!(full.contains(&("upstream.processes".into(), "1".into())));
    assert!(full.contains(&("pages.accent".into(), "#4f46e5".into())));
    assert!(full.contains(&("otel.headers".into(), "X-Tenant".into())));
}

/// The env files load, and neither has a `NAUTH_SECRET` that nauth accepts: it would be public, and nauth reads
/// `.env.nauth` whenever someone runs `nauth.toml`. The full one has each secret that is not a setting of the store.
#[test]
fn env_files() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    for (name, secret) in [(".env.nauth", ""), (".env.full.nauth", "NAUTH_SECRET_replace-me")] {
        let path = examples.join(name);
        Env::load(Some(&path)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let values: Vec<&str> = text.lines().filter_map(|line| line.strip_prefix("NAUTH_SECRET=")).collect();
        assert_eq!(values, [secret], "{name}");
    }
    let refused = Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), "NAUTH_SECRET_replace-me".into())]));
    let config = Config::parse("", Path::new("nauth.toml"), &refused).unwrap();
    assert!(config.secret().is_err());
    let full = Env::load(Some(&examples.join(".env.full.nauth"))).unwrap();
    for name in ["NAUTH_GOOGLE_CLIENT_SECRET", "NAUTH_GITHUB_CLIENT_SECRET", "NAUTH_LOGFIRE_TOKEN"] {
        assert!(full.get(name).is_some(), "{name}");
    }
}
