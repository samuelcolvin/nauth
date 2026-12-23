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
    assert_eq!(compared, 18);
    assert!(full.contains(&("upstream.processes".into(), "1".into())));
    assert!(full.contains(&("pages.accent".into(), "#4f46e5".into())));
    assert!(full.contains(&("otel.headers.X-Tenant".into(), MASK.into())));
}
