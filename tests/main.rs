//! Every integration test, in one binary: `Cargo.toml` turns off the binary for each file, because each one is compiled
//! and linked again for every mutant. A new file in `tests/` needs a `mod` line here, or its tests do not run.
//!
//! Run them with nextest, which gives each test its own process. Several tests install a global tracing subscriber, so
//! they fail when `cargo test` runs them all in one process.

mod common;

mod access;
mod admin;
mod admin_boundary;
mod admin_log;
mod auth;
mod behind_proxy;
mod cli;
mod client;
mod examples;
mod invitations;
mod local;
mod login;
mod oauth;
mod outbound;
mod properties;
mod proxy;
mod secrets;
mod sides;
mod store;
mod telemetry;
mod users;

/// Every file in `tests/` is a module of this one.
#[test]
fn every_file_is_a_module() {
    let modules: Vec<&str> =
        include_str!("main.rs").lines().filter_map(|l| l.strip_prefix("mod ")?.strip_suffix(';')).collect();
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        if path.extension().is_some_and(|e| e == "rs") && name != "main" {
            assert!(modules.contains(&name), "tests/main.rs has no `mod {name};`, so its tests do not run");
        }
    }
}
