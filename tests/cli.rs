//! The `nauth` binary run with and without a configuration file.

use std::path::Path;
use std::process::{Command, Output};

/// Runs `nauth` in `dir` with a `NAUTH_SECRET` and none of the variables that would change what it reads.
fn nauth(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(args)
        .current_dir(dir)
        .env_remove("NAUTH_CONFIG")
        .env_remove("PORT")
        .env("NO_COLOR", "1")
        .env("NAUTH_SECRET", "x".repeat(40))
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// With no `nauth.toml` every command uses the defaults: the site is `http://localhost:8080` and the store is
/// `./nauth-store`, which `users add` writes and `users list` then reads.
#[test]
fn runs_without_a_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let o = nauth(dir.path(), &["check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(err.contains("no configuration file"), "{err}");
    assert!(err.contains("http://localhost:8080"), "{err}");
    assert!(out.contains("configuration: ok (http://localhost:8080)"), "{out}");
    assert!(dir.path().join("nauth-store").is_dir());

    let o = nauth(dir.path(), &["users", "add", "ada@example.com"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = nauth(dir.path(), &["users", "list"]);
    assert!(stdout(&o).contains("ada@example.com"), "{}{}", stdout(&o), stderr(&o));

    // serve needs an upstream, which only the command line can give here
    let o = nauth(dir.path(), &["serve"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no upstream"), "{}", stderr(&o));
}

/// `--site-url` and `--store` replace the defaults, and a relative `--store` directory is under the working
/// directory.
#[test]
fn site_and_store_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let o = nauth(dir.path(), &["check", "--site-url", "https://app.example.com", "--store", "file://data"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(out.contains("configuration: ok (https://app.example.com)"), "{out}");
    assert!(dir.path().join("data").is_dir() && !dir.path().join("nauth-store").exists());

    let o = nauth(dir.path(), &["check", "--site-url", "app.example.com"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("site.url"), "{}", stderr(&o));
}

/// `nauth.toml` in the working directory is read without being named, a relative `store.url` in it is beside
/// the file, and a file that is named must exist.
#[test]
fn reads_the_file_when_there_is_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("nauth.toml"),
        "[site]\nurl = \"https://file.example\"\n[store]\nurl = \"file://kept\"\n",
    )
    .unwrap();
    for args in [&["check"][..], &["-c", "nauth.toml", "check"]] {
        let o = nauth(dir.path(), args);
        let (out, err) = (stdout(&o), stderr(&o));
        assert!(o.status.success(), "{out}{err}");
        assert!(err.contains("nauth.toml") && !err.contains("no configuration file"), "{err}");
        assert!(out.contains("configuration: ok (https://file.example)"), "{out}");
    }
    assert!(dir.path().join("kept").is_dir() && !dir.path().join("nauth-store").exists());

    let o = nauth(dir.path(), &["-c", "missing.toml", "check"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("reading missing.toml"), "{}", stderr(&o));
    // a file that is there and wrong is an error, not a reason to use the defaults
    std::fs::write(dir.path().join("nauth.toml"), "[site]\nurl = 1\n").unwrap();
    let o = nauth(dir.path(), &["check"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("nauth.toml"), "{}", stderr(&o));
}
