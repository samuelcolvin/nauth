//! The `nauth` binary run with and without a configuration file.

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};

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
    // where nauth loads the system store itself it reports how many certificates it found
    let certs = out.lines().find_map(|l| l.strip_prefix("certificates: ")).unwrap_or_else(|| panic!("{out}"));
    if cfg!(all(unix, not(target_vendor = "apple"))) {
        let count = certs.strip_suffix(" system certificates").unwrap_or_else(|| panic!("{out}"));
        assert!(count.parse::<usize>().unwrap() > 0, "{out}");
    } else {
        assert_eq!(certs, "the operating system's certificate verifier");
    }
    assert!(dir.path().join("nauth-store").is_dir());
    assert!(dir.path().join("nauth-store/.gitignore").is_file());

    let o = nauth(dir.path(), &["users", "add", "ada@example.com"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = nauth(dir.path(), &["users", "list"]);
    assert!(stdout(&o).contains("ada@example.com"), "{}{}", stdout(&o), stderr(&o));

    // serve needs an upstream, which only the command line can give here
    // an address of its own, so that the test does not need port 8080 to be free
    let o = nauth(dir.path(), &["serve", "--listen", "127.0.0.1:0", "--site-url", "http://localhost:1"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no upstream"), "{}", stderr(&o));
}

/// `check` takes `NAUTH_SECRET` from `secret` in the file when no variable sets it, and warns that the file holds
/// a secret without printing it. With the variable in the file that `-e` names, the file's value is not used and
/// there is no warning.
#[test]
fn secret_from_the_file_is_used_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let in_file = format!("file-zzqq-{}", "f".repeat(32));
    std::fs::write(dir.path().join("nauth.toml"), format!("secret = \"{in_file}\"\n")).unwrap();
    std::fs::write(dir.path().join("x.env"), format!("NAUTH_SECRET={}\n", "e".repeat(40))).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_nauth"))
            .args(args)
            .current_dir(dir.path())
            .env_remove("NAUTH_CONFIG")
            .env_remove("NAUTH_SECRET")
            .env_remove("PORT")
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    };
    let o = run(&["check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(err.contains("warning: the configuration file holds secrets (secret); "), "{err}");
    assert!(err.lines().any(|l| l.split_whitespace().eq(["secret", "***"])), "{err}");
    assert!(!err.contains("NAUTH_SECRET  ") && !format!("{out}{err}").contains("zzqq"), "{out}{err}");

    let o = run(&["-e", "x.env", "check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(!err.contains("holds secrets"), "{err}");
    assert!(err.contains("NAUTH_SECRET  ***"), "{err}");
    // a user made with one secret is not found with the other, so the two runs did use different secrets
    assert!(run(&["users", "add", "ada@example.com"]).status.success());
    assert!(stdout(&run(&["users", "list"])).contains("ada@example.com"));
    let o = run(&["-e", "x.env", "users", "show", "ada@example.com"]);
    assert!(!o.status.success(), "{}{}", stdout(&o), stderr(&o));
}

/// `env_file` in the configuration file names the file of `NAUTH_*` variables, relative to the configuration
/// file and not to the working directory. `-e` replaces it, and a file that is named must exist.
#[test]
fn env_file_from_the_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir(&conf).unwrap();
    std::fs::write(conf.join("nauth.toml"), "env_file = \"x.env\"\n").unwrap();
    std::fs::write(conf.join("x.env"), format!("NAUTH_SECRET={}\n", "e".repeat(40))).unwrap();
    std::fs::write(dir.path().join("other.env"), format!("NAUTH_SECRET={}\n", "o".repeat(40))).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_nauth"))
            .args(args)
            .current_dir(dir.path())
            .env_remove("NAUTH_CONFIG")
            .env_remove("NAUTH_SECRET")
            .env_remove("PORT")
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    };
    let listed = |err: &str, name: &str, value: &str| err.lines().any(|l| l.split_whitespace().eq([name, value]));
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(listed(&err, "env_file", "x.env") && listed(&err, "NAUTH_SECRET", "***"), "{err}");
    // the secret of x.env made this user, so the secret of other.env does not find it
    assert!(run(&["-c", "conf/nauth.toml", "users", "add", "ada@example.com"]).status.success());
    assert!(stdout(&run(&["-c", "conf/nauth.toml", "users", "list"])).contains("ada@example.com"));
    let o = run(&["-c", "conf/nauth.toml", "-e", "other.env", "users", "show", "ada@example.com"]);
    assert!(!o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let o = run(&["-c", "conf/nauth.toml", "-e", "other.env", "check"]);
    assert!(o.status.success() && listed(&stderr(&o), "env_file", "other.env"), "{}", stderr(&o));

    std::fs::write(conf.join("nauth.toml"), "env_file = \"missing.env\"\n").unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(!o.status.success() && stderr(&o).contains("missing.env"), "{}", stderr(&o));
    // with none named, .env.nauth beside the configuration file is read when it is there, and only then
    std::fs::write(conf.join("nauth.toml"), "").unwrap();
    let unset = |o: &std::process::Output| {
        !o.status.success() && stderr(o).contains("NAUTH_SECRET is not set") && !stderr(o).contains("env_file")
    };
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(unset(&o), "{}", stderr(&o));
    // one in the working directory is not beside the configuration file
    std::fs::write(dir.path().join(".env.nauth"), format!("NAUTH_SECRET={}\n", "w".repeat(40))).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(unset(&o), "{}", stderr(&o));
    std::fs::rename(conf.join("x.env"), conf.join(".env.nauth")).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    let err = stderr(&o);
    assert!(o.status.success() && listed(&err, "NAUTH_SECRET", "***"), "{err}");
    assert!(err.lines().any(|l| l.trim_start().starts_with("env_file") && l.ends_with("conf/.env.nauth")), "{err}");
    assert!(stdout(&run(&["-c", "conf/nauth.toml", "users", "list"])).contains("ada@example.com"));
    // and with no configuration file, the one in the working directory
    let o = run(&["check"]);
    assert!(o.status.success() && stderr(&o).lines().any(|l| l.ends_with("/.env.nauth")), "{}", stderr(&o));
    std::fs::rename(conf.join(".env.nauth"), conf.join("x.env")).unwrap();

    // the file holds only nauth's variables, as one named with -e does
    std::fs::write(conf.join("nauth.toml"), "env_file = \"x.env\"\n").unwrap();
    std::fs::write(conf.join("x.env"), "PATH=/zzqq\n").unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(!o.status.success() && stderr(&o).contains("does not start with NAUTH_"), "{}", stderr(&o));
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

/// Starts `nauth serve` in `dir` with no `NAUTH_SECRET`, and returns what it printed on stderr up to and
/// including the line that gives the secret it generated, or all of it when there is no such line.
fn serve_without_a_secret(dir: &Path) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(["serve", "--listen", "127.0.0.1:0", "--site-url", "http://localhost:1", "--", "http://127.0.0.1:9"])
        .current_dir(dir)
        .env_remove("NAUTH_CONFIG")
        .env_remove("NAUTH_SECRET")
        .env_remove("PORT")
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut seen = String::new();
    for line in BufReader::new(child.stderr.take().unwrap()).lines() {
        let line = line.unwrap();
        seen.push_str(&line);
        seen.push('\n');
        if line.contains("NAUTH_SECRET=") {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    seen
}

/// `serve` with no `NAUTH_SECRET` generates one and prints it once; the other commands still refuse to run,
/// because a secret that is not kept makes what they write unusable.
#[test]
fn serve_generates_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let secret = |seen: &str| {
        // the warning, then the export of the variable on a line of its own, indented
        let mut lines = seen.lines().rev();
        let secret =
            lines.next().and_then(|l| l.strip_prefix("    export NAUTH_SECRET=")).unwrap_or_else(|| panic!("{seen}"));
        assert_eq!(
            lines.next(),
            Some(
                "Warning: NAUTH_SECRET is not set, a new value has been generated, to resume this server set the \
                 following environment variable:"
            )
        );
        secret.to_string()
    };
    let first = serve_without_a_secret(dir.path());
    assert_eq!(first.matches("NAUTH_SECRET=").count(), 1, "{first}");
    // the address is printed as a plain line, and no span or event is: those go only to Logfire or a collector
    assert!(first.contains("\nlistening on 127.0.0.1:"), "{first}");
    assert!(!first.contains("INFO") && !first.contains("nauth launch"), "{first}");
    let first = secret(&first);
    // 43 letters and digits
    assert_eq!(first.len(), 43, "{first}");
    assert!(first.bytes().all(|b| b.is_ascii_alphanumeric()), "{first}");

    // the secret is usable: the same store opens again under it
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(["keys", "list"])
        .current_dir(dir.path())
        .env_remove("NAUTH_CONFIG")
        .env("NAUTH_SECRET", &first)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));

    for args in [&["users", "list"][..], &["check"], &["tokens", "list"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
            .args(args)
            .current_dir(dir.path())
            .env_remove("NAUTH_CONFIG")
            .env_remove("NAUTH_SECRET")
            .output()
            .unwrap();
        assert!(!o.status.success(), "{args:?}");
        assert!(stderr(&o).contains("NAUTH_SECRET is not set"), "{args:?}: {}", stderr(&o));
        assert!(!stderr(&o).contains("NAUTH_SECRET="), "{args:?}: {}", stderr(&o));
    }

    // no upstream is refused before a secret is generated
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(["serve", "--listen", "127.0.0.1:0", "--site-url", "http://localhost:1"])
        .current_dir(dir.path())
        .env_remove("NAUTH_CONFIG")
        .env_remove("NAUTH_SECRET")
        .output()
        .unwrap();
    assert!(stderr(&o).contains("no upstream") && !stderr(&o).contains("NAUTH_SECRET="), "{}", stderr(&o));
}
