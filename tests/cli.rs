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
        .env("NAUTH_SECRET", format!("NAUTH_SECRET_{}", "x".repeat(40)))
        .output()
        .unwrap()
}

/// Runs `work` with the operations on the store in `dir`, which was written under this `NAUTH_SECRET`.
fn with_ops<T>(dir: &Path, secret: &str, work: impl AsyncFnOnce(nauth::gateway::manage::Ops) -> T) -> T {
    let store = nauth::store::Store::open(&format!("file://{}", dir.display()), &[], std::time::Duration::ZERO);
    let secrets = std::sync::Arc::new(nauth::crypto::Secrets::new(secret).unwrap());
    let ops = nauth::gateway::manage::Ops::new(store.unwrap(), secrets);
    tokio::runtime::Runtime::new().unwrap().block_on(work(ops))
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// An unknown subcommand is answered with the subcommands similar to it, the most similar first, and with no tip when
/// there are none.
#[test]
fn unknown_subcommand_suggestions() {
    let dir = tempfile::tempdir().unwrap();
    for (args, tip) in [
        (&["server"][..], Some("tip: a similar subcommand exists: 'serve'\n")),
        (&["sevre"], Some("tip: some similar subcommands exist: 'serve', 'secret'\n")),
        (&["users", "lst"], Some("tip: a similar subcommand exists: 'list'\n")),
        // 0.83, just above the threshold
        (&["users", "ls"], Some("tip: a similar subcommand exists: 'list'\n")),
        // clap suggests `help`, at 0.72
        (&["users", "del"], None),
        (&["zzz"], None),
    ] {
        let o = nauth(dir.path(), args);
        let text = stderr(&o);
        assert_eq!(o.status.code(), Some(2), "{text}");
        assert!(text.contains("unrecognized subcommand"), "{text}");
        match tip {
            Some(tip) => assert!(text.contains(tip), "{args:?}: {text}"),
            None => assert!(!text.contains("tip:"), "{args:?}: {text}"),
        }
    }
}

/// Every subcommand and every argument has help text.
#[test]
fn every_command_and_argument_is_documented() {
    fn blank(text: Option<&clap::builder::StyledStr>) -> bool {
        text.is_none_or(|text| text.to_string().trim().is_empty())
    }
    fn undocumented(command: &clap::Command, path: &str) -> Vec<String> {
        let args = command.get_arguments().filter(|a| blank(a.get_help())).map(|a| format!("{path} <{}>", a.get_id()));
        let about = blank(command.get_about()).then(|| path.to_owned());
        let nested = command.get_subcommands().flat_map(|c| undocumented(c, &format!("{path} {}", c.get_name())));
        about.into_iter().chain(args).chain(nested).collect()
    }
    let missing = undocumented(&<nauth::cli::Cli as clap::CommandFactory>::command(), "nauth");
    assert!(missing.is_empty(), "no help text for:\n{}", missing.join("\n"));
}

/// With no system certificates `check` says so and exits 1 without trying the parts after it, which would panic when
/// they build an HTTPS client.
#[test]
#[cfg_attr(target_vendor = "apple", ignore = "nauth reads no certificate files on Apple systems")]
fn check_stops_without_certificates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("none.pem"), "").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .arg("check")
        .current_dir(dir.path())
        .env_remove("NAUTH_CONFIG")
        .env_remove("SSL_CERT_DIR")
        .env("SSL_CERT_FILE", dir.path().join("none.pem"))
        .env("NO_COLOR", "1")
        .env("NAUTH_SECRET", format!("NAUTH_SECRET_{}", "x".repeat(40)))
        .output()
        .unwrap();
    let (out, err) = (stdout(&o), stderr(&o));
    assert_eq!(o.status.code(), Some(1), "{out}{err}");
    assert!(out.contains("✗ certificates   the system certificate store is empty"), "{out}{err}");
    assert!(!out.contains("store   ") && !err.contains("panicked"), "{out}{err}");
    assert!(err.contains("ERROR: failed: certificates; the other parts were not tried"), "{err}");
}

/// With no `nauth.toml` every command uses the defaults: the site is `http://localhost:8080` and the store is
/// `./nauth-store`.
#[test]
fn runs_without_a_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let o = nauth(dir.path(), &["check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(err.contains("no configuration file"), "{err}");
    assert!(err.contains("http://localhost:8080"), "{err}");
    assert!(out.contains("✓ configuration  http://localhost:8080"), "{out}");
    // where nauth loads the system store itself it reports how many certificates it found
    let certs = out.lines().find_map(|l| l.strip_prefix("  ✓ certificates   ")).unwrap_or_else(|| panic!("{out}"));
    if cfg!(all(unix, not(target_vendor = "apple"))) {
        let count = certs.strip_suffix(" system certificates").unwrap_or_else(|| panic!("{out}"));
        assert!(count.parse::<usize>().unwrap() > 0, "{out}");
    } else {
        assert_eq!(certs, "the operating system's certificate verifier");
    }
    assert!(dir.path().join("nauth-store").is_dir());
    assert!(dir.path().join("nauth-store/.gitignore").is_file());

    let o = nauth(dir.path(), &["admins", "add", "ops"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = nauth(dir.path(), &["admins", "list"]);
    assert!(stdout(&o).contains("ops"), "{}{}", stdout(&o), stderr(&o));

    // serve needs an upstream, which only the command line can give here
    // an address of its own, so that the test does not need port 8080 to be free
    let o = nauth(dir.path(), &["serve", "--listen", "127.0.0.1:0", "--site-url", "http://localhost:1"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no upstream"), "{}", stderr(&o));
}

/// `check` reads the collector from the `OTEL_*` variables of its environment, and lists the names of the headers.
#[test]
fn otel_variables_are_read_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .arg("check")
        .current_dir(dir.path())
        .env_remove("NAUTH_CONFIG")
        .env_remove("PORT")
        .env("NO_COLOR", "1")
        .env("NAUTH_SECRET", format!("NAUTH_SECRET_{}", "x".repeat(40)))
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
        .env("OTEL_EXPORTER_OTLP_HEADERS", "x-a=v-zzqq")
        .env("OTEL_SERVICE_NAME", "gateway")
        .output()
        .unwrap();
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    let listed = |name: &str, value: &str| err.lines().any(|l| l.split_whitespace().eq([name, value]));
    assert!(listed("endpoint", "http://127.0.0.1:9") && listed("headers", "x-a"), "{err}");
    assert!(!format!("{out}{err}").contains("zzqq"), "{out}{err}");
}

/// `check` takes `NAUTH_SECRET` from `secret` in the file when no variable sets it, and warns that the file holds
/// a secret without printing it. With the variable in the file that `-e` names, the file's value is not used and
/// there is no warning.
#[test]
fn secret_from_the_file_is_used_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let in_file = format!("NAUTH_SECRET_file-zzqq-{}", "f".repeat(32));
    std::fs::write(dir.path().join("nauth.toml"), format!("secret = \"{in_file}\"\n")).unwrap();
    std::fs::write(dir.path().join("x.env"), format!("NAUTH_SECRET=NAUTH_SECRET_{}\n", "e".repeat(40))).unwrap();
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
    // `reset-secret` is refused only under the secret that made the client, so the two runs did use different
    // secrets; without `--confirm` it changes nothing
    assert!(run(&["admins", "add", "ops"]).status.success());
    let o = run(&["reset-secret"]);
    assert!(!o.status.success() && stderr(&o).contains("nothing to reset"), "{}{}", stdout(&o), stderr(&o));
    let o = run(&["-e", "x.env", "reset-secret"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
}

/// `env_file` in the configuration file names the file of variables, relative to the configuration
/// file and not to the working directory. `-e` replaces it, and a file that is named must exist.
#[test]
fn env_file_from_the_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir(&conf).unwrap();
    std::fs::write(conf.join("nauth.toml"), "env_file = \"x.env\"\n").unwrap();
    std::fs::write(conf.join("x.env"), format!("NAUTH_SECRET=NAUTH_SECRET_{}\n", "e".repeat(40))).unwrap();
    std::fs::write(dir.path().join("other.env"), format!("NAUTH_SECRET=NAUTH_SECRET_{}\n", "o".repeat(40))).unwrap();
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
    // the secret of x.env made this client, so `reset-secret` is refused under it and not under the secret of
    // other.env; without `--confirm` it changes nothing
    assert!(run(&["-c", "conf/nauth.toml", "admins", "add", "ops"]).status.success());
    assert!(stdout(&run(&["-c", "conf/nauth.toml", "admins", "list"])).contains("ops"));
    let o = run(&["-c", "conf/nauth.toml", "reset-secret"]);
    assert!(!o.status.success() && stderr(&o).contains("nothing to reset"), "{}{}", stdout(&o), stderr(&o));
    let o = run(&["-c", "conf/nauth.toml", "-e", "other.env", "reset-secret"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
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
    std::fs::write(dir.path().join(".env.nauth"), format!("NAUTH_SECRET=NAUTH_SECRET_{}\n", "w".repeat(40))).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(unset(&o), "{}", stderr(&o));
    std::fs::rename(conf.join("x.env"), conf.join(".env.nauth")).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    let err = stderr(&o);
    assert!(o.status.success() && listed(&err, "NAUTH_SECRET", "***"), "{err}");
    assert!(err.lines().any(|l| l.trim_start().starts_with("env_file") && l.ends_with("conf/.env.nauth")), "{err}");
    assert!(stdout(&run(&["-c", "conf/nauth.toml", "admins", "list"])).contains("ops"));
    // and with no configuration file, the one in the working directory
    let o = run(&["check"]);
    assert!(o.status.success() && stderr(&o).lines().any(|l| l.ends_with("/.env.nauth")), "{}", stderr(&o));
    std::fs::rename(conf.join(".env.nauth"), conf.join("x.env")).unwrap();

    // the file may hold variables for the upstream command, but not PORT, which nauth sets
    std::fs::write(conf.join("nauth.toml"), "env_file = \"x.env\"\n").unwrap();
    let text = format!("NAUTH_SECRET=NAUTH_SECRET_{}\nDEPLOY_TOKEN=dt-zzqq\n", "e".repeat(40));
    std::fs::write(conf.join("x.env"), &text).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check", "--show-all"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success() && !out.contains("zzqq") && !err.contains("zzqq"), "{out}{err}");
    std::fs::write(conf.join("x.env"), format!("{text}PORT=1\n")).unwrap();
    let o = run(&["-c", "conf/nauth.toml", "check"]);
    assert!(!o.status.success() && stderr(&o).contains("PORT cannot be set in the env file"), "{}", stderr(&o));
}

/// `--site-url` and `--store` replace the defaults, and a relative `--store` directory is under the working
/// directory.
#[test]
fn site_and_store_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let o = nauth(dir.path(), &["check", "--site-url", "https://app.example.com", "--store", "file://data"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(o.status.success(), "{out}{err}");
    assert!(out.contains("✓ configuration  https://app.example.com"), "{out}");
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
        assert!(out.contains("✓ configuration  https://file.example"), "{out}");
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

/// A `NAUTH_SECRET` written where nauth prints the value is masked in the listing and in the error, and
/// `nauth secret` still prints the one it generates.
#[test]
fn a_secret_is_masked_wherever_it_is_printed() {
    let dir = tempfile::tempdir().unwrap();
    let secret = format!("NAUTH_SECRET_zzqq{}", "s".repeat(40));
    // in settings that are not secrets, one of them with the wrong type
    let text =
        format!("[pages]\nname = \"{secret}\"\n[login.google]\nclient_id = \"g\"\nselect_account = \"{secret}\"\n");
    std::fs::write(dir.path().join("nauth.toml"), text).unwrap();
    let o = nauth(dir.path(), &["check"]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(!o.status.success(), "{out}{err}");
    assert!(err.contains("invalid type: string \"NAUTH_SECRET_***"), "{err}");
    assert_eq!(err.matches("NAUTH_SECRET_***").count(), 3, "{err}");
    assert!(!format!("{out}{err}").contains("zzqq"), "{out}{err}");

    let o = nauth(dir.path(), &["secret"]);
    let generated = stdout(&o);
    let random = generated.trim_end().strip_prefix("NAUTH_SECRET_").unwrap_or_else(|| panic!("{generated}"));
    assert_eq!(random.len(), 43, "{generated}");
}

/// A password in `store.url` is masked in what `nauth check` prints about a store that it cannot open, and a
/// `store.url` that is no URL is not printed at all.
#[test]
fn check_masks_the_password_of_the_store_url() {
    let dir = tempfile::tempdir().unwrap();
    // `object_store` cannot open a `memory:` URL with a host, and names the URL in its error
    let o = nauth(dir.path(), &["--store", "memory://user:hunter2zz@host", "check"]);
    let all = format!("{}{}", stdout(&o), stderr(&o));
    assert!(all.contains("memory://user:***@host"), "{all}");
    assert!(!o.status.success() && !all.contains("hunter2zz"), "{all}");

    let o = nauth(dir.path(), &["--store", "s3://user:hunter2zz@a b/", "check"]);
    let all = format!("{}{}", stdout(&o), stderr(&o));
    assert!(!o.status.success() && all.contains("store.url is not a URL"), "{all}");
    assert!(!all.contains("hunter2zz"), "{all}");
}

/// With a new `NAUTH_SECRET`, `reset-secret --confirm` deletes the credentials of a store written under another
/// and keeps its users. Without `--confirm` it changes nothing.
#[test]
fn reset_secret_command() {
    let dir = tempfile::tempdir().unwrap();
    let run = |secret: char, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_nauth"))
            .args(args)
            .current_dir(dir.path())
            .env_remove("NAUTH_CONFIG")
            .env_remove("PORT")
            .env("NO_COLOR", "1")
            .env("NAUTH_SECRET", format!("NAUTH_SECRET_{}", secret.to_string().repeat(40)))
            .output()
            .unwrap()
    };
    let secret = |c: char| format!("NAUTH_SECRET_{}", c.to_string().repeat(40));
    let store = dir.path().join("nauth-store");
    let tokens = |c: char| {
        with_ops(&store, &secret(c), async |ops| {
            ops.list_tokens(None, &nauth::gateway::manage::Listing::default()).await.unwrap().items.len()
        })
    };
    // makes the store's directory
    assert!(run('a', &["admins", "list"]).status.success());
    with_ops(&store, &secret('a'), async |ops| {
        let ada = nauth::gateway::manage::NewUser { id: "github:1".into(), ..Default::default() };
        ops.create_user(ada).await.unwrap();
        let paths = nauth::config::Paths::default();
        let limits =
            nauth::gateway::manage::TokenLimits { link_max: std::time::Duration::from_hours(1), own_paths: &paths };
        let token = nauth::gateway::manage::NewToken { name: Some("ci"), ..Default::default() };
        ops.create_token("github:1", token, &limits).await.unwrap();
    });
    let o = run('a', &["reset-secret", "--confirm"]);
    assert!(!o.status.success() && stderr(&o).contains("there is nothing to reset"), "{}", stderr(&o));

    let o = run('b', &["reset-secret"]);
    let counted: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((&counted["done"], &counted["users"], &counted["credentials"]), (&false.into(), &1.into(), &1.into()));
    assert!(stderr(&o).contains("nothing was changed; run again with --confirm"), "{}", stderr(&o));
    assert_eq!(tokens('a'), 1);

    let o = run('b', &["reset-secret", "--confirm"]);
    let done: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((&done["done"], &done["users"], &done["credentials"]), (&true.into(), &1.into(), &1.into()));
    assert!(!stderr(&o).contains("nothing was changed"), "{}", stderr(&o));
    with_ops(&store, &secret('b'), async |ops| ops.current_user("github:1").await.unwrap());
    assert_eq!(tokens('b'), 0);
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
    // the setup has the address
    assert!(first.contains("\n  listen  127.0.0.1:0\n"), "{first}");
    // a blank line ends the setup, and no span or event is printed: those go only to Logfire or a collector
    assert!(first.contains("\n\nWarning: NAUTH_SECRET is not set"), "{first}");
    assert!(!first.contains("\n\n\n") && !first.contains("listening on"), "{first}");
    assert!(!first.contains("INFO") && !first.contains("nauth launch"), "{first}");
    let first = secret(&first);
    // the prefix, then 43 letters and digits
    let random = first.strip_prefix("NAUTH_SECRET_").unwrap_or_else(|| panic!("{first}"));
    assert_eq!(random.len(), 43, "{first}");
    assert!(random.bytes().all(|b| b.is_ascii_alphanumeric()), "{first}");

    // the secret is usable: the same store opens again under it
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(["admins", "list"])
        .current_dir(dir.path())
        .env_remove("NAUTH_CONFIG")
        .env("NAUTH_SECRET", &first)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));

    for args in [&["admins", "list"][..], &["check"], &["reset-secret"]] {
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

/// A token endpoint that gives one request `status` and `body`. Returns its URL, and a handle that gives the form
/// it was sent.
fn token_endpoint(status: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let served = std::thread::spawn(move || {
        let mut reader = BufReader::new(listener.accept().unwrap().0);
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut form = vec![0; length];
        reader.read_exact(&mut form).unwrap();
        reader.get_mut().write_all(answer.as_bytes()).unwrap();
        String::from_utf8(form).unwrap()
    });
    (url, served)
}

/// `check` sends each provider the client id and secret with a code it never issued. The answer that the code is
/// wrong means the client was accepted; a refused client and every other answer exit 1, with different messages.
#[test]
fn check_tests_the_sign_in_credentials() {
    let refused = "the client id or secret was refused";
    let unchecked = "the client id and secret could not be checked";
    let cases = [
        ("google", "400 Bad Request", r#"{"error":"invalid_grant"}"#, None),
        ("google", "401 Unauthorized", r#"{"error":"invalid_client"}"#, Some(refused)),
        ("google", "404 Not Found", r#"{"error":"Not Found"}"#, Some(unchecked)),
        ("google", "400 Bad Request", r#"{"error":"bad_verification_code"}"#, Some(unchecked)),
        ("google", "200 OK", "{}", Some(unchecked)),
        ("google", "502 Bad Gateway", "oops", Some(unchecked)),
        ("github", "200 OK", r#"{"error":"bad_verification_code"}"#, None),
        ("github", "200 OK", r#"{"error":"incorrect_client_credentials"}"#, Some(refused)),
        ("github", "404 Not Found", r#"{"error":"Not Found"}"#, Some(refused)),
        ("github", "200 OK", r#"{"error":"redirect_uri_mismatch"}"#, Some(unchecked)),
    ];
    for (provider, status, body, failure) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (url, served) = token_endpoint(status, body);
        let text = format!(
            "[site]\nurl = \"https://app.example.com\"\n[login.{provider}]\nclient_id = \"the-id\"\n\
             client_secret = \"zzqq-secret\"\ntoken_url = \"{url}\"\n"
        );
        std::fs::write(dir.path().join("nauth.toml"), text).unwrap();
        let o = nauth(dir.path(), &["check"]);
        let (out, err) = (stdout(&o), stderr(&o));
        let case = format!("{provider} {status} {body}: {out}{err}");
        // ends the wait for a request if nauth sent none, so that the test fails and does not hang
        let _ = std::net::TcpStream::connect(url.trim_start_matches("http://").trim_end_matches("/token"));
        let form = served.join().unwrap();
        let callback = format!("https://app.example.com/auth/login/{provider}/callback");
        let sent: std::collections::HashMap<_, _> = url::form_urlencoded::parse(form.as_bytes()).collect();
        assert_eq!((&*sent["client_id"], &*sent["client_secret"]), ("the-id", "zzqq-secret"), "{case}");
        assert_eq!((&*sent["grant_type"], &*sent["code"]), ("authorization_code", "nauth-check"), "{case}");
        assert_eq!(sent["redirect_uri"], callback, "{case}");
        assert_eq!(o.status.success(), failure.is_none(), "{case}");
        match failure {
            None => assert!(
                out.contains(&format!("✓ login.{provider}   client id and secret accepted")) && out.contains(&callback),
                "{case}"
            ),
            Some(message) => {
                assert!(out.contains(&format!("✗ login.{provider}   {message}")), "{case}");
                // the parts after the one that failed are still tried
                assert!(out.contains("! upstream"), "{case}");
                assert!(err.contains(&format!("ERROR: failed: login.{provider}\n")), "{case}");
            }
        }
        assert!(!format!("{out}{err}").contains("zzqq"), "{case}");
    }
}

/// `check` tries a cloud store with no `NAUTH_STORE_*` variable, using the credentials of the machine: here those of a
/// metadata server that has none, so the store is a failure and not a warning.
#[test]
fn check_tries_the_store_with_the_credentials_of_the_machine() {
    use std::io::{Read as _, Write as _};
    let metadata = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = metadata.local_addr().unwrap().to_string();
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for stream in metadata.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_nauth"))
        .args(["--store", "gs://nauth-no-such-bucket/x", "check"])
        .current_dir(dir.path())
        // no credentials or login of the person who runs the test are found
        .env_clear()
        .env("NO_COLOR", "1")
        .env("NAUTH_SECRET", format!("NAUTH_SECRET_{}", "x".repeat(40)))
        .env("HOME", dir.path())
        .env("GCE_METADATA_HOST", &address)
        .env("GCE_METADATA_IP", &address)
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(!o.status.success() && stderr(&o).contains("failed: store"), "{out}{}", stderr(&o));
    assert!(out.contains("✗ store          gs://nauth-no-such-bucket/x\n"), "{out}");
    assert!(out.contains("no NAUTH_STORE_* variable is set") && out.contains("gcloud auth"), "{out}");
    assert!(asked.load(std::sync::atomic::Ordering::SeqCst) > 0, "{out}");
}
