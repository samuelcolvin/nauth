//! The upstream nauth forwards to: one fixed HTTP address, or `processes` copies of a command.
//!
//! With a command, [`supervise`] starts each copy on a free loopback port, restarts it when it exits (after 1s,
//! doubling to 30s while it keeps failing), and at shutdown sends SIGTERM, then SIGKILL after [`CHILD_GRACE`].
//! [`Upstreams::pick`] chooses round-robin among the copies that accept connections.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use process_wrap::tokio::{CommandWrap, KillOnDrop, ProcessGroup};
use tokio_util::sync::CancellationToken;
use tracing::Span;

const SIGTERM: i32 = 15;
/// how long children get between SIGTERM and SIGKILL
pub const CHILD_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Target {
    host: String,
    port: AtomicU16,
    healthy: AtomicBool,
}

/// Where requests go: round-robin across the healthy targets.
#[derive(Debug)]
pub struct Upstreams {
    targets: Vec<Target>,
    next: AtomicUsize,
}

impl Upstreams {
    /// A fixed HTTP address, always used.
    pub fn fixed(host: &str, port: u16) -> Arc<Self> {
        Arc::new(Self {
            targets: vec![Target {
                host: host.to_string(),
                port: AtomicU16::new(port),
                healthy: AtomicBool::new(true),
            }],
            next: AtomicUsize::new(0),
        })
    }

    /// `n` targets on 127.0.0.1 with no port yet. Each is unhealthy until its child accepts a connection.
    fn slots(n: usize) -> Arc<Self> {
        Arc::new(Self {
            targets: (0..n)
                .map(|_| Target { host: "127.0.0.1".into(), port: AtomicU16::new(0), healthy: AtomicBool::new(false) })
                .collect(),
            next: AtomicUsize::new(0),
        })
    }

    /// The host and port of the next healthy target, if any.
    pub fn pick(&self) -> Option<(&str, u16)> {
        let n = self.targets.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..n).find_map(|i| {
            let t = &self.targets[(start + i) % n];
            t.healthy.load(Ordering::Acquire).then(|| (t.host.as_str(), t.port.load(Ordering::Acquire)))
        })
    }

    /// How many targets are accepting connections.
    pub fn healthy(&self) -> usize {
        self.targets.iter().filter(|t| t.healthy.load(Ordering::Acquire)).count()
    }
}

/// A free loopback port. Another process could take it before the child binds it; the child then fails to
/// start and is restarted on a new port. Until the child exits, `run_slot` cannot tell that process from the
/// child, and requests go to it. `docs.md` says so; closing the gap needs another way to give the child its
/// socket than `PORT`.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// What a child is given besides `PORT`. It has no `Debug`, because the values of `file` can be secrets.
#[derive(Clone)]
pub struct ChildEnv {
    pub jwks_url: String,
    /// the admin API on the same listener as the JWKS
    pub admin_url: String,
    pub issuer: String,
    /// the variables of the env file that are not `NAUTH_*`; one that is also in nauth's environment is not used
    pub file: Vec<(String, String)>,
    /// `upstream.remove_env`: the variables a child does not get, besides `NAUTH_*`. An entry is a name, or the start
    /// of one and a `*`.
    pub remove: Vec<String>,
}

impl ChildEnv {
    /// Whether a child must not get this variable of nauth's environment or of the env file. Every `NAUTH_*` variable
    /// is withheld, because nauth reads its own secrets from those.
    fn withholds(&self, name: &str) -> bool {
        name.starts_with("NAUTH_")
            || self.remove.iter().any(|entry| match entry.strip_suffix('*') {
                Some(start) => name.starts_with(start),
                None => name == entry,
            })
    }
}

/// Starts `processes` copies of `argv` and keeps them running until `shutdown`.
/// Returns the targets and a handle. Once every child has stopped, the handle gives the number that were killed.
/// The span of each copy's first start is a child of the current span, which is exported once they have ended.
///
/// # Arguments
/// * `argv` - the command and its arguments
/// * `processes` - how many copies to run, each with its own `PORT`
/// * `env` - what is set in each child's environment and what is removed from it
/// * `shutdown` - when canceled, each child gets SIGTERM, then SIGKILL after [`CHILD_GRACE`]
pub fn supervise(
    argv: &[String],
    processes: usize,
    env: &ChildEnv,
    shutdown: &CancellationToken,
) -> (Arc<Upstreams>, tokio::task::JoinHandle<usize>) {
    let ups = Upstreams::slots(processes);
    let launch = Span::current();
    let mut tasks = Vec::new();
    for slot in 0..processes {
        let ups = ups.clone();
        let argv = argv.to_vec();
        let env = env.clone();
        let shutdown = shutdown.clone();
        let launch = launch.clone();
        tasks.push(tokio::spawn(async move { run_slot(slot, &argv, &env, &ups, shutdown, launch).await }));
    }
    let done = tokio::spawn(async move {
        let mut killed = 0;
        for t in tasks {
            killed += usize::from(t.await.unwrap_or(false));
        }
        killed
    });
    (ups, done)
}

/// The span of one start of the command, from before the process exists until it accepts a connection.
/// It is a child of `launch`, or the root of a trace without it, as for a restart.
fn starting(slot: usize, argv: &[String], launch: Option<&Span>) -> Span {
    let command = crate::config::command_text(argv);
    tracing::info_span!(
        parent: launch.and_then(Span::id),
        "starting the upstream",
        otel.name = %format!("starting the upstream {command}"),
        otel.status_code = tracing::field::Empty,
        command,
        slot,
        port = tracing::field::Empty,
        pid = tracing::field::Empty,
    )
}

/// Ends the span of a start that failed, as an error. `log` logs the reason inside it.
fn start_failed(span: Span, log: impl FnOnce()) {
    span.record("otel.status_code", "ERROR");
    span.in_scope(log);
    drop(span);
}

/// Runs the child for one slot until `shutdown`. Starts it on a free port, marks the target healthy once the
/// port accepts a connection, and starts it again when it exits.
/// Returns whether the child outlasted [`CHILD_GRACE`] and was killed.
async fn run_slot(
    slot: usize,
    argv: &[String],
    env: &ChildEnv,
    ups: &Upstreams,
    shutdown: CancellationToken,
    launch: Span,
) -> bool {
    let target = &ups.targets[slot];
    // only the first start is part of the launch, whose span is not exported while this holds it
    let mut launch = Some(launch);
    let mut delay = Duration::from_secs(1);
    loop {
        if shutdown.is_cancelled() {
            return false;
        }
        let mut span = starting(slot, argv, launch.as_ref());
        launch = None;
        let port = match free_port() {
            Ok(p) => p,
            Err(e) => {
                start_failed(span, || tracing::error!(slot, error = %e, "no free port for the upstream"));
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        span.record("port", port);
        target.port.store(port, Ordering::Release);
        let mut cmd = CommandWrap::with_new(&argv[0], |c| {
            c.args(&argv[1..]);
            // A child gets the rest of nauth's environment, which can hold a credential nauth uses too, such as
            // OTEL_EXPORTER_OTLP_HEADERS. nauth's environment replaces the env file, as it does for NAUTH_* variables.
            for (k, v) in &env.file {
                if !env.withholds(k) && std::env::var_os(k).is_none() {
                    c.env(k, v);
                }
            }
            for (k, _) in std::env::vars_os() {
                if env.withholds(&k.to_string_lossy()) {
                    c.env_remove(k);
                }
            }
            c.env("PORT", port.to_string());
            c.env("NAUTH_JWKS_URL", &env.jwks_url);
            c.env("NAUTH_ADMIN_URL", &env.admin_url);
            c.env("NAUTH_ISSUER", &env.issuer);
            c.stdin(std::process::Stdio::null());
        });
        #[cfg(unix)]
        cmd.wrap(ProcessGroup::leader());
        cmd.wrap(KillOnDrop);
        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                start_failed(span, || {
                    tracing::error!(slot, command = %argv[0], error = %e, "the upstream command failed to start");
                });
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = shutdown.cancelled() => return false,
                }
                delay = (delay * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        span.record("pid", child.id());

        // used once it accepts a connection
        let ready = async {
            loop {
                if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    target.healthy.store(true, Ordering::Release);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };

        let outcome = {
            let mut wait = child.wait();
            tokio::pin!(ready);
            let mut is_ready = false;
            loop {
                tokio::select! {
                    status = &mut wait => break Some(status),
                    () = &mut ready, if !is_ready => {
                        is_ready = true;
                        // the start is over, which ends its span
                        span = Span::none();
                    }
                    () = shutdown.cancelled() => break None,
                }
            }
        };
        let Some(status) = outcome else {
            // a start that the shutdown interrupted ends here, not after the grace period
            drop(span);
            target.healthy.store(false, Ordering::Release);
            let _ = child.signal(SIGTERM);
            let outlasted = tokio::time::timeout(CHILD_GRACE, child.wait()).await.is_err();
            if outlasted {
                let _ = Box::into_pin(child.kill()).await;
            }
            return outlasted;
        };
        target.healthy.store(false, Ordering::Release);
        // the span is still open when the child never accepted a connection
        start_failed(span, || match status {
            Ok(s) => tracing::warn!(slot, status = %s, "the upstream exited"),
            Err(e) => tracing::warn!(slot, error = %e, "waiting for the upstream failed"),
        });
        // a child that ran for a while starts again quickly; one that keeps failing waits longer each time
        if started.elapsed() > Duration::from_secs(30) {
            delay = Duration::from_secs(1);
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = shutdown.cancelled() => return false,
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withheld_variables() {
        let remove = ["DEPLOY_TOKEN", "OTEL_*"].map(String::from).to_vec();
        let env = ChildEnv {
            jwks_url: String::new(),
            admin_url: String::new(),
            issuer: String::new(),
            file: Vec::new(),
            remove,
        };
        for name in ["NAUTH_SECRET", "NAUTH_", "DEPLOY_TOKEN", "OTEL_", "OTEL_SERVICE_NAME"] {
            assert!(env.withholds(name), "{name}");
        }
        for name in ["PATH", "DEPLOY_TOKEN_2", "DEPLOY_TOKE", "OTEL", "MY_OTEL_X", "otel_x", "NAUTH"] {
            assert!(!env.withholds(name), "{name}");
        }
    }

    #[test]
    fn round_robin_skips_unhealthy() {
        let u = Upstreams::slots(3);
        assert_eq!(u.pick(), None);
        for (i, t) in u.targets.iter().enumerate() {
            t.port.store(1000 + u16::try_from(i).unwrap(), Ordering::Release);
        }
        u.targets[0].healthy.store(true, Ordering::Release);
        u.targets[2].healthy.store(true, Ordering::Release);
        let picks: Vec<_> = (0..4).filter_map(|_| u.pick()).collect();
        assert!(picks.iter().all(|p| *p != ("127.0.0.1", 1001)));
        assert!(picks.contains(&("127.0.0.1", 1000)));
        assert!(picks.contains(&("127.0.0.1", 1002)));
        assert_eq!(u.healthy(), 2);
    }
}
