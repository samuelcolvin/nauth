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

    /// The `host:port` of the next healthy target, if any.
    pub fn pick(&self) -> Option<String> {
        let n = self.targets.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..n).find_map(|i| {
            let t = &self.targets[(start + i) % n];
            t.healthy.load(Ordering::Acquire).then(|| format!("{}:{}", t.host, t.port.load(Ordering::Acquire)))
        })
    }

    /// How many targets are accepting connections.
    pub fn healthy(&self) -> usize {
        self.targets.iter().filter(|t| t.healthy.load(Ordering::Acquire)).count()
    }
}

/// A free loopback port. Another process could take it before the child binds it; the child then fails to
/// start and is restarted on a new port. Until the child exits, `run_slot` cannot tell that process from the
/// child, and requests go to it. The README says so; closing the gap needs another way to give the child its
/// socket than `PORT`.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// What a child is given besides `PORT`.
#[derive(Debug, Clone)]
pub struct ChildEnv {
    pub jwks_url: String,
    pub issuer: String,
}

/// Starts `processes` copies of `argv` and keeps them running until `shutdown`.
/// Returns the targets and a handle that resolves once every child has stopped.
///
/// # Arguments
/// * `argv` - the command and its arguments
/// * `processes` - how many copies to run, each with its own `PORT`
/// * `env` - the JWKS URL and issuer set in each child's environment
/// * `shutdown` - when cancelled, each child gets SIGTERM, then SIGKILL after [`CHILD_GRACE`]
pub fn supervise(
    argv: &[String],
    processes: usize,
    env: &ChildEnv,
    shutdown: &CancellationToken,
) -> (Arc<Upstreams>, tokio::task::JoinHandle<()>) {
    let ups = Upstreams::slots(processes);
    let mut tasks = Vec::new();
    for slot in 0..processes {
        let ups = ups.clone();
        let argv = argv.to_vec();
        let env = env.clone();
        let shutdown = shutdown.clone();
        tasks.push(tokio::spawn(async move { run_slot(slot, &argv, &env, &ups, shutdown).await }));
    }
    let done = tokio::spawn(async move {
        for t in tasks {
            let _ = t.await;
        }
    });
    (ups, done)
}

/// Runs the child for one slot until `shutdown`. Starts it on a free port, marks the target healthy once the
/// port accepts a connection, and starts it again when it exits.
async fn run_slot(slot: usize, argv: &[String], env: &ChildEnv, ups: &Upstreams, shutdown: CancellationToken) {
    let target = &ups.targets[slot];
    let mut delay = Duration::from_secs(1);
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let port = match free_port() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(slot, error = %e, "no free port for the upstream");
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        target.port.store(port, Ordering::Release);
        let mut cmd = CommandWrap::with_new(&argv[0], |c| {
            c.args(&argv[1..]);
            // no NAUTH_* variable reaches a child: every credential nauth holds uses that prefix
            for (k, _) in std::env::vars_os() {
                if k.to_string_lossy().starts_with("NAUTH_") {
                    c.env_remove(k);
                }
            }
            c.env("PORT", port.to_string());
            c.env("NAUTH_JWKS_URL", &env.jwks_url);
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
                tracing::error!(slot, command = %argv[0], error = %e, "the upstream command failed to start");
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = shutdown.cancelled() => return,
                }
                delay = (delay * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        tracing::info!(slot, port, pid = child.id(), "started the upstream");

        // used once it accepts a connection
        let ready = async {
            loop {
                if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    target.healthy.store(true, Ordering::Release);
                    tracing::info!(slot, port, "the upstream is accepting connections");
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
                    () = &mut ready, if !is_ready => is_ready = true,
                    () = shutdown.cancelled() => break None,
                }
            }
        };
        let Some(status) = outcome else {
            target.healthy.store(false, Ordering::Release);
            let _ = child.signal(SIGTERM);
            if tokio::time::timeout(CHILD_GRACE, child.wait()).await.is_err() {
                tracing::warn!(slot, "the upstream outlasted its grace period; killing it");
                let _ = Box::into_pin(child.kill()).await;
            }
            return;
        };
        target.healthy.store(false, Ordering::Release);
        match status {
            Ok(s) => tracing::warn!(slot, status = %s, "the upstream exited"),
            Err(e) => tracing::warn!(slot, error = %e, "waiting for the upstream failed"),
        }
        // a child that ran for a while starts again quickly; one that keeps failing waits longer each time
        if started.elapsed() > Duration::from_secs(30) {
            delay = Duration::from_secs(1);
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = shutdown.cancelled() => return,
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(picks.iter().all(|p| p != "127.0.0.1:1001"));
        assert!(picks.contains(&"127.0.0.1:1000".to_string()));
        assert!(picks.contains(&"127.0.0.1:1002".to_string()));
        assert_eq!(u.healthy(), 2);
    }
}
