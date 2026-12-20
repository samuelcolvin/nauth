//! The `nauth` command (plan section 9, CLI).

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Env, Upstream};
use crate::proxy::Proxy;
use crate::server::App;
use crate::upstream::{ChildEnv, Upstreams};

#[derive(Debug, Parser)]
#[command(name = "nauth", version, about = "An identity-aware reverse proxy")]
pub struct Cli {
    /// The configuration file
    #[arg(long, short, global = true, default_value = "nauth.toml", env = "NAUTH_CONFIG")]
    pub config: PathBuf,
    /// A .env file of NAUTH_* variables, read into nauth's configuration (not its environment)
    #[arg(long, global = true)]
    pub env_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy
    Serve,
    /// Check the configuration, the system certificate store and the object store, then exit
    Check,
    /// Print a new random value for NAUTH_SECRET
    Secret,
}

/// Writes a line of the CLI's output. The CLI's job is printing, so this is the one place it is allowed.
#[allow(clippy::print_stdout)]
pub fn out(line: &str) {
    println!("{line}");
}

#[allow(clippy::print_stderr)]
pub fn err(line: &str) {
    eprintln!("{line}");
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
    #[error("{0}")]
    Other(String),
}

fn other(e: impl std::fmt::Display) -> CliError {
    CliError::Other(e.to_string())
}

pub fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            err(&format!("nauth: cannot start the runtime: {e}"));
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            err(&format!("nauth: {e}"));
            std::process::ExitCode::FAILURE
        }
    }
}

pub async fn run(cli: Cli) -> Result<(), CliError> {
    if let Command::Secret = cli.command {
        let s = crate::crypto::random_token().map_err(other)?;
        out(&s);
        return Ok(());
    }
    let env = Env::load(cli.env_file.as_deref())?;
    let config = Config::load(&cli.config, &env)?;
    match cli.command {
        Command::Serve => serve(config).await,
        Command::Check => check(&config),
        Command::Secret => Ok(()),
    }
}

fn check(config: &Config) -> Result<(), CliError> {
    let certs = crate::tls::check_system_store().map_err(CliError::Other)?;
    out(&format!("configuration: ok ({})", config.site.origin));
    out(&format!("certificates: {certs}"));
    Ok(())
}

pub async fn serve(config: Config) -> Result<(), CliError> {
    crate::tls::check_system_store().map_err(CliError::Other)?;
    let telemetry = crate::telemetry::init(&config).map_err(other)?;
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| other(format!("cannot listen on {}: {e}", config.listen)))?;
    let stop = CancellationToken::new();
    let s = stop.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutting down");
        s.cancel();
    });
    let result = run_server(config, listener, stop).await;
    telemetry.shutdown();
    result
}

/// Runs nauth on `listener` until `stop`: what `nauth serve` does once telemetry is set up. Tests call it too.
pub async fn run_server(
    config: Config,
    listener: tokio::net::TcpListener,
    stop: CancellationToken,
) -> Result<(), CliError> {
    let local = listener.local_addr().map_err(other)?;
    let stop_children = CancellationToken::new();
    let (upstreams, children) = match &config.upstream {
        Upstream::Url(u) => {
            let host = u.host_str().unwrap_or("127.0.0.1").to_string();
            (Upstreams::fixed(&host, u.port_or_known_default().unwrap_or(80)), None)
        }
        Upstream::Command { argv, processes } => {
            let env = ChildEnv {
                jwks_url: format!("http://127.0.0.1:{}/.nauth/jwks.json", local.port()),
                issuer: config.site.origin.clone(),
            };
            let (u, done) = crate::upstream::supervise(argv, *processes, &env, &stop_children);
            (u, Some(done))
        }
    };
    let proxy = Proxy::new(upstreams, config.limits.upstream_timeout);
    let router = axum::Router::new();
    let app = Arc::new(App::new(config, proxy, router));
    tracing::info!(addr = %local, site = %app.config.site.origin, "nauth is listening");
    crate::server::serve(app, listener, stop).await;
    // requests have finished; now the children
    stop_children.cancel();
    if let Some(done) = children {
        let _ = done.await;
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
