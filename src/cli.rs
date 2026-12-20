//! The `nauth` command (plan section 9, CLI).

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use crate::auth::Auth;
use crate::config::{Config, Env, Upstream};
use crate::crypto::Secrets;
use crate::identity::Signer;
use crate::model::ClientKind;
use crate::ops::{NewUser, Ops};
use crate::proxy::Proxy;
use crate::server::App;
use crate::store::Store;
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
    /// Users: who may sign in
    #[command(subcommand)]
    Users(UsersCmd),
    /// Static bearer tokens, each acting as one user
    #[command(subcommand)]
    Tokens(TokensCmd),
    /// Admins: OAuth clients with the nauth:admin scope
    #[command(subcommand)]
    Admins(AdminsCmd),
    /// The keys that sign the identity JWT
    #[command(subcommand)]
    Keys(KeysCmd),
}

#[derive(Debug, Subcommand)]
pub enum UsersCmd {
    /// Add a user, active unless --inactive
    Add {
        email: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        inactive: bool,
    },
    List,
    /// Show a user, by id or email
    Show {
        user: String,
    },
    /// Stop a user signing in, and revoke everything they hold
    Deactivate {
        user: String,
    },
    Activate {
        user: String,
    },
    /// Delete a user and everything they hold
    Remove {
        user: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokensCmd {
    /// Create a token for a user; the token is printed once
    Create {
        /// the user's id or email
        user: String,
        #[arg(long)]
        name: String,
        /// lifetime, like 90d; no expiry if omitted
        #[arg(long)]
        expires: Option<String>,
    },
    List {
        #[arg(long)]
        user: Option<String>,
    },
    Revoke {
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AdminsCmd {
    /// Create an admin; its client id and secret are printed once
    Add {
        name: String,
    },
    List,
    /// Remove an admin and revoke its tokens
    Remove {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeysCmd {
    List,
    /// Sign with a new key; the old one leaves the JWKS once its JWTs have expired
    Rotate,
}

#[cfg(test)]
pub const TEST_SECRET: &str = "a test secret that is long enough to be used";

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
        Command::Check => check(&config).await,
        Command::Secret => Ok(()),
        Command::Users(c) => users(&ops(&config)?, c).await,
        Command::Tokens(c) => tokens(&ops(&config)?, c).await,
        Command::Admins(c) => admins(&ops(&config)?, c).await,
        Command::Keys(c) => keys(&config, c).await,
    }
}

/// The store and secrets, for the commands that act on the store directly. No cache: each command runs once.
pub fn ops(config: &Config) -> Result<Ops, CliError> {
    let secrets = Arc::new(Secrets::new(config.secret()?).map_err(other)?);
    let store = Store::open(&config.store_url, &config.store_options, std::time::Duration::ZERO).map_err(other)?;
    Ok(Ops::new(store, secrets))
}

fn json(v: &impl serde::Serialize) {
    out(&serde_json::to_string_pretty(v).unwrap_or_default());
}

async fn check(config: &Config) -> Result<(), CliError> {
    let certs = crate::tls::check_system_store().map_err(CliError::Other)?;
    out(&format!("configuration: ok ({})", config.site.origin));
    out(&format!("certificates: {certs}"));
    let o = ops(config)?;
    o.store.probe().await.map_err(other)?;
    out(&format!("store: ok ({}), conditional writes enforced", config.store_url));
    Ok(())
}

async fn users(o: &Ops, c: UsersCmd) -> Result<(), CliError> {
    match c {
        UsersCmd::Add { email, name, inactive } => {
            let u =
                o.create_user(NewUser { email, name, active: !inactive, ..NewUser::default() }).await.map_err(other)?;
            json(&u);
        }
        UsersCmd::List => json(&o.list_users().await.map_err(other)?),
        UsersCmd::Show { user } => json(&o.find_user(&user).await.map_err(other)?),
        UsersCmd::Deactivate { user } => set_active(o, &user, false).await?,
        UsersCmd::Activate { user } => set_active(o, &user, true).await?,
        UsersCmd::Remove { user } => {
            let u = o.find_user(&user).await.map_err(other)?;
            o.delete_user(&u.id).await.map_err(other)?;
            out(&format!("removed {}", u.email));
        }
    }
    Ok(())
}

async fn set_active(o: &Ops, user: &str, active: bool) -> Result<(), CliError> {
    let u = o.find_user(user).await.map_err(other)?;
    let u = o
        .update_user(&u.id, |u| {
            u.active = active;
            Ok(())
        })
        .await
        .map_err(other)?;
    json(&u);
    Ok(())
}

async fn tokens(o: &Ops, c: TokensCmd) -> Result<(), CliError> {
    match c {
        TokensCmd::Create { user, name, expires } => {
            let ttl =
                expires.map(|e| crate::config::Span::parse(&e).map(|s| s.0)).transpose().map_err(CliError::Other)?;
            json(&o.create_token(&user, &name, ttl).await.map_err(other)?);
        }
        TokensCmd::List { user } => json(&o.list_tokens(user.as_deref()).await.map_err(other)?),
        TokensCmd::Revoke { id } => {
            let id = crate::keys::Key::parse(&id).map_or(id, |k| k.id);
            if !o.revoke(crate::keys::Kind::Token, &id).await.map_err(other)? {
                return Err(CliError::Other(format!("no token {id}")));
            }
            out(&format!("revoked {id}"));
        }
    }
    Ok(())
}

async fn admins(o: &Ops, c: AdminsCmd) -> Result<(), CliError> {
    match c {
        AdminsCmd::Add { name } => {
            let c = o
                .create_client(ClientKind::Admin, &name, vec![crate::model::SCOPE_ADMIN.to_string()])
                .await
                .map_err(other)?;
            json(&serde_json::json!({"name": c.record.name, "client_id": c.record.client_id, "client_secret": c.key}));
        }
        AdminsCmd::List => {
            let list: Vec<_> = o
                .list_clients()
                .await
                .map_err(other)?
                .into_iter()
                .filter(|c| c.kind == ClientKind::Admin)
                .map(|c| serde_json::json!({"name": c.name, "client_id": c.client_id, "created": c.created}))
                .collect();
            json(&list);
        }
        AdminsCmd::Remove { name } => {
            let a = o.find_admin(&name).await.map_err(other)?;
            o.delete_client(&a.client_id).await.map_err(other)?;
            out(&format!("removed {}", a.name));
        }
    }
    Ok(())
}

async fn keys(config: &Config, c: KeysCmd) -> Result<(), CliError> {
    let o = ops(config)?;
    match c {
        KeysCmd::List => {
            let list: Vec<_> = o
                .store
                .list_records::<crate::model::SigningKey>("keys")
                .await
                .map_err(other)?
                .into_iter()
                .map(|k| serde_json::json!({"kid": k.kid, "created": k.created, "retire_after": k.retire_after}))
                .collect();
            json(&list);
        }
        KeysCmd::Rotate => {
            let kid =
                crate::identity::rotate(&o.store, &o.secrets, config.lifetimes.identity_jwt, config.lifetimes.cache)
                    .await
                    .map_err(other)?;
            out(&format!("now signing with {kid}"));
        }
    }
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
    let secrets = Arc::new(Secrets::new(config.secret()?).map_err(other)?);
    let store = Store::open(&config.store_url, &config.store_options, config.lifetimes.cache).map_err(other)?;
    store.probe().await.map_err(other)?;
    let signer = Arc::new(
        Signer::load(
            store.clone(),
            secrets.clone(),
            config.site.origin.clone(),
            config.lifetimes.identity_jwt,
            config.lifetimes.cache,
        )
        .await
        .map_err(other)?,
    );
    let auth = Arc::new(Auth { ops: Ops::new(store, secrets), signer });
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
    let config = Arc::new(config);
    let pages = crate::pages::Pages::load(&config.pages).map_err(other)?;
    let login = crate::login::shared_login(crate::tls::http_client().map_err(other)?);
    let router =
        crate::endpoints::router(crate::endpoints::Shared { auth: auth.clone(), config: config.clone(), pages, login });
    let app = Arc::new(App::new((*config).clone(), proxy, router, auth));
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
