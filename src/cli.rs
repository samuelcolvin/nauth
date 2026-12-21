//! The `nauth` command line.
//!
//! `serve` runs the proxy and `check` validates the configuration, the certificate store and the object store.
//! The other subcommands (`users`, `tokens`, `admins`, `clients`, `sessions`, `links`, `keys`, `sweep`) act on
//! the object store directly through [`crate::ops::Ops`], without a running server.
//! Records are printed as JSON and confirmations as a line of text. An error goes to stderr and the exit code
//! is 1.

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
    /// OAuth clients for services, optionally with the nauth:links scope
    #[command(subcommand)]
    Clients(ClientsCmd),
    /// A user's sessions and OAuth grants
    #[command(subcommand)]
    Sessions(SessionsCmd),
    /// Temporary links: a URL that acts as a user on one path
    #[command(subcommand)]
    Links(LinksCmd),
    /// The keys that sign the identity JWT
    #[command(subcommand)]
    Keys(KeysCmd),
    /// Remove expired keys, stale client registrations and retired signing keys (serve does this itself)
    Sweep,
}

#[derive(Debug, Subcommand)]
pub enum ClientsCmd {
    /// Create a service client; its id and secret are printed once
    Add {
        name: String,
        /// may create temporary links (for the application itself)
        #[arg(long)]
        links: bool,
    },
    List,
    /// Delete a client and revoke its tokens
    Remove {
        client_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionsCmd {
    List {
        user: String,
    },
    /// End every session and OAuth grant the user holds
    Revoke {
        user: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum LinksCmd {
    /// Create a link; its URL is printed once
    Create {
        user: String,
        path: String,
        /// how long it works, like 1h; at most lifetimes.link_max
        #[arg(long)]
        expires: String,
        /// also under the path, not only the path itself
        #[arg(long)]
        prefix: bool,
        /// the methods it works for, instead of GET and HEAD, e.g. --method GET --method POST
        #[arg(long = "method")]
        methods: Vec<String>,
        /// JSON given to the upstream as nauth_link
        #[arg(long)]
        data: Option<String>,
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
#[cfg(test)]
#[test]
fn children_reach_nauth_where_it_listens() {
    for (listen, reach) in [
        ("0.0.0.0:80", "127.0.0.1:80"),
        ("[::]:80", "[::1]:80"),
        ("[::1]:80", "[::1]:80"),
        ("10.0.0.5:80", "10.0.0.5:80"),
    ] {
        assert_eq!(loopback_or(listen.parse().unwrap()).to_string(), reach);
    }
}

pub const TEST_SECRET: &str = "a test secret that is long enough to be used";

/// Writes a line of the CLI's output. The CLI's job is printing, so this is the one place it is allowed.
#[allow(clippy::print_stdout)]
pub fn out(line: &str) {
    println!("{line}");
}

/// Writes a line to stderr.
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

/// Turns any error into [`CliError::Other`] with the error's message.
fn other(e: impl std::fmt::Display) -> CliError {
    CliError::Other(e.to_string())
}

/// Parses the arguments, runs the command on a new multi-threaded tokio runtime and returns the exit code.
/// An error is printed to stderr as `nauth: <error>`.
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

/// Runs one parsed command. `secret` needs no configuration; every other command first loads the env file and
/// `nauth.toml`.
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
        Command::Clients(c) => clients(&ops(&config)?, c).await,
        Command::Sessions(c) => sessions(&ops(&config)?, c).await,
        Command::Links(c) => links(&config, c).await,
        Command::Sweep => {
            json(&crate::sweep::sweep(&ops(&config)?, crate::model::now()).await.map_err(other)?);
            Ok(())
        }
    }
}

/// The store and secrets, for the commands that act on the store directly. No cache: each command runs once.
pub fn ops(config: &Config) -> Result<Ops, CliError> {
    let secrets = Arc::new(Secrets::new(config.secret()?).map_err(other)?);
    let store = Store::open(&config.store_url, &config.store_options, std::time::Duration::ZERO).map_err(other)?;
    Ok(Ops::new(store, secrets))
}

/// The address a child reaches nauth on: the listening address, or loopback of the same family when nauth listens on
/// every address.
fn loopback_or(local: std::net::SocketAddr) -> std::net::SocketAddr {
    let ip: std::net::IpAddr = match local.ip() {
        std::net::IpAddr::V4(a) if a.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::IpAddr::V6(a) if a.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    std::net::SocketAddr::new(ip, local.port())
}

/// Prints a value to stdout as indented JSON.
fn json(v: &impl serde::Serialize) {
    out(&serde_json::to_string_pretty(v).unwrap_or_default());
}

/// `nauth check`: reports the site's origin, checks that the system certificate store is not empty, and checks
/// that the object store enforces conditional writes.
async fn check(config: &Config) -> Result<(), CliError> {
    let certs = crate::tls::check_system_store().map_err(CliError::Other)?;
    out(&format!("configuration: ok ({})", config.site.origin));
    out(&format!("certificates: {certs}"));
    let o = ops(config)?;
    o.store.probe().await.map_err(other)?;
    out(&format!("store: ok ({}), conditional writes enforced", config.store_url));
    Ok(())
}

/// `nauth users`: add, list, show, deactivate, activate or remove a user.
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

/// Sets a user's `active` flag and prints the user. Deactivating revokes every key the user holds.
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

/// `nauth tokens`: create, list or revoke a bearer token. `revoke` takes the token's id or the whole token.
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

/// `nauth admins`: add, list or remove an admin client. `add` prints the client id and secret.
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

/// `nauth clients`: add or remove a service client, or list the service and dynamic clients.
async fn clients(o: &Ops, c: ClientsCmd) -> Result<(), CliError> {
    match c {
        ClientsCmd::Add { name, links } => {
            let scopes = if links { vec![crate::model::SCOPE_LINKS.to_string()] } else { vec![] };
            let c = o.create_client(ClientKind::Service, &name, scopes).await.map_err(other)?;
            json(
                &serde_json::json!({"name": c.record.name, "client_id": c.record.client_id, "client_secret": c.key, "scopes": c.record.scopes}),
            );
        }
        ClientsCmd::List => {
            let list: Vec<_> = o
                .list_clients()
                .await
                .map_err(other)?
                .into_iter()
                .filter(|c| c.kind != ClientKind::Admin)
                .map(|c| serde_json::json!({"client_id": c.client_id, "kind": c.kind, "name": c.name, "scopes": c.scopes, "redirect_uris": c.redirect_uris, "created": c.created}))
                .collect();
            json(&list);
        }
        ClientsCmd::Remove { client_id } => {
            o.delete_client(&client_id).await.map_err(other)?;
            out(&format!("removed {client_id}"));
        }
    }
    Ok(())
}

/// `nauth sessions`: list or revoke a user's sessions, access tokens and refresh tokens.
async fn sessions(o: &Ops, c: SessionsCmd) -> Result<(), CliError> {
    match c {
        SessionsCmd::List { user } => json(&o.sessions(&user).await.map_err(other)?),
        SessionsCmd::Revoke { user } => {
            let mut n = 0;
            for s in o.sessions(&user).await.map_err(other)? {
                if let Some(k) = crate::keys::Kind::parse(&s.kind)
                    && o.revoke(k, &s.id).await.map_err(other)?
                {
                    n += 1;
                }
            }
            out(&format!("revoked {n}"));
        }
    }
    Ok(())
}

/// `nauth links`: create, list or revoke a link. `create` prints the URL, and `revoke` takes the link's id or
/// its whole key.
async fn links(config: &Config, c: LinksCmd) -> Result<(), CliError> {
    let o = ops(config)?;
    match c {
        LinksCmd::Create { user, path, expires, prefix, methods, data } => {
            let ttl = crate::config::Span::parse(&expires).map_err(CliError::Other)?.0;
            let data = data.map(|d| serde_json::from_str(&d)).transpose().map_err(|e| other(format!("--data: {e}")))?;
            let c = o
                .create_link(&user, &path, prefix, methods, ttl, config.lifetimes.link_max, &config.paths, data)
                .await
                .map_err(other)?;
            json(&serde_json::json!({"url": format!("{}?auth={}", config.site.url(&path), c.key), "link": c.record}));
        }
        LinksCmd::List { user } => json(&o.list_links(user.as_deref()).await.map_err(other)?),
        LinksCmd::Revoke { id } => {
            let id = crate::keys::Key::parse(&id).map_or(id, |k| k.id);
            if !o.revoke(crate::keys::Kind::Link, &id).await.map_err(other)? {
                return Err(CliError::Other(format!("no link {id}")));
            }
            out(&format!("revoked {id}"));
        }
    }
    Ok(())
}

/// `nauth keys`: list the signing keys, or rotate them.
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

/// `nauth serve`: checks the certificate store, sets up telemetry, binds `listen` and runs until SIGTERM or
/// Ctrl-C.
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
    tokio::spawn(crate::sweep::run(auth.ops.clone(), stop.clone()));
    let stop_children = CancellationToken::new();
    let (upstreams, children) = match &config.upstream {
        Upstream::Url(u) => {
            let host = u.host_str().unwrap_or("127.0.0.1").to_string();
            (Upstreams::fixed(&host, u.port_or_known_default().unwrap_or(80)), None)
        }
        Upstream::Command { argv, processes } => {
            let env = ChildEnv {
                jwks_url: format!("http://{}/.nauth/jwks.json", loopback_or(local)),
                issuer: config.site.origin.clone(),
            };
            let (u, done) = crate::upstream::supervise(argv, *processes, &env, &stop_children);
            (u, Some(done))
        }
    };
    let proxy = Proxy::new(upstreams, config.limits.upstream_timeout);
    let config = Arc::new(config);
    let pages = crate::pages::Pages::load(&config.pages, &config.paths.login).map_err(other)?;
    let login = crate::login::shared_login(crate::tls::http_client().map_err(other)?);
    let router = crate::endpoints::router(crate::endpoints::Shared {
        auth: auth.clone(),
        config: config.clone(),
        pages,
        login,
        registrations: Arc::default(),
    });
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

/// Resolves on SIGTERM or Ctrl-C. On systems that are not Unix, only on Ctrl-C.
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
