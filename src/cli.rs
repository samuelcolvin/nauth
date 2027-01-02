//! The `nauth` command line.
//!
//! `serve` runs the proxy and `check` validates the configuration, the certificate store, the object store,
//! the sign-in providers' credentials and the upstream.
//! `admins` and `reset-secret` act on the object store directly ([`crate::admin::admins::Admins`], [`crate::reset`]),
//! without a running server.
//! The other subcommands ([`RemoteCommand`]) call the admin API of a running nauth with an admin's key
//! ([`crate::admin::client`]), and read neither the configuration nor the store.
//! A list is printed as a table, or as JSON with `--json`, other records as JSON and confirmations as a line of text.
//! An error goes to stderr and the exit code is 1.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::error::{ContextKind, ContextValue};
use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use http::Method;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::admin::admins::{Access, Admins};
use crate::admin::client::{Client, KeyFile, NewKeyFile, body};
use crate::admin::signing::PrivateKey;
use crate::config::{Config, Env, Overrides, Setting, Upstream};
use crate::crypto::Secrets;
use crate::gateway::auth::Auth;
use crate::gateway::identity::Signer;
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::proxy::Proxy;
use crate::outbound::Http;
use crate::pages::Favicon;
use crate::server::App;
use crate::store::{Store, StoreError};
use crate::table::{Column, Show, printable, printable_lines, table};
use crate::upstream::{ChildEnv, Upstreams};

#[derive(Debug, Parser)]
#[command(name = "nauth", version, about = "An identity-aware reverse proxy")]
pub struct Cli {
    /// The configuration file; without this, nauth.toml in the working directory when there is one
    #[arg(long, short, global = true, env = "NAUTH_CONFIG")]
    pub config: Option<PathBuf>,
    /// The site's URL, in place of site.url; without either, http://localhost on the port nauth listens on
    #[arg(long, global = true, value_name = "URL")]
    pub site_url: Option<String>,
    /// The object store's URL, in place of store.url; without either, the directory ./nauth-store
    #[arg(long, global = true, value_name = "URL")]
    pub store: Option<String>,
    /// A file of environment variables: nauth reads the NAUTH_* ones, and the upstream command gets the others
    /// [default: .env.nauth beside the configuration file, if it is there]
    #[arg(long, short, global = true)]
    pub env_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Default, clap::Args)]
pub struct ServeArgs {
    /// How many copies of the upstream command to run, in place of upstream.processes
    #[arg(long, value_name = "N")]
    pub processes: Option<usize>,
    /// The address to bind, in place of site.listen or site.port
    #[arg(long, value_name = "ADDRESS", conflicts_with = "port")]
    pub listen: Option<std::net::SocketAddr>,
    /// The port to bind on every address (0.0.0.0), in place of site.listen or site.port
    #[arg(long)]
    pub port: Option<u16>,
    /// Print every setting at the start, not only those that are set; the ones left at their default are dimmed
    #[arg(long)]
    pub show_all: bool,
    /// The upstream, in place of the configuration's upstream table: an http:// URL, or a command and its arguments
    #[arg(last = true, value_name = "URL | COMMAND")]
    pub upstream: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy
    Serve(ServeArgs),
    /// Check the configuration, certificate store, object store, sign-in credentials and upstream, then exit
    Check(ServeArgs),
    /// Print a new random value for NAUTH_SECRET
    Secret,
    /// Admins: who may manage nauth with the commands below. Uses the store and NAUTH_SECRET directly
    #[command(subcommand)]
    Admins(AdminsCmd),
    #[command(flatten)]
    Remote(RemoteCommand),
    /// After losing NAUTH_SECRET: delete every admin, credential and signing key, which keeps the users
    ResetSecret {
        /// delete and rewrite; without it the command counts what it would delete and changes nothing
        #[arg(long)]
        confirm: bool,
    },
}

/// The commands that call the admin API of a running nauth.
#[derive(Debug, Subcommand)]
pub enum RemoteCommand {
    /// Users: who may sign in. A user's id is like github:583231 or google:110248495921238986420
    Users(Remote<UsersCmd>),
    /// Tokens and links, each acting as one user on the paths it is for
    Tokens(Remote<TokensCmd>),
    /// Invitations: secret links that let people become users
    Invitations(Remote<InvitationsCmd>),
    /// Sessions, and the OAuth grants of the apps that act for a user
    Sessions(Remote<SessionsCmd>),
    /// The keys that sign the identity JWT
    Keys(Remote<KeysCmd>),
}

// A command for the admin API, and the key to call it with.
// Not a doc comment: clap would show it as the description of a command that has none of its own.
#[derive(Debug, clap::Args)]
pub struct Remote<C: Subcommand> {
    /// The admin key that `nauth admins add` wrote [default: .nauth_key.json in the working directory]
    #[arg(long, global = true, value_name = "PATH")]
    pub key_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: C,
}

// How a list command prints.
// Not a doc comment: clap would show it as the description of a command that has none of its own.
#[derive(Debug, Default, clap::Args)]
pub struct Format {
    /// Print indented JSON, not a table
    #[arg(long)]
    pub json: bool,
}

// Which records a list command prints, and how.
// Not a doc comment: clap would show it as the description of a command that has none of its own.
#[derive(Debug, clap::Args)]
pub struct ListArgs {
    /// Which page to print, of 50 records
    #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..))]
    pub page: u64,
    /// Print every record
    #[arg(long, conflicts_with = "page")]
    pub all: bool,
    #[command(flatten)]
    pub format: Format,
}

#[derive(Debug, Subcommand)]
pub enum SessionsCmd {
    /// List a user's sessions and OAuth grants, or everyone's, with where each session was made
    List {
        /// The user's id, like github:583231; without it, everyone's
        user: Option<String>,
        /// Which page to print, of the sessions of 50 users
        #[arg(long, value_name = "N", conflicts_with = "user", value_parser = clap::value_parser!(u64).range(1..))]
        page: Option<u64>,
        /// Print every user's sessions
        #[arg(long, conflicts_with_all = ["page", "user"])]
        all: bool,
        #[command(flatten)]
        format: Format,
    },
    /// End every session and OAuth grant of a user, or one of them
    #[command(group = clap::ArgGroup::new("which").required(true).args(["user", "id"]))]
    Revoke {
        /// The user's id, like github:583231
        user: Option<String>,
        /// Only the session or grant with this id, as the list shows it
        #[arg(long)]
        id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum UsersCmd {
    /// List the users, in no particular order
    List(ListArgs),
    /// Show a user
    Show {
        /// The user's id, like github:583231
        user: String,
    },
    /// Stop a user signing in, and revoke everything they hold
    Deactivate {
        /// The user's id, like github:583231
        user: String,
    },
    /// Let an inactive user sign in; credentials revoked by deactivation stay revoked
    Activate {
        /// The user's id, like github:583231
        user: String,
    },
    /// Delete a user and everything they hold
    Remove {
        /// The user's id, like github:583231
        user: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokensCmd {
    /// Create a token for the Authorization header, or with --link a URL. Its secret is printed once
    #[command(group = clap::ArgGroup::new("what").required(true).multiple(true).args(["name", "link"]))]
    Create {
        /// The id of the user it acts as, like github:583231
        user: String,
        /// A name to recognize it by in the list, which only a link may be without
        #[arg(long)]
        name: Option<String>,
        /// Create a link to this page, like /reports/q3.pdf: a URL that works for GET and HEAD
        #[arg(long, value_name = "PAGE")]
        link: Option<String>,
        /// A path it works for, like /mcp/* for /mcp and what is under it; may be repeated [default: every path, or
        /// the link's page]
        #[arg(long = "path", value_name = "PATTERN")]
        paths: Vec<String>,
        /// How long it works, like 90d [default: for ever, or 1h for a link, which lifetimes.link_max limits]
        #[arg(long)]
        expires: Option<String>,
        /// JSON given to the upstream as nauth_link
        #[arg(long, requires = "link")]
        data: Option<String>,
    },
    /// List the tokens and links, without their secrets
    List {
        /// only this user's, by id
        #[arg(long)]
        user: Option<String>,
        #[command(flatten)]
        list: ListArgs,
    },
    /// Revoke a token or a link, which stops working
    Revoke {
        /// Its id, or the whole key
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum InvitationsCmd {
    /// Create an invitation and print its URL, once. Anyone who has the URL can use it
    Create {
        /// How many people it lets in, from 1 to 100
        #[arg(long, value_name = "N", default_value_t = 1, allow_negative_numbers = true,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(crate::gateway::manage::MOST_USES)))]
        uses: u32,
        /// How long it works, like 12h
        #[arg(long, default_value = "7d")]
        expires: String,
    },
    /// List the invitations and who used them, without their secrets
    List(ListArgs),
    /// Revoke an invitation, which then lets nobody else in. The users it let in stay
    Revoke {
        /// Its id, or the whole key
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AdminsCmd {
    /// Create an admin, and write the key that the other commands use to a new file
    Add {
        /// The admin's name, which no other admin has
        name: String,
        /// Let it only list users, tokens, invitations, sessions and signing keys; without this it may do everything
        #[arg(long)]
        read_only: bool,
        /// Where to write the key, or - for stdout
        #[arg(long, value_name = "PATH", default_value = crate::admin::client::DEFAULT_KEY_FILE)]
        key_file: PathBuf,
    },
    /// List the admins
    List(Format),
    /// Remove an admin, whose key stops working. What it created stays
    Remove {
        /// The admin's name or id
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeysCmd {
    /// List the signing keys, and when each old one retires
    List(Format),
    /// Sign with a new key; the old one leaves the JWKS once its JWTs have expired
    Rotate,
}

pub const TEST_SECRET: &str = "a test secret that is long enough to be used";

/// Writes a line of the CLI's output, with any `NAUTH_SECRET` in it masked ([`crate::config::redact`]).
pub fn out(line: &str) {
    out_unmasked(&crate::config::redact(line));
}

/// Writes one line to stdout as [`out`] does, without the characters that a terminal acts on ([`printable`]): for text
/// with a name or an id that this process did not make.
fn say(line: &str) {
    out(&printable(line));
}

/// Writes a line to stderr, with any `NAUTH_SECRET` in it masked ([`crate::config::redact`]).
pub fn err(line: &str) {
    err_unmasked(&crate::config::redact(line));
}

/// Writes a line to stdout as it is. Only for the secret that `nauth secret` has generated; everything else goes
/// through [`out`]. The CLI's job is printing, so this and [`err_unmasked`] are the two places it is allowed.
#[allow(clippy::print_stdout)]
fn out_unmasked(line: &str) {
    println!("{line}");
}

/// Writes a line to stderr as it is. Only for the secret that `serve` has generated; everything else goes
/// through [`err`].
#[allow(clippy::print_stderr)]
fn err_unmasked(line: &str) {
    eprintln!("{line}");
}

/// A new `NAUTH_SECRET`: [`crate::config::SECRET_PREFIX`], then 43 random letters and digits.
fn new_secret() -> Result<zeroize::Zeroizing<String>, CliError> {
    let random = zeroize::Zeroizing::new(crate::crypto::random_token().map_err(other)?);
    Ok(zeroize::Zeroizing::new(format!("{}{}", crate::config::SECRET_PREFIX, *random)))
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
/// An error is printed to stderr with [`error_text`].
pub fn main() -> std::process::ExitCode {
    let matches = Cli::command().try_get_matches().unwrap_or_else(|e| similar_subcommands(e).exit());
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if let Err(e) = check_flags(&matches, &cli.command) {
        err(&error_text(&e.to_string(), color()));
        return std::process::ExitCode::FAILURE;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            err(&error_text(&format!("cannot start the runtime: {e}"), color()));
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            err(&error_text(&e.to_string(), color()));
            std::process::ExitCode::FAILURE
        }
    }
}

/// The Jaro similarity to an unknown subcommand above which a subcommand is suggested. clap's own threshold is 0.7 and
/// cannot be set; it suggests `users` and `secret` for `server`. At 0.85, `ls` would no longer suggest `list`.
const MIN_SIMILARITY: f64 = 0.8;

/// Removes the subcommands that clap suggests for an unknown one and that are not above [`MIN_SIMILARITY`], and puts
/// the most similar first, where clap puts it last. Any other error is returned as it is.
fn similar_subcommands(mut e: clap::Error) -> clap::Error {
    if let Some(ContextValue::Strings(mut names)) = e.remove(ContextKind::SuggestedSubcommand) {
        if let Some(ContextValue::String(typed)) = e.get(ContextKind::InvalidSubcommand) {
            names.retain(|name| strsim::jaro(typed, name) > MIN_SIMILARITY);
        }
        names.reverse();
        // clap prints an empty tip for an empty list
        if !names.is_empty() {
            e.insert(ContextKind::SuggestedSubcommand, ContextValue::Strings(names));
        }
    }
    e
}

/// Refuses a flag that a command would ignore: a [`RemoteCommand`] reads no configuration and no store.
/// `NAUTH_CONFIG` is allowed, because it may be set for `serve`.
fn check_flags(matches: &ArgMatches, command: &Command) -> Result<(), CliError> {
    let given = |id: &&str| matches.value_source(id) == Some(ValueSource::CommandLine);
    match ["config", "site_url", "store", "env_file"].iter().find(|id| given(id)) {
        Some(id) if matches!(command, Command::Remote(_)) => Err(other(format!(
            "--{} has no effect on this command, which calls the nauth that the admin key names; see --key-file",
            id.replace('_', "-")
        ))),
        _ => Ok(()),
    }
}

/// An error as the CLI prints it: `ERROR: <message>` with a blank line before it and after it, so that it stands
/// apart from the setup above it. With `color` it is red, and `ERROR:` is bold.
pub fn error_text(message: &str, color: bool) -> String {
    let message = printable_lines(message);
    if color { format!("\n\x1b[1;31mERROR:\x1b[0;31m {message}\x1b[0m\n") } else { format!("\nERROR: {message}\n") }
}

/// Runs one parsed command. `secret` and a [`RemoteCommand`] need no configuration; every other command first loads the
/// env file and the configuration file, if there is one ([`crate::config::read`]).
pub async fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Secret => {
            out_unmasked(&new_secret()?);
            Ok(())
        }
        Command::Remote(command) => remote(command).await,
        // boxed because the future holds the whole configuration
        _ => Box::pin(run_configured(cli)).await,
    }
}

/// [`run`] for a command that uses the configuration.
async fn run_configured(cli: Cli) -> Result<(), CliError> {
    let serve_args = match &cli.command {
        Command::Serve(a) | Command::Check(a) => Some(a),
        _ => None,
    };
    let cwd = std::env::current_dir().unwrap_or_default();
    let over = Overrides {
        site_url: cli.site_url.clone(),
        // a relative directory given on the command line is relative to the working directory
        store: cli.store.clone().map(|url| crate::config::under_dir(url, &cwd)),
        upstream: serve_args.and_then(|a| (!a.upstream.is_empty()).then(|| a.upstream.clone())),
        processes: serve_args.and_then(|a| a.processes),
        listen: serve_args.and_then(|a| a.listen),
        port: serve_args.and_then(|a| a.port),
        // not a NAUTH_* variable: the platform sets it, as it does for any server. Every command reads it,
        // because the default site.url has the port in it.
        env_port: std::env::var("PORT").ok(),
        otel_env: crate::config::OtelEnv::load(),
        env_file: cli.env_file.clone(),
    };
    let file = crate::config::read(cli.config.as_deref())?;
    let source = file.as_ref().map_or_else(|| NO_FILE.to_string(), |(path, _)| path.display().to_string());
    let (path, text) = file.unwrap_or_else(|| (crate::config::DEFAULT_FILE.into(), String::new()));
    // absolute, so that a relative store.url gives a file:// URL with an absolute path
    let path = std::path::absolute(&path).unwrap_or(path);
    // --env-file, or the file's env_file, which is relative to the configuration file, or .env.nauth beside it
    let named = cli.env_file.clone().or_else(|| crate::config::env_file_of(&text, &path));
    let found = if named.is_none() { crate::config::default_env_file(&path) } else { None };
    let env = Env::load(named.as_deref().or(found.as_deref()))?;
    let over = Overrides { env_file: over.env_file.or(found), ..over };
    let config = match Config::parse_with(&text, &path, &env, &over) {
        Ok(config) => config,
        Err(e) => {
            if serve_args.is_some() {
                show_refused_setup(&source, &text, &env, &over);
            }
            return Err(e.into());
        }
    };
    match cli.command {
        Command::Serve(a) => {
            show_setup(&source, &config, a.show_all);
            warn_of_file_secrets(&config);
            warn_of_open_store(&config);
            serve(config).await
        }
        Command::Check(a) => {
            show_setup(&source, &config, a.show_all);
            warn_of_file_secrets(&config);
            warn_of_open_store(&config);
            let telemetry = crate::telemetry::init(&config).map_err(other)?;
            let result = check(&config).instrument(tracing::info_span!("nauth check")).await;
            telemetry.shutdown();
            result
        }
        Command::Secret | Command::Remote(_) => Ok(()),
        Command::Admins(c) => admins(&config, c).await,
        Command::ResetSecret { confirm } => {
            print_json(&crate::reset::reset_secret(&ops(&config)?, confirm).await.map_err(other)?);
            if !confirm {
                err("nothing was changed; run again with --confirm to delete these and keep the users");
            }
            Ok(())
        }
    }
}

/// The store and secrets, for the commands that act on the store directly. No cache: each command runs once.
pub fn ops(config: &Config) -> Result<Ops, CliError> {
    let secrets = Arc::new(Secrets::new(config.secret()?).map_err(other)?);
    let ttl = std::time::Duration::ZERO;
    let store = Store::open_recording(&config.store_url, &config.store_options, ttl, config.record_http_bodies)
        .map_err(other)?;
    Ok(Ops::new(store, secrets))
}

/// The client for Google, GitHub, `pages.favicon` and Cloudflare's list of addresses.
fn http_client(config: &Config) -> Result<Http, CliError> {
    Ok(Http::new(crate::tls::http_client().map_err(other)?, config.record_http_bodies))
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

/// What the title of the setup shows in place of a path when there is no configuration file.
pub const NO_FILE: &str = "no configuration file";

/// The setup as text: a title, then each section of [`Config::setup`] with its settings in two columns.
///
/// # Arguments
/// * `source` - the configuration file's path, or [`NO_FILE`], for the title
/// * `setup` - the settings, from [`Config::setup`]
/// * `color` - whether to use ANSI colors
/// * `show_all` - whether to list the settings that are not set, which are dimmed, after their defaults.
///   `site.url` and `store.url` are listed either way: their defaults decide which requests nauth answers and
///   where the credentials are kept.
pub fn setup_text(source: &str, setup: &[Setting], color: bool, show_all: bool) -> String {
    use std::fmt::Write as _;
    let paint = |code: &str, text: &str| if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() };
    let split = |key: &str| key.split_once('.').map_or((key.to_string(), String::new()), |(s, k)| (s.into(), k.into()));
    let always = |s: &Setting| s.name == "site.url" || s.name == "store.url";
    let shown: Vec<&Setting> = setup.iter().filter(|s| show_all || s.set || always(s)).collect();
    let width = shown.iter().map(|s| split(&s.name).1.len()).max().unwrap_or(0);
    let mut out = format!("{} {}  {}\n", paint("1", "nauth"), env!("CARGO_PKG_VERSION"), paint("2", source));
    let mut current = String::new();
    for s in shown {
        let (section, name) = split(&s.name);
        if name.is_empty() {
            // a whole section with no value, such as `login.google`
            let _ = writeln!(out, "{} {}", paint("1", &section), paint("2", &s.value));
            current = section;
            continue;
        }
        if section != current {
            let _ = writeln!(out, "{}", paint("1", &section));
            current = section;
        }
        // pad before painting: the color codes would count towards the width
        let padded = format!("{name:width$}");
        if s.set {
            // names in cyan and values in the terminal's own color, so the two columns read apart
            let value = if s.value == crate::config::MASK { paint("33", &s.value) } else { s.value.clone() };
            let _ = writeln!(out, "  {}  {value}", paint("36", &padded));
        } else {
            let _ = writeln!(out, "  {}", paint("2", &format!("{padded}  {}", s.value)));
        }
    }
    out
}

/// Whether to color what goes to stderr.
fn color() -> bool {
    color_on(&std::io::stderr())
}

/// Whether to color what goes to `stream`: when it is a terminal and `NO_COLOR` is not set.
fn color_on(stream: &impl std::io::IsTerminal) -> bool {
    stream.is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// How one part of `nauth check` went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Passed,
    Warned,
    Failed,
}

/// The width of the names in the list that `nauth check` prints: that of `configuration`, the longest.
const CHECK_NAME: usize = 13;

/// One part of `nauth check` as text: a mark and the part's name, then what was found, with the lines after the
/// first indented to the same column. With `color` the mark is green, yellow or red, a warning's or a failure's
/// text has the same color, and the lines after the first of a part that passed are dimmed.
pub fn check_text(mark: Mark, name: &str, found: &str, color: bool) -> String {
    use std::fmt::Write as _;
    let paint = |code: &str, text: &str| if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() };
    let (symbol, code) = match mark {
        Mark::Passed => ("✓", "32"),
        Mark::Warned => ("!", "33"),
        Mark::Failed => ("✗", "31"),
    };
    // padded before painting: the color codes would count towards the width
    let mut out = format!("  {} {}", paint(code, symbol), paint("36", &format!("{name:CHECK_NAME$}")));
    for (i, line) in found.lines().enumerate() {
        let line = match (mark, i) {
            (Mark::Passed, 0) => line.to_string(),
            (Mark::Passed, _) => paint("2", line),
            _ => paint(code, line),
        };
        if i == 0 {
            let _ = write!(out, "  {line}");
        } else {
            let _ = write!(out, "\n    {:CHECK_NAME$}  {line}", "");
        }
    }
    out
}

/// Prints the setup to stderr: the settings that are set, or every setting when `show_all` is true.
fn show_setup(source: &str, config: &Config, show_all: bool) {
    err(setup_text(source, &config.setup(), color(), show_all).trim_end());
}

/// Prints what a configuration that was refused sets, so that the error which follows can be read against it.
/// Prints nothing when `text` is not TOML: the error says so.
fn show_refused_setup(source: &str, text: &str, env: &Env, over: &Overrides) {
    let setup = crate::config::setup_unchecked(text, env, over);
    if !setup.is_empty() {
        err(setup_text(source, &setup, color(), false).trim_end());
    }
}

/// The file a command name runs: the name itself when it has a `/`, otherwise the first match in the
/// directories of `path` (the value of `PATH`). `None` when there is no such file or it is not executable.
pub fn find_program(name: &str, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    fn executable(p: &std::path::Path) -> bool {
        std::fs::metadata(p).is_ok_and(|meta| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                meta.is_file() && meta.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                meta.is_file()
            }
        })
    }
    if name.contains('/') {
        executable(std::path::Path::new(name)).then(|| PathBuf::from(name))
    } else {
        std::env::split_paths(path?).map(|dir| dir.join(name)).find(|p| executable(p))
    }
}

/// Gives `serve` a new `NAUTH_SECRET` when none is set, and prints it once on stderr so that the next run can
/// be given it. Without it the next run gets another secret, under which no key or signing key made by this
/// run is valid. The warning does not go through [`warning`], which also logs it: the secret must not reach
/// the telemetry.
fn generate_secret(config: &mut Config) -> Result<(), CliError> {
    if config.secret.is_some() {
        return Ok(());
    }
    let secret = new_secret()?;
    err_unmasked(&secret_warning(&secret, color()));
    config.secret = Some(secret);
    Ok(())
}

/// What `serve` prints when it has generated `NAUTH_SECRET`: the warning, then a shell `export` of the variable
/// on a line of its own, indented, so that it can be copied, with a blank line after. [`serve`] has printed one before.
/// With `color` both are yellow.
fn secret_warning(secret: &str, color: bool) -> zeroize::Zeroizing<String> {
    let warning = "Warning: NAUTH_SECRET is not set, a new value has been generated, to resume this server set the \
                   following environment variable:";
    zeroize::Zeroizing::new(if color {
        format!("\x1b[1;33m{warning}\n    export NAUTH_SECRET={secret}\x1b[0m\n")
    } else {
        format!("{warning}\n    export NAUTH_SECRET={secret}\n")
    })
}

/// A warning about the configuration: a line on stderr, yellow when it is colored, and a `tracing` warning.
fn warning(message: &str) {
    tracing::warn!("{message}");
    let line = format!("warning: {message}");
    err(&if color() { format!("\x1b[1;33m{line}\x1b[0m") } else { line });
}

/// What `serve` and `check` say when the configuration file supplied secrets, or `None` when it supplied none.
/// It names the settings and the variables to set in their place, and never a value.
fn file_secrets_warning(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| {
        format!(
            "the configuration file holds secrets ({}); a file is committed, copied and read more easily than a \
             variable, so set {} instead",
            names.join(", "),
            names.iter().map(|name| crate::config::file_secret_variable(name)).collect::<Vec<_>>().join(", ")
        )
    })
}

/// Warns when the configuration file supplied secrets: see [`file_secrets_warning`].
fn warn_of_file_secrets(config: &Config) {
    if let Some(message) = file_secrets_warning(config.file_secrets()) {
        warning(&message);
    }
}

/// What `serve` and `check` say when the store is a directory that its group or everyone can read, or `None`. nauth
/// creates the directory with mode `0700`, and leaves the mode of one that exists as it is.
fn open_store_warning(store_url: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = url::Url::parse(store_url).ok().filter(|url| url.scheme() == "file")?.to_file_path().ok()?;
    let mode = std::fs::metadata(&dir).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then(|| {
        format!(
            "the store directory {} has mode {mode:o}, so other users of this machine can read the records, which \
             hold email addresses, the hashes of keys and encrypted provider tokens; run chmod 700 on it",
            dir.display()
        )
    })
}

/// Warns when the store is a directory that others can read: see [`open_store_warning`].
fn warn_of_open_store(config: &Config) {
    if let Some(message) = open_store_warning(&config.store_url) {
        warning(&message);
    }
}

/// Whether the store is one that needs credentials: any but a directory or memory.
pub fn store_needs_credentials(url: &str) -> bool {
    !(url.starts_with("file:") || url.starts_with("memory:"))
}

/// What a part of `nauth check` that did not fail found: whether that is a warning, and the text for [`check_text`].
type Found = Result<(Mark, String), CliError>;

/// How long `nauth check` waits for the store. Without credentials `object_store` tries a cloud's metadata server for
/// three minutes.
const CHECK_STORE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The store part of `nauth check`: writes to the store as `serve` does at start, to test that it enforces
/// conditional writes, which also tests the credentials, and checks that this version can read the users. The
/// credentials need not be `NAUTH_STORE_*` variables: a cloud store can use those of the machine, such as an attached
/// service account.
async fn check_store(config: &Config) -> Found {
    // a password in the URL is a credential, which the output masks as `show_setup` does
    let url = &crate::config::mask_url(&config.store_url);
    let cloud = store_needs_credentials(url);
    let ops = ops(config)?;
    let failed = |e: &StoreError| other(store_failure(url, &config.store_options, &e.to_string()));
    ops.store.probe_within(CHECK_STORE_TIMEOUT).await.map_err(|e| failed(&e))?;
    check_users_within(&ops, CHECK_STORE_TIMEOUT).await.map_err(|e| match e {
        OpError::Store(e) => failed(&e),
        e => other(e),
    })?;
    let with = if cloud { "credentials accepted, " } else { "" };
    Ok((Mark::Passed, format!("{url}\n{with}conditional writes enforced")))
}

/// [`Ops::check_users`], stopped after `limit` with [`StoreError::TimedOut`].
async fn check_users_within(ops: &Ops, limit: std::time::Duration) -> Result<(), OpError> {
    tokio::time::timeout(limit, ops.check_users()).await.unwrap_or(Err(StoreError::TimedOut(limit).into()))
}

/// What `nauth check` says of a store that failed with `error`. For a cloud store it says where the credentials came
/// from. `options` can be only settings such as the region, so it lists their names, and never a value.
fn store_failure(url: &str, options: &[(String, String)], error: &str) -> String {
    let login = if url.starts_with("gs:") { "; to use yours, run gcloud auth application-default login" } else { "" };
    if !store_needs_credentials(url) {
        format!("{url}\n{error}")
    } else if options.is_empty() {
        format!(
            "{url}\nno NAUTH_STORE_* variable is set, so nauth used the credentials of this machine{login}\n{error}"
        )
    } else {
        let names = options.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(", ");
        format!(
            "{url}\nstore settings given: {names}; without credentials among them, nauth uses those of this \
             machine{login}\n{error}"
        )
    }
}

/// The upstream part of `nauth check`. A URL must answer an HTTP request, with any status. A command's program
/// must exist and be executable; it is not run. No upstream is a warning, not an error.
async fn check_upstream(config: &Config) -> Found {
    match &config.upstream {
        None => Ok((Mark::Warned, "no upstream provided; set [upstream] or give one after --".into())),
        Some(Upstream::Url(url)) => {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(other)?;
            let r = client
                .get(url.clone())
                .send()
                .await
                .map_err(|e| other(format!("{url} did not answer: {}", root_cause(&e))))?;
            Ok((Mark::Passed, format!("{url}\nanswered {}", r.status())))
        }
        Some(Upstream::Command { argv, .. }) => {
            let name = argv.first().map_or("", String::as_str);
            let Some(program) = find_program(name, std::env::var_os("PATH").as_deref()) else {
                return Err(other(format!("{name:?} is not an executable file, here or on PATH")));
            };
            Ok((Mark::Passed, format!("{}\nexecutable, not run", program.display())))
        }
    }
}

/// The innermost source of an error, which for a failed request says why: "connection refused".
pub fn root_cause(e: &dyn std::error::Error) -> String {
    let mut e = e;
    while let Some(inner) = e.source() {
        e = inner;
    }
    e.to_string()
}

/// Prints a value to stdout as indented JSON.
fn print_json(v: &impl serde::Serialize) {
    out(&crate::table::json(v));
}

/// Prints records to stdout, as a table of `columns` or as JSON.
fn print_list(items: &[Value], columns: &[Column], format: &Format) {
    if format.json { print_json(&items) } else { out(&table(items, columns)) }
}

/// The part of `nauth check` for one configured sign-in provider: sends it the client id and secret
/// ([`crate::gateway::login::check_client`]), and gives the callback URL, which is not tested. An error says whether
/// the provider refused them or gave no answer to go by.
async fn check_login(
    config: &Config,
    login: &crate::gateway::login::Login,
    provider: &crate::config::Provider,
    method: crate::gateway::login::Method,
) -> Found {
    use crate::gateway::login::Failure;
    let callback = crate::gateway::login::callback_url(config, method);
    crate::gateway::login::check_client(login, provider, method, &callback).await.map_err(|e| {
        other(match e {
            Failure::Refused(why) => format!("the client id or secret was refused: {why}"),
            Failure::Unknown(why) => format!("the client id and secret could not be checked: {why}"),
        })
    })?;
    Ok((Mark::Passed, format!("client id and secret accepted\ncallback URL to register: {callback}")))
}

/// The favicon part of `nauth check`: fetches a `pages.favicon` URL as `serve` does.
async fn check_favicon(http: &Http, url: &str) -> Found {
    let f = Favicon::fetch(http, url).await.map_err(other)?;
    Ok((Mark::Passed, format!("{url}\nserved as {}, {} bytes", f.name, f.size())))
}

/// `nauth check`: tries each part of the configuration and prints how it went ([`check_text`]): the site's origin,
/// the system certificate store, the object store, each configured sign-in provider, the favicon when it is a URL,
/// and the upstream. A part that fails does not stop the ones after it, and the error names every part that failed.
/// An empty certificate store does stop them, because building an HTTPS client then panics.
async fn check(config: &Config) -> Result<(), CliError> {
    use crate::gateway::login::{Login, Method};
    // without the secret there is nothing to try
    config.secret()?;
    let color = color_on(&std::io::stdout());
    let mut failed = Vec::new();
    let mut report = |name: &str, found: Found| {
        let (mark, text) = found.unwrap_or_else(|e| (Mark::Failed, e.to_string()));
        match mark {
            Mark::Passed => {}
            Mark::Warned => tracing::warn!("{name}: {text}"),
            Mark::Failed => {
                tracing::error!("{name}: {text}");
                failed.push(name.to_string());
            }
        }
        out(&check_text(mark, name, &text, color));
    };
    out(if color { "\n\x1b[1mchecks\x1b[0m" } else { "\nchecks" });
    report("configuration", Ok((Mark::Passed, config.site.origin.clone())));
    let certificates = crate::tls::check_system_store();
    let no_certificates = certificates.is_err();
    report("certificates", certificates.map(|found| (Mark::Passed, found)).map_err(CliError::Other));
    if no_certificates {
        return Err(other("failed: certificates; the other parts were not tried"));
    }
    report("store", check_store(config).await);
    let http = http_client(config)?;
    let login = Login::new(http.clone());
    for method in [Method::Google, Method::Github] {
        if let Some(provider) = crate::gateway::login::provider(config, method) {
            report(&format!("login.{}", method.slug()), check_login(config, &login, provider, method).await);
        }
    }
    // a path is not fetched, since the upstream serves it
    if let Some(url) = config.pages.favicon.as_ref().filter(|f| !f.starts_with('/')) {
        report("favicon", check_favicon(&http, url).await);
    }
    report("upstream", check_upstream(config).await);
    if failed.is_empty() { Ok(()) } else { Err(other(format!("failed: {}", failed.join(", ")))) }
}

/// Runs a command that calls the admin API of the nauth that its key file names.
async fn remote(command: RemoteCommand) -> Result<(), CliError> {
    let open = |key_file: Option<PathBuf>| Client::open(key_file.as_deref()).map_err(other);
    match command {
        RemoteCommand::Users(r) => users(&open(r.key_file)?, r.command).await,
        RemoteCommand::Tokens(r) => tokens(&open(r.key_file)?, r.command).await,
        RemoteCommand::Invitations(r) => invitations(&open(r.key_file)?, r.command).await,
        RemoteCommand::Sessions(r) => sessions(&open(r.key_file)?, r.command).await,
        RemoteCommand::Keys(r) => keys(&open(r.key_file)?, r.command).await,
    }
}

/// Prints the page of a listing that `args` ask for, or all of it. Says on stderr that there is more, so that stdout is
/// only the records.
///
/// # Arguments
/// * `path` - the listing's path under the admin API's
/// * `user` - list only what this user holds
async fn list(
    client: &Client,
    path: &str,
    user: Option<&str>,
    columns: &[Column],
    args: &ListArgs,
) -> Result<(), CliError> {
    let query: Vec<_> = user.iter().map(|user| ("user", *user)).collect();
    if args.all {
        print_list(&client.all(path, &query).await.map_err(other)?, columns, &args.format);
    } else {
        let (items, page, pages) = client.page(path, &query, args.page).await.map_err(other)?;
        print_list(&items, columns, &args.format);
        if page < pages {
            err(&format!("page {page} of {pages}; use --page {} or --all", page + 1));
        } else if pages > 1 {
            err(&format!("page {page} of {pages}"));
        }
    }
    Ok(())
}

/// `id` as a segment of a path of the admin API. An error if it is not an id: it could name another endpoint, or hold a
/// secret, which must not be in a URL.
fn segment(id: &str) -> Result<&str, CliError> {
    let valid = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric());
    if valid { Ok(id) } else { Err(other("that is not an id; the list command shows them")) }
}

/// `nauth users`: list, show, deactivate, activate or remove a user.
async fn users(client: &Client, c: UsersCmd) -> Result<(), CliError> {
    const COLUMNS: [Column; 6] = [
        ("ID", "id", Show::Plain),
        ("PROVIDER", "provider", Show::Plain),
        ("EMAIL", "email", Show::Plain),
        ("NAME", "name", Show::Plain),
        ("ACTIVE", "active", Show::Plain),
        ("CREATED", "created", Show::Time),
    ];
    let change = async |user: &str, active: bool| {
        client.send(Method::PATCH, "/users", &[("user", user)], Some(&json!({"active": active}))).await.map_err(other)
    };
    match c {
        UsersCmd::List(args) => list(client, "/users", None, &COLUMNS, &args).await?,
        UsersCmd::Show { user } => {
            print_json(&client.send(Method::GET, "/users", &[("user", &user)], None).await.map_err(other)?);
        }
        UsersCmd::Deactivate { user } => print_json(&change(&user, false).await?),
        UsersCmd::Activate { user } => print_json(&change(&user, true).await?),
        UsersCmd::Remove { user } => {
            client.send(Method::DELETE, "/users", &[("user", &user)], None).await.map_err(other)?;
            say(&format!("removed {user}"));
        }
    }
    Ok(())
}

/// `nauth tokens`: create, list or revoke a token or a link. `revoke` takes the id or the whole key, and sends only the
/// id.
async fn tokens(client: &Client, c: TokensCmd) -> Result<(), CliError> {
    const COLUMNS: [Column; 8] = [
        ("ID", "id", Show::Plain),
        ("SENT IN", "send", Show::Plain),
        ("NAME", "name", Show::Plain),
        ("USER", "user_id", Show::Plain),
        ("PATHS", "paths", Show::Plain),
        ("CREATED BY", "created_by.name", Show::Plain),
        ("CREATED", "created", Show::Time),
        ("EXPIRES", "expires", Show::Time),
    ];
    match c {
        TokensCmd::Create { user, name, link, paths, expires, data } => {
            let data: Option<Value> =
                data.map(|d| serde_json::from_str(&d)).transpose().map_err(|e| other(format!("--data: {e}")))?;
            let new = body(&[
                ("user", json!(user)),
                ("send", json!(if link.is_some() { "url" } else { "header" })),
                ("name", json!(name)),
                ("page", json!(link)),
                ("paths", if paths.is_empty() { Value::Null } else { json!(paths) }),
                ("expires", json!(expires)),
                ("data", json!(data)),
            ]);
            let mut made = client.send(Method::POST, "/tokens", &[], Some(&new)).await.map_err(other)?;
            // the URL has the key in it
            if link.is_some()
                && let Some(made) = made.as_object_mut()
            {
                made.remove("key");
            }
            print_json(&made);
        }
        TokensCmd::List { user, list: args } => list(client, "/tokens", user.as_deref(), &COLUMNS, &args).await?,
        TokensCmd::Revoke { id } => {
            let id = crate::gateway::keys::Key::parse(&id).map_or(id, |key| key.id);
            client.send(Method::DELETE, &format!("/tokens/{}", segment(&id)?), &[], None).await.map_err(other)?;
            say(&format!("revoked {id}"));
        }
    }
    Ok(())
}

/// `nauth invitations`: create, list or revoke an invitation. `revoke` takes the id or the whole key, and sends only
/// the id.
async fn invitations(client: &Client, c: InvitationsCmd) -> Result<(), CliError> {
    const COLUMNS: [Column; 7] = [
        ("ID", "id", Show::Plain),
        ("USED", "used", Show::Plain),
        ("USES", "uses", Show::Plain),
        ("USED BY", "used_by", Show::Plain),
        ("CREATED BY", "created_by.name", Show::Plain),
        ("CREATED", "created", Show::Time),
        ("EXPIRES", "expires", Show::Time),
    ];
    match c {
        InvitationsCmd::Create { uses, expires } => {
            let new = json!({"uses": uses, "expires": expires});
            print_json(&client.send(Method::POST, "/invitations", &[], Some(&new)).await.map_err(other)?);
        }
        InvitationsCmd::List(args) => list(client, "/invitations", None, &COLUMNS, &args).await?,
        InvitationsCmd::Revoke { id } => {
            let id = crate::gateway::keys::Key::parse(&id).map_or(id, |key| key.id);
            client.send(Method::DELETE, &format!("/invitations/{}", segment(&id)?), &[], None).await.map_err(other)?;
            say(&format!("revoked {id}"));
        }
    }
    Ok(())
}

/// `nauth admins`: add, list or remove an admin, in the store itself.
async fn admins(config: &Config, c: AdminsCmd) -> Result<(), CliError> {
    const COLUMNS: [Column; 4] = [
        ("NAME", "name", Show::Plain),
        ("ID", "id", Show::Plain),
        ("ACCESS", "access", Show::Plain),
        ("CREATED", "created", Show::Time),
    ];
    let Ops { store, secrets } = ops(config)?;
    let all = Admins::new(store, secrets);
    match c {
        AdminsCmd::Add { name, read_only, key_file } => {
            let access = if read_only { Access::ReadOnly } else { Access::ReadWrite };
            add_admin(config, &all, &name, access, &key_file).await?;
        }
        AdminsCmd::List(format) => {
            let admins = all.list().await.map_err(other)?;
            let shown =
                admins.iter().map(|a| json!({"name": a.name, "id": a.id, "access": a.access, "created": a.created}));
            print_list(&shown.collect::<Vec<_>>(), &COLUMNS, &format);
        }
        AdminsCmd::Remove { name } => {
            let removed = all.remove(&name).await.map_err(other)?;
            say(&format!("removed {}", removed.name));
        }
    }
    Ok(())
}

/// Creates an admin and writes its key to a new file, or to stdout when `path` is `-`. The file is created first and
/// deleted if there is no admin for it, and the admin is deleted if its key cannot be written.
async fn add_admin(config: &Config, all: &Admins, name: &str, access: Access, path: &Path) -> Result<(), CliError> {
    let url = &config.site.origin;
    crate::admin::client::check_origin(url).map_err(|e| other(format!("{e}; set site.url or give --site-url")))?;
    let private = PrivateKey::generate().map_err(other)?;
    let pem = private.to_pem().map_err(other)?;
    let mut file = if path == Path::new("-") { None } else { Some(NewKeyFile::create(path).map_err(other)?) };
    let created = match all.add(name, access, private.public()).await {
        Ok(created) => created,
        Err(e) => {
            if let Some(file) = file {
                file.remove();
            }
            return Err(other(e));
        }
    };
    let key = KeyFile {
        url: url.clone(),
        admin_path: config.paths.admin(),
        name: created.name,
        id: created.id,
        private_key: pem.to_string(),
    };
    let Some(open) = &mut file else {
        print_json(&key);
        return Ok(());
    };
    if let Err(e) = open.write(&key) {
        let left = all.remove(&key.id).await.err().map(|e| {
            format!("; the admin was created and could not be deleted ({e}): run `nauth admins remove {}`", key.id)
        });
        if let Some(file) = file {
            file.remove();
        }
        return Err(other(format!("{e}{}", left.unwrap_or_default())));
    }
    // the URL may come from a nauth.toml in the working directory
    say(&format!("wrote the key of {} ({}) for {url} to {}", key.name, key.id, path.display()));
    Ok(())
}

/// `nauth sessions`: list a user's sessions and OAuth grants or everyone's, or end them.
async fn sessions(client: &Client, c: SessionsCmd) -> Result<(), CliError> {
    // the browser and the app gave their own names, which nobody checked
    const COLUMNS: [Column; 10] = [
        ("KIND", "kind", Show::Plain),
        ("ID", "id", Show::Plain),
        ("USER", "user_id", Show::Plain),
        ("EMAIL", "email", Show::Plain),
        ("SIGNED IN WITH", "method", Show::Plain),
        ("ADDRESS", "address", Show::Plain),
        ("BROWSER (UNVERIFIED)", "user_agent", Show::Plain),
        ("APP (UNVERIFIED)", "app_name", Show::Plain),
        ("CREATED", "created", Show::Time),
        ("EXPIRES", "expires", Show::Time),
    ];
    match c {
        SessionsCmd::List { user: Some(user), format, .. } => {
            let list = client.send(Method::GET, "/sessions", &[("user", &user)], None).await.map_err(other)?;
            print_list(list.as_array().map_or(&[][..], Vec::as_slice), &COLUMNS, &format);
        }
        SessionsCmd::List { user: None, page, all, format } => {
            let args = ListArgs { page: page.unwrap_or(1), all, format };
            list(client, "/sessions", None, &COLUMNS, &args).await?;
        }
        SessionsCmd::Revoke { id: Some(id), .. } => {
            client.send(Method::DELETE, &format!("/sessions/{}", segment(&id)?), &[], None).await.map_err(other)?;
            say(&format!("revoked {id}"));
        }
        SessionsCmd::Revoke { user, id: None } => {
            let user = user.unwrap_or_default();
            let ended = client.send(Method::DELETE, "/sessions", &[("user", &user)], None).await.map_err(other)?;
            say(&format!("revoked {}", ended["revoked"]));
        }
    }
    Ok(())
}

/// `nauth keys`: list the signing keys, or rotate them.
async fn keys(client: &Client, c: KeysCmd) -> Result<(), CliError> {
    const COLUMNS: [Column; 3] =
        [("KID", "kid", Show::Plain), ("CREATED", "created", Show::Time), ("RETIRES", "retire_after", Show::Time)];
    match c {
        KeysCmd::List(format) => {
            let list = client.send(Method::GET, "/keys", &[], None).await.map_err(other)?;
            print_list(list.as_array().map_or(&[][..], Vec::as_slice), &COLUMNS, &format);
        }
        KeysCmd::Rotate => {
            let new = client.send(Method::POST, "/keys/rotate", &[], None).await.map_err(other)?;
            say(&format!("now signing with {}", new["kid"].as_str().unwrap_or_default()));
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
    // sets the setup, which has the address as `site.listen`, apart from what the upstream command prints
    err("");
    let stop = CancellationToken::new();
    let s = stop.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        s.cancel();
    });
    let result = run_server(config, listener, stop).await;
    telemetry.shutdown();
    result
}

/// Runs nauth on `listener` until `stop`: what `nauth serve` does once telemetry is set up. Tests call it too.
/// Everything up to accepting requests is inside a `nauth launch` span, which carries the setup. With an upstream
/// command it is exported once each process accepts connections, or has failed to start.
/// Everything from `stop` on is inside a `nauth shutdown` span.
pub async fn run_server(
    config: Config,
    listener: tokio::net::TcpListener,
    stop: CancellationToken,
) -> Result<(), CliError> {
    let local = listener.local_addr().map_err(other)?;
    let setup: serde_json::Map<String, serde_json::Value> =
        config.setup().into_iter().map(|s| (s.name, serde_json::Value::String(s.value))).collect();
    let span = tracing::info_span!(
        "nauth launch",
        version = env!("CARGO_PKG_VERSION"),
        site = %config.site.origin,
        listen = %local,
        setup = %serde_json::Value::Object(setup),
    );
    let (app, stop_children, children) = launch(config, local, &stop).instrument(span).await?;
    let connections = crate::server::accept(app, listener, stop).await;
    let shutdown = async {
        crate::server::drain(connections).instrument(tracing::info_span!("waiting for requests in flight")).await;
        // requests have finished; now the children
        stop_children.cancel();
        if let Some(done) = children {
            let stopped = async {
                let killed = done.await.unwrap_or(0);
                if killed > 0 {
                    tracing::warn!(killed, "the upstream outlasted its grace period and was killed");
                }
            };
            stopped.instrument(tracing::info_span!("stopping the upstream")).await;
        }
    };
    shutdown.instrument(tracing::info_span!("nauth shutdown")).await;
    Ok(())
}

/// What [`launch`] hands back: the app, the token that stops the upstream's processes, and the task that ends
/// when they have all stopped.
type Launched = (Arc<App>, CancellationToken, Option<tokio::task::JoinHandle<usize>>);

/// Opens the store, reads the addresses of the proxy in front of nauth, loads the signing keys, starts the upstream's
/// processes and builds the app.
async fn launch(
    mut config: Config,
    local: std::net::SocketAddr,
    stop: &CancellationToken,
) -> Result<Launched, CliError> {
    let Some(upstream) = config.upstream.clone() else {
        return Err(other(
            "no upstream: set [upstream] in the configuration, or give it after -- (serve -- <command>)",
        ));
    };
    generate_secret(&mut config)?;
    let secrets = Arc::new(Secrets::new(config.secret()?).map_err(other)?);
    let store = Store::open_recording(
        &config.store_url,
        &config.store_options,
        config.lifetimes.cache,
        config.record_http_bodies,
    )
    .map_err(other)?;
    store.probe().await.map_err(other)?;
    let ops = Ops::new(store.clone(), secrets.clone());
    ops.check_users().await.map_err(other)?;
    let http = http_client(&config)?;
    if let Some(front) = &mut config.front {
        front.load(&http).await.map_err(other)?;
    }
    let signer = Arc::new(
        Signer::load(store, secrets, config.site.origin.clone(), config.lifetimes.identity_jwt)
            .await
            .map_err(other)?
            .with_github_orgs(config.github.as_ref().is_some_and(|p| p.read_orgs != crate::config::ReadOrgs::Off)),
    );
    tokio::spawn(crate::gateway::sweep::run(ops.clone(), stop.clone()));
    let stop_children = CancellationToken::new();
    let (upstreams, children) = match &upstream {
        Upstream::Url(u) => {
            let host = u.host_str().unwrap_or("127.0.0.1").to_string();
            (Upstreams::fixed(&host, u.port_or_known_default().unwrap_or(80)), None)
        }
        Upstream::Command { argv, processes } => {
            let env = ChildEnv {
                jwks_url: format!("http://{}{}", loopback_or(local), crate::path::JWKS),
                issuer: config.site.origin.clone(),
                file: config.upstream_env.clone(),
                remove: config.remove_env.clone(),
            };
            let (u, done) = crate::upstream::supervise(argv, *processes, &env, &stop_children);
            (u, Some(done))
        }
    };
    let proxy = Proxy::new(
        upstreams,
        config.limits.upstream_timeout,
        config.limits.upstream_idle_timeout,
        config.websockets,
        config.front.as_ref().map(|f| f.kind),
        config.blocked.clone(),
    );
    let config = Arc::new(config);
    // a favicon that cannot be fetched is a warning: nauth still starts, and its pages have no favicon.
    // A path is the upstream's to serve, so nothing is fetched for it.
    let favicon = match config.pages.favicon.as_ref().filter(|f| !f.starts_with('/')) {
        Some(url) => Favicon::fetch(&http, url).await.map_err(|e| warning(&format!("pages.favicon: {e}"))).ok(),
        None => None,
    };
    let pages = crate::pages::Pages::load(&config.pages, &config.paths, favicon, config.login_page).map_err(other)?;
    let login = crate::gateway::login::shared_login(http.clone());
    let recheck = Arc::new(crate::gateway::recheck::Rechecker::new(config.clone(), login.clone()));
    let auth = Arc::new(Auth { ops, signer, recheck: Some(recheck), store_timeout: config.limits.store_timeout });
    let admin = crate::admin::api::router(crate::admin::api::Shared { ops: auth.ops.clone(), config: config.clone() });
    let gateway = crate::gateway::router::router(crate::gateway::router::Shared {
        auth: auth.clone(),
        config: config.clone(),
        pages: pages.clone(),
        login,
        registrations: Arc::default(),
    });
    let router = crate::endpoints::router(gateway, admin);
    let app = Arc::new(App::new((*config).clone(), proxy, router, auth, pages));
    tracing::info!(addr = %local, site = %app.config.site.origin, "nauth is listening");
    Ok((app, stop_children, children))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `nauth check` does not wait for a store that answers nothing to the listing of the users.
    #[tokio::test(start_paused = true)]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn checking_the_users_has_a_time_limit() {
        use object_store::throttle::{ThrottleConfig, ThrottledStore};
        let slow =
            ThrottleConfig { wait_list_per_call: std::time::Duration::from_secs(3600), ..ThrottleConfig::default() };
        let store = Store::on(
            Arc::new(ThrottledStore::new(object_store::memory::InMemory::new(), slow)),
            std::time::Duration::from_secs(30),
        );
        let ops = Ops::new(store, Arc::new(Secrets::new(TEST_SECRET).unwrap()));
        let began = tokio::time::Instant::now();
        let checked = check_users_within(&ops, CHECK_STORE_TIMEOUT).await;
        assert!(matches!(checked, Err(OpError::Store(StoreError::TimedOut(CHECK_STORE_TIMEOUT)))));
        assert_eq!(began.elapsed().as_secs(), CHECK_STORE_TIMEOUT.as_secs());
    }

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

    fn serve_args(args: &[&str]) -> ServeArgs {
        match Cli::try_parse_from(args).map(|c| c.command) {
            Ok(Command::Serve(a)) => a,
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[test]
    fn upstream_follows_the_double_dash() {
        let a = serve_args(&["nauth", "serve"]);
        assert!(a.upstream.is_empty() && a.processes.is_none());
        let a = serve_args(&["nauth", "-c", "x.toml", "serve", "--processes", "2", "--", "uv", "run", "app.py"]);
        assert_eq!((a.upstream.join(" ").as_str(), a.processes), ("uv run app.py", Some(2)));
        // everything after `--` is the upstream's, whatever it looks like
        let a = serve_args(&["nauth", "serve", "--", "app", "--config", "y", "-c", "--processes", "9", "--", "--help"]);
        assert_eq!(a.upstream, ["app", "--config", "y", "-c", "--processes", "9", "--", "--help"]);
        assert_eq!(a.processes, None);
        let a = serve_args(&["nauth", "serve", "--port", "9000", "--", "sh"]);
        assert_eq!((a.port, a.listen), (Some(9000), None));
        let a = serve_args(&["nauth", "serve", "--listen", "127.0.0.1:9000"]);
        assert_eq!((a.port, a.listen), (None, Some(([127, 0, 0, 1], 9000).into())));
        for bad in [&["--listen", "127.0.0.1:9000", "--port", "9000"][..], &["--port", "x"], &["--listen", "9000"]] {
            assert!(Cli::try_parse_from([&["nauth", "serve"], bad].concat()).is_err(), "{bad:?}");
        }
        let a = serve_args(&["nauth", "serve", "--", "http://127.0.0.1:9000"]);
        assert_eq!(a.upstream, ["http://127.0.0.1:9000"]);
        // without `--` nothing is taken as the upstream, and no other command has one
        assert!(Cli::try_parse_from(["nauth", "serve", "uv", "run"]).is_err());
        assert!(Cli::try_parse_from(["nauth", "users", "list", "--", "uv"]).is_err());
        let check = Cli::try_parse_from(["nauth", "check", "--processes", "3", "--", "uv", "run"]).unwrap();
        assert!(matches!(check.command, Command::Check(a) if a.upstream == ["uv", "run"] && a.processes == Some(3)));
    }

    #[cfg(unix)]
    #[test]
    fn finds_programs() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (run, data) = (dir.path().join("run-me"), dir.path().join("data"));
        std::fs::write(&run, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&data, "x").unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = std::env::join_paths([std::path::Path::new("/nonexistent"), dir.path()]).unwrap();
        assert_eq!(find_program("run-me", Some(&path)), Some(run.clone()));
        // not executable, not there, a directory, and no PATH at all
        assert_eq!(find_program("data", Some(&path)), None);
        assert_eq!(find_program("missing", Some(&path)), None);
        assert_eq!(find_program("run-me", None), None);
        // a name with a slash is a path, and PATH is not searched
        assert_eq!(find_program(run.to_str().unwrap(), None), Some(run.clone()));
        assert_eq!(find_program(data.to_str().unwrap(), Some(&path)), None);
        assert_eq!(find_program(dir.path().to_str().unwrap(), Some(&path)), None);
        assert_eq!(find_program("./run-me", Some(&path)), None);
    }

    #[test]
    fn stores_that_need_credentials() {
        for (url, needs) in [
            ("file:///var/lib/nauth", false),
            ("memory://", false),
            ("s3://bucket/nauth", true),
            ("gs://bucket", true),
            ("az://container/nauth", true),
        ] {
            assert_eq!(store_needs_credentials(url), needs, "{url}");
        }
    }

    /// `-e` is `--env-file`, before or after the command.
    #[test]
    fn env_file_short_flag() {
        for args in [
            &["nauth", "-e", "x.env", "check"][..],
            &["nauth", "check", "-e", "x.env"],
            &["nauth", "--env-file", "x.env", "check"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.env_file.as_deref(), Some(std::path::Path::new("x.env")), "{args:?}");
        }
        assert!(Cli::try_parse_from(["nauth", "check"]).unwrap().env_file.is_none());
    }

    /// The warning names a store directory that its group or everyone can read, with its mode. There is none for a
    /// directory of its owner only, one that does not exist yet, or a store that is no directory.
    #[test]
    #[cfg_attr(miri, ignore = "miri has no chmod")]
    fn open_store_warning_text() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        let set = |mode| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        for private in [0o700, 0o500, 0o300] {
            set(private);
            assert_eq!(open_store_warning(&url), None, "{private:o}");
        }
        for (open, shown) in [(0o755, "755"), (0o750, "750"), (0o704, "704"), (0o710, "710"), (0o701, "701")] {
            set(open);
            let text = open_store_warning(&url).unwrap();
            assert!(text.contains(&format!("{} has mode {shown},", dir.path().display())), "{text}");
        }
        set(0o700);
        assert_eq!(open_store_warning(&format!("{url}/absent")), None);
        assert_eq!(open_store_warning("memory://"), None);
        assert_eq!(open_store_warning("s3://bucket/prefix"), None);
        assert_eq!(open_store_warning("not a url"), None);
    }

    /// The warning about secrets in the file names each of them, and there is none without one.
    #[test]
    fn file_secrets_warning_text() {
        assert_eq!(file_secrets_warning(&[]), None);
        let names = [
            "secret",
            "login.github.client_secret",
            "login.google.client_secret",
            "store.sas_key",
            "otel.logfire_token",
        ]
        .map(str::to_string);
        let text = file_secrets_warning(&names).unwrap();
        assert!(
            text.starts_with(
                "the configuration file holds secrets (secret, login.github.client_secret, \
                 login.google.client_secret, store.sas_key, otel.logfire_token); "
            ),
            "{text}"
        );
        assert!(
            text.ends_with(
                "set NAUTH_SECRET, NAUTH_GITHUB_CLIENT_SECRET, NAUTH_GOOGLE_CLIENT_SECRET, NAUTH_STORE_SAS_KEY, \
                 NAUTH_LOGFIRE_TOKEN instead"
            ),
            "{text}"
        );
    }

    /// A failed cloud store says where its credentials came from, with the names of the settings and no value.
    #[test]
    fn store_failure_text() {
        let region = [("region".to_string(), "zzqq".to_string())];
        assert_eq!(store_failure("file:///s", &[], "refused"), "file:///s\nrefused");
        let text = store_failure("gs://b", &[], "refused");
        assert!(text.contains("no NAUTH_STORE_* variable is set") && text.contains("gcloud auth"), "{text}");
        let text = store_failure("s3://b", &region, "refused");
        assert!(text.contains("given: region; without credentials") && text.ends_with("\nrefused"), "{text}");
        assert!(!text.contains("gcloud") && !text.contains("zzqq"), "{text}");
        assert!(store_failure("gs://b", &region, "refused").contains("gcloud auth"));
    }

    #[test]
    fn errors_as_text() {
        assert_eq!(error_text("no upstream", false), "\nERROR: no upstream\n");
        assert_eq!(error_text("no upstream", true), "\n\x1b[1;31mERROR:\x1b[0;31m no upstream\x1b[0m\n");
    }

    #[test]
    fn checks_as_text() {
        let text = |mark, color| check_text(mark, "store", "file:///s\nconditional writes enforced", color);
        let indent = " ".repeat(19);
        assert_eq!(
            text(Mark::Passed, false),
            format!("  ✓ store          file:///s\n{indent}conditional writes enforced")
        );
        assert_eq!(
            text(Mark::Passed, true),
            format!(
                "  \x1b[32m✓\x1b[0m \x1b[36mstore        \x1b[0m  file:///s\n\
                 {indent}\x1b[2mconditional writes enforced\x1b[0m"
            )
        );
        for (mark, symbol, code) in [(Mark::Warned, "!", 33), (Mark::Failed, "✗", 31)] {
            assert!(text(mark, false).starts_with(&format!("  {symbol} store          file:///s\n")));
            let colored = text(mark, true);
            assert!(colored.starts_with(&format!("  \x1b[{code}m{symbol}\x1b[0m ")), "{colored:?}");
            assert!(colored.contains(&format!("\x1b[{code}mfile:///s\x1b[0m\n")), "{colored:?}");
            assert!(colored.ends_with(&format!("\x1b[{code}mconditional writes enforced\x1b[0m")), "{colored:?}");
        }
    }

    #[test]
    fn setup_as_text() {
        let setup: Vec<Setting> = [
            ("site.url", "https://a.example", true),
            ("site.listen", "0.0.0.0:8080", false),
            ("otel", crate::config::NOT_SET, false),
            ("limits.registered_clients", "10000", false),
            ("paths.prefix", "/in", true),
            ("env.NAUTH_SECRET", crate::config::MASK, true),
        ]
        .map(|(name, value, set)| Setting { name: name.to_string(), value: value.to_string(), set })
        .into();
        let path = "nauth.toml";
        let title = format!("nauth {}  nauth.toml\n", env!("CARGO_PKG_VERSION"));

        // only what is set, in columns as wide as the longest name that is shown
        let plain = setup_text(path, &setup, false, false);
        let want = "site\n  url           https://a.example\npaths\n  prefix        /in\nenv\n  NAUTH_SECRET  ***\n";
        assert_eq!(plain, format!("{title}{want}"));
        let colored = setup_text(path, &setup, true, false);
        assert!(colored.contains("\n  \x1b[36murl         \x1b[0m  https://a.example\n"), "{colored:?}");
        assert!(colored.contains("\n\x1b[1msite\x1b[0m\n"), "{colored:?}");
        assert!(colored.contains("\n  \x1b[36mNAUTH_SECRET\x1b[0m  \x1b[33m***\x1b[0m\n"), "{colored:?}");
        assert_eq!(colored.matches("\x1b[2m").count(), 1, "only the path in the title is dimmed: {colored:?}");

        // everything, with what is not set dimmed
        let plain = setup_text(path, &setup, false, true);
        let want = "site\n  url                 https://a.example\n  listen              0.0.0.0:8080\n\
                    otel (not set)\n\
                    limits\n  registered_clients  10000\n\
                    paths\n  prefix              /in\n\
                    env\n  NAUTH_SECRET        ***\n";
        assert_eq!(plain, format!("{title}{want}"));
        assert!(!plain.contains('\x1b'));
        let colored = setup_text(path, &setup, true, true);
        assert!(colored.contains("\n  \x1b[36murl               \x1b[0m  https://a.example\n"), "{colored:?}");
        assert!(colored.contains("\n  \x1b[2mlisten              0.0.0.0:8080\x1b[0m\n"), "{colored:?}");
        assert!(colored.contains("\x1b[1motel\x1b[0m \x1b[2m(not set)\x1b[0m\n"), "{colored:?}");
        assert!(colored.contains("\n  \x1b[2mregistered_clients  10000\x1b[0m\n"), "{colored:?}");
        // the same text once the color codes are taken out
        let mut stripped = colored.clone();
        for code in ["\x1b[0m", "\x1b[36m", "\x1b[33m", "\x1b[1m", "\x1b[2m"] {
            stripped = stripped.replace(code, "");
        }
        assert_eq!(stripped, plain);
    }

    #[test]
    fn secret_warning_text() {
        let warning = "Warning: NAUTH_SECRET is not set, a new value has been generated, to resume this server set the \
                       following environment variable:";
        // `err` ends what it prints with a newline, so the one at the end here leaves a blank line
        assert_eq!(*secret_warning("abc", false), format!("{warning}\n    export NAUTH_SECRET=abc\n"));
        // both lines in the yellow of a warning
        assert_eq!(*secret_warning("abc", true), format!("\x1b[1;33m{warning}\n    export NAUTH_SECRET=abc\x1b[0m\n"));
    }

    #[test]
    fn configuration_options() {
        // no file is named by default: nauth.toml is read only if it is there
        let c = Cli::try_parse_from(["nauth", "users", "list"]).unwrap();
        assert_eq!((c.config, c.site_url, c.store), (None, None, None));
        // before or after the command
        let c =
            Cli::try_parse_from(["nauth", "--store", "memory://", "users", "list", "--site-url", "https://a.example"])
                .unwrap();
        assert_eq!((c.site_url.as_deref(), c.store.as_deref()), (Some("https://a.example"), Some("memory://")));
        let c = Cli::try_parse_from([
            "nauth",
            "serve",
            "-c",
            "x.toml",
            "--site-url",
            "http://h",
            "--",
            "sh",
            "--store",
            "y",
        ])
        .unwrap();
        assert_eq!((c.config, c.site_url.as_deref(), c.store), (Some("x.toml".into()), Some("http://h"), None));
    }

    /// `site.url` and `store.url` are listed when they are defaults too, dimmed like any other default.
    #[test]
    fn setup_always_names_the_site_and_the_store() {
        let setup: Vec<Setting> = [
            ("site.url", "http://localhost:8080", false),
            ("site.listen", "0.0.0.0:8080", false),
            ("store.url", "file:///srv/nauth-store", false),
            ("signup.mode", "invite", false),
        ]
        .map(|(name, value, set)| Setting { name: name.to_string(), value: value.to_string(), set })
        .into();
        let title = format!("nauth {}  {NO_FILE}\n", env!("CARGO_PKG_VERSION"));
        let want = "site\n  url  http://localhost:8080\nstore\n  url  file:///srv/nauth-store\n";
        assert_eq!(setup_text(NO_FILE, &setup, false, false), format!("{title}{want}"));
        let colored = setup_text(NO_FILE, &setup, true, false);
        assert!(colored.contains("\n  \x1b[2murl  http://localhost:8080\x1b[0m\n"), "{colored:?}");
    }
}
