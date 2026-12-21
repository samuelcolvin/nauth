//! Configuration: `nauth.toml` for settings, `NAUTH_*` environment variables for secrets.
//!
//! [`Config::parse`] reads the TOML into the `*File` structs, which refuse unknown keys, then validates each
//! value and builds [`Config`]. [`Env`] holds the `NAUTH_*` variables from the process environment and from an
//! optional `.env` file.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("{path}: {source}")]
    Parse { path: PathBuf, source: Box<toml::de::Error> },
    #[error("{0}")]
    Invalid(String),
}

/// A [`ConfigError::Invalid`] with that message.
fn invalid(msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(msg.into())
}

/// A duration written as a number and a unit: `60s`, `10m`, `1h`, `30d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(pub Duration);

impl Span {
    /// Parses a whole number followed by a unit: `s`, `m`, `h` or `d`. Zero is refused.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(|| format!("{s:?} needs a unit: s, m, h or d"))?;
        let (n, unit) = s.split_at(split);
        let n: u64 = n.parse().map_err(|_| format!("{s:?} is not a duration"))?;
        let mult = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => return Err(format!("{s:?}: unknown unit {unit:?}, use s, m, h or d")),
        };
        let secs = n.checked_mul(mult).ok_or_else(|| format!("{s:?} is too long"))?;
        if secs == 0 {
            return Err(format!("{s:?} must be more than zero"));
        }
        Ok(Self(Duration::from_secs(secs)))
    }

    /// The duration in whole seconds.
    pub fn secs(self) -> u64 {
        self.0.as_secs()
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Span::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// A [`Span`] from one of the default literals in this file.
fn span(s: &str) -> Span {
    // only called with the literals below
    Span::parse(s).unwrap_or(Span(Duration::from_secs(60)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    site: SiteFile,
    upstream: UpstreamFile,
    store: StoreFile,
    #[serde(default)]
    signup: SignupFile,
    #[serde(default)]
    login: LoginFile,
    logfire: Option<LogfireFile>,
    #[serde(default)]
    lifetimes: LifetimesFile,
    #[serde(default)]
    tracing: TracingFile,
    otel: Option<OtelFile>,
    #[serde(default)]
    pages: PagesFile,
    #[serde(default)]
    limits: LimitsFile,
    #[serde(default)]
    paths: PathsFile,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PathsFile {
    login: Option<String>,
    admin: Option<String>,
    logout: Option<String>,
    #[serde(rename = "static")]
    static_files: Option<String>,
    jwks: Option<String>,
    oauth: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteFile {
    url: String,
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    public_paths: Vec<String>,
}

/// The default `site.listen`: port 8080 on every IPv4 address.
fn default_listen() -> String {
    "0.0.0.0:8080".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamFile {
    url: Option<String>,
    command: Option<Vec<String>>,
    processes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    url: String,
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SignupMode {
    #[default]
    Invite,
    Domains,
    Open,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SignupFile {
    #[serde(default)]
    mode: SignupMode,
    #[serde(default)]
    domains: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LoginFile {
    google: Option<ProviderFile>,
    github: Option<ProviderFile>,
}

/// A sign-in provider. The endpoint fields exist so tests can point at a stub; they are not documented.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct ProviderFile {
    client_id: String,
    authorize_url: Option<String>,
    token_url: Option<String>,
    keys_url: Option<String>,
    api_url: Option<String>,
    issuer: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogfireFile {
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifetimesFile {
    #[serde(default = "d_session")]
    session: Span,
    #[serde(default = "d_access")]
    access_token: Span,
    #[serde(default = "d_refresh")]
    refresh_token: Span,
    #[serde(default = "d_jwt")]
    identity_jwt: Span,
    #[serde(default = "d_cache")]
    cache: CacheSpan,
    #[serde(default = "d_link_max")]
    link_max: Span,
}

fn d_session() -> Span {
    span("30d")
}
fn d_access() -> Span {
    span("1h")
}
fn d_refresh() -> Span {
    span("30d")
}
fn d_jwt() -> Span {
    span("60s")
}
/// The cache window, where "0s" turns the cache off.
#[derive(Debug, Clone, Copy)]
struct CacheSpan(Duration);

impl<'de> Deserialize<'de> for CacheSpan {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.trim() == "0s" || s.trim() == "0" {
            return Ok(CacheSpan(Duration::ZERO));
        }
        Span::parse(&s).map(|s| CacheSpan(s.0)).map_err(serde::de::Error::custom)
    }
}

fn d_cache() -> CacheSpan {
    CacheSpan(Duration::from_secs(30))
}
fn d_link_max() -> Span {
    span("7d")
}

impl Default for LifetimesFile {
    fn default() -> Self {
        Self {
            session: d_session(),
            access_token: d_access(),
            refresh_token: d_refresh(),
            identity_jwt: d_jwt(),
            cache: d_cache(),
            link_max: d_link_max(),
        }
    }
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IncomingTraceparent {
    #[default]
    Ignore,
    Respect,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TracingFile {
    #[serde(default)]
    incoming_traceparent: IncomingTraceparent,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OtelFile {
    endpoint: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PagesFile {
    name: Option<String>,
    accent: Option<String>,
    logo: Option<String>,
    dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    #[serde(default = "d_header_bytes")]
    header_bytes: usize,
    #[serde(default = "d_header_timeout")]
    header_timeout: Span,
    #[serde(default = "d_idle")]
    idle_timeout: Span,
    #[serde(default = "d_upstream_timeout")]
    upstream_timeout: Span,
    #[serde(default = "d_concurrency")]
    concurrency: usize,
    #[serde(default = "d_clients")]
    registered_clients: usize,
}

fn d_header_bytes() -> usize {
    32 * 1024
}
fn d_header_timeout() -> Span {
    span("10s")
}
fn d_idle() -> Span {
    span("60s")
}
fn d_upstream_timeout() -> Span {
    span("60s")
}
fn d_concurrency() -> usize {
    1000
}
fn d_clients() -> usize {
    10_000
}

impl Default for LimitsFile {
    fn default() -> Self {
        Self {
            header_bytes: d_header_bytes(),
            header_timeout: d_header_timeout(),
            idle_timeout: d_idle(),
            upstream_timeout: d_upstream_timeout(),
            concurrency: d_concurrency(),
            registered_clients: d_clients(),
        }
    }
}

/// The site nauth protects. Scheme and host come from here, never from a request header.
#[derive(Debug, Clone)]
pub struct Site {
    /// e.g. `https://app.example.com`, no trailing slash, no path
    pub origin: String,
    /// the value a request's `Host` must have: host, with the port when it is not the default
    pub host: String,
    pub https: bool,
}

impl Site {
    /// Parses `site.url`, which must be an `http` or `https` origin with no path, query, fragment or credentials.
    fn parse(url: &str) -> Result<Self, ConfigError> {
        let u = Url::parse(url).map_err(|e| invalid(format!("site.url {url:?}: {e}")))?;
        let https = match u.scheme() {
            "https" => true,
            "http" => false,
            s => {
                return Err(invalid(format!("site.url: scheme must be https or http, not {s}")));
            }
        };
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
            return Err(invalid("site.url must be an origin, with no path, query or fragment"));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(invalid("site.url must not contain credentials"));
        }
        let host_str = u.host_str().ok_or_else(|| invalid("site.url has no host"))?;
        let host = match u.port() {
            Some(p) => format!("{host_str}:{p}"),
            None => host_str.to_string(),
        };
        let origin = format!("{}://{host}", u.scheme());
        Ok(Self { origin, host, https })
    }

    /// The absolute URL of `path` on the site. `path` starts with `/`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }
}

#[derive(Debug, Clone)]
pub enum Upstream {
    Url(Url),
    Command { argv: Vec<String>, processes: usize },
}

#[derive(Clone)]
pub struct Provider {
    pub client_id: String,
    pub client_secret: String,
    pub authorize_url: String,
    pub token_url: String,
    /// Google: the JWKS. GitHub: unused.
    pub keys_url: String,
    /// GitHub: the API base. Google: unused.
    pub api_url: String,
    /// Google: the ID token issuer.
    pub issuer: String,
}

#[derive(Debug, Clone)]
pub struct Lifetimes {
    pub session: Duration,
    pub access_token: Duration,
    pub refresh_token: Duration,
    pub identity_jwt: Duration,
    pub cache: Duration,
    pub link_max: Duration,
}

#[derive(Debug, Clone)]
pub struct Otel {
    pub endpoint: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Pages {
    pub name: String,
    pub accent: String,
    pub logo: Option<String>,
    pub dir: Option<PathBuf>,
}

/// Where nauth answers sign-in, the admin API, sign-out, its pages' static files, the JWKS and the OAuth
/// endpoints. A request to one of these never reaches the upstream, so a site whose application has the same
/// path sets another one in `[paths]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// the sign-in page; each provider's start and callback are under it
    pub login: String,
    /// the prefix of the admin API
    pub admin: String,
    /// `POST` here ends the session
    pub logout: String,
    /// the prefix of the stylesheets and the script of nauth's pages; `static` in the file
    pub static_files: String,
    /// the public signing keys
    pub jwks: String,
    /// the prefix of the OAuth endpoints: `authorize`, `token`, `register` and `revoke`
    pub oauth: String,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            login: "/auth/login".into(),
            admin: "/auth/admin".into(),
            logout: "/auth/logout".into(),
            static_files: "/auth/static".into(),
            jwks: "/auth/jwks.json".into(),
            oauth: "/auth/oauth".into(),
        }
    }
}

/// Whether `path` is `prefix` or is below it at a `/` boundary.
fn under(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Paths {
    /// Fills in the defaults for `[paths]` and checks each path: segments of letters, digits and `-._~` with no
    /// trailing slash, not one of nauth's fixed paths, and not equal to or under another of them.
    fn parse(file: PathsFile) -> Result<Self, ConfigError> {
        let d = Self::default();
        let paths = Self {
            login: file.login.unwrap_or_else(|| d.login.clone()),
            admin: file.admin.unwrap_or_else(|| d.admin.clone()),
            logout: file.logout.unwrap_or_else(|| d.logout.clone()),
            static_files: file.static_files.unwrap_or_else(|| d.static_files.clone()),
            jwks: file.jwks.unwrap_or_else(|| d.jwks.clone()),
            oauth: file.oauth.unwrap_or_else(|| d.oauth.clone()),
        };
        let all = [
            ("login", &paths.login, &d.login),
            ("admin", &paths.admin, &d.admin),
            ("logout", &paths.logout, &d.logout),
            ("static", &paths.static_files, &d.static_files),
            ("jwks", &paths.jwks, &d.jwks),
            ("oauth", &paths.oauth, &d.oauth),
        ];
        for (name, p, default) in all {
            // letters, digits and `-._~` only: nothing a router pattern or a URL reads specially
            let plain = p.len() > 1
                && p.starts_with('/')
                && !p.ends_with('/')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
                && crate::path::check(p).is_ok();
            if !plain {
                return Err(invalid(format!(
                    "paths.{name} {p:?} must be a path like {default}: segments of letters, digits and -._~, \
                     with no trailing slash"
                )));
            }
            if crate::path::is_reserved(p) {
                return Err(invalid(format!("paths.{name} {p:?} overlaps nauth's fixed paths")));
            }
            for (other, o, _) in all {
                if other != name && under(o, p) {
                    return Err(invalid(format!("paths.{name} {p:?} is the same as or under paths.{other} {o:?}")));
                }
            }
        }
        Ok(paths)
    }

    /// Paths nauth answers itself, which are never proxied: the configured ones and the fixed ones.
    pub fn is_reserved(&self, path: &str) -> bool {
        crate::path::is_reserved(path)
            || under(&self.login, path)
            || under(&self.admin, path)
            || path == self.logout
            || under(&self.static_files, path)
            || path == self.jwks
            || under(&self.oauth, path)
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub header_bytes: usize,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub upstream_timeout: Duration,
    pub concurrency: usize,
    pub registered_clients: usize,
}

/// The configuration, resolved and checked. `Debug` leaves out every secret.
#[derive(Clone)]
pub struct Config {
    pub site: Site,
    pub listen: SocketAddr,
    pub public_paths: Vec<String>,
    pub upstream: Upstream,
    pub store_url: String,
    pub store_options: Vec<(String, String)>,
    pub signup_mode: SignupMode,
    pub signup_domains: Vec<String>,
    pub google: Option<Provider>,
    pub github: Option<Provider>,
    pub logfire_token: Option<String>,
    pub otel: Option<Otel>,
    pub lifetimes: Lifetimes,
    pub incoming_traceparent: IncomingTraceparent,
    pub pages: Pages,
    pub limits: Limits,
    pub paths: Paths,
    /// `NAUTH_SECRET`; checked when the config is loaded for anything that touches the store
    pub secret: Option<zeroize::Zeroizing<String>>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("client_id", &self.client_id)
            .field("authorize_url", &self.authorize_url)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("site", &self.site)
            .field("listen", &self.listen)
            .field("public_paths", &self.public_paths)
            .field("upstream", &self.upstream)
            .field("store_url", &self.store_url)
            .field("store_options", &self.store_options.iter().map(|(k, _)| k).collect::<Vec<_>>())
            .field("signup_mode", &self.signup_mode)
            .field("google", &self.google)
            .field("github", &self.github)
            .field("lifetimes", &self.lifetimes)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// The `NAUTH_*` variables: the real environment, then a `.env` file underneath it.
#[derive(Default, Clone)]
pub struct Env {
    vars: BTreeMap<String, String>,
}

/// Names only: the values are credentials.
impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.vars.keys()).finish()
    }
}

impl Env {
    /// Reads the process environment's `NAUTH_*` variables, with `env_file` beneath them.
    pub fn load(env_file: Option<&Path>) -> Result<Self, ConfigError> {
        let mut vars = BTreeMap::new();
        if let Some(path) = env_file {
            let text = std::fs::read_to_string(path).map_err(|e| invalid(format!("{}: {e}", path.display())))?;
            for (k, v) in parse_env_file(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))? {
                if !k.starts_with("NAUTH_") {
                    return Err(invalid(format!(
                        "{}: {k} does not start with NAUTH_; the env file holds only nauth's variables",
                        path.display()
                    )));
                }
                vars.insert(k, v);
            }
        }
        for (k, v) in std::env::vars() {
            if k.starts_with("NAUTH_") {
                vars.insert(k, v);
            }
        }
        Ok(Self { vars })
    }

    /// An `Env` holding exactly `vars`. The process environment is not read.
    pub fn from_map(vars: BTreeMap<String, String>) -> Self {
        Self { vars }
    }

    /// The variable's value. An empty value counts as unset.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str).filter(|v| !v.is_empty())
    }
}

/// Validates a path prefix from `site.public_paths`.
fn check_public_path(p: &str, paths: &Paths) -> Result<(), ConfigError> {
    if !p.starts_with('/') {
        return Err(invalid(format!("public path {p:?} must start with /")));
    }
    if crate::path::check(p).is_err() {
        return Err(invalid(format!("public path {p:?} is not a normalised path")));
    }
    // "/" is allowed: a site can be public with optional sign-in. nauth's own paths are answered first anyway.
    if paths.is_reserved(p) {
        return Err(invalid(format!("public path {p:?} overlaps nauth's own paths")));
    }
    Ok(())
}

impl Config {
    /// Reads the configuration file at `path` and parses it with [`Config::parse`].
    pub fn load(path: &Path, env: &Env) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.into(), source })?;
        Self::parse(&text, path, env)
    }

    /// Parses and validates the configuration.
    ///
    /// # Arguments
    /// * `text` - the TOML
    /// * `path` - the file `text` came from: errors name it, and a relative `store.url` or `pages.dir` is resolved
    ///   against its directory
    /// * `env` - the `NAUTH_*` variables, which supply the secrets and the object store's options
    pub fn parse(text: &str, path: &Path, env: &Env) -> Result<Self, ConfigError> {
        let file: FileConfig =
            toml::from_str(text).map_err(|e| ConfigError::Parse { path: path.into(), source: Box::new(e) })?;
        let base = path.parent().unwrap_or(Path::new("."));

        let site = Site::parse(&file.site.url)?;
        let listen: SocketAddr =
            file.site.listen.parse().map_err(|e| invalid(format!("site.listen {:?}: {e}", file.site.listen)))?;
        let paths = Paths::parse(file.paths)?;
        for p in &file.site.public_paths {
            check_public_path(p, &paths)?;
        }

        let upstream = match (file.upstream.url, file.upstream.command) {
            (Some(_), Some(_)) => return Err(invalid("upstream: set url or command, not both")),
            (None, None) => return Err(invalid("upstream: set url or command")),
            (Some(u), None) => {
                if file.upstream.processes.is_some() {
                    return Err(invalid("upstream.processes only applies to command"));
                }
                let url = Url::parse(&u).map_err(|e| invalid(format!("upstream.url {u:?}: {e}")))?;
                if url.scheme() != "http" {
                    return Err(invalid("upstream.url must be http://"));
                }
                if url.path() != "/" || url.query().is_some() {
                    return Err(invalid("upstream.url must have no path or query"));
                }
                Upstream::Url(url)
            }
            (None, Some(argv)) => {
                if argv.is_empty() || argv[0].is_empty() {
                    return Err(invalid("upstream.command must not be empty"));
                }
                let processes = file.upstream.processes.unwrap_or(1);
                if processes == 0 || processes > 256 {
                    return Err(invalid("upstream.processes must be between 1 and 256"));
                }
                Upstream::Command { argv, processes }
            }
        };

        let mut store_url = file.store.url;
        if let Some(rest) = store_url.strip_prefix("file://")
            && !rest.starts_with('/')
        {
            // a relative directory, relative to the config file
            store_url = format!("file://{}", base.join(rest).display());
        }
        Url::parse(&store_url).map_err(|e| invalid(format!("store.url {store_url:?}: {e}")))?;
        let store_options = env
            .vars
            .iter()
            .filter_map(|(k, v)| k.strip_prefix("NAUTH_STORE_").map(|o| (o.to_ascii_lowercase(), v.clone())))
            .collect();

        let signup_domains: Vec<String> = file.signup.domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        if file.signup.mode == SignupMode::Domains && signup_domains.is_empty() {
            return Err(invalid("signup.mode = \"domains\" needs signup.domains"));
        }
        if file.signup.mode != SignupMode::Domains && !signup_domains.is_empty() {
            return Err(invalid("signup.domains only applies to signup.mode = \"domains\""));
        }

        let google = match file.login.google {
            Some(p) => {
                let client_secret = env
                    .get("NAUTH_GOOGLE_CLIENT_SECRET")
                    .ok_or_else(|| invalid("login.google needs NAUTH_GOOGLE_CLIENT_SECRET"))?;
                Some(Provider {
                    client_id: p.client_id,
                    client_secret: client_secret.to_string(),
                    authorize_url: p
                        .authorize_url
                        .unwrap_or_else(|| "https://accounts.google.com/o/oauth2/v2/auth".into()),
                    token_url: p.token_url.unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
                    keys_url: p.keys_url.unwrap_or_else(|| "https://www.googleapis.com/oauth2/v3/certs".into()),
                    api_url: String::new(),
                    issuer: p.issuer.unwrap_or_else(|| "https://accounts.google.com".into()),
                })
            }
            None => None,
        };
        let github = match file.login.github {
            Some(p) => {
                let client_secret = env
                    .get("NAUTH_GITHUB_CLIENT_SECRET")
                    .ok_or_else(|| invalid("login.github needs NAUTH_GITHUB_CLIENT_SECRET"))?;
                Some(Provider {
                    client_id: p.client_id,
                    client_secret: client_secret.to_string(),
                    authorize_url: p.authorize_url.unwrap_or_else(|| "https://github.com/login/oauth/authorize".into()),
                    token_url: p.token_url.unwrap_or_else(|| "https://github.com/login/oauth/access_token".into()),
                    keys_url: String::new(),
                    api_url: p.api_url.unwrap_or_else(|| "https://api.github.com".into()),
                    issuer: String::new(),
                })
            }
            None => None,
        };

        let logfire_token = env
            .get("NAUTH_LOGFIRE_TOKEN")
            .map(str::to_string)
            .or_else(|| file.logfire.and_then(|l| l.token))
            .filter(|t| !t.is_empty());

        let otel = file.otel.map(|o| Otel { endpoint: o.endpoint, headers: o.headers });

        let l = file.lifetimes;
        let lifetimes = Lifetimes {
            session: l.session.0,
            access_token: l.access_token.0,
            refresh_token: l.refresh_token.0,
            identity_jwt: l.identity_jwt.0,
            cache: l.cache.0,
            link_max: l.link_max.0,
        };
        if lifetimes.identity_jwt > Duration::from_secs(3600) {
            return Err(invalid("lifetimes.identity_jwt must be at most 1h"));
        }

        let accent = file.pages.accent.unwrap_or_else(|| "#4f46e5".into());
        if !is_css_colour(&accent) {
            return Err(invalid(format!("pages.accent {accent:?} must be a hex colour like #4f46e5")));
        }
        if let Some(logo) = &file.pages.logo
            && !(logo.starts_with("https://") || logo.starts_with('/'))
        {
            return Err(invalid("pages.logo must be an https:// URL or a path on the site"));
        }
        let pages = Pages {
            name: file.pages.name.unwrap_or_else(|| site.host.clone()),
            accent,
            logo: file.pages.logo,
            dir: file.pages.dir.map(|d| base.join(d)),
        };

        let lf = file.limits;
        if lf.concurrency == 0 || lf.header_bytes < 1024 {
            return Err(invalid("limits: concurrency must be at least 1 and header_bytes at least 1024"));
        }
        let limits = Limits {
            header_bytes: lf.header_bytes,
            header_timeout: lf.header_timeout.0,
            idle_timeout: lf.idle_timeout.0,
            upstream_timeout: lf.upstream_timeout.0,
            concurrency: lf.concurrency,
            registered_clients: lf.registered_clients,
        };

        let secret = env.get("NAUTH_SECRET").map(|s| zeroize::Zeroizing::new(s.to_string()));

        Ok(Self {
            site,
            listen,
            public_paths: file.site.public_paths,
            upstream,
            store_url,
            store_options,
            signup_mode: file.signup.mode,
            signup_domains,
            google,
            github,
            logfire_token,
            otel,
            lifetimes,
            incoming_traceparent: file.tracing.incoming_traceparent,
            pages,
            limits,
            paths,
            secret,
        })
    }

    /// `NAUTH_SECRET`, required for anything that reads or writes the store.
    pub fn secret(&self) -> Result<&str, ConfigError> {
        let s = self.secret.as_ref().ok_or_else(|| invalid("NAUTH_SECRET is not set"))?;
        if s.len() < 32 {
            return Err(invalid("NAUTH_SECRET must be at least 32 characters; generate one with `nauth secret`"));
        }
        Ok(s)
    }

    /// Whether `path` matches one of `site.public_paths`, and so is forwarded without a credential.
    pub fn is_public(&self, path: &str) -> bool {
        self.public_paths.iter().any(|p| public_match(p, path))
    }
}

/// `"/public/"` matches everything under it; `"/healthz"` matches itself and anything under `/healthz/`.
pub fn public_match(prefix: &str, path: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
    }
}

/// `KEY=value` lines, with optional `export `, blank lines and `#` comments. A value may be in single quotes
/// (taken as it is) or double quotes (with `\n`, `\"` and `\\`); an unquoted one ends at ` #`. Nothing is
/// expanded, so a secret holding `$` is read as written.
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((k, v)) = line.split_once('=') else { return Err(format!("line {n}: expected KEY=value")) };
        let k = k.trim();
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("line {n}: {k:?} is not a variable name"));
        }
        let v = v.trim_start();
        let value = if let Some(rest) = v.strip_prefix('\'') {
            let (inner, after) = rest.split_once('\'').ok_or(format!("line {n}: no closing '"))?;
            trailing(after, n)?;
            inner.to_string()
        } else if let Some(rest) = v.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = rest.chars();
            loop {
                match chars.next() {
                    None => return Err(format!("line {n}: no closing \"")),
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some('n') => value.push('\n'),
                        Some(c @ ('"' | '\\')) => value.push(c),
                        _ => return Err(format!("line {n}: only \\n, \\\" and \\\\ are escapes")),
                    },
                    Some(c) => value.push(c),
                }
            }
            trailing(chars.as_str(), n)?;
            value
        } else {
            let end = v.find(" #").or_else(|| v.find("\t#")).unwrap_or(v.len());
            v[..end].trim_end().to_string()
        };
        out.push((k.to_string(), value));
    }
    Ok(out)
}

/// After a closing quote: nothing, or a comment.
fn trailing(after: &str, n: usize) -> Result<(), String> {
    let after = after.trim_start();
    if after.is_empty() || after.starts_with('#') { Ok(()) } else { Err(format!("line {n}: text after the quote")) }
}

/// Whether `s` is `#` followed by 3, 4, 6 or 8 hex digits.
fn is_css_colour(s: &str) -> bool {
    let Some(hex) = s.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
[site]
url = "https://app.example.com"
[upstream]
url = "http://127.0.0.1:9000"
[store]
url = "memory://"
"#;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("nauth.toml"), &Env::default())
    }

    #[test]
    fn minimal() {
        let c = parse(MIN).unwrap();
        assert_eq!(c.site.origin, "https://app.example.com");
        assert_eq!(c.site.host, "app.example.com");
        assert_eq!(c.lifetimes.identity_jwt, Duration::from_secs(60));
        assert_eq!(c.listen.port(), 8080);
        assert_eq!(c.signup_mode, SignupMode::Invite);
    }

    #[test]
    fn unknown_key_is_an_error() {
        let text = format!("{MIN}\n[pages]\ncolour = \"red\"\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn site_with_path_refused() {
        assert!(parse(&MIN.replace("https://app.example.com", "https://app.example.com/x")).is_err());
        assert!(parse(&MIN.replace("https://app.example.com", "ftp://app.example.com")).is_err());
    }

    #[test]
    fn port_in_host() {
        let c = parse(&MIN.replace("https://app.example.com", "http://localhost:8080")).unwrap();
        assert_eq!(c.site.host, "localhost:8080");
        assert!(!c.site.https);
    }

    #[test]
    fn spans() {
        assert_eq!(Span::parse("30d").unwrap().secs(), 30 * 86_400);
        assert_eq!(Span::parse("1h").unwrap().secs(), 3600);
        assert!(Span::parse("10").is_err());
        assert!(Span::parse("0s").is_err());
        assert!(Span::parse("5w").is_err());
        assert!(Span::parse("s").is_err());
    }

    #[test]
    fn public_paths() {
        assert!(public_match("/public/", "/public/x"));
        assert!(!public_match("/public/", "/public"));
        assert!(public_match("/healthz", "/healthz"));
        assert!(public_match("/healthz", "/healthz/deep"));
        assert!(!public_match("/healthz", "/healthzx"));
        let bad = MIN.replace("[upstream]", "public_paths = [\"/auth/static/\"]\n[upstream]");
        assert!(parse(&bad).is_err());
        let root = MIN.replace("[upstream]", "public_paths = [\"/\"]\n[upstream]");
        assert!(parse(&root).unwrap().is_public("/anything"));
    }

    #[test]
    fn paths() {
        let c = parse(MIN).unwrap();
        assert_eq!(c.paths, Paths::default());
        for (p, reserved) in [
            ("/auth/login", true),
            ("/auth/login/google/callback", true),
            ("/auth/loginx", false),
            ("/auth/admin", true),
            ("/auth/admin/tokens", true),
            ("/auth/administrators", false),
            ("/auth/logout", true),
            ("/auth/logout/x", false),
            ("/auth", false),
            ("/auth/", false),
            ("/auth/jwks.json", true),
            ("/auth/jwks.json/x", false),
            ("/auth/static", true),
            ("/auth/static/nauth.css", true),
            ("/auth/staticx", false),
            ("/auth/oauth/token", true),
            ("/auth/oauthx", false),
            ("/.nauth", false),
            ("/.nauth/jwks.json", false),
            ("/.nauth/static/nauth.css", false),
            ("/.well-known/oauth-protected-resource/mcp", true),
            ("/", false),
        ] {
            assert_eq!(c.paths.is_reserved(p), reserved, "{p}");
        }

        let set = |body: &str| parse(&format!("{MIN}[paths]\n{body}\n"));
        let c = set("login = \"/signin\"\nlogout = \"/api/v1/sign-out\"").unwrap();
        assert_eq!((c.paths.login.as_str(), c.paths.admin.as_str()), ("/signin", "/auth/admin"));
        assert!(c.paths.is_reserved("/signin/github") && c.paths.is_reserved("/api/v1/sign-out"));
        assert!(!c.paths.is_reserved("/auth/login") && !c.paths.is_reserved("/auth/logout"));
        let c = set("static = \"/assets/nauth\"\njwks = \"/keys.json\"\noauth = \"/o\"").unwrap();
        assert!(c.paths.is_reserved("/assets/nauth/nauth.js") && c.paths.is_reserved("/keys.json"));
        assert!(c.paths.is_reserved("/o/authorize"));
        assert!(!c.paths.is_reserved("/auth/static/nauth.js") && !c.paths.is_reserved("/auth/jwks.json"));
        assert!(!c.paths.is_reserved("/auth/oauth/token"));
        // nothing of nauth's is under /.nauth, so a site may put its own paths there
        assert!(set("static = \"/.nauth/static\"").is_ok());
        // sharing the start of a name is not an overlap
        assert!(set("logout = \"/auth/admin-logout\"").is_ok());

        for bad in [
            "login = \"\"",
            "login = \"/\"",
            "login = \"signin\"",
            "login = \"/signin/\"",
            "login = \"/a//b\"",
            "login = \"/a/../b\"",
            "login = \"/{x}\"",
            "login = \"/a*\"",
            "login = \"/a?b\"",
            "login = \"/a%20b\"",
            "admin = \"/.well-known/oauth-authorization-server/admin\"",
            "static = \"/auth/static/\"",
            "static = \"/auth/login/static\"",
            "static = \"/auth/logout\"",
            "jwks = \"/auth/static/jwks.json\"",
            "oauth = \"/auth/admin\"",
            "login = \"/auth/oauth/login\"",
            "logout = \"/.well-known/oauth-protected-resource\"",
            "logout = \"/auth/login\"",
            "logout = \"/auth/login/out\"",
            "login = \"/auth/admin/login\"",
            "admin = \"/auth/logout\"",
            "admin = \"/auth/logout/admin\"",
            "signin = \"/x\"",
        ] {
            assert!(set(bad).is_err(), "{bad}");
        }
        let public = MIN.replace("[upstream]", "public_paths = [\"/auth/login\"]\n[upstream]");
        assert!(parse(&public).is_err());
        let moved = format!("{public}[paths]\nlogin = \"/signin\"\n");
        assert!(parse(&moved).unwrap().is_public("/auth/login"));
    }

    #[test]
    fn upstream_both_refused() {
        let text = MIN.replace("url = \"http://127.0.0.1:9000\"", "url = \"http://127.0.0.1:9000\"\ncommand = [\"x\"]");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn env_file() {
        let text = "# nauth\n\nNAUTH_A=plain value # a comment\nexport NAUTH_B='$not ${expanded} # kept'\n\
                    NAUTH_C=\"line\\none \\\"q\\\" \\\\\" # c\nNAUTH_D=\nNAUTH_E=a#b\n";
        let got = parse_env_file(text).unwrap();
        let want = [
            ("NAUTH_A", "plain value"),
            ("NAUTH_B", "$not ${expanded} # kept"),
            ("NAUTH_C", "line\none \"q\" \\"),
            ("NAUTH_D", ""),
            ("NAUTH_E", "a#b"),
        ];
        assert_eq!(got, want.map(|(k, v)| (k.to_string(), v.to_string())));
        for bad in ["NAUTH_A", "=x", "NAUTH A=x", "NAUTH_A='x", "NAUTH_A=\"x", "NAUTH_A='x' y", "NAUTH_A=\"\\t\""] {
            assert!(parse_env_file(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn debug_has_no_secrets() {
        let env = Env::from_map(BTreeMap::from([
            ("NAUTH_SECRET".to_string(), "a-root-secret-that-is-long-enough-for-nauth".to_string()),
            ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "google-client-secret".to_string()),
            ("NAUTH_STORE_SECRET_ACCESS_KEY".to_string(), "store-secret-key".to_string()),
            ("NAUTH_LOGFIRE_TOKEN".to_string(), "logfire-write-token".to_string()),
        ]));
        let text = format!("{MIN}\n[login.google]\nclient_id = \"abc\"\n");
        let c = Config::parse(&text, Path::new("nauth.toml"), &env).unwrap();
        let d = format!("{c:?} {env:?}");
        for secret in ["a-root-secret", "google-client-secret", "store-secret-key", "logfire-write-token"] {
            assert!(!d.contains(secret), "{secret} in {d}");
        }
        assert!(d.contains("abc"));
    }

    #[test]
    fn provider_needs_secret() {
        let text = format!("{MIN}\n[login.google]\nclient_id = \"abc\"\n");
        assert!(parse(&text).is_err());
        let env = Env::from_map(BTreeMap::from([("NAUTH_GOOGLE_CLIENT_SECRET".into(), "s".into())]));
        let c = Config::parse(&text, Path::new("nauth.toml"), &env).unwrap();
        assert_eq!(c.google.unwrap().client_secret, "s");
    }

    #[test]
    fn secret_length() {
        let env = Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), "short".into())]));
        let c = Config::parse(MIN, Path::new("nauth.toml"), &env).unwrap();
        assert!(c.secret().is_err());
        let env = Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), "x".repeat(40))]));
        let c = Config::parse(MIN, Path::new("nauth.toml"), &env).unwrap();
        assert!(c.secret().is_ok());
    }

    #[test]
    fn store_options_from_env() {
        let env = Env::from_map(BTreeMap::from([("NAUTH_STORE_ACCESS_KEY_ID".into(), "AK".into())]));
        let c = Config::parse(MIN, Path::new("nauth.toml"), &env).unwrap();
        assert_eq!(c.store_options, vec![("access_key_id".to_string(), "AK".to_string())]);
    }
}
