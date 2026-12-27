//! Configuration: `nauth.toml` for settings, `NAUTH_*` environment variables for secrets. The file can hold the
//! secrets too; a variable replaces the file's value, and [`Config::file_secrets`] names those the file supplied.
//!
//! [`Config::parse`] reads the TOML into the `*File` structs, which refuse unknown keys, then validates each
//! value and builds [`Config`]. The docstrings of their fields are the descriptions in `nauth.schema.json`, which
//! the tests in `config_schema.rs` generate from the structs. Every setting has a default, so the file is
//! optional: [`read`] finds it, and an empty text stands for no file. [`Env`] holds the `NAUTH_*` variables from
//! the process environment and from an optional env file, `.env.nauth` unless another is named.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::access::{Access, Pattern};
use crate::front::{BehindProxy, Front};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    /// The file is not TOML, or not the TOML nauth reads. The message has the line's number and not its text,
    /// because the line may hold a secret.
    #[error("{}{}: {message}", path.display(), line.map(|l| format!(" line {l}")).unwrap_or_default())]
    Parse { path: PathBuf, line: Option<usize>, message: String },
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
        if secs == 0 { Err(format!("{s:?} must be more than zero")) } else { Ok(Self(Duration::from_secs(secs))) }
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

/// What a value of `NAUTH_SECRET` starts with. `nauth secret` gives it, [`Config::secret`] requires it, and
/// [`redact`] finds a secret by it in a line that is about to be printed.
pub const SECRET_PREFIX: &str = "NAUTH_SECRET_";

/// `text` with [`MASK`] in place of what follows each [`SECRET_PREFIX`], up to the next space or control
/// character. The CLI prints every line through this, so that a `NAUTH_SECRET` in a setting or an error message
/// is not shown wherever in the configuration it was written.
pub fn redact(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains(SECRET_PREFIX) {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find(SECRET_PREFIX) {
            let (before, after) = rest.split_at(at + SECRET_PREFIX.len());
            let end = after.find(|c: char| c.is_whitespace() || c.is_control()).unwrap_or(after.len());
            out.push_str(before);
            if end > 0 {
                out.push_str(MASK);
            }
            rest = &after[end..];
        }
        out.push_str(rest);
        out.into()
    } else {
        text.into()
    }
}

/// A secret from the file. `Debug` shows [`MASK`], and a value that is not a string is refused without being
/// repeated in the error.
#[derive(Clone)]
struct Hidden(String);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(MASK)
    }
}

impl<'de> Deserialize<'de> for Hidden {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Other(serde::de::IgnoredAny),
        }
        match Raw::deserialize(d)? {
            Raw::Text(text) => Ok(Hidden(text)),
            Raw::Other(_) => Err(serde::de::Error::custom("a secret must be a string")),
        }
    }
}

/// `otel.headers`: the name and value of each header. Anything but a table of strings is refused without being
/// repeated in the error, because a header's value is a credential.
#[derive(Debug, Default)]
struct Headers(BTreeMap<String, Hidden>);

impl<'de> Deserialize<'de> for Headers {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Table(BTreeMap<String, Hidden>),
            Other(serde::de::IgnoredAny),
        }
        match Raw::deserialize(d)? {
            Raw::Table(headers) => Ok(Headers(headers)),
            Raw::Other(_) => Err(serde::de::Error::custom("otel.headers must be a table of strings")),
        }
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct FileConfig {
    /// A file of environment variables, relative to this file. nauth reads its own `NAUTH_*` variables from it, and
    /// passes the others to `upstream.command`. It must not set `PORT`. It must exist when it is named here.
    /// Default: `.env.nauth` beside this file, if it is there.
    env_file: Option<PathBuf>,
    /// The secret from which every key nauth uses is derived. In production set the `NAUTH_SECRET` variable instead.
    secret: Option<Hidden>,
    /// The site's address, and the paths that need a sign-in.
    #[serde(default)]
    site: SiteFile,
    /// The application that nauth forwards requests to. Leave the table out to give it on the command line, as in
    /// `nauth serve -- uv run server.py`.
    #[serde(default)]
    upstream: UpstreamFile,
    /// The object store that holds nauth's state.
    #[serde(default)]
    store: StoreFile,
    /// Who gets a user at their first sign-in.
    #[serde(default)]
    signup: SignupFile,
    /// The sign-in providers.
    #[serde(default)]
    login: LoginFile,
    /// How long credentials and cached records last.
    #[serde(default)]
    lifetimes: LifetimesFile,
    /// Where nauth's traces go. Leave the table out to export nothing.
    #[serde(default)]
    otel: OtelFile,
    /// The text and appearance of nauth's own pages.
    #[serde(default)]
    pages: PagesFile,
    /// Limits on requests, connections and client registrations.
    #[serde(default)]
    limits: LimitsFile,
    /// HTTPS served by nauth itself. Leave the table out when a load balancer in front of nauth terminates TLS.
    #[serde(default)]
    tls: TlsFile,
    /// The paths of nauth's own endpoints.
    #[serde(default)]
    paths: PathsFile,
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct PathsFile {
    /// nauth answers every path under this one itself, and the application receives none of them: `/login`, `/logout`,
    /// `/static` and `/admin` are under it. Default: `/auth`.
    prefix: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct SiteFile {
    /// The public address of the site, such as `https://app.example.com`. Default: `http://localhost:<port>`.
    url: Option<String>,
    /// The address nauth binds to. Default: `0.0.0.0:8080`.
    listen: Option<String>,
    /// The port to listen on, on every IPv4 address. It replaces `listen`, and nauth refuses both together.
    port: Option<u16>,
    /// Paths that need a sign-in (`auth:/private/*`) or not (`open:/public/*`). The first match decides, a `*` at the
    /// end matches any text, and a path that nothing matches needs a sign-in.
    #[serde(default)]
    #[cfg_attr(test, schemars(inner(regex(pattern = r"^(open|auth):/[^*?#;\\\x00-\x1f\x7f]*\*?$"))))]
    access: Vec<String>,
    /// People sign in to use the site in a browser. With false there is no sign-in page and no session cookie works for
    /// the application: a browser gets a page with `pages.unauthorized_message`, and people sign in only to allow an
    /// OAuth app or to accept an invitation. Default: true.
    login_page: Option<bool>,
}

/// `[tls]`: nauth serves HTTPS itself, with a certificate it gets from an ACME certificate authority.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct TlsFile {
    /// Serve HTTPS on `site.listen` with a certificate from an ACME certificate authority, which means agreeing to its
    /// terms of service. It needs an https `site.url` with a DNS name, and port 80 of that name must reach
    /// `redirect_listen`.
    #[serde(default)]
    acme: bool,
    /// The ACME directory of the certificate authority. Default: `https://acme-v02.api.letsencrypt.org/directory`.
    directory: Option<String>,
    /// The email address that the certificate authority may write to about the certificate.
    contact: Option<String>,
    /// The address for plain HTTP, where nauth answers the authority's challenge and redirects the rest to `site.url`.
    /// Default: port 80 on the address of `site.listen`.
    redirect_listen: Option<String>,
    /// How often nauth asks the authority when to renew, and reads the certificate from the store. Default: `6h`.
    check: Option<Span>,
}

/// The directory of Let's Encrypt, the certificate authority nauth uses unless `tls.directory` names another.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// `[tls]` with `acme = true`: how nauth gets the certificate it serves HTTPS with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// the name the certificate is for: the host of `site.url`, without a port
    pub host: String,
    /// the ACME directory URL of the certificate authority
    pub directory: String,
    /// the address the certificate authority may write to about the certificate
    pub contact: Option<String>,
    /// the plain HTTP listener, which answers the authority's challenge and redirects everything else to HTTPS
    pub redirect_listen: SocketAddr,
    /// how often nauth asks the authority when to renew
    pub check: Duration,
}

/// Checks `[tls]` against the site and the address nauth listens on. `None` when `tls.acme` is off.
fn resolve_tls(file: TlsFile, site: &Site, listen: SocketAddr) -> Result<Option<Tls>, ConfigError> {
    let others = file.directory.is_some() || file.contact.is_some() || file.redirect_listen.is_some();
    if !file.acme {
        return if others || file.check.is_some() {
            Err(invalid("tls: directory, contact, redirect_listen and check need acme = true"))
        } else {
            Ok(None)
        };
    }
    if !site.https {
        return Err(invalid("tls.acme needs site.url to be https"));
    }
    // a certificate authority issues for a public DNS name, and checks it over HTTP on port 80
    let site_url = Url::parse(&site.origin).map_err(|e| invalid(format!("site.url: {e}")))?;
    let host = match site_url.host() {
        Some(url::Host::Domain(name)) if name.contains('.') && !name.ends_with('.') => name.to_ascii_lowercase(),
        _ => return Err(invalid("tls.acme needs site.url to have a DNS name, not an address or a single label")),
    };
    let directory = file.directory.unwrap_or_else(|| LETS_ENCRYPT.to_string());
    let d = Url::parse(&directory).map_err(|e| invalid(format!("tls.directory {directory:?}: {e}")))?;
    let loopback = match d.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if d.scheme() != "https" && !(d.scheme() == "http" && loopback) {
        return Err(invalid("tls.directory must be https, or http on loopback"));
    }
    let contact = match file.contact {
        Some(c) => Some(crate::gateway::manage::normalize_email(&c).map_err(|e| invalid(format!("tls.contact: {e}")))?),
        None => None,
    };
    let redirect_listen = match file.redirect_listen {
        Some(l) => l.parse().map_err(|e| invalid(format!("tls.redirect_listen {l:?}: {e}")))?,
        None => SocketAddr::new(listen.ip(), 80),
    };
    if redirect_listen == listen {
        return Err(invalid("tls.redirect_listen must not be the address nauth serves HTTPS on"));
    }
    let check = file.check.map_or(Duration::from_hours(6), |s| s.0);
    Ok(Some(Tls { host, directory, contact, redirect_listen, check }))
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct UpstreamFile {
    /// The address of an application that is already running. nauth refuses it together with `command`.
    url: Option<String>,
    /// A program for nauth to run, with its arguments. It must listen on `$PORT`.
    command: Option<Vec<String>>,
    /// How many copies of `command` to run, from 1 to 256. Default: 1.
    #[cfg_attr(test, schemars(range(min = 1, max = 256)))]
    processes: Option<usize>,
    /// Pass WebSocket upgrades to the application.
    #[serde(default)]
    websockets: bool,
    /// The proxy in front of nauth, whose header has the client's address. A request that does not come from it gets a
    /// 403.
    behind_proxy: Option<BehindProxy>,
    /// The IP addresses and ranges that the proxy connects from. Every `behind_proxy` but `cloudflare` needs them,
    /// whose default is the ranges that Cloudflare publishes.
    proxy_addresses: Option<Vec<String>>,
    /// Remove the request headers of other proxies, platforms and frameworks that nauth has in its list. Default: true.
    block_known_headers: Option<bool>,
    /// Headers of that list to forward all the same: a whole name, or a prefix such as `cf-access-*`.
    #[serde(default)]
    allow_headers: Vec<String>,
    /// More request headers to remove before forwarding: a whole name, or a prefix such as `x-acme-*`.
    #[serde(default)]
    block_headers: Vec<String>,
    /// Variables of nauth's environment and of the env file that `command` must not get: a whole name, or a prefix such
    /// as `OTEL_*`. The only `NAUTH_*` variables it gets are `NAUTH_JWKS_URL` and `NAUTH_ISSUER`, which nauth sets.
    #[serde(default)]
    remove_env: Vec<String>,
}

/// `[store]`: `url`, and beside it the store's options, which [`store_option_known`] checks in place of
/// `deny_unknown_fields`.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct StoreFile {
    /// The store: `s3://bucket/prefix`, `gs://...`, `az://...` or `file:///directory`. Default: `file://nauth-store`.
    url: Option<String>,
    /// the `NAUTH_STORE_*` variables without the prefix, in lower case
    #[serde(flatten)]
    options: BTreeMap<String, Hidden>,
}

/// A setting that is one of a few words.
trait Words: Copy + 'static {
    /// Each word the file may have, and its value. The JSON Schema lists the same words.
    const WORDS: &'static [(&'static str, Self)];
}

/// Reads a setting that is one of a few words: the value beside the word that the file gives as a string.
/// Anything else is refused with an error that lists the words and does not repeat the value.
fn one_of<'de, D: serde::Deserializer<'de>, T: Words>(d: D) -> Result<T, D::Error> {
    let words = T::WORDS;
    let given = toml::Value::deserialize(d)?;
    words.iter().find(|(word, _)| given.as_str() == Some(word)).map(|(_, value)| *value).ok_or_else(|| {
        let quoted: Vec<String> = words.iter().map(|(word, _)| format!("\"{word}\"")).collect();
        let listed = match quoted.as_slice() {
            [first, second] => format!("{first} or {second}"),
            [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
            [] => String::new(),
        };
        serde::de::Error::custom(format!("wanted {listed}"))
    })
}

impl Words for BehindProxy {
    const WORDS: &'static [(&'static str, Self)] = &[
        ("cloudflare", Self::Cloudflare),
        ("gcp-application-lb", Self::GcpApplicationLb),
        ("x-forwarded-for", Self::XForwardedFor),
    ];
}

impl<'de> Deserialize<'de> for BehindProxy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        one_of(d)
    }
}

/// `signup.mode`: who gets a user at their first sign-in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SignupMode {
    /// nobody: only an invitation lets someone new in
    #[default]
    Invite,
    /// a Google account of a Workspace domain in `signup.google_domains`, or a GitHub member of an organization in
    /// `signup.github_orgs`
    Organizations,
    /// anyone with a verified email
    Open,
}

impl Words for SignupMode {
    const WORDS: &'static [(&'static str, Self)] =
        &[("invite", Self::Invite), ("organizations", Self::Organizations), ("open", Self::Open)];
}

impl<'de> Deserialize<'de> for SignupMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        one_of(d)
    }
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct SignupFile {
    /// Who can join without an invitation: `invite` (nobody), `organizations` (members of one of `google_domains` or
    /// `github_orgs`) or `open` (anyone with a verified email).
    #[serde(default)]
    mode: SignupMode,
    /// The Google Workspace domains whose members may join with a Google sign-in. A GitHub sign-in is not admitted by
    /// them, whatever its address. Only with `mode = "organizations"`.
    #[serde(default)]
    google_domains: Vec<String>,
    /// The GitHub organizations whose members may join with a GitHub sign-in, whatever their address. Only with
    /// `mode = "organizations"`.
    #[serde(default)]
    github_orgs: Vec<String>,
    /// Name the organizations of `github_orgs` on the page that refuses a person who is in none of them.
    #[serde(default)]
    show_organizations: bool,
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct LoginFile {
    /// Google sign-in. Leave the table out to turn it off.
    google: Option<ProviderFile>,
    /// GitHub sign-in. Leave the table out to turn it off.
    github: Option<ProviderFile>,
}

/// A sign-in provider. The endpoint fields exist so tests can point at a stub; they are not documented.
#[derive(Debug, Deserialize, Clone)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct ProviderFile {
    /// The OAuth client's ID.
    client_id: String,
    /// The OAuth client's secret. In production set `NAUTH_GOOGLE_CLIENT_SECRET` or `NAUTH_GITHUB_CLIENT_SECRET`
    /// instead.
    client_secret: Option<Hidden>,
    /// Replaces the provider's authorization endpoint, for tests.
    authorize_url: Option<String>,
    /// Replaces the provider's token endpoint, for tests.
    token_url: Option<String>,
    /// Replaces the address of the provider's signing keys, for tests.
    keys_url: Option<String>,
    /// Replaces the address of the provider's API, for tests.
    api_url: Option<String>,
    /// Replaces the issuer required in the provider's ID tokens, for tests.
    issuer: Option<String>,
    /// Only in `[login.google]`: show Google's account chooser at every sign-in. Default: true.
    select_account: Option<bool>,
    /// Only in `[login.github]`: the organizations to read at each sign-in. `all` needs the `read:org` scope, `public`
    /// reads those shown on the person's profile, and `off` reads none.
    read_orgs: Option<ReadOrgs>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct LifetimesFile {
    /// How long a browser session lasts.
    #[serde(default = "d_session")]
    session: Span,
    /// How long an OAuth access token lasts.
    #[serde(default = "d_access")]
    access_token: Span,
    /// How long an OAuth refresh token lasts.
    #[serde(default = "d_refresh")]
    refresh_token: Span,
    /// How long the JWT sent to the application lasts, at most `1h`.
    #[serde(default = "d_jwt")]
    identity_jwt: Span,
    /// How long a change takes to reach other instances. `0s` turns the cache off.
    #[serde(default = "d_cache")]
    cache: CacheSpan,
    /// The longest a temporary link may last.
    #[serde(default = "d_link_max")]
    link_max: Span,
    /// How long Google's or GitHub's answer about a person lasts before nauth asks again.
    #[serde(default = "d_recheck")]
    recheck: Span,
    /// How long a person's keys work while the provider gives no answer, at least `recheck`.
    #[serde(default = "d_recheck_limit")]
    recheck_limit: Span,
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
            Ok(CacheSpan(Duration::ZERO))
        } else {
            Span::parse(&s).map(|s| CacheSpan(s.0)).map_err(serde::de::Error::custom)
        }
    }
}

fn d_cache() -> CacheSpan {
    CacheSpan(Duration::from_secs(30))
}
fn d_link_max() -> Span {
    span("7d")
}
fn d_recheck() -> Span {
    span("5m")
}
fn d_recheck_limit() -> Span {
    span("2h")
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
            recheck: d_recheck(),
            recheck_limit: d_recheck_limit(),
        }
    }
}

/// `login.github.read_orgs`: which of a person's GitHub organizations nauth reads at each sign-in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ReadOrgs {
    /// none, and the identity JWT lists none
    #[default]
    Off,
    /// those the person shows on their profile, which needs no scope
    Public,
    /// every organization they are an active member of, which needs the `read:org` scope
    All,
}

impl Words for ReadOrgs {
    const WORDS: &'static [(&'static str, Self)] = &[("off", Self::Off), ("all", Self::All), ("public", Self::Public)];
}

impl<'de> Deserialize<'de> for ReadOrgs {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        one_of(d)
    }
}

impl ReadOrgs {
    /// The value as the file has it.
    pub fn as_str(self) -> &'static str {
        match self {
            ReadOrgs::Off => "off",
            ReadOrgs::Public => "public",
            ReadOrgs::All => "all",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum IncomingTraceparent {
    #[default]
    Ignore,
    Respect,
}

impl Words for IncomingTraceparent {
    const WORDS: &'static [(&'static str, Self)] = &[("ignore", Self::Ignore), ("respect", Self::Respect)];
}

impl<'de> Deserialize<'de> for IncomingTraceparent {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        one_of(d)
    }
}

/// `[otel]`: where nauth's traces go. [`resolve_otel`] combines it with the `OTEL_*` variables.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct OtelFile {
    /// The Logfire write token, sent to the endpoint as the bearer token. In production set `NAUTH_LOGFIRE_TOKEN`
    /// instead. With no token and no endpoint, nauth uses `LOGFIRE_TOKEN`.
    logfire_token: Option<Hidden>,
    /// An OTLP/HTTP collector, without `/v1/traces`. `OTEL_EXPORTER_OTLP_ENDPOINT` replaces it.
    endpoint: Option<String>,
    /// Headers sent with every export. `OTEL_EXPORTER_OTLP_HEADERS` replaces a header of the same name.
    #[serde(default)]
    headers: Headers,
    /// `respect` continues the trace of a request's `traceparent` header, and `ignore` starts a new one.
    #[serde(default)]
    incoming_traceparent: IncomingTraceparent,
    /// Paths whose requests get no span, such as `/health`. A `*` at the end matches any text, and a path matches only
    /// as it is written. Warnings and errors of these requests are still exported.
    #[serde(default)]
    #[cfg_attr(test, schemars(inner(regex(pattern = r"^/[^*?#;\\\x00-\x1f\x7f]*\*?$"))))]
    exclude_paths: Vec<String>,
    /// Record in spans the JSON and form bodies of nauth's requests to other services. This exports personal data, such
    /// as the names and email addresses of the people who sign in.
    #[serde(default)]
    record_http_bodies: bool,
    /// The service name of the traces. `OTEL_SERVICE_NAME` replaces it. Default: `nauth`.
    service_name: Option<String>,
    /// The deployment environment of the traces, such as `production`. Without it, nauth uses `LOGFIRE_ENVIRONMENT`.
    environment: Option<String>,
}

/// The colors of nauth's pages: `auto` follows the browser's `prefers-color-scheme`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
    #[default]
    Auto,
}

impl Words for Theme {
    const WORDS: &'static [(&'static str, Self)] =
        &[("auto", Self::Auto), ("light", Self::Light), ("dark", Self::Dark)];
}

impl<'de> Deserialize<'de> for Theme {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        one_of(d)
    }
}

#[derive(Debug, Deserialize, Default)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct PagesFile {
    /// The site's name on nauth's pages. Default: the site's host.
    name: Option<String>,
    /// The first line of the sign-in page. Default: `Sign in to <name>`.
    heading: Option<String>,
    /// The line under the heading.
    subheading: Option<String>,
    /// The color of the focus ring and notices, as a hex color. Default: `#4f46e5`.
    accent: Option<String>,
    /// The colors of the pages. `auto` follows the browser's setting.
    #[serde(default)]
    theme: Theme,
    /// The address of an image shown above the heading.
    logo: Option<String>,
    /// The icon of the pages: a URL that nauth fetches at start, or an open path of the application.
    favicon: Option<String>,
    /// Show the "Secured by nauth" link at the foot of the pages. Default: true.
    secured_by: Option<bool>,
    /// The heading of the page that a browser gets when `site.login_page` is false. Default:
    /// `Authorization required`.
    unauthorized_heading: Option<String>,
    /// What the 401 for a request with no valid credential says. Default: `unauthorized`, or how to connect when
    /// `site.login_page` is false.
    unauthorized_message: Option<String>,
    /// A directory of templates that replace the built-in ones of the same name.
    dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    /// The largest request line and headers, in bytes.
    #[serde(default = "d_header_bytes")]
    header_bytes: usize,
    /// How long a client has to send its headers.
    #[serde(default = "d_header_timeout")]
    header_timeout: Span,
    /// How long a connection may sit idle.
    #[serde(default = "d_idle")]
    idle_timeout: Span,
    /// How long the upstream has to start its response.
    #[serde(default = "d_upstream_timeout")]
    upstream_timeout: Span,
    /// How long nauth keeps an idle connection to the application for the next request. It must be shorter than the
    /// time after which the application closes one, or some requests get a 502. Default: 1s.
    #[serde(default = "d_upstream_idle")]
    upstream_idle_timeout: Span,
    /// How long nauth waits for the store when it checks a credential, for all the records that the check reads
    /// together. The request is then refused, and the credential is kept.
    #[serde(default = "d_store_timeout")]
    store_timeout: Span,
    /// How many requests are handled at once.
    #[serde(default = "d_concurrency")]
    concurrency: usize,
    /// How many OAuth clients may register themselves.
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
fn d_upstream_idle() -> Span {
    // gunicorn closes an idle connection after 2 seconds and uvicorn after 5
    span("1s")
}
fn d_store_timeout() -> Span {
    span("10s")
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
            upstream_idle_timeout: d_upstream_idle(),
            store_timeout: d_store_timeout(),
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

    /// The site when nothing sets `site.url`: `http://localhost` on the port nauth listens on. Only a request
    /// whose `Host` is that is answered, so a site with any other name needs `site.url`.
    fn local(port: u16) -> Result<Self, ConfigError> {
        if port == 0 {
            return Err(invalid(
                "site.url is not set, and cannot default to http://localhost:<port> when the port is 0",
            ));
        }
        Self::parse(&format!("http://localhost:{port}"))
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

/// Settings from the command line, which replace the file's.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    /// `--site-url`, in place of `site.url`
    pub site_url: Option<String>,
    /// `--store`, in place of `store.url`; a relative `file://` directory is already resolved (see [`under_dir`])
    pub store: Option<String>,
    /// what follows `--` in `serve -- ...`: one URL, or a command and its arguments
    pub upstream: Option<Vec<String>>,
    /// `serve --processes`
    pub processes: Option<usize>,
    /// `serve --listen`
    pub listen: Option<SocketAddr>,
    /// `serve --port`
    pub port: Option<u16>,
    /// the `PORT` environment variable, which platforms that run containers set
    pub env_port: Option<String>,
    /// the `OTEL_*` environment variables nauth reads
    pub otel_env: OtelEnv,
    /// `--env-file`, in place of `env_file`; or, when neither is set, the [`DEFAULT_ENV_FILE`] that was found
    pub env_file: Option<PathBuf>,
}

/// The `OTEL_*` variables that replace settings of `[otel]`, and the `LOGFIRE_*` variables used when `[otel]` has no
/// value. They are not `NAUTH_*` variables: a platform sets them for every program it runs, so they are read from the
/// environment. One in `--env-file` is for the upstream command alone.
#[derive(Clone, Default)]
pub struct OtelEnv {
    /// `OTEL_EXPORTER_OTLP_ENDPOINT`, in place of `otel.endpoint`
    pub endpoint: Option<String>,
    /// `OTEL_EXPORTER_OTLP_HEADERS`: `name=value` pairs separated by commas, added to `otel.headers`
    pub headers: Option<String>,
    /// `OTEL_SERVICE_NAME`, in place of `otel.service_name`
    pub service_name: Option<String>,
    /// `LOGFIRE_TOKEN`, used when there is no other Logfire token and no endpoint
    pub logfire_token: Option<String>,
    /// `LOGFIRE_ENVIRONMENT`, used when there is no `otel.environment`
    pub environment: Option<String>,
}

impl OtelEnv {
    /// Reads the variables from the process environment.
    pub fn load() -> Self {
        let var = |name: &str| std::env::var(name).ok();
        Self {
            endpoint: var("OTEL_EXPORTER_OTLP_ENDPOINT"),
            headers: var("OTEL_EXPORTER_OTLP_HEADERS"),
            service_name: var("OTEL_SERVICE_NAME"),
            logfire_token: var("LOGFIRE_TOKEN"),
            environment: var("LOGFIRE_ENVIRONMENT"),
        }
    }
}

/// The headers and the token are credentials, so only the other values are shown.
impl std::fmt::Debug for OtelEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtelEnv")
            .field("endpoint", &self.endpoint.as_deref().map(mask_url))
            .field("service_name", &self.service_name)
            .field("environment", &self.environment)
            .finish_non_exhaustive()
    }
}

/// A setting's value with the space around it removed, or `None` when that leaves nothing.
fn set_value(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// The pairs of `OTEL_EXPORTER_OTLP_HEADERS`: `name=value` separated by commas, with percent escapes in a value
/// decoded, as the OpenTelemetry specification gives them. The error does not repeat the text, which holds
/// credentials.
fn otel_header_pairs(text: &str) -> Result<Vec<(String, String)>, ConfigError> {
    text.split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) if !name.trim().is_empty() => {
                let value = percent_encoding::percent_decode_str(value.trim()).decode_utf8_lossy();
                Ok((name.trim().to_string(), value.into_owned()))
            }
            _ => Err(invalid("OTEL_EXPORTER_OTLP_HEADERS must be name=value pairs separated by commas")),
        })
        .collect()
}

/// The collector nauth exports to, from `[otel]` and the `OTEL_*` variables, which replace the file's endpoint
/// and its header of the same name. `None` with no endpoint: the variable's headers then go nowhere.
///
/// # Arguments
/// * `token` - whether there is a Logfire token, which is sent as the `Authorization` header
fn resolve_otel(file: OtelFile, env: &OtelEnv, token: bool) -> Result<Option<Otel>, ConfigError> {
    let from_env = set_value(env.endpoint.as_ref());
    let name = if from_env.is_some() { "OTEL_EXPORTER_OTLP_ENDPOINT" } else { "otel.endpoint" };
    match from_env.map(str::to_string).or(file.endpoint) {
        None if file.headers.0.is_empty() => Ok(None),
        None => Err(invalid("otel.headers needs otel.endpoint")),
        Some(endpoint) => {
            let http = Url::parse(&endpoint).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
            if !http {
                return Err(invalid(format!("{name} must be an http:// or https:// URL")));
            }
            let mut headers: BTreeMap<String, String> = file.headers.0.into_iter().map(|(k, v)| (k, v.0)).collect();
            for (name, value) in otel_header_pairs(env.headers.as_deref().unwrap_or_default())? {
                headers.retain(|k, _| !k.eq_ignore_ascii_case(&name));
                headers.insert(name, value);
            }
            if token && headers.keys().any(|k| k.eq_ignore_ascii_case("authorization")) {
                return Err(invalid("otel.headers has an Authorization header, which the Logfire token sets"));
            }
            Ok(Some(Otel { endpoint, headers }))
        }
    }
}

/// The file read when no other is named, in the working directory.
pub const DEFAULT_FILE: &str = "nauth.toml";

/// The store when nothing sets `store.url`: the directory `nauth-store` beside the configuration file, or in
/// the working directory when there is no file.
const DEFAULT_STORE: &str = "file://nauth-store";

/// Reads the configuration file: `named` when `--config` or `NAUTH_CONFIG` names one, which must then exist,
/// and otherwise [`DEFAULT_FILE`] in the working directory. Returns the path and the text, or `None` when no
/// file is named and there is no `nauth.toml`, which leaves every setting at its default.
pub fn read(named: Option<&Path>) -> Result<Option<(PathBuf, String)>, ConfigError> {
    let path = named.unwrap_or(Path::new(DEFAULT_FILE));
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some((path.into(), text))),
        Err(e) if named.is_none() && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ConfigError::Read { path: path.into(), source }),
    }
}

/// The env file read when `--env-file` and `env_file` name none and this one exists, beside the configuration
/// file. `.gitignore` templates commonly ignore `.env.*`.
pub const DEFAULT_ENV_FILE: &str = ".env.nauth";

/// The env file to read when none is named: [`DEFAULT_ENV_FILE`] in the directory of the configuration file at
/// `path`, if it is there. One that is named must exist; this one is optional.
pub fn default_env_file(path: &Path) -> Option<PathBuf> {
    let file = path.parent().unwrap_or(Path::new(".")).join(DEFAULT_ENV_FILE);
    file.is_file().then_some(file)
}

/// The `env_file` setting of a configuration file's text, relative to the directory of that file at `path`.
/// The variables are loaded before the configuration is parsed, because they replace its secrets, so this reads
/// the one setting alone. `None` when it is not set or the text is not TOML, which [`Config::parse_with`] reports.
pub fn env_file_of(text: &str, path: &Path) -> Option<PathBuf> {
    let table = toml::from_str::<toml::Table>(text).ok()?;
    let named = table.get("env_file")?.as_str()?;
    Some(path.parent().unwrap_or(Path::new(".")).join(named))
}

/// A `file://` URL with its directory resolved against `base`, which changes only a relative directory: joining
/// an absolute path to `base` gives that path. Any other URL is returned as it is.
pub fn under_dir(url: String, base: &Path) -> String {
    match url.strip_prefix("file://") {
        Some(dir) => format!("file://{}", base.join(dir).display()),
        None => url,
    }
}

/// Works out the address to bind. The first of these that is set decides it:
/// 1. `--listen`, or `--port` for that port on every IPv4 address
/// 2. `site.listen`, or `site.port` for that port on every IPv4 address, with the port replaced by `PORT` when
///    that is set
/// 3. `0.0.0.0:8080`, or `PORT` in place of 8080
///
/// `PORT` changes only the port, so it cannot widen a `site.listen` on loopback. `listen` and `port` together
/// are an error, on the command line and in the file.
fn resolve_listen(listen: Option<&str>, port: Option<u16>, over: &Overrides) -> Result<SocketAddr, ConfigError> {
    let every_address = |port: u16| SocketAddr::from(([0, 0, 0, 0], port));
    if over.listen.is_some() && over.port.is_some() {
        return Err(invalid("give --listen or --port, not both"));
    }
    if listen.is_some() && port.is_some() {
        return Err(invalid("site: set listen or port, not both"));
    }
    if let Some(addr) = over.listen {
        return Ok(addr);
    }
    if let Some(port) = over.port {
        return Ok(every_address(port));
    }
    let mut addr = match (listen, port) {
        (Some(l), _) => l.parse().map_err(|e| invalid(format!("site.listen {l:?}: {e}")))?,
        (None, Some(port)) => every_address(port),
        (None, None) => every_address(8080),
    };
    if let Some(p) = over.env_port.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        addr.set_port(p.parse().map_err(|_| invalid(format!("PORT {p:?} is not a port number")))?);
    }
    Ok(addr)
}

/// Works out the upstream from `[upstream]` and the command line. What follows `--` replaces the file's
/// `url` or `command`, and is a URL when it starts with `http://` or `https://`. `--processes` replaces the file's
/// `processes`. `None` when neither names an upstream.
fn resolve_upstream(file: UpstreamFile, over: &Overrides) -> Result<Option<Upstream>, ConfigError> {
    if file.url.is_some() && file.command.is_some() {
        return Err(invalid("upstream: set url or command, not both"));
    }
    let (url, command, processes, from) = match &over.upstream {
        Some(args) => {
            let first = args.first().map_or("", String::as_str);
            if first.starts_with("http://") || first.starts_with("https://") {
                if args.len() > 1 {
                    return Err(invalid(format!(
                        "the upstream after -- is the URL {first}, which takes no further arguments"
                    )));
                }
                // the file's processes went with the file's command, which this URL replaces
                (Some(first.to_string()), None, over.processes, "the upstream after --")
            } else {
                (None, Some(args.clone()), over.processes.or(file.processes), "the upstream after --")
            }
        }
        None => match (file.url, file.command) {
            (Some(u), _) => (Some(u), None, over.processes.or(file.processes), "upstream.url"),
            (None, Some(c)) => (None, Some(c), over.processes.or(file.processes), "upstream.command"),
            (None, None) => (None, None, over.processes, ""),
        },
    };
    let count = if over.processes.is_some() { "--processes" } else { "upstream.processes" };
    match (url, command) {
        (Some(u), _) => {
            if processes.is_some() {
                return Err(invalid(format!("{count} only applies to a command")));
            }
            let url = Url::parse(&u).map_err(|e| invalid(format!("{from} {u:?}: {e}")))?;
            if url.scheme() != "http" {
                return Err(invalid(format!("{from} must be http://")));
            }
            if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
                return Err(invalid(format!("{from} must have no path, query or fragment")));
            }
            // nauth connects to the host and port and sends nothing else from this URL, so a password would go unused
            if !url.username().is_empty() || url.password().is_some() {
                return Err(invalid(format!("{from} must not contain credentials")));
            }
            Ok(Some(Upstream::Url(url)))
        }
        (None, None) if processes.is_some() => Err(invalid(format!("{count} needs an upstream command"))),
        (None, None) => Ok(None),
        (None, Some(argv)) => {
            if argv.first().is_none_or(String::is_empty) {
                return Err(invalid(format!("{from} must not be empty")));
            }
            let processes = processes.unwrap_or(1);
            if processes == 0 || processes > 256 {
                return Err(invalid(format!("{count} must be between 1 and 256")));
            }
            Ok(Some(Upstream::Command { argv, processes }))
        }
    }
}

/// Why `entry` cannot be in `upstream.remove_env`, or `None` when it can. An entry is the name of a variable, or the
/// start of one and a `*`. One that could never have an effect is more likely a mistake than a choice.
fn not_removable(entry: &str) -> Option<String> {
    let name = entry.strip_suffix('*').unwrap_or(entry);
    let why = if entry == "*" {
        "stands for every variable"
    } else if name.contains('*') {
        "may have a * only at its end, as in OTEL_*"
    } else if name.is_empty() || name.contains(['=', '\0']) {
        "is not the name of an environment variable"
    } else if name.starts_with("NAUTH_") {
        "is not needed: the command never gets nauth's NAUTH_* variables"
    } else if entry == "PORT" {
        "is a variable nauth sets for the command"
    } else {
        return None;
    };
    Some(format!("upstream.remove_env entry {entry:?} {why}"))
}

/// A duration as [`Span::parse`] reads it, in the largest unit that divides it: `30d`, `1h`, `90s`.
fn span_text(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0 => "0s".into(),
        _ if s.is_multiple_of(86_400) => format!("{}d", s / 86_400),
        _ if s.is_multiple_of(3600) => format!("{}h", s / 3600),
        _ if s.is_multiple_of(60) => format!("{}m", s / 60),
        _ => format!("{s}s"),
    }
}

/// One line of [`Config::setup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// the setting's name in the file, such as `site.url`, or `env.NAUTH_SECRET` for a variable
    pub name: String,
    /// the value as text, with [`MASK`] in place of a secret and [`NOT_SET`] where there is none
    pub value: String,
    /// whether the file, the command line or the environment set it; when not, `value` is the default
    pub set: bool,
}

/// Adds each key that a TOML table gives a value to, under its name (`site.url`, `otel.headers.Authorization`),
/// with the value as text: a string as it is, and a list with `, ` between its items.
fn flatten(table: &toml::Table, prefix: &str, out: &mut BTreeMap<String, String>) {
    for (key, value) in table {
        let name = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
        let text = |v: &toml::Value| match v {
            toml::Value::String(s) => s.clone(),
            toml::Value::Integer(i) => i.to_string(),
            toml::Value::Float(f) => f.to_string(),
            toml::Value::Boolean(b) => b.to_string(),
            toml::Value::Datetime(d) => d.to_string(),
            // no setting is a list of lists or of tables
            toml::Value::Array(_) | toml::Value::Table(_) => "...".to_string(),
        };
        match value {
            toml::Value::Table(inner) => flatten(inner, &name, out),
            toml::Value::Array(items) if items.is_empty() => {
                out.insert(name, "(none)".into());
            }
            toml::Value::Array(items) => {
                out.insert(name, items.iter().map(text).collect::<Vec<_>>().join(", "));
            }
            other => {
                out.insert(name, text(other));
            }
        }
    }
}

/// Whether the store at `url` reads an option of this name: the file refuses any other key of `[store]`.
/// A directory or in-memory store reads none.
fn store_option_known(url: &str, name: &str) -> bool {
    use object_store::ObjectStoreScheme as Scheme;
    let scheme = Url::parse(url).ok().and_then(|u| Scheme::parse(&u).ok()).map(|(scheme, _)| scheme);
    match scheme {
        Some(Scheme::AmazonS3) => name.parse::<object_store::aws::AmazonS3ConfigKey>().is_ok(),
        Some(Scheme::GoogleCloudStorage) => name.parse::<object_store::gcp::GoogleConfigKey>().is_ok(),
        Some(Scheme::MicrosoftAzure) => name.parse::<object_store::azure::AzureConfigKey>().is_ok(),
        _ => false,
    }
}

/// A URL with [`MASK`] in place of its password, or the text unchanged when it has none or is not a URL.
fn mask_url(text: &str) -> String {
    if let Ok(mut u) = Url::parse(text)
        && u.password().is_some()
        && u.set_password(Some(MASK)).is_ok()
    {
        u.to_string()
    } else {
        text.to_string()
    }
}

/// A command as one line, with quotes around an argument that is empty or has a space in it.
pub(crate) fn command_text(argv: &[String]) -> String {
    let quote = |a: &String| if a.is_empty() || a.contains(' ') { format!("{a:?}") } else { a.clone() };
    argv.iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// The settings of the file in the order [`Config::setup`] lists them. A name here also stands for the names
/// under it, as `otel.headers` does for each header.
const ORDER: [&str; 65] = [
    "env_file",
    "secret",
    "site.url",
    "site.listen",
    "site.port",
    "site.access",
    "site.login_page",
    "upstream.url",
    "upstream.command",
    "upstream.processes",
    "upstream.behind_proxy",
    "upstream.proxy_addresses",
    "upstream.block_known_headers",
    "upstream.allow_headers",
    "upstream.block_headers",
    "upstream.remove_env",
    "store.url",
    "store",
    "signup.mode",
    "signup.google_domains",
    "signup.github_orgs",
    "signup.show_organizations",
    "login.google",
    "login.github",
    "lifetimes.session",
    "lifetimes.access_token",
    "lifetimes.refresh_token",
    "lifetimes.identity_jwt",
    "lifetimes.cache",
    "lifetimes.link_max",
    "lifetimes.recheck",
    "lifetimes.recheck_limit",
    "otel.service_name",
    "otel.environment",
    "otel.logfire_token",
    "otel.endpoint",
    "otel.headers",
    "otel.incoming_traceparent",
    "otel.exclude_paths",
    "otel.record_http_bodies",
    "pages.name",
    "pages.heading",
    "pages.subheading",
    "pages.accent",
    "pages.theme",
    "pages.logo",
    "pages.favicon",
    "pages.secured_by",
    "pages.unauthorized_heading",
    "pages.unauthorized_message",
    "pages.dir",
    "limits.header_bytes",
    "limits.header_timeout",
    "limits.idle_timeout",
    "limits.upstream_timeout",
    "limits.upstream_idle_timeout",
    "limits.store_timeout",
    "limits.concurrency",
    "limits.registered_clients",
    "paths.prefix",
    "tls.acme",
    "tls.directory",
    "tls.contact",
    "tls.redirect_listen",
    "tls.check",
];

/// The settings that a configuration sets, read from its text without validating it: what `serve` and `check`
/// print before the error when [`Config::parse_with`] refuses the configuration. Values are as the file has
/// them, with secrets masked as in [`Config::setup`]. Empty when the text is not TOML.
pub fn setup_unchecked(text: &str, env: &Env, over: &Overrides) -> Vec<Setting> {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let mut values = BTreeMap::new();
    flatten(&table, "", &mut values);
    let command = table.get("upstream").and_then(|u| u.get("command")).and_then(toml::Value::as_array);
    if let Some(argv) = command {
        let argv: Vec<String> = argv.iter().filter_map(|a| a.as_str().map(str::to_string)).collect();
        values.insert("upstream.command".into(), command_text(&argv));
    }
    if let Some(args) = &over.upstream {
        values.remove("upstream.url");
        values.remove("upstream.command");
        match args.first() {
            Some(first) if first.starts_with("http://") || first.starts_with("https://") => {
                values.remove("upstream.processes");
                values.insert("upstream.url".into(), args.join(" "));
            }
            _ => {
                values.insert("upstream.command".into(), command_text(args));
            }
        }
    }
    if let Some(n) = over.processes {
        values.insert("upstream.processes".into(), n.to_string());
    }
    if let Some(url) = &over.site_url {
        values.insert("site.url".into(), url.clone());
    }
    if let Some(url) = &over.store {
        values.insert("store.url".into(), url.clone());
    }
    // the address as `serve` would bind it, when the file and the command line agree on one
    // `Some(None)` is a `site.port` that is not a port number
    let port = values.get("site.port").map(|p| p.parse::<u16>().ok());
    if port != Some(None)
        && let Ok(addr) = resolve_listen(values.get("site.listen").map(String::as_str), port.flatten(), over)
        && (values.contains_key("site.listen") || port.is_some() || addr != SocketAddr::from(([0, 0, 0, 0], 8080)))
    {
        values.remove("site.port");
        values.insert("site.listen".into(), addr.to_string());
    }
    if env.get("NAUTH_LOGFIRE_TOKEN").is_some() {
        values.insert("otel.logfire_token".into(), MASK.into());
    }
    if let Some(env_file) = &over.env_file {
        values.insert("env_file".into(), env_file.display().to_string());
    }
    if let Some(endpoint) = set_value(over.otel_env.endpoint.as_ref()) {
        values.insert("otel.endpoint".into(), endpoint.to_string());
    }
    if !values.contains_key("otel.endpoint") && set_value(over.otel_env.logfire_token.as_ref()).is_some() {
        values.insert("otel.logfire_token".into(), MASK.into());
    }
    if let Some(name) = set_value(over.otel_env.service_name.as_ref()) {
        values.insert("otel.service_name".into(), name.to_string());
    }
    if set_value(values.get("otel.environment")).is_none()
        && let Some(environment) = set_value(over.otel_env.environment.as_ref())
    {
        values.insert("otel.environment".into(), environment.to_string());
    }
    // otel.headers is listed as the names of the headers, and as a mask when it is not a table
    let headers = table.get("otel").and_then(|otel| otel.get("headers"));
    let mut names: Vec<String> =
        headers.and_then(toml::Value::as_table).into_iter().flatten().map(|(k, _)| k.clone()).collect();
    if values.contains_key("otel.endpoint") {
        for (name, _) in otel_header_pairs(over.otel_env.headers.as_deref().unwrap_or_default()).unwrap_or_default() {
            names.retain(|k| !k.eq_ignore_ascii_case(&name));
            names.push(name);
        }
    }
    names.sort();
    values.retain(|name, _| name != "otel.headers" && !name.starts_with("otel.headers."));
    if headers.is_some_and(|h| !h.is_table()) {
        values.insert("otel.headers".into(), MASK.into());
    } else if !names.is_empty() {
        values.insert("otel.headers".into(), names.join(", "));
    }
    // a variable replaces the file's secret, and is listed under its own name
    values.retain(|name, _| secret_variable(name).is_none_or(|variable| env.get(&variable).is_none()));
    for (name, value) in &mut values {
        if name == "otel.headers" {
            // the names of the headers, or the mask, from above
        } else if is_secret_name(name) {
            *value = MASK.into();
        } else if matches!(name.as_str(), "store.url" | "upstream.url" | "otel.endpoint") {
            *value = mask_url(value);
        }
    }
    let place = |name: &str| {
        let at = |o: &&str| name == *o || name.strip_prefix(*o).is_some_and(|rest| rest.starts_with('.'));
        ORDER.iter().position(at).unwrap_or(ORDER.len())
    };
    let mut names: Vec<&String> = values.keys().collect();
    // a stable sort: names with the same place stay in alphabetical order
    names.sort_by_key(|name| place(name));
    let mut out: Vec<Setting> =
        names.into_iter().map(|name| Setting { name: name.clone(), value: values[name].clone(), set: true }).collect();
    let secret = env.get("NAUTH_SECRET").is_some();
    let value = if secret { MASK } else { NOT_SET }.to_string();
    out.push(Setting { name: "env.NAUTH_SECRET".into(), value, set: secret });
    let variables = env.vars.keys().filter(|k| k.starts_with("NAUTH_STORE_")).map(String::as_str);
    for name in variables.chain(["NAUTH_GOOGLE_CLIENT_SECRET", "NAUTH_GITHUB_CLIENT_SECRET"]) {
        if env.get(name).is_some() {
            out.push(Setting { name: format!("env.{name}"), value: MASK.into(), set: true });
        }
    }
    out
}

/// Whether `name` has the form of a GitHub organization's name: 1 to 39 letters, digits and hyphens, with no
/// hyphen at either end.
fn is_github_login(name: &str) -> bool {
    (1..=39).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Whether a setting of the file, named as [`Config::setup`] names it, holds a secret. A name under a secret
/// counts too: `secret.value` is what `secret = { value = "..." }` gives.
fn is_secret_name(name: &str) -> bool {
    let mut parts = name.split('.');
    let first = parts.next().unwrap_or_default();
    first == "secret"
        || name.strip_prefix("store.").is_some_and(|option| option != "url")
        || name.strip_prefix("otel.").is_some_and(|rest| rest.split('.').next() == Some("logfire_token"))
        || parts.any(|part| part == "client_secret")
}

/// The variable that replaces a secret of the file, for the secrets [`Config::setup`] lists by the variable.
fn secret_variable(name: &str) -> Option<String> {
    match name {
        "secret" => Some("NAUTH_SECRET".to_string()),
        "login.google.client_secret" => Some("NAUTH_GOOGLE_CLIENT_SECRET".to_string()),
        "login.github.client_secret" => Some("NAUTH_GITHUB_CLIENT_SECRET".to_string()),
        "store.url" => None,
        _ => name.strip_prefix("store.").map(|option| format!("NAUTH_STORE_{}", option.to_uppercase())),
    }
}

/// The variable to set in place of a secret that [`Config::file_secrets`] names.
pub(crate) fn file_secret_variable(name: &str) -> String {
    // the setup lists this one by its setting, so `secret_variable` does not have it
    secret_variable(name).unwrap_or_else(|| "NAUTH_LOGFIRE_TOKEN".to_string())
}

/// What [`Config::setup`] shows in place of a secret.
pub const MASK: &str = "***";
/// What [`Config::setup`] shows for a setting with no value.
pub const NOT_SET: &str = "(not set)";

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
    /// Google: whether every sign-in shows Google's account chooser (`prompt=select_account`). GitHub: unused.
    pub select_account: bool,
    /// GitHub: which of the person's organizations every sign-in reads. Google: unused.
    pub read_orgs: ReadOrgs,
}

#[derive(Debug, Clone)]
pub struct Lifetimes {
    pub session: Duration,
    pub access_token: Duration,
    pub refresh_token: Duration,
    pub identity_jwt: Duration,
    pub cache: Duration,
    pub link_max: Duration,
    /// how long a provider's confirmation of a person lasts before nauth asks the provider again
    pub recheck: Duration,
    /// how long after the last confirmation a person's keys still work while the provider cannot be reached
    pub recheck_limit: Duration,
}

#[derive(Debug, Clone)]
pub struct Otel {
    pub endpoint: String,
    pub headers: BTreeMap<String, String>,
}

/// The default of `pages.unauthorized_message` when `site.login_page` is false.
const NO_SIGN_IN: &str = "You can't sign in to this site from a browser. Connect with an app that supports OAuth, \
    such as an MCP client, or use an API token or a link you were given.";

#[derive(Debug, Clone)]
pub struct Pages {
    pub name: String,
    /// the first line of the sign-in page: by default "Sign in to" and `pages.name`, or "Sign in" with no name set
    pub heading: String,
    /// the line under the heading of the sign-in page
    pub subheading: Option<String>,
    pub accent: String,
    pub theme: Theme,
    pub logo: Option<String>,
    /// a URL, fetched once at start and served with nauth's static files, or an open path on the site, only linked
    pub favicon: Option<String>,
    /// whether the pages end with the "Secured by nauth" link; true unless the file says false
    pub secured_by: bool,
    /// the heading of the page that a browser gets when `login_page` is false
    pub unauthorized_heading: String,
    /// what the 401 says that a proxied request without a valid credential gets: as plain text, or on a page for a
    /// browser when `login_page` is false
    pub unauthorized_message: String,
    pub dir: Option<PathBuf>,
}

/// Where nauth answers sign-in, sign-out, the admin API, and its pages' static files. A request for a path under the
/// prefix never reaches the upstream, so a site whose application has such paths sets another one in `[paths]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub prefix: String,
}

impl Default for Paths {
    fn default() -> Self {
        Self { prefix: "/auth".into() }
    }
}

/// Whether `path` is `prefix` or is below it at a `/` boundary.
fn under(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Paths {
    /// Fills in the default for `[paths]` and checks the prefix: segments of letters, digits and `-._~` with no
    /// trailing slash, and no path in common with nauth's fixed ones.
    fn parse(file: PathsFile) -> Result<Self, ConfigError> {
        let Some(p) = file.prefix else { return Ok(Self::default()) };
        // letters, digits and `-._~` only: nothing a router pattern or a URL reads specially
        let plain = p.starts_with('/')
            && !p.ends_with('/')
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
            && crate::path::check(&p).is_ok();
        if !plain {
            Err(invalid(format!(
                "paths.prefix {p:?} must be a path like /auth: segments of letters, digits and -._~, with no trailing \
                 slash"
            )))
        } else if crate::path::is_reserved(&p) || under(&p, crate::path::JWKS) {
            Err(invalid(format!("paths.prefix {p:?} overlaps nauth's fixed paths")))
        } else {
            Ok(Self { prefix: p })
        }
    }

    /// The sign-in page. Each provider's start and callback, and the OAuth endpoints, are under it.
    pub fn login(&self) -> String {
        format!("{}/login", self.prefix)
    }

    /// The prefix of the OAuth endpoints: `authorize`, `token`, `register` and `revoke`.
    pub fn oauth(&self) -> String {
        format!("{}/login/oauth", self.prefix)
    }

    /// `POST` here ends the session.
    pub fn logout(&self) -> String {
        format!("{}/logout", self.prefix)
    }

    /// The prefix of the stylesheet of nauth's pages.
    pub fn static_files(&self) -> String {
        format!("{}/static", self.prefix)
    }

    /// The prefix of the admin API.
    pub fn admin(&self) -> String {
        format!("{}/admin", self.prefix)
    }

    /// Paths nauth answers itself, which are never proxied: every one under the prefix, and the fixed ones.
    pub fn is_reserved(&self, path: &str) -> bool {
        crate::path::is_reserved(path) || under(&self.prefix, path)
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub header_bytes: usize,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub upstream_timeout: Duration,
    pub upstream_idle_timeout: Duration,
    pub store_timeout: Duration,
    pub concurrency: usize,
    pub registered_clients: usize,
}

/// The configuration, resolved and checked. `Debug` leaves out every secret.
#[derive(Clone)]
pub struct Config {
    pub site: Site,
    pub listen: SocketAddr,
    /// `site.access`: the ordered rules for which paths are open and which need a credential
    pub access: Access,
    /// `site.login_page`: whether people sign in to use the site in a browser. If not, sign-in is only a step
    /// of allowing an OAuth app or of accepting an invitation, and its session is not accepted for the application.
    pub login_page: bool,
    /// `None` when neither `[upstream]` nor `serve -- ...` names one, which only `serve` minds
    pub upstream: Option<Upstream>,
    /// `upstream.websockets`: whether a WebSocket upgrade is passed to the upstream. After the upgrade nauth
    /// copies bytes it does not read, so it is off unless the application needs it.
    pub websockets: bool,
    /// `upstream.behind_proxy` and `upstream.proxy_addresses`: the proxy that every request must come through
    pub front: Option<Front>,
    /// `upstream.block_known_headers`, `upstream.allow_headers` and `upstream.block_headers`: the request headers
    /// removed before forwarding, beyond those nauth always removes
    pub blocked: crate::headers::Blocked,
    /// `upstream.remove_env`: the variables that an upstream command does not get, besides every `NAUTH_*` variable.
    /// An entry is a name, or the start of one and a `*`.
    pub remove_env: Vec<String>,
    /// the variables of the env file that are not `NAUTH_*`, which an upstream command gets
    pub upstream_env: Vec<(String, String)>,
    pub store_url: String,
    pub store_options: Vec<(String, String)>,
    pub signup_mode: SignupMode,
    pub signup_google_domains: Vec<String>,
    /// lowercased; a new person who signs in with GitHub as a member of one of these gets a user
    pub signup_github_orgs: Vec<String>,
    /// `signup.show_organizations`: whether the page that refuses a GitHub sign-in names `signup_github_orgs`
    pub signup_show_organizations: bool,
    pub google: Option<Provider>,
    pub github: Option<Provider>,
    /// `NAUTH_LOGFIRE_TOKEN` or `otel.logfire_token`: traces go to Logfire, or to `otel` with this as the bearer token.
    /// With neither of these and no `otel`, `LOGFIRE_TOKEN`.
    pub logfire_token: Option<String>,
    /// the collector that `otel.endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT` names
    pub otel: Option<Otel>,
    /// `OTEL_SERVICE_NAME` or `otel.service_name`, and otherwise `nauth`
    pub service_name: String,
    /// `otel.environment` or `LOGFIRE_ENVIRONMENT`: the `deployment.environment.name` of the traces
    pub environment: Option<String>,
    pub lifetimes: Lifetimes,
    pub incoming_traceparent: IncomingTraceparent,
    /// `otel.exclude_paths`: a request for one of these gets no span
    pub exclude_paths: Vec<Pattern>,
    /// `otel.record_http_bodies`: whether the spans of requests to other services have the bodies, see
    /// [`crate::outbound`]
    pub record_http_bodies: bool,
    pub pages: Pages,
    pub limits: Limits,
    pub paths: Paths,
    /// `[tls]` with `acme = true`: nauth serves HTTPS on `listen`. `None` when it serves plain HTTP.
    pub tls: Option<Tls>,
    /// `--env-file`, or `env_file` as the file gives it: the file that variables were also read from
    pub env_file: Option<PathBuf>,
    /// `NAUTH_SECRET`; checked when the config is loaded for anything that touches the store
    pub secret: Option<zeroize::Zeroizing<String>>,
    /// the names of the secrets that came from the file and not from a `NAUTH_*` variable, such as `secret`
    file_secrets: Vec<String>,
    /// the names, as [`Config::setup`] gives them, of the settings that the file, the command line or `PORT` set
    given: BTreeSet<String>,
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
            .field("access", &self.access.entries())
            .field("upstream", &self.upstream)
            .field("websockets", &self.websockets)
            .field("front", &self.front)
            .field("blocked", &self.blocked)
            .field("remove_env", &self.remove_env)
            .field("upstream_env", &self.upstream_env.iter().map(|(k, _)| k).collect::<Vec<_>>())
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

/// The `NAUTH_*` variables: the real environment, then an env file underneath it. It also holds the other variables
/// of the env file, which nauth does not use and passes to the upstream command.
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
    /// Reads the process environment's `NAUTH_*` variables, with all those of `env_file` beneath them.
    /// `PORT` is refused in the file: nauth sets it for the command, and reads its own only from the environment.
    pub fn load(env_file: Option<&Path>) -> Result<Self, ConfigError> {
        let mut vars = BTreeMap::new();
        if let Some(path) = env_file {
            let text = std::fs::read_to_string(path).map_err(|e| invalid(format!("{}: {e}", path.display())))?;
            for (k, v) in parse_env_file(&text).map_err(|e| invalid(format!("{}: {e}", path.display())))? {
                if k == "PORT" {
                    return Err(invalid(format!(
                        "{}: PORT cannot be set in the env file: nauth sets it for the upstream command",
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

impl Config {
    /// Reads the configuration file at `path` and parses it with [`Config::parse_with`].
    pub fn load(path: &Path, env: &Env, over: &Overrides) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.into(), source })?;
        Self::parse_with(&text, path, env, over)
    }

    /// [`Config::parse_with`] with nothing from the command line.
    pub fn parse(text: &str, path: &Path, env: &Env) -> Result<Self, ConfigError> {
        Self::parse_with(text, path, env, &Overrides::default())
    }

    /// Parses and validates the configuration.
    ///
    /// # Arguments
    /// * `text` - the TOML
    /// * `path` - the file `text` came from: errors name it, and a relative `store.url` or `pages.dir` is resolved
    ///   against its directory
    /// * `env` - the `NAUTH_*` variables, which supply the secrets and the object store's options
    /// * `over` - the settings given on the command line
    pub fn parse_with(text: &str, path: &Path, env: &Env, over: &Overrides) -> Result<Self, ConfigError> {
        let mut file: FileConfig = toml::from_str(text).map_err(|e: toml::de::Error| ConfigError::Parse {
            path: path.into(),
            line: e.span().and_then(|s| text.get(..s.start)).map(|before| before.matches('\n').count() + 1),
            message: e.message().to_string(),
        })?;
        let mut file_secrets = Vec::new();
        let base = path.parent().unwrap_or(Path::new("."));

        let listen = resolve_listen(file.site.listen.as_deref(), file.site.port, over)?;
        let site = match over.site_url.as_ref().or(file.site.url.as_ref()) {
            Some(url) => Site::parse(url)?,
            None => Site::local(listen.port())?,
        };
        let paths = Paths::parse(file.paths)?;
        let access = Access::parse(&file.site.access, |p| paths.is_reserved(p)).map_err(invalid)?;

        // kept when the command line replaces the upstream: it says what the application needs, not where it is
        let websockets = file.upstream.websockets;
        // on unless the file says false: the application may read another proxy's header without anyone knowing
        let known = file.upstream.block_known_headers.unwrap_or(true);
        let front =
            Front::parse(file.upstream.behind_proxy, file.upstream.proxy_addresses.as_deref()).map_err(invalid)?;
        let mut allowed = file.upstream.allow_headers.clone();
        if file.upstream.behind_proxy == Some(BehindProxy::Cloudflare) {
            // listed once when the file has them too
            allowed.retain(|a| !crate::front::CLOUDFLARE_HEADERS.iter().any(|n| a.eq_ignore_ascii_case(n)));
            allowed.extend(crate::front::CLOUDFLARE_HEADERS.map(str::to_string));
        }
        let blocked = crate::headers::Blocked::parse(known, &allowed, &file.upstream.block_headers).map_err(invalid)?;
        // kept like `websockets`: it says what the application must not see, whatever names the command
        let remove_env = std::mem::take(&mut file.upstream.remove_env);
        if let Some(reason) = remove_env.iter().find_map(|name| not_removable(name)) {
            return Err(invalid(reason));
        }
        let app_vars = env.vars.iter().filter(|(k, _)| !k.starts_with("NAUTH_"));
        let upstream_env = app_vars.map(|(k, v)| (k.clone(), v.clone())).collect();
        let upstream = resolve_upstream(file.upstream, over)?;

        let store_url = match &over.store {
            Some(url) => url.clone(),
            // a relative directory, relative to the config file
            None => under_dir(file.store.url.unwrap_or_else(|| DEFAULT_STORE.into()), base),
        };
        Url::parse(&store_url).map_err(|e| invalid(format!("store.url {store_url:?}: {e}")))?;
        // the file's options, then the variables, which replace an option of the same name
        let mut options = BTreeMap::new();
        for (name, value) in file.store.options {
            if !store_option_known(&store_url, &name) {
                return Err(invalid(format!("store: {name:?} is not a setting of this store, such as access_key_id")));
            }
            options.insert(name, (value.0, true));
        }
        for (k, v) in &env.vars {
            if let Some(option) = k.strip_prefix("NAUTH_STORE_") {
                options.insert(option.to_ascii_lowercase(), (v.clone(), false));
            }
        }
        file_secrets.extend(options.iter().filter(|(_, (_, f))| *f).map(|(name, _)| format!("store.{name}")));
        let store_options = options.into_iter().map(|(name, (value, _))| (name, value)).collect();

        let signup_google_domains: Vec<String> =
            file.signup.google_domains.iter().map(|d| d.to_ascii_lowercase()).collect();
        let signup_github_orgs: Vec<String> = file.signup.github_orgs.iter().map(|o| o.to_ascii_lowercase()).collect();
        if let Some(bad) = signup_github_orgs.iter().find(|o| !is_github_login(o)) {
            return Err(invalid(format!("signup.github_orgs: {bad:?} is not the name of a GitHub organization")));
        }
        if file.signup.mode == SignupMode::Organizations
            && signup_google_domains.is_empty()
            && signup_github_orgs.is_empty()
        {
            return Err(invalid("signup.mode = \"organizations\" needs signup.google_domains or signup.github_orgs"));
        }
        if file.signup.mode != SignupMode::Organizations && !signup_google_domains.is_empty() {
            return Err(invalid("signup.google_domains only applies to signup.mode = \"organizations\""));
        }
        if file.signup.mode != SignupMode::Organizations && !signup_github_orgs.is_empty() {
            return Err(invalid("signup.github_orgs only applies to signup.mode = \"organizations\""));
        }
        if file.signup.show_organizations && signup_github_orgs.is_empty() {
            return Err(invalid("signup.show_organizations needs signup.github_orgs"));
        }
        // a secret of a sign-in provider: the variable, or else the file's value, whose name is then recorded
        let mut client_secret = |variable: &str, name: &str, in_file: Option<Hidden>| match (env.get(variable), in_file)
        {
            (Some(v), _) => Ok(v.to_string()),
            (None, Some(h)) if !h.0.is_empty() => {
                file_secrets.push(format!("login.{name}.client_secret"));
                Ok(h.0)
            }
            _ => Err(invalid(format!("login.{name} needs {variable}"))),
        };

        let google = match file.login.google {
            Some(p) => {
                if p.read_orgs.is_some() {
                    return Err(invalid("login.google has no read_orgs: only login.github does"));
                }
                Some(Provider {
                    client_id: p.client_id,
                    client_secret: client_secret("NAUTH_GOOGLE_CLIENT_SECRET", "google", p.client_secret)?,
                    authorize_url: p
                        .authorize_url
                        .unwrap_or_else(|| "https://accounts.google.com/o/oauth2/v2/auth".into()),
                    token_url: p.token_url.unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
                    keys_url: p.keys_url.unwrap_or_else(|| "https://www.googleapis.com/oauth2/v3/certs".into()),
                    api_url: String::new(),
                    issuer: p.issuer.unwrap_or_else(|| "https://accounts.google.com".into()),
                    select_account: p.select_account.unwrap_or(true),
                    read_orgs: ReadOrgs::Off,
                })
            }
            None => None,
        };
        let github = match file.login.github {
            Some(p) => {
                if p.select_account.is_some() {
                    return Err(invalid("login.github has no select_account: only login.google does"));
                }
                Some(Provider {
                    client_id: p.client_id,
                    client_secret: client_secret("NAUTH_GITHUB_CLIENT_SECRET", "github", p.client_secret)?,
                    authorize_url: p.authorize_url.unwrap_or_else(|| "https://github.com/login/oauth/authorize".into()),
                    token_url: p.token_url.unwrap_or_else(|| "https://github.com/login/oauth/access_token".into()),
                    keys_url: String::new(),
                    api_url: p.api_url.unwrap_or_else(|| "https://api.github.com".into()),
                    issuer: String::new(),
                    select_account: false,
                    read_orgs: p.read_orgs.unwrap_or_default(),
                })
            }
            None => None,
        };
        if !signup_github_orgs.is_empty() && !github.as_ref().is_some_and(|p| p.read_orgs != ReadOrgs::Off) {
            return Err(invalid("signup.github_orgs needs [login.github] with read_orgs = \"all\" or \"public\""));
        }

        let mut otel_file = file.otel;
        let logfire_token = match (env.get("NAUTH_LOGFIRE_TOKEN"), otel_file.logfire_token.take()) {
            (Some(v), _) => Some(v.to_string()),
            (None, Some(h)) if !h.0.is_empty() => {
                file_secrets.push("otel.logfire_token".into());
                Some(h.0)
            }
            _ => None,
        };
        let incoming_traceparent = otel_file.incoming_traceparent;
        let exclude_paths = otel_file
            .exclude_paths
            .iter()
            .map(|p| Pattern::parse(p).map_err(|e| invalid(format!("otel.exclude_paths {p:?}: {e}"))))
            .collect::<Result<_, _>>()?;
        let record_http_bodies = otel_file.record_http_bodies;
        let environment = set_value(otel_file.environment.as_ref())
            .or(set_value(over.otel_env.environment.as_ref()))
            .map(str::to_string);
        let named_by_env = set_value(over.otel_env.service_name.as_ref());
        let named = named_by_env.or(set_value(otel_file.service_name.as_ref()));
        let service_name_given = named.is_some();
        let service_name = named.unwrap_or("nauth").to_string();
        let otel = resolve_otel(otel_file, &over.otel_env, logfire_token.is_some())?;
        // only without an endpoint: the variable can be the application's, and the endpoint another company's
        let shared_token = set_value(over.otel_env.logfire_token.as_ref()).filter(|_| otel.is_none());
        let logfire_token = logfire_token.or_else(|| shared_token.map(str::to_string));

        let l = file.lifetimes;
        let lifetimes = Lifetimes {
            session: l.session.0,
            access_token: l.access_token.0,
            refresh_token: l.refresh_token.0,
            identity_jwt: l.identity_jwt.0,
            cache: l.cache.0,
            link_max: l.link_max.0,
            recheck: l.recheck.0,
            recheck_limit: l.recheck_limit.0,
        };
        if lifetimes.identity_jwt > Duration::from_secs(3600) {
            return Err(invalid("lifetimes.identity_jwt must be at most 1h"));
        }
        if lifetimes.recheck_limit < lifetimes.recheck {
            return Err(invalid("lifetimes.recheck_limit must be at least lifetimes.recheck"));
        }

        let accent = file.pages.accent.unwrap_or_else(|| "#4f46e5".into());
        if !is_css_color(&accent) {
            return Err(invalid(format!("pages.accent {accent:?} must be a hex color like #4f46e5")));
        }
        if let Some(logo) = &file.pages.logo
            && !(logo.starts_with("https://") || logo.starts_with('/'))
        {
            return Err(invalid("pages.logo must be an https:// URL or a path on the site"));
        }
        if let Some(favicon) = &file.pages.favicon {
            if favicon.starts_with('/') {
                // the sign-in page is shown to people with no credential, so only an open path loads there
                if crate::path::check(favicon).is_err() || favicon.contains(['?', '#']) {
                    return Err(invalid(format!("pages.favicon {favicon:?} is not a normalized path")));
                }
                if !access.is_open(favicon) {
                    return Err(invalid(format!("pages.favicon {favicon:?} must be a path that site.access opens")));
                }
            } else if !is_fetchable(favicon) {
                return Err(invalid(
                    "pages.favicon must be an https:// URL, an http:// URL on loopback, or an open path on the site",
                ));
            }
        }
        // without a name the heading does not show the site's host in its place
        let heading = match (file.pages.heading, &file.pages.name) {
            (Some(heading), _) => heading,
            (None, Some(name)) => format!("Sign in to {name}"),
            (None, None) => "Sign in".to_string(),
        };
        let login_page = file.site.login_page.unwrap_or(true);
        let unauthorized = if login_page { "unauthorized" } else { NO_SIGN_IN };
        let pages = Pages {
            name: file.pages.name.unwrap_or_else(|| site.host.clone()),
            heading,
            subheading: file.pages.subheading,
            accent,
            theme: file.pages.theme,
            logo: file.pages.logo,
            favicon: file.pages.favicon,
            secured_by: file.pages.secured_by.unwrap_or(true),
            unauthorized_heading: file
                .pages
                .unauthorized_heading
                .unwrap_or_else(|| "Authorization required".to_string()),
            unauthorized_message: file.pages.unauthorized_message.unwrap_or_else(|| unauthorized.to_string()),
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
            upstream_idle_timeout: lf.upstream_idle_timeout.0,
            store_timeout: lf.store_timeout.0,
            concurrency: lf.concurrency,
            registered_clients: lf.registered_clients,
        };

        let tls = resolve_tls(file.tls, &site, listen)?;

        let secret = match (env.get("NAUTH_SECRET"), file.secret) {
            (Some(v), _) => Some(zeroize::Zeroizing::new(v.to_string())),
            (None, Some(h)) if !h.0.is_empty() => {
                file_secrets.push("secret".into());
                Some(zeroize::Zeroizing::new(h.0))
            }
            _ => None,
        };

        // the text parsed as a `FileConfig` above, so it parses as a table
        let mut in_file = BTreeMap::new();
        flatten(&toml::from_str(text).unwrap_or_default(), "", &mut in_file);
        let mut given: BTreeSet<String> = in_file.into_keys().collect();
        let env_port = over.env_port.as_deref().is_some_and(|p| !p.trim().is_empty());
        if given.contains("site.port") || over.listen.is_some() || over.port.is_some() || env_port {
            given.insert("site.listen".into());
        }
        if over.upstream.is_some() {
            given.extend(["upstream.url".to_string(), "upstream.command".to_string()]);
        }
        if over.processes.is_some() {
            given.insert("upstream.processes".into());
        }
        if over.site_url.is_some() {
            given.insert("site.url".into());
        }
        if over.store.is_some() {
            given.insert("store.url".into());
        }
        if over.env_file.is_some() {
            given.insert("env_file".into());
        }
        if service_name_given {
            given.insert("otel.service_name".into());
        } else {
            // the file can have it as an empty string, which counts as unset
            given.remove("otel.service_name");
        }
        if environment.is_some() {
            // from LOGFIRE_ENVIRONMENT when not from the file
            given.insert("otel.environment".into());
        }
        if logfire_token.is_some() {
            // from NAUTH_LOGFIRE_TOKEN or LOGFIRE_TOKEN when not from the file
            given.insert("otel.logfire_token".into());
        }
        if let Some(o) = &otel {
            // from the OTEL_* variables when not from the file
            given.insert("otel.endpoint".into());
            if !o.headers.is_empty() {
                given.insert("otel.headers".into());
            }
        }

        Ok(Self {
            site,
            listen,
            access,
            login_page,
            upstream,
            websockets,
            front,
            blocked,
            remove_env,
            upstream_env,
            store_url,
            store_options,
            signup_mode: file.signup.mode,
            signup_google_domains,
            signup_github_orgs,
            signup_show_organizations: file.signup.show_organizations,
            google,
            github,
            logfire_token,
            otel,
            service_name,
            environment,
            env_file: over.env_file.clone().or(file.env_file),
            lifetimes,
            incoming_traceparent,
            exclude_paths,
            record_http_bodies,
            pages,
            limits,
            paths,
            tls,
            secret,
            file_secrets,
            given,
        })
    }

    /// Every setting as text, in the file's order and under its name in the file (`site.url`), with the defaults
    /// filled in and [`Setting::set`] false on those. A secret is shown as [`MASK`] and a setting with no value as
    /// [`NOT_SET`]. The `env.` entries are the `NAUTH_*` variables.
    pub fn setup(&self) -> Vec<Setting> {
        let mut out: Vec<Setting> = Vec::new();
        let mut add = |k: &str, v: String| {
            // a variable is listed with a value only when it is in the environment
            let set = v != NOT_SET && (k.starts_with("env.") || self.given.contains(k));
            out.push(Setting { name: k.to_string(), value: v, set });
        };
        let list = |v: &[String]| if v.is_empty() { "(none)".to_string() } else { v.join(", ") };
        let masked = |set: bool| if set { MASK } else { NOT_SET }.to_string();

        let in_file = |name: &str| self.file_secrets.iter().any(|s| s == name);
        if let Some(env_file) = &self.env_file {
            add("env_file", env_file.display().to_string());
        }
        if in_file("secret") {
            add("secret", MASK.to_string());
        }
        add("site.url", self.site.origin.clone());
        add("site.listen", self.listen.to_string());
        add("site.access", list(&self.access.entries()));
        add("site.login_page", self.login_page.to_string());
        match &self.upstream {
            Some(Upstream::Url(u)) => add("upstream.url", u.as_str().trim_end_matches('/').to_string()),
            Some(Upstream::Command { argv, processes }) => {
                add("upstream.command", command_text(argv));
                add("upstream.processes", processes.to_string());
            }
            None => add("upstream", NOT_SET.to_string()),
        }
        let front = self.front.as_ref();
        add("upstream.behind_proxy", front.map_or(NOT_SET, |f| f.kind.name()).to_string());
        add("upstream.proxy_addresses", front.map_or_else(|| NOT_SET.to_string(), Front::addresses));
        add("upstream.block_known_headers", self.blocked.known_blocked().to_string());
        add("upstream.allow_headers", list(&self.blocked.allowed()));
        add("upstream.block_headers", list(&self.blocked.more()));
        add("upstream.remove_env", list(&self.remove_env));
        // a password in the store's URL is a credential like any other
        add("store.url", mask_url(&self.store_url));
        for name in self.file_secrets.iter().filter(|s| s.starts_with("store.")) {
            add(name, MASK.to_string());
        }
        add("signup.mode", format!("{:?}", self.signup_mode).to_lowercase());
        if !self.signup_google_domains.is_empty() {
            add("signup.google_domains", list(&self.signup_google_domains));
        }
        if !self.signup_github_orgs.is_empty() {
            add("signup.github_orgs", list(&self.signup_github_orgs));
            add("signup.show_organizations", self.signup_show_organizations.to_string());
        }
        for (name, p) in [("google", &self.google), ("github", &self.github)] {
            match p {
                Some(p) => {
                    add(&format!("login.{name}.client_id"), p.client_id.clone());
                    let client_secret = format!("login.{name}.client_secret");
                    if in_file(&client_secret) {
                        add(&client_secret, MASK.to_string());
                    }
                    if name == "google" {
                        add("login.google.select_account", p.select_account.to_string());
                    } else {
                        add("login.github.read_orgs", p.read_orgs.as_str().to_string());
                    }
                }
                None => add(&format!("login.{name}"), NOT_SET.to_string()),
            }
        }
        let l = &self.lifetimes;
        add("lifetimes.session", span_text(l.session));
        add("lifetimes.access_token", span_text(l.access_token));
        add("lifetimes.refresh_token", span_text(l.refresh_token));
        add("lifetimes.identity_jwt", span_text(l.identity_jwt));
        add("lifetimes.cache", span_text(l.cache));
        add("lifetimes.link_max", span_text(l.link_max));
        add("lifetimes.recheck", span_text(l.recheck));
        add("lifetimes.recheck_limit", span_text(l.recheck_limit));
        add("otel.service_name", self.service_name.clone());
        add("otel.environment", self.environment.clone().unwrap_or_else(|| NOT_SET.to_string()));
        add("otel.logfire_token", masked(self.logfire_token.is_some()));
        match &self.otel {
            Some(o) => {
                add("otel.endpoint", mask_url(&o.endpoint));
                // the names of the headers and never a value
                if !o.headers.is_empty() {
                    add("otel.headers", o.headers.keys().map(String::as_str).collect::<Vec<_>>().join(", "));
                }
            }
            None => add("otel.endpoint", NOT_SET.to_string()),
        }
        add("otel.incoming_traceparent", format!("{:?}", self.incoming_traceparent).to_lowercase());
        add("otel.exclude_paths", list(&self.exclude_paths.iter().map(Pattern::to_string).collect::<Vec<_>>()));
        add("otel.record_http_bodies", self.record_http_bodies.to_string());
        add("pages.name", self.pages.name.clone());
        add("pages.heading", self.pages.heading.clone());
        add("pages.subheading", self.pages.subheading.clone().unwrap_or_else(|| NOT_SET.to_string()));
        add("pages.accent", self.pages.accent.clone());
        add("pages.theme", format!("{:?}", self.pages.theme).to_lowercase());
        add("pages.logo", self.pages.logo.clone().unwrap_or_else(|| NOT_SET.to_string()));
        add("pages.favicon", self.pages.favicon.clone().unwrap_or_else(|| NOT_SET.to_string()));
        add("pages.secured_by", self.pages.secured_by.to_string());
        add("pages.unauthorized_heading", self.pages.unauthorized_heading.clone());
        add("pages.unauthorized_message", self.pages.unauthorized_message.clone());
        add("pages.dir", self.pages.dir.as_ref().map_or_else(|| NOT_SET.to_string(), |d| d.display().to_string()));
        let m = &self.limits;
        add("limits.header_bytes", m.header_bytes.to_string());
        add("limits.header_timeout", span_text(m.header_timeout));
        add("limits.idle_timeout", span_text(m.idle_timeout));
        add("limits.upstream_timeout", span_text(m.upstream_timeout));
        add("limits.upstream_idle_timeout", span_text(m.upstream_idle_timeout));
        add("limits.store_timeout", span_text(m.store_timeout));
        add("limits.concurrency", m.concurrency.to_string());
        add("limits.registered_clients", m.registered_clients.to_string());
        add("paths.prefix", self.paths.prefix.clone());
        add("tls.acme", self.tls.is_some().to_string());
        if let Some(tls) = &self.tls {
            add("tls.directory", tls.directory.clone());
            add("tls.contact", tls.contact.clone().unwrap_or_else(|| NOT_SET.to_string()));
            add("tls.redirect_listen", tls.redirect_listen.to_string());
            add("tls.check", span_text(tls.check));
        }
        // a secret the file supplied is listed above under its name in the file, and not here
        if !in_file("secret") {
            add("env.NAUTH_SECRET", masked(self.secret.is_some()));
        }
        for (option, _) in &self.store_options {
            if !in_file(&format!("store.{option}")) {
                add(&format!("env.NAUTH_STORE_{}", option.to_ascii_uppercase()), MASK.to_string());
            }
        }
        if self.google.is_some() && !in_file("login.google.client_secret") {
            add("env.NAUTH_GOOGLE_CLIENT_SECRET", MASK.to_string());
        }
        if self.github.is_some() && !in_file("login.github.client_secret") {
            add("env.NAUTH_GITHUB_CLIENT_SECRET", MASK.to_string());
        }
        out
    }

    /// The names, as [`Config::setup`] gives them, of the secrets that the file supplied because no `NAUTH_*`
    /// variable did. `serve` and `check` warn about each.
    pub fn file_secrets(&self) -> &[String] {
        &self.file_secrets
    }

    /// `NAUTH_SECRET`, required for anything that reads or writes the store.
    /// It must be [`SECRET_PREFIX`] and at least 32 more characters, so that [`redact`] recognizes it.
    pub fn secret(&self) -> Result<&str, ConfigError> {
        let s = self.secret.as_ref().ok_or_else(|| invalid("NAUTH_SECRET is not set"))?;
        if s.strip_prefix(SECRET_PREFIX).is_some_and(|rest| rest.len() >= 32) {
            Ok(s)
        } else {
            Err(invalid(
                "NAUTH_SECRET must be NAUTH_SECRET_ followed by at least 32 characters; generate one with `nauth secret`",
            ))
        }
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
        // no process can be started with one in its environment
        if value.contains('\0') {
            return Err(format!("line {n}: the value of {k} has a NUL character"));
        }
        out.push((k.to_string(), value));
    }
    Ok(out)
}

/// After a closing quote: nothing, or a comment.
fn trailing(after: &str, n: usize) -> Result<(), String> {
    let after = after.trim_start();
    if after.is_empty() || after.starts_with('#') { Ok(()) } else { Err(format!("line {n}: text after the quote")) }
}

/// Whether nauth may fetch `url` at start: `https`, or `http` when the host is `localhost`, `127.0.0.1` or `[::1]`.
fn is_fetchable(url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| match u.scheme() {
        "https" => u.host_str().is_some(),
        "http" => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    })
}

/// Whether `s` is `#` followed by 3, 4, 6 or 8 hex digits. `pages::Pages::load` checks the accent with it again,
/// because the accent is written into a stylesheet.
pub fn is_css_color(s: &str) -> bool {
    s.strip_prefix('#')
        .is_some_and(|hex| matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
#[path = "config_schema.rs"]
mod config_schema;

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

    /// The name and value of each line of [`Config::setup`].
    fn pairs(c: &Config) -> Vec<(String, String)> {
        c.setup().into_iter().map(|s| (s.name, s.value)).collect()
    }

    /// `lifetimes.recheck_limit` may equal `lifetimes.recheck`, and may not be shorter.
    #[test]
    fn recheck_limit_not_below_recheck() {
        let with = |recheck: &str, limit: &str| {
            parse(&format!("{MIN}[lifetimes]\nrecheck = \"{recheck}\"\nrecheck_limit = \"{limit}\"\n"))
        };
        let c = with("10m", "10m").unwrap();
        assert_eq!(
            (c.lifetimes.recheck, c.lifetimes.recheck_limit),
            (Duration::from_secs(600), Duration::from_secs(600))
        );
        assert!(with("10m", "3h").is_ok());
        let e = with("10m", "9m").unwrap_err().to_string();
        assert!(e.contains("lifetimes.recheck_limit must be at least lifetimes.recheck"), "{e}");
        let c = parse(MIN).unwrap();
        assert_eq!(
            (c.lifetimes.recheck, c.lifetimes.recheck_limit),
            (Duration::from_secs(300), Duration::from_secs(7200))
        );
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

    /// `pages.secured_by` is true unless the file says false, and only a boolean is accepted.
    #[test]
    fn pages_secured_by() {
        let c = parse(MIN).unwrap();
        assert!(c.pages.secured_by);
        assert!(c.setup().iter().any(|s| s.name == "pages.secured_by" && s.value == "true" && !s.set));
        for (value, want) in [("true", true), ("false", false)] {
            let c = parse(&format!("{MIN}[pages]\nsecured_by = {value}\n")).unwrap();
            assert_eq!(c.pages.secured_by, want);
            assert!(c.setup().iter().any(|s| s.name == "pages.secured_by" && s.value == value && s.set), "{value}");
        }
        assert!(parse(&format!("{MIN}[pages]\nsecured_by = \"no\"\n")).is_err());
    }

    /// With `site.login_page = false` the default message says how to connect, and one in the file replaces it.
    #[test]
    fn message_without_a_sign_in_page() {
        let off = MIN.replace("[upstream]", "login_page = false\n[upstream]");
        let c = parse(&off).unwrap();
        assert!(!c.login_page && parse(MIN).unwrap().login_page);
        assert_eq!(c.pages.unauthorized_message, NO_SIGN_IN);
        let c = parse(&format!("{off}[pages]\nunauthorized_message = \"Use a token\"\n")).unwrap();
        assert_eq!(c.pages.unauthorized_message, "Use a token");
    }

    /// `pages.unauthorized_message` is "unauthorized" unless the file sets another text, and only a string is accepted.
    #[test]
    fn pages_unauthorized_message() {
        let c = parse(MIN).unwrap();
        assert_eq!(c.pages.unauthorized_message, "unauthorized");
        assert!(
            c.setup().iter().any(|s| s.name == "pages.unauthorized_message" && s.value == "unauthorized" && !s.set)
        );
        let c = parse(&format!("{MIN}[pages]\nunauthorized_message = \"Sign in at /\"\n")).unwrap();
        assert_eq!(c.pages.unauthorized_message, "Sign in at /");
        assert!(c.setup().iter().any(|s| s.name == "pages.unauthorized_message" && s.value == "Sign in at /" && s.set));
        assert!(parse(&format!("{MIN}[pages]\nunauthorized_message = 401\n")).is_err());
    }

    /// `pages.theme` is `auto` unless the file says `light` or `dark`, and any other value is refused.
    #[test]
    fn pages_theme() {
        assert_eq!(parse(MIN).unwrap().pages.theme, Theme::Auto);
        for (text, theme) in [("auto", Theme::Auto), ("light", Theme::Light), ("dark", Theme::Dark)] {
            let c = parse(&format!("{MIN}\n[pages]\ntheme = \"{text}\"\n")).unwrap();
            assert_eq!(c.pages.theme, theme);
            assert!(c.setup().iter().any(|s| s.name == "pages.theme" && s.value == text && s.set), "{text}");
        }
        for bad in ["Dark", "black", ""] {
            assert!(parse(&format!("{MIN}\n[pages]\ntheme = \"{bad}\"\n")).is_err(), "{bad}");
        }
    }

    /// `login.google.select_account` is true unless the file says otherwise, and GitHub has no such setting.
    #[test]
    fn google_select_account() {
        let env = Env::from_map(BTreeMap::from([
            ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "g".repeat(8)),
            ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "h".repeat(8)),
        ]));
        let parse = |text: &str| Config::parse(text, Path::new("nauth.toml"), &env);
        let google = format!("{MIN}\n[login.google]\nclient_id = \"abc\"\n");
        let c = parse(&google).unwrap();
        assert!(c.google.as_ref().unwrap().select_account);
        let shown = |c: &Config| c.setup().into_iter().find(|s| s.name == "login.google.select_account").unwrap().value;
        assert_eq!(shown(&c), "true");
        let c = parse(&format!("{google}select_account = false\n")).unwrap();
        assert!(!c.google.as_ref().unwrap().select_account);
        assert_eq!(shown(&c), "false");
        assert!(parse(&format!("{google}select_account = \"no\"\n")).is_err());
        let github = format!("{MIN}\n[login.github]\nclient_id = \"gh\"\n");
        assert!(parse(&github).is_ok());
        assert!(parse(&format!("{github}select_account = false\n")).is_err());
    }

    /// A `pages.favicon` URL is fetched by nauth, so it is `https`, or `http` on loopback for a local run. A path
    /// is linked from pages shown to people who are not signed in, so `site.access` has to open it.
    #[test]
    fn pages_favicon() {
        assert_eq!(parse(MIN).unwrap().pages.favicon, None);
        for ok in ["https://example.com/favicon.ico", "http://127.0.0.1:9000/icon.png", "http://localhost/i.svg"] {
            let c = parse(&format!("{MIN}\n[pages]\nfavicon = \"{ok}\"\n")).unwrap();
            assert_eq!(c.pages.favicon.as_deref(), Some(ok));
        }
        for bad in ["http://example.com/favicon.ico", "/favicon.ico", "file:///etc/passwd", "data:image/png,x", ""] {
            assert!(parse(&format!("{MIN}\n[pages]\nfavicon = \"{bad}\"\n")).is_err(), "{bad}");
        }
        let public = MIN.replace("[upstream]", "access = [\"open:/public/*\", \"open:/favicon.svg\"]\n[upstream]");
        for ok in ["/favicon.svg", "/public/icon.png"] {
            let c = parse(&format!("{public}\n[pages]\nfavicon = \"{ok}\"\n")).unwrap();
            assert_eq!(c.pages.favicon.as_deref(), Some(ok));
        }
        for bad in ["/favicon.ico", "/private/icon.png", "/public/../x.png", "/public/i.png?v=1", "//example.com/i.png"]
        {
            assert!(parse(&format!("{public}\n[pages]\nfavicon = \"{bad}\"\n")).is_err(), "{bad}");
        }
    }

    /// `pages.heading` is "Sign in to" and `pages.name` when only the name is set, "Sign in" when neither is, and
    /// the file's line otherwise. There is no `pages.subheading` unless the file sets one.
    #[test]
    fn pages_heading() {
        let c = parse(MIN).unwrap();
        assert_eq!((c.pages.name.as_str(), c.pages.heading.as_str()), ("app.example.com", "Sign in"));
        assert_eq!(c.pages.subheading, None);
        let c = parse(&format!("{MIN}\n[pages]\nname = \"Foobar\"\n")).unwrap();
        assert_eq!(c.pages.heading, "Sign in to Foobar");
        let text =
            format!("{MIN}\n[pages]\nname = \"Foobar\"\nheading = \"Welcome back\"\nsubheading = \"Staff only\"\n");
        let c = parse(&text).unwrap();
        assert_eq!((c.pages.name.as_str(), c.pages.heading.as_str()), ("Foobar", "Welcome back"));
        assert_eq!(c.pages.subheading.as_deref(), Some("Staff only"));
    }

    #[test]
    fn unknown_key_is_an_error() {
        let text = format!("{MIN}\n[pages]\ncolor = \"red\"\n");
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
    fn spans_as_text() {
        for (secs, text) in
            [(0, "0s"), (90, "90s"), (60, "1m"), (5400, "90m"), (3600, "1h"), (86_400, "1d"), (129_600, "36h")]
        {
            assert_eq!(span_text(Duration::from_secs(secs)), text);
            if secs > 0 {
                assert_eq!(Span::parse(text).unwrap().secs(), secs, "{text} reads back");
            }
        }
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
    fn access() {
        assert!(!parse(MIN).unwrap().access.is_open("/anything"));
        let bad = MIN.replace("[upstream]", "access = [\"open:/auth/static/*\"]\n[upstream]");
        assert!(parse(&bad).unwrap_err().to_string().contains("overlaps nauth's own paths"));
        let hidden = MIN.replace("[upstream]", "access = [\"open:/*\", \"auth:/account/*\"]\n[upstream]");
        assert!(parse(&hidden).unwrap_err().to_string().contains("can never apply"));
        let root = MIN.replace("[upstream]", "access = [\"open:/*\"]\n[upstream]");
        assert!(parse(&root).unwrap().access.is_open("/anything"));
    }

    #[test]
    fn paths() {
        let c = parse(MIN).unwrap();
        assert_eq!(c.paths, Paths::default());
        for (p, reserved) in [
            ("/auth", true),
            ("/auth/", true),
            ("/auth/login/google/callback", true),
            ("/auth/login/oauth/token", true),
            ("/auth/logout", true),
            ("/auth/static/nauth.css", true),
            ("/auth/admin/tokens", true),
            // not a path nauth has, but the application does not get it
            ("/auth/other", true),
            ("/authx", false),
            ("/authorize", false),
            ("/x/auth", false),
            ("/.well-known/jwks.json", true),
            ("/.well-known/jwks.json/x", false),
            ("/.well-known/oauth-protected-resource/mcp", true),
            ("/", false),
        ] {
            assert_eq!(c.paths.is_reserved(p), reserved, "{p}");
        }

        let set = |body: &str| parse(&format!("{MIN}[paths]\n{body}\n"));
        let c = set("prefix = \"/api/nauth\"").unwrap();
        assert!(c.paths.is_reserved("/api/nauth/login") && !c.paths.is_reserved("/api/x"));
        assert!(!c.paths.is_reserved("/auth/login"));
        assert_eq!(
            [c.paths.login(), c.paths.oauth(), c.paths.logout(), c.paths.static_files(), c.paths.admin()],
            ["login", "login/oauth", "logout", "static", "admin"].map(|p| format!("/api/nauth/{p}"))
        );
        // the JWKS stays where it is
        assert!(c.paths.is_reserved("/.well-known/jwks.json"));
        assert!(set("prefix = \"/.nauth\"").is_ok());

        for bad in [
            "prefix = \"\"",
            "prefix = \"/\"",
            "prefix = \"auth\"",
            "prefix = \"/auth/\"",
            "prefix = \"/a//b\"",
            "prefix = \"/a/../b\"",
            "prefix = \"/{x}\"",
            "prefix = \"/a*\"",
            "prefix = \"/a?b\"",
            "prefix = \"/a%20b\"",
            "prefix = \"/.well-known\"",
            "prefix = \"/.well-known/jwks.json\"",
            "prefix = \"/.well-known/oauth-authorization-server/x\"",
            "login = \"/signin\"",
            "admin = \"/ops\"",
            "logout = \"/bye\"",
            "static = \"/s\"",
        ] {
            assert!(set(bad).is_err(), "{bad}");
        }
        let public = MIN.replace("[upstream]", "access = [\"open:/auth/login\"]\n[upstream]");
        assert!(parse(&public).is_err());
        let moved = format!("{public}[paths]\nprefix = \"/signin\"\n");
        assert!(parse(&moved).unwrap().access.is_open("/auth/login"));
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
        let d = format!("{c:?} {env:?} {:?}", c.setup());
        for secret in ["a-root-secret", "google-client-secret", "store-secret-key", "logfire-write-token"] {
            assert!(!d.contains(secret), "{secret} in {d}");
        }
        assert!(d.contains("abc"));
    }

    #[test]
    fn setup_lists_every_setting() {
        let env = Env::from_map(BTreeMap::from([
            ("NAUTH_SECRET".to_string(), "x".repeat(40)),
            ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "gh-secret".to_string()),
            ("NAUTH_STORE_ACCESS_KEY_ID".to_string(), "AK".to_string()),
        ]));
        let text = MIN.replace("memory://", "s3://user:hunter2@bucket/nauth")
            + "[login.github]\nclient_id = \"gh\"\n[otel]\nendpoint = \"http://otel:4318\"\n\
               [otel.headers]\nAuthorization = \"Bearer otel-secret\"\n[lifetimes]\ncache = \"0s\"\nsession = \"90s\"\n";
        let c = Config::parse(&text, Path::new("nauth.toml"), &env).unwrap();
        let setup = pairs(&c);
        let get = |k: &str| setup.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        for (key, want) in [
            ("site.url", "https://app.example.com"),
            ("site.listen", "0.0.0.0:8080"),
            ("site.access", "(none)"),
            ("site.login_page", "true"),
            ("upstream.url", "http://127.0.0.1:9000"),
            ("store.url", "s3://user:***@bucket/nauth"),
            ("signup.mode", "invite"),
            ("login.google", NOT_SET),
            ("login.github.client_id", "gh"),
            ("lifetimes.session", "90s"),
            ("lifetimes.access_token", "1h"),
            ("lifetimes.refresh_token", "30d"),
            ("lifetimes.cache", "0s"),
            ("otel.service_name", "nauth"),
            ("otel.environment", NOT_SET),
            ("otel.logfire_token", NOT_SET),
            ("otel.endpoint", "http://otel:4318"),
            ("otel.headers", "Authorization"),
            ("otel.incoming_traceparent", "ignore"),
            ("otel.record_http_bodies", "false"),
            ("pages.name", "app.example.com"),
            ("pages.heading", "Sign in"),
            ("pages.subheading", NOT_SET),
            ("pages.theme", "auto"),
            ("pages.logo", NOT_SET),
            ("pages.favicon", NOT_SET),
            ("pages.secured_by", "true"),
            ("pages.unauthorized_heading", "Authorization required"),
            ("pages.unauthorized_message", "unauthorized"),
            ("limits.header_bytes", "32768"),
            ("limits.header_timeout", "10s"),
            ("limits.store_timeout", "10s"),
            ("paths.prefix", "/auth"),
            ("env.NAUTH_SECRET", MASK),
            ("env.NAUTH_STORE_ACCESS_KEY_ID", MASK),
            ("env.NAUTH_GITHUB_CLIENT_SECRET", MASK),
        ] {
            assert_eq!(get(key), Some(want), "{key}");
        }
        assert_eq!(get("env.NAUTH_GOOGLE_CLIENT_SECRET"), None);
        let all = format!("{setup:?}");
        for secret in ["hunter2", "gh-secret", "otel-secret", "AK", "xxxx"] {
            assert!(!all.contains(secret), "{secret} in {all}");
        }

        let c = parse(&MIN.replace("url = \"http://127.0.0.1:9000\"", "command = [\"uv\", \"run\", \"my app.py\"]"))
            .unwrap();
        let setup = pairs(&c);
        assert!(setup.contains(&("upstream.command".into(), "uv run \"my app.py\"".into())), "{setup:?}");
        assert!(setup.contains(&("upstream.processes".into(), "1".into())));
        assert!(setup.contains(&("env.NAUTH_SECRET".into(), NOT_SET.into())));
    }

    /// The names of the settings that [`Config::setup`] marks as set.
    fn names_set(text: &str, env: &[&str], over: &Overrides) -> Vec<String> {
        let env = Env::from_map(env.iter().map(|k| ((*k).to_string(), "x".repeat(40))).collect());
        let c = Config::parse_with(text, Path::new("nauth.toml"), &env, over).unwrap();
        c.setup().into_iter().filter(|s| s.set).map(|s| s.name).collect()
    }

    #[test]
    fn setup_marks_what_was_set() {
        let none = Overrides::default();
        assert_eq!(names_set(MIN, &[], &none), ["site.url", "upstream.url", "store.url"]);
        // a default is not set, and a section with nothing in it is not either
        let all = parse(MIN).unwrap().setup();
        for name in
            ["site.listen", "site.access", "login.google", "lifetimes.cache", "otel.logfire_token", "otel.endpoint"]
        {
            assert!(all.iter().any(|s| s.name == name && !s.set), "{name}");
        }
        assert!(all.contains(&Setting { name: "env.NAUTH_SECRET".into(), value: NOT_SET.into(), set: false }));

        let text = MIN.replace("[upstream]", "port = 9000\naccess = []\n[upstream]")
            + "[otel]\nendpoint = \"http://otel:4318\"\nheaders = { Authorization = \"x\" }\n\
               [lifetimes]\ncache = \"30s\"\n[paths]\nprefix = \"/s\"\n[login.github]\nclient_id = \"gh\"\n";
        assert_eq!(
            names_set(&text, &["NAUTH_SECRET", "NAUTH_GITHUB_CLIENT_SECRET", "NAUTH_STORE_REGION"], &none),
            [
                "site.url",
                "site.listen",
                "site.access",
                "upstream.url",
                "store.url",
                "login.github.client_id",
                "lifetimes.cache",
                "otel.endpoint",
                "otel.headers",
                "paths.prefix",
                "env.NAUTH_SECRET",
                "env.NAUTH_STORE_REGION",
                "env.NAUTH_GITHUB_CLIENT_SECRET",
            ]
        );
        assert!(names_set(MIN, &["NAUTH_LOGFIRE_TOKEN"], &none).contains(&"otel.logfire_token".to_string()));

        // the command line and PORT set what they replace
        let listen = |over: Overrides| names_set(MIN, &[], &over).contains(&"site.listen".to_string());
        assert!(listen(Overrides { port: Some(9000), ..Overrides::default() }));
        assert!(listen(Overrides { listen: Some(([127, 0, 0, 1], 9000).into()), ..Overrides::default() }));
        assert!(listen(Overrides { env_port: Some("3000".into()), ..Overrides::default() }));
        assert!(!listen(Overrides { env_port: Some(" ".into()), ..Overrides::default() }));
        let bare = MIN.replace("[upstream]\nurl = \"http://127.0.0.1:9000\"\n", "");
        assert_eq!(names_set(&bare, &[], &none), ["site.url", "store.url"]);
        let command = Overrides { upstream: Some(vec!["uv".into()]), ..Overrides::default() };
        assert_eq!(names_set(&bare, &[], &command), ["site.url", "upstream.command", "store.url"]);
        let counted = Overrides { processes: Some(2), ..command };
        assert_eq!(
            names_set(&bare, &[], &counted),
            ["site.url", "upstream.command", "upstream.processes", "store.url"]
        );
        let url = Overrides { upstream: Some(vec!["http://127.0.0.1:7000".into()]), ..Overrides::default() };
        assert_eq!(names_set(&bare, &[], &url), ["site.url", "upstream.url", "store.url"]);
    }

    #[test]
    fn setup_of_a_refused_configuration() {
        let unchecked = |text: &str, env: &[&str], over: &Overrides| -> Vec<(String, String)> {
            let env = Env::from_map(env.iter().map(|k| ((*k).to_string(), "x".repeat(40))).collect());
            assert!(Config::parse_with(text, Path::new("nauth.toml"), &env, over).is_err(), "{text}");
            setup_unchecked(text, &env, over).into_iter().map(|s| (s.name, s.value)).collect()
        };
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        let none = Overrides::default();

        // a provider with no secret: everything the file sets, in the order of `Config::setup`
        let text = "[paths]\nprefix = \"/s\"\n[login.google]\nclient_id = \"abc\"\n[lifetimes]\ncache = \"30s\"\n\
                    [otel]\nendpoint = \"http://u:otel-pass@otel:4318\"\nheaders = { X-Key = \"otel-secret\" }\n\
                    logfire_token = \"logfire-secret\"\n[upstream]\ncommand = [\"uv\", \"run\", \"my app.py\"]\n\
                    processes = 2\n[store]\nurl = \"s3://user:hunter2@bucket/nauth\"\n\
                    [site]\naccess = [\"open:/a\", \"open:/b\"]\nport = 9000\nurl = \"https://app.example.com\"\n";
        let got = unchecked(text, &["NAUTH_SECRET", "NAUTH_STORE_REGION"], &none);
        let want = [
            ("site.url", "https://app.example.com"),
            ("site.listen", "0.0.0.0:9000"),
            ("site.access", "open:/a, open:/b"),
            ("upstream.command", "uv run \"my app.py\""),
            ("upstream.processes", "2"),
            ("store.url", "s3://user:***@bucket/nauth"),
            ("login.google.client_id", "abc"),
            ("lifetimes.cache", "30s"),
            ("otel.logfire_token", MASK),
            ("otel.endpoint", "http://u:***@otel:4318/"),
            ("otel.headers", "X-Key"),
            ("paths.prefix", "/s"),
            ("env.NAUTH_SECRET", MASK),
            ("env.NAUTH_STORE_REGION", MASK),
        ];
        assert_eq!(got, want.map(|(k, v)| pair(k, v)));
        let all = format!("{got:?}");
        for secret in ["hunter2", "otel-pass", "otel-secret", "logfire-secret", "xxxx"] {
            assert!(!all.contains(secret), "{secret} in {all}");
        }

        // what the command line gives replaces the file's, as it does in a configuration that is accepted
        let bad = MIN.replace("memory://", "not a url");
        let over = Overrides {
            upstream: Some(vec!["http://127.0.0.1:7000".into()]),
            listen: Some(([127, 0, 0, 1], 5000).into()),
            ..Overrides::default()
        };
        let got = unchecked(&bad, &[], &over);
        assert_eq!(
            got,
            [
                pair("site.url", "https://app.example.com"),
                pair("site.listen", "127.0.0.1:5000"),
                pair("upstream.url", "http://127.0.0.1:7000"),
                pair("store.url", "not a url"),
                pair("env.NAUTH_SECRET", NOT_SET),
            ]
        );
        let command = MIN.replace("url = \"http://127.0.0.1:9000\"", "command = [\"a\"]").replace("memory://", "x y");
        let over =
            Overrides { upstream: Some(vec!["b".into(), String::new()]), processes: Some(3), ..Overrides::default() };
        let got = unchecked(&command, &["NAUTH_GITHUB_CLIENT_SECRET", "NAUTH_LOGFIRE_TOKEN"], &over);
        assert!(got.contains(&pair("upstream.command", "b \"\"")) && got.contains(&pair("upstream.processes", "3")));
        assert!(got.contains(&pair("otel.logfire_token", MASK)), "{got:?}");
        assert_eq!(got.last(), Some(&pair("env.NAUTH_GITHUB_CLIENT_SECRET", MASK)));
        // a URL after -- takes the file's process count away with its command
        let counted = command.replace("command = [\"a\"]", "command = [\"a\"]\nprocesses = 2");
        let over = Overrides { upstream: Some(vec!["http://h".into(), "extra".into()]), ..Overrides::default() };
        let got = unchecked(&counted, &[], &over);
        assert!(got.contains(&pair("upstream.url", "http://h extra")), "{got:?}");
        assert!(!got.iter().any(|(k, _)| k == "upstream.processes" || k == "upstream.command"), "{got:?}");
        // PORT is applied, and an address that cannot be worked out is left as the file has it
        let over = Overrides { env_port: Some("3000".into()), ..Overrides::default() };
        assert!(unchecked(&bad, &[], &over).contains(&pair("site.listen", "0.0.0.0:3000")));
        assert!(!unchecked(&bad, &[], &none).iter().any(|(k, _)| k == "site.listen"));
        // an address the file gives is listed even when it is the default one
        let default = bad.replace("[upstream]", "listen = \"0.0.0.0:8080\"\n[upstream]");
        assert!(unchecked(&default, &[], &none).contains(&pair("site.listen", "0.0.0.0:8080")));
        let default = bad.replace("[upstream]", "port = 8080\n[upstream]");
        assert!(unchecked(&default, &[], &none).contains(&pair("site.listen", "0.0.0.0:8080")));
        let both = MIN.replace("[upstream]", "listen = \"127.0.0.1:1\"\nport = 2\n[upstream]");
        let got = unchecked(&both, &[], &none);
        assert!(got.contains(&pair("site.listen", "127.0.0.1:1")) && got.contains(&pair("site.port", "2")), "{got:?}");
        let wide = MIN.replace("[upstream]", "port = 70000\naccess = []\n[upstream]");
        let got = unchecked(&wide, &[], &none);
        assert!(got.contains(&pair("site.port", "70000")) && got.contains(&pair("site.access", "(none)")));
        // a key nauth does not read is listed too, after the ones it does
        let unknown = MIN.replace("[upstream]", "color = true\n[upstream]");
        let got = unchecked(&unknown, &[], &none);
        assert_eq!(got[got.len() - 2], pair("site.color", "true"));
        // text that is not TOML has no settings to list
        assert_eq!(setup_unchecked("[site", &Env::default(), &none), Vec::new());
    }

    /// A configuration that is accepted lists the same settings, in the same order, whether it is validated or not.
    #[test]
    fn unchecked_setup_matches_setup() {
        // without `site.port` and `upstream.url`, which the file lists beside the settings they replace
        let alternatives = ["port = 8080", "url = \"http://127.0.0.1:9000\""];
        let lines = include_str!("../examples/nauth.full.toml").lines().filter(|line| !alternatives.contains(line));
        let text = &lines.collect::<Vec<_>>().join("\n");
        let names = ["NAUTH_SECRET", "NAUTH_GOOGLE_CLIENT_SECRET", "NAUTH_GITHUB_CLIENT_SECRET", "NAUTH_STORE_REGION"];
        let env = Env::from_map(names.iter().map(|k| ((*k).to_string(), "x".repeat(40))).collect());
        let over = Overrides::default();
        let config = Config::parse_with(text, Path::new("examples/nauth.full.toml"), &env, &over).unwrap();
        let checked: Vec<String> = config.setup().into_iter().filter(|s| s.set).map(|s| s.name).collect();
        let unchecked: Vec<String> = setup_unchecked(text, &env, &over).into_iter().map(|s| s.name).collect();
        assert_eq!(unchecked, checked);
        assert!(checked.len() > 35, "{checked:?}");
    }

    #[test]
    fn listen_address() {
        let with = |site: &str, listen: Option<&str>, port: Option<u16>, env_port: Option<&str>| {
            let text = MIN.replace("[upstream]", &format!("{site}\n[upstream]"));
            let over = Overrides {
                listen: listen.map(|l| l.parse().unwrap()),
                port,
                env_port: env_port.map(str::to_string),
                ..Overrides::default()
            };
            Config::parse_with(&text, Path::new("nauth.toml"), &Env::default(), &over).map(|c| c.listen.to_string())
        };
        let ok = |site, listen, port, env_port| with(site, listen, port, env_port).unwrap();
        assert_eq!(ok("", None, None, None), "0.0.0.0:8080");
        assert_eq!(ok("port = 9000", None, None, None), "0.0.0.0:9000");
        assert_eq!(ok("listen = \"127.0.0.1:7000\"", None, None, None), "127.0.0.1:7000");
        // PORT changes the port and nothing else
        assert_eq!(ok("", None, None, Some("3000")), "0.0.0.0:3000");
        assert_eq!(ok("port = 9000", None, None, Some("3000")), "0.0.0.0:3000");
        assert_eq!(ok("listen = \"127.0.0.1:7000\"", None, None, Some(" 3000 ")), "127.0.0.1:3000");
        assert_eq!(ok("listen = \"[::1]:7000\"", None, None, Some("3000")), "[::1]:3000");
        assert_eq!(ok("port = 9000", None, None, Some("")), "0.0.0.0:9000");
        // the command line decides it alone
        assert_eq!(ok("listen = \"127.0.0.1:7000\"", None, Some(5000), None), "0.0.0.0:5000");
        assert_eq!(ok("port = 9000", Some("127.0.0.1:5000"), None, None), "127.0.0.1:5000");
        assert_eq!(ok("port = 9000", None, Some(5000), Some("3000")), "0.0.0.0:5000");
        assert_eq!(ok("", Some("127.0.0.1:5000"), None, Some("3000")), "127.0.0.1:5000");

        for (site, listen, port, env_port) in [
            ("listen = \"127.0.0.1:7000\"\nport = 9000", None, None, None),
            ("listen = \"127.0.0.1:7000\"\nport = 9000", None, Some(5000), None),
            ("", Some("127.0.0.1:5000"), Some(5000), None),
            ("listen = \"localhost\"", None, None, None),
            ("port = 70000", None, None, None),
            ("port = \"9000\"", None, None, None),
            ("", None, None, Some("http")),
            ("", None, None, Some("70000")),
            ("port = 9000", None, None, Some("-1")),
        ] {
            assert!(with(site, listen, port, env_port).is_err(), "{site:?} {listen:?} {port:?} {env_port:?}");
        }
    }

    #[test]
    fn websockets_off_unless_set() {
        let parse = |text: &str, over: &Overrides| {
            Config::parse_with(text, Path::new("nauth.toml"), &Env::default(), over).map(|c| c.websockets)
        };
        let none = Overrides::default();
        assert!(!parse(MIN, &none).unwrap());
        let on = MIN.replace("[upstream]\n", "[upstream]\nwebsockets = true\n");
        assert!(parse(&on, &none).unwrap());
        // the command line replaces where the upstream is, not what it needs
        let over = Overrides { upstream: Some(vec!["http://127.0.0.1:7000".into()]), ..Overrides::default() };
        assert!(parse(&on, &over).unwrap());
        assert!(!parse(MIN, &over).unwrap());
        assert!(parse(&MIN.replace("[upstream]\n", "[upstream]\nwebsockets = \"yes\"\n"), &none).is_err());
    }

    /// `remove_env` is read whatever names the upstream, and refuses an entry that no variable matches or that nauth
    /// decides itself.
    #[test]
    fn remove_env() {
        let parse = |value: &str, over: &Overrides| {
            let text = MIN.replace("[upstream]\n", &format!("[upstream]\nremove_env = {value}\n"));
            Config::parse_with(&text, Path::new("nauth.toml"), &Env::default(), over)
        };
        let none = Overrides::default();
        let unset = Config::parse_with(MIN, Path::new("nauth.toml"), &Env::default(), &none).unwrap();
        assert_eq!(unset.remove_env, Vec::<String>::new());
        let over = Overrides { upstream: Some(vec!["uv".into()]), ..Overrides::default() };
        for over in [&none, &over] {
            let c = parse(r#"["DEPLOY_TOKEN", "OTEL_*", "PORT*", "nauth_x"]"#, over).unwrap();
            assert_eq!(c.remove_env, ["DEPLOY_TOKEN", "OTEL_*", "PORT*", "nauth_x"]);
            let shown = c.setup().into_iter().find(|s| s.name == "upstream.remove_env").map(|s| s.value);
            assert_eq!(shown.as_deref(), Some("DEPLOY_TOKEN, OTEL_*, PORT*, nauth_x"));
        }
        for (bad, why) in [
            ("*", "stands for every variable"),
            ("A*B", "may have a * only at its end"),
            ("A**", "may have a * only at its end"),
            ("", "is not the name"),
            ("A=B", "is not the name"),
            ("A\\u0000", "is not the name"),
            ("NAUTH_SECRET", "is not needed"),
            ("NAUTH_*", "is not needed"),
            ("PORT", "is a variable nauth sets"),
        ] {
            let e = parse(&format!("[\"A\", \"{bad}\"]"), &none).unwrap_err().to_string();
            assert!(e.starts_with("upstream.remove_env entry") && e.contains(why), "{bad}: {e}");
        }
        assert!(parse("\"A\"", &none).is_err());
    }

    /// The variables of the env file that are not nauth's go to the command, and `Debug` shows only their names.
    /// A value with a NUL is refused here, because the command could never start with it.
    #[test]
    fn upstream_env_from_the_env_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.env");
        std::fs::write(&file, "NAUTH_LOGFIRE_TOKEN=lf-zzqq\nDEPLOY_TOKEN=dt-zzqq\nOTEL_SERVICE_NAME=app\n").unwrap();
        let env = Env::load(Some(&file)).unwrap();
        let c = Config::parse_with(MIN, Path::new("nauth.toml"), &env, &Overrides::default()).unwrap();
        let expected = [("DEPLOY_TOKEN", "dt-zzqq"), ("OTEL_SERVICE_NAME", "app")];
        assert_eq!(c.upstream_env, expected.map(|(k, v)| (k.to_string(), v.to_string())));
        let shown = format!("{env:?}{c:?}");
        assert!(shown.contains("DEPLOY_TOKEN") && !shown.contains("zzqq"), "{shown}");

        std::fs::write(&file, "PORT=1\n").unwrap();
        let e = Env::load(Some(&file)).unwrap_err().to_string();
        assert!(e.contains("PORT cannot be set in the env file"), "{e}");

        for value in ["zzqq\0", "'zzqq\0'", "\"zzqq\0\""] {
            std::fs::write(&file, format!("A=1\nDEPLOY_TOKEN={value}\n")).unwrap();
            let e = Env::load(Some(&file)).unwrap_err().to_string();
            assert!(e.contains("line 2: the value of DEPLOY_TOKEN has a NUL") && !e.contains("zzqq"), "{e}");
        }
    }

    /// The known headers are removed unless the file says otherwise, like `websockets` whatever names the upstream.
    #[test]
    fn blocked_headers() {
        use crate::headers::Blocked;
        let parse = |upstream: &str, over: &Overrides| {
            let text = MIN.replace("[upstream]\n", &format!("[upstream]\n{upstream}\n"));
            Config::parse_with(&text, Path::new("nauth.toml"), &Env::default(), over).map(|c| c.blocked)
        };
        let none = Overrides::default();
        assert_eq!(parse("", &none).unwrap(), Blocked::known());
        assert_eq!(parse("block_known_headers = true", &none).unwrap(), Blocked::known());
        let off = parse("block_known_headers = false", &none).unwrap();
        assert_eq!(off, Blocked::parse(false, &[], &[]).unwrap());
        let more = parse("block_headers = [\"X-Tenant\", \"X-Acme-*\"]", &none).unwrap();
        assert_eq!(more, Blocked::parse(true, &[], &["x-tenant".to_string(), "x-acme-*".to_string()]).unwrap());
        let allow = parse("allow_headers = [\"CF-Visitor\", \"Cf-Access-*\"]", &none).unwrap();
        assert_eq!(allow, Blocked::parse(true, &["cf-visitor".to_string(), "cf-access-*".to_string()], &[]).unwrap());
        assert_eq!(allow.allowed(), ["cf-visitor", "cf-access-*"]);
        let over = Overrides { upstream: Some(vec!["http://127.0.0.1:7000".into()]), ..Overrides::default() };
        assert_eq!(parse("block_known_headers = false", &over).unwrap(), off);
        for (bad, why) in [
            ("block_headers = [\"x tenant\"]", "upstream.block_headers entry \"x tenant\" is not a header name"),
            ("block_headers = [\"x-*-app\"]", "may have a * only at its end"),
            ("block_headers = [\"*\"]", "stands for every header"),
            (
                "block_headers = [\"X-Forwarded-For\"]",
                "upstream.block_headers entry \"X-Forwarded-For\" is a header nauth",
            ),
            ("allow_headers = [\"x-real-ip\"]", "upstream.allow_headers entry \"x-real-ip\" is not a header"),
            ("allow_headers = \"cf-visitor\"", "expected a sequence"),
            ("block_headers = \"x-tenant\"", "expected a sequence"),
            ("block_known_headers = \"no\"", "expected a boolean"),
        ] {
            let e = parse(bad, &none).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// `behind_proxy` and `proxy_addresses` are read whatever names the upstream, and `behind_proxy = "cloudflare"`
    /// forwards the headers that Cloudflare always sets.
    #[test]
    fn behind_proxy() {
        let parse = |upstream: &str, over: &Overrides| {
            let text = MIN.replace("[upstream]\n", &format!("[upstream]\n{upstream}\n"));
            Config::parse_with(&text, Path::new("nauth.toml"), &Env::default(), over)
        };
        let none = Overrides::default();
        let shown = |c: &Config, name: &str| c.setup().into_iter().find(|s| s.name == name).unwrap().value;
        let c = parse("", &none).unwrap();
        assert_eq!(c.front, None);
        assert_eq!(shown(&c, "upstream.behind_proxy"), NOT_SET);
        assert_eq!(shown(&c, "upstream.proxy_addresses"), NOT_SET);

        let over = Overrides { upstream: Some(vec!["http://127.0.0.1:7000".into()]), ..Overrides::default() };
        for over in [&none, &over] {
            let c = parse("behind_proxy = \"cloudflare\"\nallow_headers = [\"CF-Visitor\"]", over).unwrap();
            assert_eq!(c.front.as_ref().unwrap().kind, BehindProxy::Cloudflare);
            assert_eq!(c.blocked.allowed(), ["cf-connecting-ip", "cf-visitor"]);
            assert_eq!(shown(&c, "upstream.behind_proxy"), "cloudflare");
            assert_eq!(shown(&c, "upstream.proxy_addresses"), "the ranges Cloudflare publishes");
        }
        let c = parse("behind_proxy = \"x-forwarded-for\"\nproxy_addresses = [\"10.0.0.0/8\"]", &none).unwrap();
        assert_eq!(c.blocked, crate::headers::Blocked::known());
        assert_eq!(shown(&c, "upstream.proxy_addresses"), "10.0.0.0/8");
        let c = parse("behind_proxy = \"gcp-application-lb\"\nproxy_addresses = [\"10.0.0.0/8\"]", &none).unwrap();
        assert_eq!(c.front.as_ref().unwrap().kind, BehindProxy::GcpApplicationLb);
        assert_eq!(c.blocked, crate::headers::Blocked::known());
        assert_eq!(shown(&c, "upstream.behind_proxy"), "gcp-application-lb");
        for (bad, why) in [
            ("proxy_addresses = [\"10.0.0.0/8\"]", "upstream.proxy_addresses needs upstream.behind_proxy"),
            ("proxy_addresses = []", "upstream.proxy_addresses needs upstream.behind_proxy"),
            ("behind_proxy = \"x-forwarded-for\"", "needs upstream.proxy_addresses"),
            ("behind_proxy = \"gcp-application-lb\"", "needs upstream.proxy_addresses"),
            ("behind_proxy = \"nginx\"", "\"gcp-application-lb\""),
            ("behind_proxy = true", "\"gcp-application-lb\""),
            ("behind_proxy = \"cloudflare\"\nproxy_addresses = []", "is empty"),
            ("behind_proxy = \"cloudflare\"\nproxy_addresses = [\"10.0.0.1/8\"]", "entry \"10.0.0.1/8\" has bits set"),
        ] {
            let e = parse(bad, &none).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn upstream_from_the_command_line() {
        let with = |text: &str, upstream: &[&str], processes: Option<usize>| {
            let upstream = (!upstream.is_empty()).then(|| upstream.iter().map(ToString::to_string).collect());
            let over = Overrides { upstream, processes, ..Overrides::default() };
            Config::parse_with(text, Path::new("nauth.toml"), &Env::default(), &over).map(|c| c.upstream)
        };
        let none = MIN.replace("[upstream]\nurl = \"http://127.0.0.1:9000\"\n", "");
        let command = MIN.replace("url = \"http://127.0.0.1:9000\"", "command = [\"a\"]\nprocesses = 3");
        let argv = |u: Option<Upstream>| match u {
            Some(Upstream::Command { argv, processes }) => (argv.join(" "), processes),
            other => panic!("not a command: {other:?}"),
        };
        let url = |u: Option<Upstream>| match u {
            Some(Upstream::Url(u)) => u.to_string(),
            other => panic!("not a URL: {other:?}"),
        };

        // no upstream anywhere is no error here: only `serve` needs one
        assert!(with(&none, &[], None).unwrap().is_none());
        assert_eq!(argv(with(&none, &["uv", "run", "--port", "1"], None).unwrap()), ("uv run --port 1".into(), 1));
        assert_eq!(argv(with(&none, &["uv"], Some(4)).unwrap()), ("uv".into(), 4));
        assert_eq!(argv(with(&none, &["uv"], Some(256)).unwrap()), ("uv".into(), 256));
        assert_eq!(url(with(&none, &["http://127.0.0.1:7000"], None).unwrap()), "http://127.0.0.1:7000/");
        // the command line replaces the file's upstream, and --processes the file's count
        assert_eq!(argv(with(MIN, &["b", "c"], None).unwrap()), ("b c".into(), 1));
        assert_eq!(argv(with(&command, &["b"], None).unwrap()), ("b".into(), 3));
        assert_eq!(argv(with(&command, &["b"], Some(2)).unwrap()), ("b".into(), 2));
        assert_eq!(argv(with(&command, &[], Some(2)).unwrap()), ("a".into(), 2));
        assert_eq!(argv(with(&command, &[], None).unwrap()), ("a".into(), 3));
        // a URL replaces the file's command, whose process count goes with it
        assert_eq!(url(with(&command, &["http://127.0.0.1:7000"], None).unwrap()), "http://127.0.0.1:7000/");

        for (text, upstream, processes) in [
            (&none, &["https://app.internal"][..], None),
            (&none, &["http://127.0.0.1:7000", "extra"][..], None),
            (&none, &["http://127.0.0.1:7000/path"][..], None),
            (&none, &["http://127.0.0.1:7000?a=b"][..], None),
            (&none, &["http://127.0.0.1:7000/#top"][..], None),
            (&none, &["http://user@127.0.0.1:7000"][..], None),
            (&none, &["http://user:pass@127.0.0.1:7000"][..], None),
            (&none, &["http://:pass@127.0.0.1:7000"][..], None),
            (&none, &["http://127.0.0.1:7000"][..], Some(2)),
            (&none, &[""][..], None),
            (&none, &[][..], Some(2)),
            (&none, &["uv"][..], Some(0)),
            (&none, &["uv"][..], Some(257)),
            (&MIN.to_string(), &[][..], Some(2)),
        ] {
            assert!(with(text, upstream, processes).is_err(), "{upstream:?} {processes:?}");
        }
        let both = MIN.replace("url = \"http://127.0.0.1:9000\"", "url = \"http://127.0.0.1:9000\"\nprocesses = 2");
        assert!(parse(&both).is_err());
        // the file's URL is held to the same rules
        for bad in ["http://127.0.0.1:9000/app", "http://127.0.0.1:9000?a=b", "http://127.0.0.1:9000/#top"] {
            assert!(parse(&MIN.replace("http://127.0.0.1:9000", bad)).is_err(), "{bad}");
        }
        for bad in ["http://user@127.0.0.1:9000", "http://user:pass@127.0.0.1:9000"] {
            let e = parse(&MIN.replace("http://127.0.0.1:9000", bad)).unwrap_err().to_string();
            assert!(e.contains("upstream.url must not contain credentials") && !e.contains("pass"), "{e}");
        }
    }

    #[test]
    fn provider_needs_secret() {
        let text = format!("{MIN}\n[login.google]\nclient_id = \"abc\"\n");
        assert!(parse(&text).is_err());
        let env = Env::from_map(BTreeMap::from([("NAUTH_GOOGLE_CLIENT_SECRET".into(), "s".into())]));
        let c = Config::parse(&text, Path::new("nauth.toml"), &env).unwrap();
        assert_eq!(c.google.unwrap().client_secret, "s");
    }

    /// A secret is `NAUTH_SECRET_` and at least 32 more characters. The error does not repeat the value.
    #[test]
    fn secret_form() {
        let secret = |value: String| {
            let env = Env::from_map(BTreeMap::from([("NAUTH_SECRET".into(), value)]));
            Config::parse(MIN, Path::new("nauth.toml"), &env).unwrap()
        };
        for (len, ok) in [(0, false), (31, false), (32, true), (40, true)] {
            assert_eq!(secret(format!("{SECRET_PREFIX}{}", "x".repeat(len))).secret().is_ok(), ok, "{len}");
        }
        // the prefix is required, at the start and in this case
        for bad in ["short".to_string(), "zzqq".repeat(20), format!("x{SECRET_PREFIX}{}", "zzqq".repeat(10))] {
            let e = secret(bad.clone()).secret().unwrap_err().to_string();
            let want = "NAUTH_SECRET must be NAUTH_SECRET_ followed by at least 32 characters; generate one with \
                        `nauth secret`";
            assert_eq!(e, want, "{bad}");
            // the message is printed as it is: its own `NAUTH_SECRET_` has a space after it
            assert_eq!(redact(&e), e);
        }
        let lower = format!("nauth_secret_{}", "x".repeat(40));
        assert!(secret(lower).secret().is_err());
    }

    /// What follows each `NAUTH_SECRET_` is masked up to the next space or control character, and nothing else is.
    #[test]
    fn redact_masks_a_secret() {
        for same in ["", "no secret", "export NAUTH_SECRET=abc", "NAUTH_SECRET_", "NAUTH_SECRET_ x", "NAUTH_SECRET_\n"]
        {
            assert!(matches!(redact(same), std::borrow::Cow::Borrowed(_)) || redact(same) == same, "{same:?}");
            assert_eq!(redact(same), same, "{same:?}");
        }
        for (text, want) in [
            ("NAUTH_SECRET_abc", "NAUTH_SECRET_***"),
            ("export NAUTH_SECRET=NAUTH_SECRET_abc", "export NAUTH_SECRET=NAUTH_SECRET_***"),
            ("string \"NAUTH_SECRET_a\", expected a map", "string \"NAUTH_SECRET_*** expected a map"),
            ("a NAUTH_SECRET_b-c.d/é\tNAUTH_SECRET_e\nf", "a NAUTH_SECRET_***\tNAUTH_SECRET_***\nf"),
            ("\x1b[33mNAUTH_SECRET_abc\x1b[0m", "\x1b[33mNAUTH_SECRET_***\x1b[0m"),
            ("NAUTH_SECRET_NAUTH_SECRET_abc x", "NAUTH_SECRET_*** x"),
            ("NAUTH_SECRET_ NAUTH_SECRET_abc", "NAUTH_SECRET_ NAUTH_SECRET_***"),
        ] {
            assert_eq!(redact(text), want, "{text:?}");
        }
    }

    /// A secret written with the wrong type is not repeated: not by the listing of a refused configuration and not
    /// by the error.
    #[test]
    fn mistyped_secrets_are_not_shown() {
        let path = Path::new("nauth.toml");
        let otel = "[otel]\nendpoint = \"https://otel.example.com\"\n";
        for (text, name, error) in [
            (format!("secret = {{ value = \"v-zzqq\" }}\n{MIN}"), "secret.value", "a secret must be a string"),
            (format!("secret = [\"v-zzqq\"]\n{MIN}"), "secret", "a secret must be a string"),
            (
                format!("{MIN}{otel}headers = \"Authorization=v-zzqq\"\n"),
                "otel.headers",
                "otel.headers must be a table of strings",
            ),
            (format!("{MIN}{otel}headers = [\"v-zzqq\"]\n"), "otel.headers", "otel.headers must be a table of strings"),
            (
                format!("{MIN}{otel}headers = {{ a = 1, b = [\"v-zzqq\"] }}\n"),
                "otel.headers",
                "otel.headers must be a table of strings",
            ),
            (
                format!("{MIN}{otel}logfire_token = {{ a = \"v-zzqq\" }}\n"),
                "otel.logfire_token.a",
                "a secret must be a string",
            ),
            (
                format!("{MIN}[login.github]\nclient_id = \"h\"\nclient_secret = {{ a = \"v-zzqq\" }}\n"),
                "login.github.client_secret.a",
                "a secret must be a string",
            ),
        ] {
            let e = Config::parse(&text, path, &Env::default()).unwrap_err().to_string();
            assert!(e.ends_with(error) && !e.contains("zzqq"), "{e}");
            let listed = setup_unchecked(&text, &Env::default(), &Overrides::default());
            assert!(listed.iter().any(|s| s.name == name), "{name} in {listed:?}");
            assert!(!format!("{listed:?}").contains("zzqq"), "{listed:?}");
        }
        // a table of headers is listed by its names
        let listed = setup_unchecked(
            &format!("{MIN}{otel}headers = {{ a = 1, b = [\"v-zzqq\"] }}\n"),
            &Env::default(),
            &Overrides::default(),
        );
        assert!(listed.iter().any(|s| s.name == "otel.headers" && s.value == "a, b"), "{listed:?}");
    }

    /// The file may hold every secret. A `NAUTH_*` variable replaces the file's value, and the listing names a
    /// secret where it came from and never shows it.
    #[test]
    fn secrets_from_the_file() {
        let root = format!("{SECRET_PREFIX}root-zzqq-{}", "x".repeat(32));
        let s3 = MIN.replace("memory://", "s3://bucket/nauth");
        let text = format!(
            "secret = \"{root}\"\n{s3}\naccess_key_id = \"ak-zzqq\"\nregion = \"r-zzqq\"\n\
             [login.google]\nclient_id = \"g\"\nclient_secret = \"gs-zzqq\"\n\
             [login.github]\nclient_id = \"h\"\nclient_secret = \"hs-zzqq\"\n[otel]\nlogfire_token = \"lf-zzqq\"\n"
        );
        let path = Path::new("nauth.toml");
        let c = Config::parse(&text, path, &Env::default()).unwrap();
        assert_eq!(c.secret().unwrap(), root);
        let options = vec![("access_key_id".to_string(), "ak-zzqq".to_string()), ("region".into(), "r-zzqq".into())];
        assert_eq!(c.store_options, options);
        assert_eq!(c.google.as_ref().unwrap().client_secret, "gs-zzqq");
        assert_eq!(c.github.as_ref().unwrap().client_secret, "hs-zzqq");
        assert_eq!(c.logfire_token.as_deref(), Some("lf-zzqq"));
        let names = [
            "store.access_key_id",
            "store.region",
            "login.google.client_secret",
            "login.github.client_secret",
            "otel.logfire_token",
            "secret",
        ];
        assert_eq!(c.file_secrets(), names);
        let setup = c.setup();
        for name in names {
            assert!(setup.iter().any(|s| s.name == name && s.value == MASK && s.set), "{name}");
        }
        assert!(!setup.iter().any(|s| s.name.starts_with("env.")), "{setup:?}");
        // neither listing nor `Debug` has a value
        let unchecked = setup_unchecked(&text, &Env::default(), &Overrides::default());
        assert!(unchecked.iter().any(|s| s.name == "secret" && s.value == MASK));
        assert!(!format!("{setup:?}{unchecked:?}{c:?}").contains("zzqq"));

        // a variable replaces the file's value, and that secret is then listed as the variable
        let env = Env::from_map(BTreeMap::from([
            ("NAUTH_SECRET".to_string(), format!("{SECRET_PREFIX}{}", "e".repeat(32))),
            ("NAUTH_STORE_REGION".to_string(), "env-region".to_string()),
            ("NAUTH_STORE_TOKEN".to_string(), "env-token".to_string()),
            ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "env-g".to_string()),
            ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "env-h".to_string()),
            ("NAUTH_LOGFIRE_TOKEN".to_string(), "env-lf".to_string()),
        ]));
        let c = Config::parse(&text, path, &env).unwrap();
        assert_eq!(c.secret().unwrap(), format!("{SECRET_PREFIX}{}", "e".repeat(32)));
        let options: Vec<(&str, &str)> = c.store_options.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(options, [("access_key_id", "ak-zzqq"), ("region", "env-region"), ("token", "env-token")]);
        assert_eq!(c.google.as_ref().unwrap().client_secret, "env-g");
        assert_eq!(c.github.as_ref().unwrap().client_secret, "env-h");
        assert_eq!(c.logfire_token.as_deref(), Some("env-lf"));
        assert_eq!(c.file_secrets(), ["store.access_key_id"]);
        let listed: Vec<String> = c.setup().into_iter().filter(|s| s.value == MASK).map(|s| s.name).collect();
        let want = [
            "store.access_key_id",
            "otel.logfire_token",
            "env.NAUTH_SECRET",
            "env.NAUTH_STORE_REGION",
            "env.NAUTH_STORE_TOKEN",
            "env.NAUTH_GOOGLE_CLIENT_SECRET",
            "env.NAUTH_GITHUB_CLIENT_SECRET",
        ];
        assert_eq!(listed, want);

        // an empty value in the file is no value, and an option's name has the form of the variable's
        let empty = format!("secret = \"\"\n{MIN}\n[login.github]\nclient_id = \"h\"\nclient_secret = \"\"\n");
        let e = Config::parse(&empty, path, &Env::default()).unwrap_err().to_string();
        assert_eq!(e, "login.github needs NAUTH_GITHUB_CLIENT_SECRET");
        let c = Config::parse(&format!("secret = \"\"\n{MIN}"), path, &Env::default()).unwrap();
        assert!(c.secret.is_none() && c.file_secrets().is_empty());
        // a key of [store] that the store does not read is refused, as an unknown key is elsewhere
        let refused = |text: &str| Config::parse(text, path, &Env::default()).unwrap_err().to_string();
        for bad in ["Access_Key", "a-b", "urll", "account_name", ""] {
            let e = refused(&format!("{s3}\n\"{bad}\" = \"v\"\n"));
            assert_eq!(e, format!("store: {bad:?} is not a setting of this store, such as access_key_id"));
        }
        // a directory store reads no option, and each cloud store reads its own
        assert!(refused(&format!("{MIN}\nregion = \"v\"\n")).starts_with("store: \"region\" is not a setting"));
        for (url, option) in [("gs://b/n", "service_account"), ("az://c/n", "account_name")] {
            let text = s3.replace("s3://bucket/nauth", url);
            assert!(Config::parse(&format!("{text}\n{option} = \"v\"\n"), path, &Env::default()).is_ok(), "{url}");
            assert!(refused(&format!("{text}\nregion = \"v\"\n")).starts_with("store: \"region\""), "{url}");
        }
    }

    /// An error about the file gives the line's number and not its text, and never repeats a secret's value.
    #[test]
    fn parse_error_shows_no_line() {
        let parse = |text: &str| Config::parse(text, Path::new("nauth.toml"), &Env::default()).unwrap_err().to_string();
        // a secret with its closing quote missing, and secrets of the wrong type
        let e = parse("[site]\nurl = \"https://a.example\"\n[otel]\nlogfire_token = \"zzqq-unfinished\n");
        assert!(e.starts_with("nauth.toml line 4: "), "{e}");
        assert!(!e.contains("zzqq"), "{e}");
        for text in [
            "secret = 99887766\n",
            "[store]\nurl = \"s3://b/n\"\naccess_key_id = 99887766\n",
            "[login.github]\nclient_id = \"x\"\nclient_secret = [99887766]\n",
        ] {
            let e = parse(text);
            assert!(e.contains("a secret must be a string") && !e.contains("99887766"), "{e}");
        }
        assert_eq!(
            parse("[site]\nurl = \"https://a.example\"\ncolour = 1\n").split(':').next(),
            Some("nauth.toml line 3")
        );
    }

    /// `env_file` is read from the text alone, relative to the configuration file, and `--env-file` replaces it in
    /// the listing.
    #[test]
    fn env_file_setting() {
        let path = Path::new("/etc/nauth/nauth.toml");
        let text = format!("env_file = \"secrets/x.env\"\n{MIN}");
        assert_eq!(env_file_of(&text, path), Some(PathBuf::from("/etc/nauth/secrets/x.env")));
        assert_eq!(env_file_of("env_file = \"/run/x.env\"\n", path), Some(PathBuf::from("/run/x.env")));
        assert_eq!(env_file_of("env_file = \"x.env\"\n", Path::new("nauth.toml")), Some(PathBuf::from("x.env")));
        for none in [MIN, "env_file = 3\n", "env_file = \"x.env\"\n[site"] {
            assert_eq!(env_file_of(none, path), None, "{none}");
        }
        let shown =
            |settings: Vec<Setting>| settings.into_iter().find(|s| s.name == "env_file").map(|s| (s.value, s.set));
        let none = Overrides::default();
        let c = Config::parse_with(&text, path, &Env::default(), &none).unwrap();
        assert_eq!(shown(c.setup()), Some(("secrets/x.env".to_string(), true)));
        assert_eq!(c.setup()[0].name, "env_file");
        assert_eq!(setup_unchecked(&text, &Env::default(), &none)[0].name, "env_file");
        let over = Overrides { env_file: Some("other.env".into()), ..Overrides::default() };
        for text in [text.as_str(), MIN] {
            let c = Config::parse_with(text, path, &Env::default(), &over).unwrap();
            assert_eq!(shown(c.setup()), Some(("other.env".to_string(), true)));
            assert_eq!(shown(setup_unchecked(text, &Env::default(), &over)), Some(("other.env".to_string(), true)));
        }
        assert_eq!(shown(Config::parse_with(MIN, path, &Env::default(), &none).unwrap().setup()), None);
        assert!(Config::parse_with("env_file = 3\n", path, &Env::default(), &none).is_err());
    }

    /// `[otel]` and the `OTEL_*` variables give one collector: a variable replaces the file's endpoint and its
    /// header of the same name, and nothing shows a header or a password.
    #[test]
    fn otel_settings() {
        let token = Env::from_map(BTreeMap::from([("NAUTH_LOGFIRE_TOKEN".to_string(), "lf-zzqq".to_string())]));
        let vars = |endpoint: Option<&str>, headers: Option<&str>| Overrides {
            otel_env: OtelEnv {
                endpoint: endpoint.map(str::to_string),
                headers: headers.map(str::to_string),
                ..OtelEnv::default()
            },
            ..Overrides::default()
        };
        let none = Overrides::default();
        let at = |otel: &str, env: &Env, over: &Overrides| {
            Config::parse_with(&format!("{MIN}\n[otel]\n{otel}"), Path::new("nauth.toml"), env, over)
        };
        let shown = |c: &Config, name: &str| c.setup().into_iter().find(|s| s.name == name).map(|s| (s.value, s.set));
        let headers = |c: &Config| -> Vec<(String, String)> { c.otel.clone().unwrap().headers.into_iter().collect() };
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());

        // nothing set
        let c = at("", &Env::default(), &none).unwrap();
        assert!(c.otel.is_none() && c.logfire_token.is_none());
        assert_eq!(c.service_name, "nauth");
        assert_eq!(shown(&c, "otel.endpoint"), Some((NOT_SET.to_string(), false)));
        assert_eq!(shown(&c, "otel.logfire_token"), Some((NOT_SET.to_string(), false)));

        // the file
        let file = "endpoint = \"https://u:pw-zzqq@otel.example.com\"\nheaders = { X-Key = \"hv-zzqq\", b = \"2\" }\n";
        let c = at(file, &Env::default(), &none).unwrap();
        assert_eq!(c.otel.as_ref().unwrap().endpoint, "https://u:pw-zzqq@otel.example.com");
        assert_eq!(headers(&c), [pair("X-Key", "hv-zzqq"), pair("b", "2")]);
        assert_eq!(shown(&c, "otel.endpoint"), Some(("https://u:***@otel.example.com/".to_string(), true)));
        assert_eq!(shown(&c, "otel.headers"), Some(("X-Key, b".to_string(), true)));
        let unchecked = setup_unchecked(&format!("{MIN}\n[otel]\n{file}"), &Env::default(), &none);
        assert!(!format!("{c:?}{:?}{unchecked:?}", c.setup()).contains("zzqq"));

        // the variables replace the endpoint and a header of the same name in any case, and add the others
        let over = vars(Some(" http://127.0.0.1:4318 "), Some("x-key=a%20b, c = d=e ,,"));
        let c = at(file, &Env::default(), &over).unwrap();
        assert_eq!(c.otel.as_ref().unwrap().endpoint, "http://127.0.0.1:4318");
        assert_eq!(headers(&c), [pair("b", "2"), pair("c", "d=e"), pair("x-key", "a b")]);
        let names = |settings: Vec<Setting>| -> Vec<String> {
            settings.into_iter().filter(|s| s.set && s.name.starts_with("otel.")).map(|s| s.name).collect()
        };
        let want = ["otel.endpoint", "otel.headers"];
        assert_eq!(shown(&c, "otel.headers"), Some(("b, c, x-key".to_string(), true)));
        assert_eq!(names(c.setup()), want);
        let unchecked = setup_unchecked(&format!("{MIN}\n[otel]\n{file}"), &Env::default(), &over);
        let listed = unchecked.iter().find(|s| s.name == "otel.headers").map(|s| s.value.as_str());
        assert_eq!(listed, Some("b, c, x-key"));
        assert_eq!(names(unchecked), want);
        // with no file, and with empty variables
        let c = at("", &Env::default(), &vars(Some("http://collector:4318"), None)).unwrap();
        assert_eq!(c.otel.as_ref().unwrap().endpoint, "http://collector:4318");
        assert_eq!(shown(&c, "otel.endpoint"), Some(("http://collector:4318".to_string(), true)));
        let c = at(file, &Env::default(), &vars(Some("  "), Some(""))).unwrap();
        assert_eq!(c.otel.as_ref().unwrap().endpoint, "https://u:pw-zzqq@otel.example.com");
        // the variable's headers go nowhere without an endpoint
        assert!(at("", &Env::default(), &vars(None, Some("a=b"))).unwrap().otel.is_none());
        let unchecked = setup_unchecked(MIN, &Env::default(), &vars(None, Some("a=b")));
        assert!(!unchecked.iter().any(|s| s.name.starts_with("otel.")), "{unchecked:?}");

        // a caller's trace is continued only when the file says so, and `[tracing]` is no longer a section
        assert_eq!(c.incoming_traceparent, IncomingTraceparent::Ignore);
        let c = at("incoming_traceparent = \"respect\"\n", &Env::default(), &none).unwrap();
        assert_eq!(c.incoming_traceparent, IncomingTraceparent::Respect);
        assert_eq!(shown(&c, "otel.incoming_traceparent"), Some(("respect".to_string(), true)));
        // every request has a span unless the file excludes its path
        assert!(c.exclude_paths.is_empty());
        let c = at("exclude_paths = [\"/health\", \"/static/*\"]\n", &Env::default(), &none).unwrap();
        assert_eq!(shown(&c, "otel.exclude_paths"), Some(("/health, /static/*".to_string(), true)));
        let e = at("exclude_paths = [\"health\"]\n", &Env::default(), &none).unwrap_err().to_string();
        assert!(e.contains("otel.exclude_paths \"health\""), "{e}");
        // the bodies of outbound requests are recorded only when the file says so
        assert!(!c.record_http_bodies);
        let c = at("record_http_bodies = true\n", &Env::default(), &none).unwrap();
        assert!(c.record_http_bodies);
        assert_eq!(shown(&c, "otel.record_http_bodies"), Some(("true".to_string(), true)));
        let old = format!("{MIN}\n[tracing]\nincoming_traceparent = \"respect\"\n");
        assert!(Config::parse(&old, Path::new("nauth.toml"), &Env::default()).is_err());

        // the service name from the file, which OTEL_SERVICE_NAME replaces, and the environment
        let service = |name: &str| Overrides {
            otel_env: OtelEnv { service_name: Some(name.to_string()), ..OtelEnv::default() },
            ..Overrides::default()
        };
        assert_eq!(at("", &Env::default(), &service(" gateway ")).unwrap().service_name, "gateway");
        assert_eq!(at("", &Env::default(), &service(" ")).unwrap().service_name, "nauth");
        let c = at("", &Env::default(), &none).unwrap();
        assert_eq!(c.environment, None);
        assert_eq!(shown(&c, "otel.service_name"), Some(("nauth".to_string(), false)));
        assert_eq!(shown(&c, "otel.environment"), Some((NOT_SET.to_string(), false)));
        let names = "service_name = \"sign-in\"\nenvironment = \"staging\"\n";
        for (over, name) in [(&none, "sign-in"), (&service(" "), "sign-in"), (&service("gateway"), "gateway")] {
            let c = at(names, &Env::default(), over).unwrap();
            assert_eq!((c.service_name.as_str(), c.environment.as_deref()), (name, Some("staging")));
            assert_eq!(shown(&c, "otel.service_name"), Some((name.to_string(), true)));
            assert_eq!(shown(&c, "otel.environment"), Some(("staging".to_string(), true)));
            let unchecked = setup_unchecked(&format!("{MIN}\n[otel]\n{names}"), &Env::default(), over);
            assert!(unchecked.iter().any(|s| s.name == "otel.service_name" && s.value == name), "{unchecked:?}");
        }
        assert!(shown(&at("", &Env::default(), &service("a")).unwrap(), "otel.service_name").unwrap().1);
        let c = at("service_name = \"\"\nenvironment = \"\"\n", &Env::default(), &none).unwrap();
        assert_eq!(shown(&c, "otel.service_name"), Some(("nauth".to_string(), false)));
        assert_eq!((c.service_name.as_str(), c.environment), ("nauth", None));

        // LOGFIRE_ENVIRONMENT is used when the file has no environment
        let over = Overrides {
            otel_env: OtelEnv { environment: Some(" testing ".to_string()), ..OtelEnv::default() },
            ..Overrides::default()
        };
        for (otel, want) in [("", "testing"), ("environment = \"\"\n", "testing"), (names, "staging")] {
            let c = at(otel, &Env::default(), &over).unwrap();
            assert_eq!(c.environment.as_deref(), Some(want), "{otel}");
            assert_eq!(shown(&c, "otel.environment"), Some((want.to_string(), true)), "{otel}");
            let unchecked = setup_unchecked(&format!("{MIN}\n[otel]\n{otel}"), &Env::default(), &over);
            assert!(unchecked.iter().any(|s| s.name == "otel.environment" && s.value == want), "{unchecked:?}");
        }

        // the token, from the variable or the file, alone or with an endpoint
        let c = at("", &token, &none).unwrap();
        assert!(c.otel.is_none() && c.logfire_token.as_deref() == Some("lf-zzqq") && c.file_secrets().is_empty());
        let c =
            at("logfire_token = \"file-zzqq\"\nendpoint = \"https://logfire.example.com\"\n", &Env::default(), &none);
        let c = c.unwrap();
        assert_eq!(c.logfire_token.as_deref(), Some("file-zzqq"));
        assert_eq!(c.file_secrets(), ["otel.logfire_token"]);
        assert_eq!(shown(&c, "otel.logfire_token"), Some((MASK.to_string(), true)));
        // an empty token in the file is no token
        let c = at("logfire_token = \"\"\n", &Env::default(), &none).unwrap();
        assert!(c.logfire_token.is_none() && c.file_secrets().is_empty());
        assert_eq!(shown(&c, "otel.logfire_token"), Some((NOT_SET.to_string(), false)));

        // LOGFIRE_TOKEN is used only with no other token and no endpoint, which it must not be sent to
        let shared = |value: &str, endpoint: Option<&str>| {
            let mut over = vars(endpoint, None);
            over.otel_env.logfire_token = Some(value.to_string());
            over
        };
        let own = "logfire_token = \"file-zzqq\"\n";
        let to = "endpoint = \"https://otel.example.com\"\nheaders = { Authorization = \"hv-zzqq\" }\n";
        let elsewhere = Some("https://otel.example.com");
        for (otel, env, over, want) in [
            ("", &Env::default(), shared(" shared-zzqq ", None), Some("shared-zzqq")),
            ("", &Env::default(), shared(" ", None), None),
            ("", &token, shared("shared-zzqq", None), Some("lf-zzqq")),
            (own, &Env::default(), shared("shared-zzqq", None), Some("file-zzqq")),
            (to, &Env::default(), shared("shared-zzqq", None), None),
            ("", &Env::default(), shared("shared-zzqq", elsewhere), None),
        ] {
            let c = at(otel, env, &over).unwrap();
            assert_eq!(c.logfire_token.as_deref(), want, "{otel} {over:?}");
            assert_eq!(c.file_secrets().is_empty(), otel != own);
            let listed = want.map_or((NOT_SET.to_string(), false), |_| (MASK.to_string(), true));
            assert_eq!(shown(&c, "otel.logfire_token"), Some(listed), "{otel} {over:?}");
            let unchecked = setup_unchecked(&format!("{MIN}\n[otel]\n{otel}"), env, &over);
            let masked = unchecked.iter().any(|s| s.name == "otel.logfire_token" && s.value == MASK);
            assert_eq!(masked, want.is_some(), "{otel} {over:?}");
            assert!(!format!("{c:?}{:?}{unchecked:?}{:?}", c.setup(), over.otel_env).contains("zzqq"));
        }

        let refused = |otel: &str, env: &Env, over: &Overrides| at(otel, env, over).unwrap_err().to_string();
        let http = "otel.endpoint must be an http:// or https:// URL";
        for bad in ["otel.example.com", "ftp://otel.example.com", "https://", "file:///tmp/x", ""] {
            assert_eq!(refused(&format!("endpoint = \"{bad}\"\n"), &Env::default(), &none), http, "{bad}");
        }
        let e = refused("", &Env::default(), &vars(Some("collector:4318"), None));
        assert_eq!(e, "OTEL_EXPORTER_OTLP_ENDPOINT must be an http:// or https:// URL");
        assert_eq!(refused("headers = { a = \"b\" }\n", &Env::default(), &none), "otel.headers needs otel.endpoint");
        let pairs = "OTEL_EXPORTER_OTLP_HEADERS must be name=value pairs separated by commas";
        for bad in ["zzqq", "=zzqq", "a=b,zzqq"] {
            assert_eq!(refused(file, &Env::default(), &vars(None, Some(bad))), pairs, "{bad}");
        }
        // the token is the Authorization header, so the file and the variable may not set one beside it
        let both = "otel.headers has an Authorization header, which the Logfire token sets";
        let auth = "endpoint = \"https://otel.example.com\"\nheaders = { authorization = \"x\" }\n";
        assert_eq!(refused(auth, &token, &none), both);
        assert_eq!(refused(file, &token, &vars(None, Some("AUTHORIZATION=x"))), both);
        assert!(at(auth, &Env::default(), &none).is_ok());
        assert_eq!(
            format!("{:?}", vars(Some("http://u:pw-zzqq@c:1"), Some("a=hv-zzqq")).otel_env).matches("zzqq").count(),
            0
        );
        assert!(refused("token = \"x\"\n", &Env::default(), &none).contains("unknown field"));
    }

    /// A setting that is one of a few words lists them when it is given anything else, and does not repeat the
    /// value.
    #[test]
    fn word_settings_list_their_words() {
        for (section, key, wanted, good) in [
            ("signup", "mode", "wanted \"invite\", \"organizations\", or \"open\"", ["invite", "open"]),
            ("otel", "incoming_traceparent", "wanted \"ignore\" or \"respect\"", ["ignore", "respect"]),
            ("pages", "theme", "wanted \"auto\", \"light\", or \"dark\"", ["light", "dark"]),
        ] {
            for bad in ["true", "1", "\"zzqq\"", "\"\"", "[\"open\"]", "{ open = true }", "\"Open\"", "\"domains\""] {
                let text = format!("{MIN}[{section}]\n{key} = {bad}\n");
                let e = Config::parse(&text, Path::new("nauth.toml"), &Env::default()).unwrap_err().to_string();
                assert_eq!(e, format!("nauth.toml line 9: {wanted}"), "{key} = {bad}");
            }
            for word in good {
                let text = format!("{MIN}[{section}]\n{key} = \"{word}\"\n");
                assert!(Config::parse(&text, Path::new("nauth.toml"), &Env::default()).is_ok(), "{key} = {word}");
            }
        }
    }

    /// `login.github.read_orgs` is `off` unless the file says `all` or `public`, and `signup.github_orgs` needs
    /// one of those and the `organizations` mode.
    #[test]
    fn github_orgs_settings() {
        let env = Env::from_map(BTreeMap::from([
            ("NAUTH_GOOGLE_CLIENT_SECRET".to_string(), "g".repeat(8)),
            ("NAUTH_GITHUB_CLIENT_SECRET".to_string(), "h".repeat(8)),
        ]));
        let parse = |text: &str| Config::parse(&format!("{MIN}\n{text}"), Path::new("nauth.toml"), &env);
        let shown = |c: &Config, name: &str| c.setup().into_iter().find(|s| s.name == name).map(|s| s.value);
        let github = "[login.github]\nclient_id = \"gh\"\n";
        let c = parse(github).unwrap();
        assert!(c.github.as_ref().unwrap().read_orgs == ReadOrgs::Off && c.signup_github_orgs.is_empty());
        assert_eq!(shown(&c, "login.github.read_orgs").as_deref(), Some("off"));
        assert_eq!(shown(&c, "signup.github_orgs"), None);
        let orgs = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"pydantic\"]\n";
        for (value, want) in [("off", ReadOrgs::Off), ("public", ReadOrgs::Public), ("all", ReadOrgs::All)] {
            let text = format!("{github}read_orgs = \"{value}\"\n");
            let c = parse(&text).unwrap();
            assert_eq!(c.github.as_ref().unwrap().read_orgs, want);
            assert_eq!(shown(&c, "login.github.read_orgs").as_deref(), Some(value));
            // either way of reading the organizations is enough for signup.github_orgs
            assert_eq!(parse(&format!("{orgs}{text}")).is_ok(), want != ReadOrgs::Off, "{value}");
        }
        // the setting is one of the three words: not a boolean, another case, or the name it had before
        let wanted = "nauth.toml line 11: wanted \"off\", \"all\", or \"public\"";
        for bad in ["true", "\"All\"", "\"\"", "1", "[\"all\"]", "{ all = true }"] {
            let e = parse(&format!("{github}read_orgs = {bad}\n")).unwrap_err().to_string();
            assert_eq!(e, wanted, "{bad}");
        }
        assert!(parse(&format!("{github}read_org = true\n")).unwrap_err().to_string().contains("unknown field"));
        let on = format!("{github}read_orgs = \"all\"\n");

        let c =
            parse(&format!("[signup]\nmode = \"organizations\"\ngithub_orgs = [\"Pydantic\", \"a-b\"]\n{on}")).unwrap();
        assert_eq!(c.signup_github_orgs, ["pydantic", "a-b"]);
        assert_eq!(shown(&c, "signup.github_orgs").as_deref(), Some("pydantic, a-b"));
        // the organizations are named to a person who is refused only when the file says so
        assert_eq!(shown(&c, "signup.show_organizations").as_deref(), Some("false"));
        let c = parse(&format!("{orgs}show_organizations = true\n{on}")).unwrap();
        assert!(c.signup_show_organizations);
        assert_eq!(shown(&c, "signup.show_organizations").as_deref(), Some("true"));

        let refused = |text: &str| parse(text).unwrap_err().to_string();
        assert_eq!(
            refused("[signup]\nshow_organizations = true\n"),
            "signup.show_organizations needs signup.github_orgs"
        );
        let needs = "signup.github_orgs needs [login.github] with read_orgs = \"all\" or \"public\"";
        assert_eq!(refused(orgs), needs);
        assert_eq!(refused(&format!("{orgs}{github}")), needs);
        assert_eq!(refused(&format!("{orgs}{github}read_orgs = \"off\"\n")), needs);
        for mode in ["invite", "open"] {
            let text = format!("[signup]\nmode = \"{mode}\"\ngithub_orgs = [\"pydantic\"]\n{on}");
            assert_eq!(refused(&text), "signup.github_orgs only applies to signup.mode = \"organizations\"");
        }
        assert_eq!(
            refused("[signup]\nmode = \"organizations\"\n"),
            "signup.mode = \"organizations\" needs signup.google_domains or signup.github_orgs"
        );
        for bad in ["", "-a", "a-", "a b", "a/b", "a.b", &"a".repeat(40)] {
            let text = format!("[signup]\nmode = \"organizations\"\ngithub_orgs = [\"{bad}\"]\n{on}");
            assert!(refused(&text).starts_with("signup.github_orgs: "), "{bad:?}");
        }
        assert!(
            parse(&format!("[signup]\nmode = \"organizations\"\ngithub_orgs = [\"{}\"]\n{on}", "a".repeat(39))).is_ok()
        );
        let google = "[login.google]\nclient_id = \"abc\"\nread_orgs = \"all\"\n";
        assert_eq!(refused(google), "login.google has no read_orgs: only login.github does");
    }

    #[test]
    fn store_options_from_env() {
        let env = Env::from_map(BTreeMap::from([("NAUTH_STORE_ACCESS_KEY_ID".into(), "AK".into())]));
        let c = Config::parse(MIN, Path::new("nauth.toml"), &env).unwrap();
        assert_eq!(c.store_options, vec![("access_key_id".to_string(), "AK".to_string())]);
        // store.url is not a secret that a variable replaces: it stays in the listing beside a variable of that name
        let env = Env::from_map(BTreeMap::from([("NAUTH_STORE_URL".into(), "x".into())]));
        let listed = setup_unchecked(MIN, &env, &Overrides::default());
        assert!(listed.iter().any(|s| s.name == "store.url" && s.value == "memory://"), "{listed:?}");
    }

    #[test]
    fn access_with_a_query_or_fragment_refused() {
        for p in ["open:/a?x=1", "open:/a#b"] {
            let text = format!("[site]\nurl = \"https://a.example\"\naccess = [{p:?}]\n[store]\nurl = \"memory://\"\n");
            let e = Config::parse(&text, Path::new("nauth.toml"), &Env::from_map(BTreeMap::new())).unwrap_err();
            assert!(e.to_string().contains("no query or fragment"), "{e}");
        }
    }

    /// With no file the text is empty, and every setting is its default.
    #[test]
    fn no_file_is_every_default() {
        let at = |text: &str, over: &Overrides| {
            Config::parse_with(text, Path::new("/srv/app/nauth.toml"), &Env::default(), over)
        };
        let c = at("", &Overrides::default()).unwrap();
        assert_eq!(
            (c.site.origin.as_str(), c.site.host.as_str(), c.site.https),
            ("http://localhost:8080", "localhost:8080", false)
        );
        assert_eq!(c.listen, SocketAddr::from(([0, 0, 0, 0], 8080)));
        // beside the file, or in the working directory, which the command line gives as the file's directory
        assert_eq!(c.store_url, "file:///srv/app/nauth-store");
        assert!(c.upstream.is_none() && c.google.is_none() && c.github.is_none());
        assert_eq!(c.signup_mode, SignupMode::Invite);
        let set: Vec<String> = c.setup().into_iter().filter(|s| s.set).map(|s| s.name).collect();
        assert_eq!(set, Vec::<String>::new());

        // the site is on the port nauth listens on, wherever the port comes from
        let origin = |text: &str, over: Overrides| at(text, &over).map(|c| c.site.origin).map_err(|e| e.to_string());
        let none = Overrides::default;
        assert_eq!(origin("", Overrides { port: Some(9000), ..none() }).unwrap(), "http://localhost:9000");
        assert_eq!(origin("", Overrides { env_port: Some("3000".into()), ..none() }).unwrap(), "http://localhost:3000");
        assert_eq!(origin("", Overrides { port: Some(80), ..none() }).unwrap(), "http://localhost");
        assert_eq!(origin("[site]\nlisten = \"127.0.0.1:7000\"\n", none()).unwrap(), "http://localhost:7000");
        let any_port = Overrides { listen: Some(([127, 0, 0, 1], 0).into()), ..none() };
        assert!(origin("", any_port).unwrap_err().contains("site.url is not set"));
        // a file may leave out either one
        let c = at("[site]\nurl = \"https://app.example.com\"\n", &none()).unwrap();
        assert_eq!(
            (c.site.origin.as_str(), c.store_url.as_str()),
            ("https://app.example.com", "file:///srv/app/nauth-store")
        );
        let c = at("[store]\nurl = \"memory://\"\n", &none()).unwrap();
        assert_eq!((c.site.origin.as_str(), c.store_url.as_str()), ("http://localhost:8080", "memory://"));
    }

    #[test]
    fn site_url_and_store_from_the_command_line() {
        let over = Overrides {
            site_url: Some("https://b.example".into()),
            store: Some("s3://user:hunter2@bucket/b".into()),
            ..Overrides::default()
        };
        // in place of the file's, and with no file
        for text in [MIN, ""] {
            let c = Config::parse_with(text, Path::new("nauth.toml"), &Env::default(), &over).unwrap();
            assert_eq!((c.site.origin.as_str(), c.site.https), ("https://b.example", true));
            assert_eq!(c.store_url, "s3://user:hunter2@bucket/b");
            let setup = c.setup();
            for (name, value) in [("site.url", "https://b.example"), ("store.url", "s3://user:***@bucket/b")] {
                let s = setup.iter().find(|s| s.name == name).unwrap();
                assert_eq!((s.value.as_str(), s.set), (value, true), "{name}");
            }
            let unchecked = setup_unchecked(text, &Env::default(), &over);
            assert!(unchecked.iter().any(|s| s.name == "site.url" && s.value == "https://b.example"), "{unchecked:?}");
            assert!(unchecked.iter().any(|s| s.name == "store.url" && s.value == "s3://user:***@bucket/b"));
            assert!(!format!("{unchecked:?}{setup:?}").contains("hunter2"));
        }
        // checked as site.url in the file is
        for bad in ["ftp://b.example", "https://b.example/path", "https://user:pw@b.example", "b.example"] {
            let over = Overrides { site_url: Some(bad.into()), ..Overrides::default() };
            assert!(Config::parse_with(MIN, Path::new("nauth.toml"), &Env::default(), &over).is_err(), "{bad}");
        }
        let over = Overrides { store: Some("not a url".into()), ..Overrides::default() };
        assert!(Config::parse_with(MIN, Path::new("nauth.toml"), &Env::default(), &over).is_err());
    }

    #[test]
    fn relative_store_directories() {
        let base = Path::new("/srv/app");
        for (url, want) in [
            ("file://data", "file:///srv/app/data"),
            ("file://./data", "file:///srv/app/./data"),
            ("file:///var/lib/nauth", "file:///var/lib/nauth"),
            ("memory://", "memory://"),
            ("s3://bucket/nauth", "s3://bucket/nauth"),
        ] {
            assert_eq!(under_dir(url.into(), base), want);
        }
        // --store is not resolved against the file: the command line has done it against the working directory
        let over = Overrides { store: Some("file:///cwd/data".into()), ..Overrides::default() };
        let c = Config::parse_with(MIN, Path::new("/srv/app/nauth.toml"), &Env::default(), &over).unwrap();
        assert_eq!(c.store_url, "file:///cwd/data");
        let text = MIN.replace("memory://", "file://data");
        let c = Config::parse(&text, Path::new("/srv/app/nauth.toml"), &Env::default()).unwrap();
        assert_eq!(c.store_url, "file:///srv/app/data");
    }

    #[test]
    fn tls_settings() {
        let parse = |site: &str, tls: &str| {
            let text = format!("{}\n[tls]\n{tls}\n", MIN.replace("https://app.example.com", site));
            Config::parse(&text, Path::new("nauth.toml"), &Env::default())
        };
        let site = "https://app.example.com";
        // off unless asked for
        assert_eq!(parse(site, "").unwrap().tls, None);
        assert_eq!(parse(site, "acme = false").unwrap().tls, None);
        let setup = |c: &Config| c.setup().into_iter().filter(|s| s.name.starts_with("tls.")).collect::<Vec<_>>();
        let off = setup(&parse(site, "").unwrap());
        assert_eq!(off.len(), 1);
        assert_eq!((off[0].name.as_str(), off[0].value.as_str(), off[0].set), ("tls.acme", "false", false));

        let defaults = parse(site, "acme = true").unwrap();
        let want = Tls {
            host: "app.example.com".into(),
            directory: "https://acme-v02.api.letsencrypt.org/directory".into(),
            contact: None,
            redirect_listen: ([0, 0, 0, 0], 80).into(),
            check: Duration::from_hours(6),
        };
        assert_eq!(defaults.tls, Some(want));
        let listed: Vec<(String, String, bool)> =
            setup(&defaults).into_iter().map(|s| (s.name, s.value, s.set)).collect();
        let row = |name: &str, value: &str, set: bool| (name.to_string(), value.to_string(), set);
        assert_eq!(
            listed,
            [
                row("tls.acme", "true", true),
                row("tls.directory", "https://acme-v02.api.letsencrypt.org/directory", false),
                row("tls.contact", NOT_SET, false),
                row("tls.redirect_listen", "0.0.0.0:80", false),
                row("tls.check", "6h", false),
            ]
        );

        let all = "acme = true\ndirectory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\n\
                   contact = \" Ops@Example.com\"\nredirect_listen = \"127.0.0.1:8081\"\ncheck = \"1h\"";
        let want = Tls {
            host: "app.example.com".into(),
            directory: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
            contact: Some("ops@example.com".into()),
            redirect_listen: ([127, 0, 0, 1], 8081).into(),
            check: Duration::from_secs(3600),
        };
        assert_eq!(parse("https://App.Example.com:8443", all).unwrap().tls, Some(want));
        // the plain listener is on the address nauth listens on, unless set
        let local = MIN.replace("[upstream]", "listen = \"127.0.0.1:8443\"\n[upstream]") + "[tls]\nacme = true\n";
        let config = Config::parse(&local, Path::new("nauth.toml"), &Env::default()).unwrap();
        assert_eq!(config.tls.unwrap().redirect_listen, SocketAddr::from(([127, 0, 0, 1], 80)));
        // a test authority on loopback may be plain HTTP
        for directory in ["http://127.0.0.1:14000/dir", "http://localhost:14000/dir", "http://[::1]:14000/dir"] {
            let tls = parse(site, &format!("acme = true\ndirectory = \"{directory}\"")).unwrap().tls.unwrap();
            assert_eq!(tls.directory, directory);
        }

        let refused = |site: &str, tls: &str, why: &str| {
            let e = parse(site, tls).err().unwrap_or_else(|| panic!("{site} {tls:?} is accepted")).to_string();
            assert!(e.contains(why), "{site} {tls:?}: {e}");
        };
        // the other settings mean nothing without acme
        for other in ["directory = \"https://ca.example/dir\"", "contact = \"a@b.example\"", "check = \"1h\""] {
            refused(site, other, "need acme = true");
            refused(site, &format!("acme = false\n{other}"), "need acme = true");
        }
        refused(site, "redirect_listen = \"0.0.0.0:80\"", "need acme = true");
        // an authority issues for a DNS name, served over HTTPS
        refused("http://app.example.com", "acme = true", "site.url to be https");
        for no_name in ["https://127.0.0.1", "https://[::1]", "https://localhost", "https://intranet:8443"] {
            refused(no_name, "acme = true", "DNS name");
        }
        for directory in ["http://ca.example/dir", "http://127.0.0.1.example/dir", "ftp://127.0.0.1/dir"] {
            refused(site, &format!("acme = true\ndirectory = \"{directory}\""), "tls.directory must be https");
        }
        refused(site, "acme = true\ndirectory = \"directory\"", "tls.directory");
        refused(site, "acme = true\ncontact = \"nobody\"", "tls.contact");
        refused(site, "acme = true\nredirect_listen = \"localhost\"", "tls.redirect_listen");
        refused(site, "acme = true\nredirect_listen = \"0.0.0.0:8080\"", "must not be the address");
        refused(site, "acme = true\ncheck = \"0s\"", "more than zero");
        refused(site, "acme = true\nkey = \"key.pem\"", "unknown field");
    }
}
