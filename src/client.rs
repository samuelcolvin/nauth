//! The CLI's side of the admin API: the admin key file, and the requests that the CLI makes with it.
//!
//! `nauth admins add` writes a [`KeyFile`]. [`Client::connect`] reads one and gets an access token with an assertion
//! that its private key signs, [`Client::send`] makes the requests, and [`Client::close`] revokes the token.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize as _, Zeroizing};

use crate::assertion::{self, PrivateKey};
use crate::outbound::Http;
use crate::table::printable;

/// The key file when `--key-file` is not given, in the working directory.
pub const DEFAULT_KEY_FILE: &str = "nauth_key.json";

/// The most records that the API gives at once, which `--all` asks for.
const MOST: &str = "500";

#[derive(Debug, thiserror::Error)]
#[error("{text}")]
pub struct ClientError {
    text: String,
    /// the request was to change something, and the server may have done it
    pub may_have_changed: bool,
}

impl ClientError {
    /// This error, for a request that may have changed something if `may`.
    fn after_change(self, may: bool) -> Self {
        Self { may_have_changed: may, ..self }
    }
}

/// Any text as a [`ClientError`].
fn fail(text: impl Into<String>) -> ClientError {
    ClientError { text: text.into(), may_have_changed: false }
}

/// An admin's credential, and where to use it. The key works until the admin is removed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    /// the site's origin. nauth answers no other host, so this cannot be an internal address.
    pub url: String,
    /// the prefix of the token and revocation endpoints, which depends on `paths.login`
    pub oauth_path: String,
    /// `paths.admin`
    pub admin_path: String,
    /// the admin's name, for people
    pub name: String,
    pub client_id: String,
    /// PKCS#8 PEM, which is not sent anywhere
    pub private_key: String,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyFile({} at {})", self.client_id, self.url)
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        // mutants-equivalent: `drop with ()` nothing reads the memory of a dropped key
        self.private_key.zeroize();
    }
}

/// Whether an admin's access token may be sent to `url`, which must be an origin: over `https`, or `http` to this
/// machine.
/// Returns whether it is `http`.
pub fn check_origin(url: &str) -> Result<bool, ClientError> {
    let parsed = url::Url::parse(url).map_err(|e| fail(format!("the url {url:?}: {e}")))?;
    let local = match parsed.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    // the origin written out has no path, query or credentials, so nothing in `url` is dropped or read differently
    if parsed.origin().ascii_serialization() != url {
        Err(fail(format!("the url {url:?} must be an origin such as https://app.example.com")))
    } else if parsed.scheme() == "https" || (parsed.scheme() == "http" && local) {
        Ok(parsed.scheme() == "http")
    } else {
        Err(fail(format!("the url {url:?} must be https, because an admin's access token is sent to it")))
    }
}

impl KeyFile {
    /// Reads and checks a key file, and warns on stderr when others on this machine can read it.
    fn read(path: &Path) -> Result<(Self, PrivateKey), ClientError> {
        let shown = path.display();
        let text = std::fs::read_to_string(path).map(Zeroizing::new).map_err(|e| {
            fail(if e.kind() == std::io::ErrorKind::NotFound {
                format!(
                    "there is no admin key at {shown}; create one with `nauth admins add NAME` where nauth's store and \
                     NAUTH_SECRET are, or give its path with --key-file"
                )
            } else {
                format!("cannot read {shown}: {e}")
            })
        })?;
        // the error of `serde_json` can quote a value, which may be the private key
        let key: Self = serde_json::from_str(&text).map_err(|e| {
            fail(format!("{shown} is not an admin key: line {}, column {} is not as expected", e.line(), e.column()))
        })?;
        let private =
            PrivateKey::from_pem(&key.private_key).map_err(|e| fail(format!("{shown}: private_key is {e}")))?;
        check_origin(&key.url).map_err(|e| fail(format!("{shown}: {e}")))?;
        for prefix in [&key.oauth_path, &key.admin_path] {
            // without this, a path such as `@example.com` would make the host a part of the URL's credentials
            if crate::path::check(prefix).is_err() || prefix.contains(['?', '#']) {
                return Err(fail(format!("{shown}: {prefix:?} is not a path")));
            }
        }
        if readable_by_others(path) {
            crate::cli::err(&format!(
                "warning: others on this machine can read {shown}, which holds an admin's key; run chmod 600 on it"
            ));
        }
        Ok((key, private))
    }
}

/// Whether the file's mode lets its group or everyone read it.
fn readable_by_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o044 != 0)
}

/// A new, empty file for a private key, readable by its owner only. [`NewKeyFile::write`] fills it.
/// It is made before the client, so that no client is created whose key cannot be kept.
pub struct NewKeyFile {
    path: PathBuf,
    file: std::fs::File,
}

impl NewKeyFile {
    /// Creates the file. An error if anything is at `path`, a dangling symbolic link included.
    pub fn create(path: &Path) -> Result<Self, ClientError> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let shown = path.display();
        let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| {
            fail(if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{shown} already exists and is not overwritten; give another path")
            } else {
                format!("cannot create {shown}: {e}")
            })
        })?;
        Ok(Self { path: path.to_path_buf(), file })
    }

    /// Writes an admin's key.
    pub fn write_key(&mut self, key: &KeyFile) -> Result<(), ClientError> {
        self.write(&Zeroizing::new(format!("{}\n", serde_json::to_string_pretty(key).unwrap_or_default())))
    }

    /// Writes `text`, and waits until it is on the disk.
    pub fn write(&mut self, text: &str) -> Result<(), ClientError> {
        let written = self.file.write_all(text.as_bytes()).and_then(|()| self.file.sync_all());
        written.map_err(|e| fail(format!("cannot write {}: {e}", self.path.display())))
    }

    /// Deletes the file, when no client was created for it.
    pub fn remove(self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            crate::cli::err(&format!("warning: cannot delete {}: {e}", self.path.display()));
        }
    }
}

/// A running nauth, as one admin.
pub struct Client {
    http: Http,
    key: KeyFile,
    private: PrivateKey,
    /// the key file's path, for messages
    file: String,
    token: Zeroizing<String>,
}

/// The answer of the token endpoint. A field that is not used here is ignored.
#[derive(Deserialize)]
struct Issued {
    access_token: String,
}

impl Client {
    /// Reads the key file and gets an access token with it.
    pub async fn connect(path: Option<&Path>) -> Result<Self, ClientError> {
        let path = path.unwrap_or(Path::new(DEFAULT_KEY_FILE));
        let (key, private) = KeyFile::read(path)?;
        // building a client without certificates panics
        crate::tls::check_system_store().map_err(fail)?;
        let client = crate::tls::admin_client(check_origin(&key.url)?).map_err(|e| fail(e.to_string()))?;
        let mut out = Self {
            http: Http::new(client, false),
            key,
            private,
            file: path.display().to_string(),
            token: Zeroizing::new(String::new()),
        };
        let (status, body) = out.oauth("token", &[("grant_type", "client_credentials")]).await?;
        let error = body["error"].as_str().map(str::to_string);
        out.token = match (serde_json::from_value::<Issued>(body), error.as_deref()) {
            (Ok(issued), None) if status == StatusCode::OK => Zeroizing::new(issued.access_token),
            (_, Some("invalid_client" | "unauthorized_client")) => {
                return Err(fail(format!(
                    "{} refused the key in {}; its admin may have been removed, or this machine's clock may be wrong",
                    out.key.url, out.file
                )));
            }
            (_, Some(error)) => return Err(fail(format!("{} gave no access token: {error:?}", out.key.url))),
            _ => return Err(out.unexpected(status)),
        };
        Ok(out)
    }

    /// Posts `form` to an OAuth endpoint with a new assertion, and returns the status and the JSON body. The assertion
    /// names the site that the key file does, so if that is another server, the real one refuses it.
    async fn oauth(&self, endpoint: &str, form: &[(&str, &str)]) -> Result<(StatusCode, Value), ClientError> {
        let url = format!("{}{}/{endpoint}", self.key.url, self.key.oauth_path);
        let signed = self.private.sign(&self.key.client_id, &self.key.url, crate::model::now()).map_err(fail)?;
        let client = [("client_assertion_type", assertion::TYPE), ("client_assertion", &signed)];
        let request = self.http.post(&url).form(&[form, &client].concat());
        self.answer(request, false).await
    }

    /// Sends a request, and returns the status and the JSON body, or null when the body is empty.
    ///
    /// # Arguments
    /// * `changes` - the request changes something, which an error without an answer then says may have happened
    async fn answer(
        &self,
        request: reqwest::RequestBuilder,
        changes: bool,
    ) -> Result<(StatusCode, Value), ClientError> {
        let lost = |e: &reqwest::Error| {
            let what = if e.is_timeout() { "did not answer in time".into() } else { crate::cli::root_cause(e) };
            // a connection that was never made carried no request
            let may = changes && !e.is_connect();
            let done = if may { "; the change may have been made, so check before trying again" } else { "" };
            fail(format!("{}: {what}{done}", self.key.url)).after_change(may)
        };
        let response = self.http.send(request, None).await.map_err(|e| lost(&e))?;
        let status = response.status();
        let body = response.bytes().await.map_err(|e| lost(&e))?;
        if body.is_empty() && status.is_success() {
            Ok((status, Value::Null))
        } else {
            serde_json::from_slice(&body)
                .map(|body| (status, body))
                .map_err(|_| self.unexpected(status).after_change(changes))
        }
    }

    /// The error for an answer that nauth's API does not give.
    fn unexpected(&self, status: StatusCode) -> ClientError {
        fail(format!(
            "{} answered {status}, and not as nauth's admin API does; check the url and paths in {}, and that the \
             server's version of nauth is not older than this one ({})",
            self.key.url,
            self.file,
            env!("CARGO_PKG_VERSION")
        ))
    }

    /// Calls the admin API and returns the JSON it answers with, or null for an answer without a body. An error that
    /// the API answers with is returned as its message.
    ///
    /// # Arguments
    /// * `path` - the path under `paths.admin`, such as `/users`
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let changes = method != Method::GET;
        let mut url = url::Url::parse(&format!("{}{}{path}", self.key.url, self.key.admin_path))
            .map_err(|e| fail(e.to_string()))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let request = self.http.request(method, url.as_str()).bearer_auth(self.token.as_str());
        let request = match body {
            Some(body) => request.json(body),
            None => request,
        };
        let (status, body) = self.answer(request, changes).await?;
        match body["error"].as_str() {
            _ if status.is_success() => Ok(body),
            // the server may be one that the admin did not mean to call
            Some(error) => Err(fail(printable(error)).after_change(changes && status.is_server_error())),
            None => Err(self.unexpected(status).after_change(changes)),
        }
    }

    /// Every record of a listing, from as many requests as it takes.
    pub async fn all(&self, path: &str, query: &[(&str, &str)]) -> Result<Vec<Value>, ClientError> {
        let mut out = Vec::new();
        // comes before every id
        let mut after = String::new();
        loop {
            let query = [query, &[("limit", MOST), ("after", &after)]].concat();
            let mut page = self.send(Method::GET, path, &query, None).await?;
            out.append(&mut items(&mut page).ok_or_else(|| self.unexpected(StatusCode::OK))?);
            match page["next"].as_str() {
                // an id that does not come later would repeat the same pages for ever
                // mutants-timeout: `next > after.as_str() with true` and `> with >=` repeat them
                Some(next) if next > after.as_str() => after = next.to_string(),
                Some(_) => return Err(self.unexpected(StatusCode::OK)),
                None => return Ok(out),
            }
        }
    }

    /// One page of a listing, with its number and how many there are.
    pub async fn page(
        &self,
        path: &str,
        query: &[(&str, &str)],
        number: u64,
    ) -> Result<(Vec<Value>, u64, u64), ClientError> {
        let number = number.to_string();
        let query = [query, &[("page", number.as_str())]].concat();
        let mut page = self.send(Method::GET, path, &query, None).await?;
        match (items(&mut page), page["page"].as_u64(), page["pages"].as_u64()) {
            (Some(items), Some(number), Some(pages)) => Ok((items, number, pages)),
            _ => Err(self.unexpected(StatusCode::OK)),
        }
    }

    /// Revokes the access token, which would otherwise work for an hour and stay in the store until the next sweep.
    /// A failure is a warning, since what the command did is done.
    pub async fn close(self) {
        let revoked = self.oauth("revoke", &[("token", self.token.as_str())]).await;
        let why = match revoked {
            Ok((StatusCode::OK, _)) => return,
            Ok((status, _)) => status.to_string(),
            Err(e) => e.to_string(),
        };
        crate::cli::err(&format!(
            "warning: the access token of this command was not revoked, and expires by itself: {why}"
        ));
    }
}

/// The `items` of a page, taken out of it.
fn items(page: &mut Value) -> Option<Vec<Value>> {
    match page.get_mut("items").map(Value::take) {
        Some(Value::Array(items)) => Some(items),
        _ => None,
    }
}

/// A JSON object of the `fields` that are not null, for the body of a request.
pub fn body(fields: &[(&str, Value)]) -> Value {
    fields.iter().filter(|(_, value)| !value.is_null()).fold(json!({}), |mut body, (name, value)| {
        body[*name] = value.clone();
        body
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_goes_to_https_or_this_machine() {
        for (url, plain) in [
            ("https://app.example.com", false),
            ("https://app.example.com:8443", false),
            ("http://localhost:8080", true),
            ("http://127.0.0.1:8080", true),
            ("http://[::1]:8080", true),
        ] {
            assert_eq!(check_origin(url).unwrap(), plain, "{url}");
        }
        for url in [
            "http://app.example.com",
            "http://10.0.0.1:8080",
            "http://localhost.example.com",
            "https://app.example.com/",
            "https://app.example.com/x",
            "https://app.example.com?x",
            "https://user:pw@app.example.com",
            "https://user@app.example.com",
            "ftp://localhost",
            "app.example.com",
            "",
        ] {
            assert!(check_origin(url).is_err(), "{url}");
        }
    }

    #[test]
    fn debug_hides_the_private_key() {
        let key = KeyFile {
            url: "https://app.example.com".into(),
            oauth_path: "/auth/login/oauth".into(),
            admin_path: "/auth/admin".into(),
            name: "ops".into(),
            client_id: "nauth_client_x".into(),
            private_key: "zzqq".into(),
        };
        assert_eq!(format!("{key:?}"), "KeyFile(nauth_client_x at https://app.example.com)");
    }

    #[test]
    fn a_body_leaves_out_what_is_not_set() {
        assert_eq!(body(&[("a", json!(1)), ("b", Value::Null), ("c", json!(false))]), json!({"a": 1, "c": false}));
    }
}
