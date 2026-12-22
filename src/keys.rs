//! The format of every credential nauth issues: `nauth_<kind>_<id><secret>`.
//!
//! This module generates a key, parses one a client presents, and gives the store path of its record.
//! The id is 32 letters and digits and the secret the 43 after them, with nothing between: both lengths are
//! fixed. The kind is the only part with its own separator.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

pub use crate::crypto::ID_LEN;
use crate::crypto::{CryptoError, Secrets, TOKEN_LEN, random_bytes, random_token};

/// the letters and digits of [`random_token`]
pub const SECRET_LEN: usize = TOKEN_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Session,
    Token,
    Access,
    Refresh,
    Code,
    Link,
    /// an OAuth client secret; the client's record is `clients/<client_id>.json`
    Secret,
}

impl Kind {
    pub const ALL: [Kind; 7] =
        [Kind::Session, Kind::Token, Kind::Access, Kind::Refresh, Kind::Code, Kind::Link, Kind::Secret];

    /// The kind as written in a key and in store paths, such as `session`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Session => "session",
            Kind::Token => "token",
            Kind::Access => "access",
            Kind::Refresh => "refresh",
            Kind::Code => "code",
            Kind::Link => "link",
            Kind::Secret => "secret",
        }
    }

    /// The kind with that name, or `None`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A key as presented: its kind, its id (which names the record) and its secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub kind: Kind,
    pub id: String,
    pub secret: Zeroizing<String>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key(nauth_{}_{}<redacted>)", self.kind, self.id)
    }
}

/// Whether `s` has the form of a key's secret: [`SECRET_LEN`] letters and digits. The secret is compared as
/// text ([`Secrets::verify_secret`]), so each string is one secret.
fn secret_form(s: &str) -> bool {
    s.len() == SECRET_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A random id for something never looked up from a request (a JWT id, a key id, a refresh chain): 16
/// bytes, base64url.
pub fn random_id() -> Result<String, CryptoError> {
    Ok(B64.encode(random_bytes::<16>()?))
}

impl Key {
    /// A new key with a random id and secret from the operating system's random source. Nothing else makes keys.
    pub fn generate(kind: Kind, secrets: &Secrets) -> Result<Self, CryptoError> {
        let id = secrets.new_id(kind.as_str())?;
        Ok(Self { kind, id, secret: Zeroizing::new(random_token()?) })
    }

    /// Parses a presented key. Anything not exactly in nauth's format is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("nauth_")?;
        let (kind, rest) = rest.split_once('_')?;
        let kind = Kind::parse(kind)?;
        // the id and the secret are both of fixed length, and ASCII, so the split is between characters
        if rest.len() != ID_LEN + SECRET_LEN || !rest.is_ascii() {
            return None;
        }
        let (id, secret) = rest.split_at(ID_LEN);
        (valid_id(id) && secret_form(secret)).then(|| Self {
            kind,
            id: id.to_string(),
            secret: Zeroizing::new(secret.to_string()),
        })
    }

    /// The full key, to be shown once.
    pub fn reveal(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("nauth_{}_{}{}", self.kind, self.id, self.secret.as_str()))
    }

    /// The store path of the key's record.
    pub fn path(&self) -> String {
        record_path(self.kind, &self.id)
    }
}

/// The store path of a credential's record: `cred/<kind>/<id>.json`.
pub fn record_path(kind: Kind, id: &str) -> String {
    format!("cred/{kind}/{id}.json")
}

/// Whether a string is a valid key id (so it can safely name an object).
pub fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric())
}
