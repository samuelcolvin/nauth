//! The format of every credential nauth issues: `nauth_<kind>_<id><secret>`.
//!
//! This module generates a key, parses one a client presents, and gives the store path of its record. The secret is the
//! last 43 letters and digits, and the id the ones before it, with nothing between. A token's, a link's or an admin
//! token's id is 32 characters and names the key's own record. A session is kept in its user's record and the codes and
//! tokens of an OAuth grant in the grant's, so their ids begin with the owner: the user's id in 22 characters, or the
//! grant's id in 32. The kind is the only part with its own separator.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

pub use crate::crypto::ID_LEN;
use crate::crypto::{
    CryptoError, Secrets, TOKEN_LEN, UUID_TEXT_LEN, random_bytes, random_token, uuid_from_text, uuid_text,
};
use crate::gateway::model::{GRANT_KIND, Grant, User};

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
    /// an access token for the admin API, which the proxy never accepts
    Admin,
    /// an OAuth client secret; the client's record is `clients/<client_id>.json`
    Secret,
}

impl Kind {
    pub const ALL: [Kind; 8] =
        [Kind::Session, Kind::Token, Kind::Access, Kind::Refresh, Kind::Code, Kind::Link, Kind::Admin, Kind::Secret];

    /// The kind as written in a key and in store paths, such as `session`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Session => "session",
            Kind::Token => "token",
            Kind::Access => "access",
            Kind::Refresh => "refresh",
            Kind::Code => "code",
            Kind::Link => "link",
            Kind::Admin => "admin",
            Kind::Secret => "secret",
        }
    }

    /// The kind with that name, or `None`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// How many characters at the start of an id name the owner whose record holds the key; 0 for a kind whose keys
    /// have records of their own.
    fn owner_len(self) -> usize {
        match self {
            Kind::Session => UUID_TEXT_LEN,
            Kind::Access | Kind::Refresh | Kind::Code => ID_LEN,
            Kind::Token | Kind::Link | Kind::Admin | Kind::Secret => 0,
        }
    }

    /// What the tag in an id is made for: the kind, and the owner when the id names one.
    fn tagged(self, owner: &str) -> String {
        if owner.is_empty() { self.as_str().to_string() } else { format!("{self}:{owner}") }
    }

    /// Whether this `NAUTH_SECRET` issued `id` for this kind, and for the owner that it names. False for the id of a
    /// refresh token, which only [`Key::issued`] can check.
    pub fn issued(self, secrets: &Secrets, id: &str) -> bool {
        id.is_ascii()
            && id
                .split_at_checked(self.owner_len())
                .is_some_and(|(owner, own)| secrets.id_issued(&self.tagged(owner), own))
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
        // the owner names the record; the key's own id in it is left out
        let shown = match self.kind.owner_len() {
            0 => self.id.as_str(),
            // checked, because the fields are public
            len => self.id.get(..len).unwrap_or_default(),
        };
        write!(f, "Key(nauth_{}_{shown}<redacted>)", self.kind)
    }
}

/// What the tag in a new key's id is made for: [`Kind::tagged`], and for a refresh token its secret too. A grant's
/// record holds only the refresh token that works, so the tag is how nauth knows that one used before is genuine.
fn tagged_with(kind: Kind, owner: &str, secret: &str) -> Zeroizing<String> {
    let tagged = kind.tagged(owner);
    Zeroizing::new(if kind == Kind::Refresh { format!("{tagged}:{secret}") } else { tagged })
}

/// Whether `s` has the form of a key's secret: [`SECRET_LEN`] letters and digits. The secret is compared as
/// text ([`Secrets::verify_secret`]), so each string is one secret.
fn secret_form(s: &str) -> bool {
    s.len() == SECRET_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A random id for something never looked up from a request (a JWT id, a key id): 16 bytes,
/// base64url.
pub fn random_id() -> Result<String, CryptoError> {
    Ok(B64.encode(random_bytes::<16>()?))
}

impl Key {
    /// A new key with a random id and secret from the operating system's random source. Its owner, for a kind that has
    /// one, is made up. Only this and [`Key::generate_for`] make keys.
    pub fn generate(kind: Kind, secrets: &Secrets) -> Result<Self, CryptoError> {
        let owner = match kind.owner_len() {
            0 => String::new(),
            UUID_TEXT_LEN => uuid_text(uuid::Uuid::now_v7()),
            _ => secrets.new_id(GRANT_KIND)?,
        };
        Self::generate_for(kind, &owner, secrets)
    }

    /// A new key that is kept in the record of `owner`: [`Key::owner`] of the new key.
    pub fn generate_for(kind: Kind, owner: &str, secrets: &Secrets) -> Result<Self, CryptoError> {
        let secret = Zeroizing::new(random_token()?);
        let own = secrets.new_id(&tagged_with(kind, owner, &secret))?;
        Ok(Self { kind, id: format!("{owner}{own}"), secret })
    }

    /// A new session key for a user. `None` when the user's id is not a UUID, which nauth never makes.
    pub fn for_session(user_id: &str, secrets: &Secrets) -> Result<Option<Self>, CryptoError> {
        let owner = uuid::Uuid::parse_str(user_id).ok().map(uuid_text);
        owner.map(|owner| Self::generate_for(Kind::Session, &owner, secrets)).transpose()
    }

    /// The part of the id that names the owner; empty for a key with a record of its own.
    pub fn owner(&self) -> &str {
        &self.id[..self.kind.owner_len()]
    }

    /// The part of the id that names the key in its owner's record.
    pub fn own_id(&self) -> &str {
        &self.id[self.kind.owner_len()..]
    }

    /// Whether this `NAUTH_SECRET` issued the key's id. The secret is checked only for a refresh token, whose id was
    /// issued for its secret.
    pub fn issued(&self, secrets: &Secrets) -> bool {
        if self.kind == Kind::Refresh {
            self.id.is_ascii()
                && self
                    .id
                    .split_at_checked(self.kind.owner_len())
                    .is_some_and(|(owner, own)| secrets.id_issued(&tagged_with(self.kind, owner, &self.secret), own))
        } else {
            self.kind.issued(secrets, &self.id)
        }
    }

    /// Parses a presented key. Anything not exactly in nauth's format is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("nauth_")?;
        let (kind, rest) = rest.split_once('_')?;
        let kind = Kind::parse(kind)?;
        // the id and the secret are both of fixed length, and ASCII, so the split is between characters
        let id_len = kind.owner_len() + ID_LEN;
        if rest.len() != id_len + SECRET_LEN || !rest.is_ascii() {
            return None;
        }
        let (id, secret) = rest.split_at(id_len);
        (id.bytes().all(|b| b.is_ascii_alphanumeric()) && secret_form(secret)).then(|| Self {
            kind,
            id: id.to_string(),
            secret: Zeroizing::new(secret.to_string()),
        })
    }

    /// The full key, to be shown once.
    pub fn reveal(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("nauth_{}_{}{}", self.kind, self.id, self.secret.as_str()))
    }

    /// The store path of the record that holds the key.
    pub fn path(&self) -> String {
        record_path(self.kind, &self.id)
    }
}

/// The user whose session has this id. `None` for an id that names none.
pub fn session_user(id: &str) -> Option<String> {
    id.get(..UUID_TEXT_LEN).and_then(uuid_from_text).map(|id| id.to_string())
}

/// The store path of the record that holds a key: the user's for a session, the grant's for an OAuth code or token, and
/// `cred/<kind>/<id>.json` for the others.
pub fn record_path(kind: Kind, id: &str) -> String {
    match kind {
        // an id that nauth issued always names a user
        Kind::Session => User::path(&session_user(id).unwrap_or_default()),
        Kind::Access | Kind::Refresh | Kind::Code => Grant::path(id.get(..ID_LEN).unwrap_or_default()),
        Kind::Token | Kind::Link | Kind::Admin | Kind::Secret => format!("cred/{kind}/{id}.json"),
    }
}

/// Whether a string is a valid key id (so it can safely name an object).
pub fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric())
}
