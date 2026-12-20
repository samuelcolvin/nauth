//! The one shape every credential has: `nauth_<kind>_<id>.<secret>` (plan section 5).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, random_bytes};

/// base64url of 16 bytes
pub const ID_LEN: usize = 22;
/// base64url of 32 bytes
pub const SECRET_LEN: usize = 43;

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
        write!(f, "Key(nauth_{}_{}.<redacted>)", self.kind, self.id)
    }
}

fn is_b64url(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A new random id: 16 bytes, base64url.
pub fn new_id() -> Result<String, CryptoError> {
    Ok(B64.encode(random_bytes::<16>()?))
}

impl Key {
    /// A new key with a random id and secret from the operating system's random source. Nothing else makes keys.
    pub fn generate(kind: Kind) -> Result<Self, CryptoError> {
        Ok(Self { kind, id: new_id()?, secret: Zeroizing::new(B64.encode(random_bytes::<32>()?)) })
    }

    /// Parses a presented key. Anything not exactly in nauth's format is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("nauth_")?;
        let (kind, rest) = rest.split_once('_')?;
        let kind = Kind::parse(kind)?;
        let (id, secret) = rest.split_once('.')?;
        if id.len() != ID_LEN || secret.len() != SECRET_LEN || !is_b64url(id) || !is_b64url(secret) {
            return None;
        }
        // reject non-canonical base64 (stray bits in the last character), so one key has one spelling
        if B64.decode(id).ok()?.len() != 16 || B64.decode(secret).ok()?.len() != 32 {
            return None;
        }
        if B64.encode(B64.decode(id).ok()?) != id || B64.encode(B64.decode(secret).ok()?) != secret {
            return None;
        }
        Some(Self { kind, id: id.to_string(), secret: Zeroizing::new(secret.to_string()) })
    }

    /// The full key, to be shown once.
    pub fn reveal(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("nauth_{}_{}.{}", self.kind, self.id, self.secret.as_str()))
    }

    /// The store path of the key's record.
    pub fn path(&self) -> String {
        record_path(self.kind, &self.id)
    }
}

pub fn record_path(kind: Kind, id: &str) -> String {
    format!("cred/{kind}/{id}.json")
}

/// Whether a string is a valid key id (so it can safely name an object).
pub fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN && is_b64url(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for kind in Kind::ALL {
            let k = Key::generate(kind).unwrap();
            let s = k.reveal();
            assert!(s.starts_with(&format!("nauth_{kind}_")));
            let p = Key::parse(&s).unwrap();
            assert_eq!(p, k);
            assert_eq!(p.path(), format!("cred/{kind}/{}.json", k.id));
        }
    }

    #[test]
    fn refused() {
        let good = Key::generate(Kind::Token).unwrap().reveal().to_string();
        assert!(Key::parse(&good).is_some());
        let bad = [
            String::new(),
            "nauth_".into(),
            good.replace("nauth_token_", "nauth_bogus_"),
            good.replace("nauth_", "nouth_"),
            good.replace('.', "_"),
            format!("{good}x"),
            good[..good.len() - 1].to_string(),
            format!(" {good}"),
            good.replacen('_', "+", 3),
        ];
        for b in bad {
            assert!(Key::parse(&b).is_none(), "{b:?}");
        }
    }

    #[test]
    fn non_canonical_refused() {
        let k = Key::generate(Kind::Token).unwrap();
        // the last char of a 16-byte base64url id carries 2 unused bits; flip them
        let mut id = k.id.clone().into_bytes();
        let last = id[ID_LEN - 1];
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let pos = alphabet.iter().position(|&c| c == last).unwrap();
        id[ID_LEN - 1] = alphabet[(pos & !3) | ((pos + 1) & 3)];
        let s = format!("nauth_token_{}.{}", String::from_utf8(id).unwrap(), k.secret.as_str());
        assert!(Key::parse(&s).is_none());
    }

    #[test]
    fn debug_redacts() {
        let k = Key::generate(Kind::Session).unwrap();
        assert!(!format!("{k:?}").contains(k.secret.as_str()));
    }
}
