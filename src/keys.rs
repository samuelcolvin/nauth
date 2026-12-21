//! The format of every credential nauth issues: `nauth_<kind>_<id>.<secret>`.
//!
//! This module generates a key, parses one a client presents, and gives the store path of its record.
//! The id is 24 bytes and the secret 32, both as unpadded base64url.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, ID_BYTES, Secrets, random_bytes};

/// base64url of 24 bytes: 16 random and an 8-byte tag (`Secrets::new_id`)
pub const ID_LEN: usize = 32;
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
        write!(f, "Key(nauth_{}_{}.<redacted>)", self.kind, self.id)
    }
}

/// Unpadded base64url of exactly `n` bytes, in its one canonical spelling: the decoder refuses other characters,
/// padding and stray bits in the last character.
fn canonical(s: &str, n: usize) -> bool {
    B64.decode(s).is_ok_and(|b| b.len() == n)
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
        Ok(Self { kind, id, secret: Zeroizing::new(B64.encode(random_bytes::<32>()?)) })
    }

    /// Parses a presented key. Anything not exactly in nauth's format is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("nauth_")?;
        let (kind, rest) = rest.split_once('_')?;
        let kind = Kind::parse(kind)?;
        let (id, secret) = rest.split_once('.')?;
        (canonical(id, ID_BYTES) && canonical(secret, 32)).then(|| Self {
            kind,
            id: id.to_string(),
            secret: Zeroizing::new(secret.to_string()),
        })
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

/// The store path of a credential's record: `cred/<kind>/<id>.json`.
pub fn record_path(kind: Kind, id: &str) -> String {
    format!("cred/{kind}/{id}.json")
}

/// Whether a string is a valid key id (so it can safely name an object).
pub fn valid_id(id: &str) -> bool {
    canonical(id, ID_BYTES)
}

// miri cannot call aws-lc, which is C, or open a socket
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;

    fn secrets() -> Secrets {
        Secrets::new(crate::cli::TEST_SECRET).unwrap()
    }

    #[test]
    fn ids() {
        let s = secrets();
        let id = s.new_id("token").unwrap();
        assert_eq!(id.len(), ID_LEN);
        assert!(valid_id(&id));
        assert_ne!(id, s.new_id("token").unwrap());
        for bad in ["", "abc", &id[1..], &format!("{id}A"), &id.replace(|_| true, "/"), "../../../../etc/passwd.."] {
            assert!(!valid_id(bad), "{bad}");
        }
        assert_eq!(random_id().unwrap().len(), 22);
    }

    #[test]
    fn only_issued_ids_pass() {
        let s = secrets();
        let id = s.new_id("token").unwrap();
        assert!(s.id_issued("token", &id));
        assert!(!s.id_issued("link", &id), "the kind is part of the tag");
        assert!(!Secrets::new("another secret that is long enough to use").unwrap().id_issued("token", &id));
        // any change to the id, in its random part or its tag
        for i in [0, 10, ID_LEN - 1] {
            let mut b = id.clone().into_bytes();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            assert!(!s.id_issued("token", std::str::from_utf8(&b).unwrap()), "changed at {i}");
        }
        assert!(!s.id_issued("token", &random_id().unwrap()), "an untagged id");
        // two tag bytes changed by the same bits, which an XOR of the differences would miss
        let mut raw = B64.decode(&id).unwrap();
        raw[ID_BYTES - 1] ^= 1;
        raw[ID_BYTES - 2] ^= 1;
        assert!(!s.id_issued("token", &B64.encode(&raw)));
        assert!(!s.id_issued("token", "not base64!"));
    }

    #[test]
    fn debug_redacts_secret() {
        let k = Key::generate(Kind::Token, &secrets()).unwrap();
        let d = format!("{k:?}");
        assert!(d.contains(&k.id));
        assert!(!d.contains(k.secret.as_str()));
        assert!(d.contains("redacted"));
    }

    #[test]
    fn round_trip() {
        let s = secrets();
        for kind in Kind::ALL {
            let k = Key::generate(kind, &s).unwrap();
            let shown = k.reveal();
            assert!(shown.starts_with(&format!("nauth_{kind}_")));
            let p = Key::parse(&shown).unwrap();
            assert_eq!(p, k);
            assert!(s.id_issued(kind.as_str(), &p.id));
            assert_eq!(p.path(), format!("cred/{kind}/{}.json", k.id));
        }
    }

    #[test]
    fn refused() {
        let good = Key::generate(Kind::Token, &secrets()).unwrap().reveal().to_string();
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
        let k = Key::generate(Kind::Token, &secrets()).unwrap();
        // the last char of a 32-byte base64url secret carries 2 unused bits; flip them
        let mut secret = k.secret.as_bytes().to_vec();
        let last = secret[SECRET_LEN - 1];
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let pos = alphabet.iter().position(|&c| c == last).unwrap();
        secret[SECRET_LEN - 1] = alphabet[(pos & !3) | ((pos + 1) & 3)];
        let s = format!("nauth_token_{}.{}", k.id, String::from_utf8(secret).unwrap());
        assert!(Key::parse(&s).is_none());
    }

    #[test]
    fn debug_redacts() {
        let k = Key::generate(Kind::Session, &secrets()).unwrap();
        assert!(!format!("{k:?}").contains(k.secret.as_str()));
    }
}
