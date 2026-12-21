//! Keys derived from `NAUTH_SECRET` with HKDF, and the operations that use them: hashing the secret part of a
//! key, tagging ids, indexing emails by HMAC, and encrypting signing keys and sign-in state with AES-256-GCM.
//! Also random bytes, the PKCE challenge and constant-time string comparison.
//!
//! Every primitive comes from `aws-lc-rs`; nothing cryptographic is written here.

use aws_lc_rs::{aead, constant_time, hkdf, hmac, rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("decryption failed")]
    Decrypt,
    #[error("the operating system's random source failed")]
    Random,
    #[error("key derivation failed")]
    Derive,
}

/// The keys nauth derives from `NAUTH_SECRET` with HKDF (RFC 5869), one per purpose.
pub struct Secrets {
    hash: hmac::Key,
    email: hmac::Key,
    signing_key: aead::LessSafeKey,
    state: aead::LessSafeKey,
    id_tag: hmac::Key,
}

/// An id nauth issues for something it later looks up from a request: 16 random bytes, then 8 bytes of tag.
const ID_RANDOM: usize = 16;
const ID_TAG: usize = 8;
pub const ID_BYTES: usize = ID_RANDOM + ID_TAG;

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Expands the HKDF pseudorandom key to 32 bytes for `label`. Each label gives an independent key.
fn derive(prk: &hkdf::Prk, label: &'static [u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let info = [label];
    let okm = prk.expand(&info, Len32).map_err(|_| CryptoError::Derive)?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(out.as_mut()).map_err(|_| CryptoError::Derive)?;
    Ok(out)
}

/// An AES-256-GCM key from 32 bytes.
fn aead_key(bytes: &[u8; 32]) -> Result<aead::LessSafeKey, CryptoError> {
    let k = aead::UnboundKey::new(&aead::AES_256_GCM, bytes).map_err(|_| CryptoError::Derive)?;
    Ok(aead::LessSafeKey::new(k))
}

/// What an encryption is for; bound into it as associated data, so a ciphertext made for one purpose cannot be
/// used for another.
#[derive(Debug, Clone, Copy)]
pub enum Purpose {
    SigningKey,
    SignInState,
}

impl Secrets {
    /// Derives the five keys from `root` (`NAUTH_SECRET`) with HKDF-SHA-256 and the salt `nauth v1`.
    pub fn new(root: &str) -> Result<Self, CryptoError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"nauth v1");
        let prk = salt.extract(root.as_bytes());
        let hash = derive(&prk, b"nauth key hash")?;
        let email = derive(&prk, b"nauth email index")?;
        let signing_key = derive(&prk, b"nauth signing key encryption")?;
        let state = derive(&prk, b"nauth sign-in state")?;
        let id_tag = derive(&prk, b"nauth id tag")?;
        Ok(Self {
            hash: hmac::Key::new(hmac::HMAC_SHA256, hash.as_ref()),
            email: hmac::Key::new(hmac::HMAC_SHA256, email.as_ref()),
            signing_key: aead_key(&signing_key)?,
            state: aead_key(&state)?,
            id_tag: hmac::Key::new(hmac::HMAC_SHA256, id_tag.as_ref()),
        })
    }

    /// The stored form of a key's secret: `HMAC-SHA-256(hash_key, kind:id:secret)`, base64url.
    ///
    /// Binding the kind and id means a hash copied from one record to another is useless.
    pub fn hash_secret(&self, kind: &str, id: &str, secret: &str) -> String {
        let tag = hmac::sign(&self.hash, format!("{kind}:{id}:{secret}").as_bytes());
        B64.encode(tag.as_ref())
    }

    /// Constant-time check of a presented secret against a stored hash.
    pub fn verify_secret(&self, kind: &str, id: &str, secret: &str, stored: &str) -> bool {
        let Ok(stored) = B64.decode(stored) else {
            return false;
        };
        hmac::verify(&self.hash, format!("{kind}:{id}:{secret}").as_bytes(), &stored).is_ok()
    }

    /// The first 8 bytes of `HMAC-SHA-256(id_tag_key, kind || 0 || random)`.
    fn tag(&self, kind: &str, random: &[u8]) -> [u8; ID_TAG] {
        let mut msg = Vec::with_capacity(kind.len() + 1 + random.len());
        msg.extend_from_slice(kind.as_bytes());
        msg.push(0);
        msg.extend_from_slice(random);
        let full = hmac::sign(&self.id_tag, &msg);
        let mut tag = [0u8; ID_TAG];
        tag.copy_from_slice(&full.as_ref()[..ID_TAG]);
        tag
    }

    /// A new id for a `kind` of record: random bytes and a tag only this secret can make, base64url.
    pub fn new_id(&self, kind: &str) -> Result<String, CryptoError> {
        let random = random_bytes::<ID_RANDOM>()?;
        let mut id = random.to_vec();
        id.extend_from_slice(&self.tag(kind, &random));
        Ok(B64.encode(id))
    }

    /// Whether this secret issued `id` for `kind`. Checked before the store is read, so an id nauth did not
    /// issue costs no request to the store.
    pub fn id_issued(&self, kind: &str, id: &str) -> bool {
        let Ok(raw) = B64.decode(id) else { return false };
        if raw.len() != ID_BYTES || B64.encode(&raw) != id {
            return false;
        }
        let (random, tag) = raw.split_at(ID_RANDOM);
        // constant time, like every other comparison against a secret
        self.tag(kind, random).iter().zip(tag).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    /// The email index key: an HMAC, so the store does not list email addresses in object names.
    pub fn email_index(&self, email: &str) -> String {
        let tag = hmac::sign(&self.email, email.trim().to_lowercase().as_bytes());
        B64.encode(tag.as_ref())
    }

    /// The AES key for a purpose.
    fn key(&self, purpose: Purpose) -> &aead::LessSafeKey {
        match purpose {
            Purpose::SigningKey => &self.signing_key,
            Purpose::SignInState => &self.state,
        }
    }

    /// Encrypts with AES-256-GCM under the key for `purpose` and a random nonce. Returns
    /// base64url(nonce || ciphertext || tag).
    /// `context` is authenticated but not encrypted: [`Secrets::decrypt`] fails unless it gets the same `context`.
    pub fn encrypt(&self, purpose: Purpose, context: &str, plaintext: &[u8]) -> Result<String, CryptoError> {
        let mut nonce = [0u8; aead::NONCE_LEN];
        rand::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
        let mut buf = plaintext.to_vec();
        self.key(purpose)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(context.as_bytes()),
                &mut buf,
            )
            .map_err(|_| CryptoError::Decrypt)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(B64.encode(out))
    }

    /// Reverses [`Secrets::encrypt`]. Fails with [`CryptoError::Decrypt`] if `sealed` was altered, or was made with
    /// another purpose, context or `NAUTH_SECRET`.
    pub fn decrypt(&self, purpose: Purpose, context: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let raw = B64.decode(sealed).map_err(|_| CryptoError::Decrypt)?;
        // anything too short fails here or in `open_in_place`, which checks the tag
        let (nonce, ct) = raw.split_at_checked(aead::NONCE_LEN).ok_or(CryptoError::Decrypt)?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Decrypt)?;
        let mut buf = Zeroizing::new(ct.to_vec());
        let len = self
            .key(purpose)
            .open_in_place(nonce, aead::Aad::from(context.as_bytes()), buf.as_mut_slice())
            .map_err(|_| CryptoError::Decrypt)?
            .len();
        buf.truncate(len);
        Ok(buf)
    }
}

/// `n` bytes from the operating system's random source.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    rand::fill(&mut b).map_err(|_| CryptoError::Random)?;
    Ok(b)
}

/// 32 random bytes, base64url: for `state`, `nonce` and PKCE verifiers.
pub fn random_token() -> Result<String, CryptoError> {
    Ok(B64.encode(random_bytes::<32>()?))
}

/// The PKCE `S256` challenge for a verifier (RFC 7636 section 4.2).
pub fn pkce_challenge(verifier: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
    B64.encode(d.as_ref())
}

/// Constant-time equality for two strings of public length.
pub fn eq(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

// miri cannot call aws-lc, which is C, or open a socket
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts() {
        assert_eq!(format!("{:?}", s()), "Secrets(..)");
    }

    #[test]
    fn email_index_stable_and_keyed() {
        let a = s();
        assert_eq!(a.email_index("Ada@Example.com "), a.email_index("ada@example.com"));
        assert_ne!(a.email_index("ada@example.com"), a.email_index("bob@example.com"));
        assert_eq!(a.email_index("ada@example.com").len(), 43);
        let b = Secrets::new("a different secret, also long enough to use").unwrap();
        assert_ne!(a.email_index("ada@example.com"), b.email_index("ada@example.com"));
    }

    #[test]
    fn random() {
        let a = random_bytes::<16>().unwrap();
        assert_ne!(a, random_bytes::<16>().unwrap());
        assert_ne!(a, [0; 16]);
        let t = random_token().unwrap();
        assert_eq!(t.len(), 43);
        assert_ne!(t, random_token().unwrap());
    }

    #[test]
    fn constant_time_eq() {
        assert!(eq("abc", "abc"));
        assert!(!eq("abc", "abd"));
        assert!(!eq("abc", "ab"));
        assert!(eq("", ""));
    }

    #[test]
    fn truncated_ciphertext() {
        let a = s();
        let sealed = a.encrypt(Purpose::SignInState, "c", b"x").unwrap();
        let raw = B64.decode(&sealed).unwrap();
        for n in [0, 1, aead::NONCE_LEN - 1, aead::NONCE_LEN, aead::NONCE_LEN + 1, raw.len() - 1] {
            assert!(a.decrypt(Purpose::SignInState, "c", &B64.encode(&raw[..n])).is_err(), "{n}");
        }
    }

    fn s() -> Secrets {
        Secrets::new("a test secret that is long enough to use").unwrap()
    }

    #[test]
    fn hash_round_trip() {
        let s = s();
        let h = s.hash_secret("token", "abc", "sekrit");
        assert!(s.verify_secret("token", "abc", "sekrit", &h));
        assert!(!s.verify_secret("token", "abc", "sekriT", &h));
        assert!(!s.verify_secret("token", "abd", "sekrit", &h), "bound to the id");
        assert!(!s.verify_secret("session", "abc", "sekrit", &h), "bound to the kind");
        assert!(!s.verify_secret("token", "abc", "sekrit", "not base64!"));
    }

    #[test]
    fn different_roots_differ() {
        let a = s().hash_secret("t", "i", "x");
        let b = Secrets::new("another secret that is long enough to use").unwrap().hash_secret("t", "i", "x");
        assert_ne!(a, b);
    }

    #[test]
    fn encrypt_round_trip() {
        let s = s();
        let c = s.encrypt(Purpose::SignInState, "ctx", b"hello").unwrap();
        assert_eq!(&*s.decrypt(Purpose::SignInState, "ctx", &c).unwrap(), b"hello");
        assert!(s.decrypt(Purpose::SignInState, "other", &c).is_err(), "context is bound");
        assert!(s.decrypt(Purpose::SigningKey, "ctx", &c).is_err(), "purpose is bound");
        assert!(s.decrypt(Purpose::SignInState, "ctx", "AAAA").is_err());
        let mut tampered = c.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(s.decrypt(Purpose::SignInState, "ctx", std::str::from_utf8(&tampered).unwrap()).is_err());
    }

    #[test]
    fn email_index_normalises() {
        let s = s();
        assert_eq!(s.email_index("Ada@Example.com "), s.email_index("ada@example.com"));
    }

    #[test]
    fn pkce_rfc7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
