//! Keys derived from `NAUTH_SECRET` with HKDF, and the operations that use them: hashing the secret part of a
//! key, tagging ids, and encrypting signing keys with AES-256-GCM and sign-in state and provider
//! tokens with AES-256-GCM-SIV.
//! Also the email index name, random bytes, the PKCE challenge and constant-time string comparison.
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
    signing_key: aead::LessSafeKey,
    state: aead::LessSafeKey,
    provider: aead::LessSafeKey,
    id_tag: hmac::Key,
}

/// An id nauth issues for something it later looks up from a request: 21 random letters and digits, which is
/// 125 bits, then 11 letters and digits of tag.
const ID_RANDOM: usize = 21;
const ID_TAG: usize = 11;
pub const ID_LEN: usize = ID_RANDOM + ID_TAG;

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

/// A key for `algorithm` from 32 bytes.
fn aead_key(algorithm: &'static aead::Algorithm, bytes: &[u8; 32]) -> Result<aead::LessSafeKey, CryptoError> {
    let k = aead::UnboundKey::new(algorithm, bytes).map_err(|_| CryptoError::Derive)?;
    Ok(aead::LessSafeKey::new(k))
}

/// What an encryption is for; bound into it as associated data, so a ciphertext made for one purpose cannot be
/// used for another.
#[derive(Debug, Clone, Copy)]
pub enum Purpose {
    SigningKey,
    SignInState,
    /// a provider's tokens in a user's record. AES-256-GCM-SIV: one is sealed at every sign-in and every refresh,
    /// under random nonces and a key that never changes, and a repeated nonce there shows only whether two
    /// plaintexts are equal.
    ProviderToken,
}

impl Secrets {
    /// Derives the five keys from `root` (`NAUTH_SECRET`) with HKDF-SHA-256 and the salt `nauth v1`.
    pub fn new(root: &str) -> Result<Self, CryptoError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"nauth v1");
        let prk = salt.extract(root.as_bytes());
        let hash = derive(&prk, b"nauth key hash")?;
        let signing_key = derive(&prk, b"nauth signing key encryption")?;
        // the label names the cipher, so this key is never the one an earlier version used with AES-256-GCM
        let state = derive(&prk, b"nauth sign-in state siv")?;
        let provider = derive(&prk, b"nauth provider token")?;
        let id_tag = derive(&prk, b"nauth id tag")?;
        Ok(Self {
            hash: hmac::Key::new(hmac::HMAC_SHA256, hash.as_ref()),
            signing_key: aead_key(&aead::AES_256_GCM, &signing_key)?,
            // Anyone can ask for a sign-in state, as often as they like, and each one is sealed under a random
            // nonce. With AES-GCM two that share a nonce give away the authentication key; with AES-GCM-SIV they
            // show only whether the two plaintexts are equal.
            state: aead_key(&aead::AES_256_GCM_SIV, &state)?,
            provider: aead_key(&aead::AES_256_GCM_SIV, &provider)?,
            id_tag: hmac::Key::new(hmac::HMAC_SHA256, id_tag.as_ref()),
        })
    }

    /// The stored form of a key's secret: `HMAC-SHA-256(hash_key, kind:id:secret)`, base64url.
    ///
    /// Binding the kind and id means a hash copied from one record to another is useless.
    pub fn hash_secret(&self, kind: &str, id: &str, secret: &str) -> String {
        B64.encode(self.secret_tag(kind, id, secret).as_ref())
    }

    /// `HMAC-SHA-256(hash_key, kind:id:secret)`. The parts are hashed one after another, so no string holding
    /// the secret is built.
    fn secret_tag(&self, kind: &str, id: &str, secret: &str) -> hmac::Tag {
        let mut ctx = hmac::Context::with_key(&self.hash);
        for part in [kind, ":", id, ":", secret] {
            ctx.update(part.as_bytes());
        }
        ctx.sign()
    }

    /// Constant-time check of a presented secret against a stored hash.
    pub fn verify_secret(&self, kind: &str, id: &str, secret: &str, stored: &str) -> bool {
        B64.decode(stored).is_ok_and(|stored| {
            constant_time::verify_slices_are_equal(self.secret_tag(kind, id, secret).as_ref(), &stored).is_ok()
        })
    }

    /// The first 8 bytes of `HMAC-SHA-256(id_tag_key, kind || 0 || random)`, as 11 letters and digits
    /// ([`base62`]).
    fn tag(&self, kind: &str, random: &str) -> [u8; ID_TAG] {
        let mut ctx = hmac::Context::with_key(&self.id_tag);
        ctx.update(kind.as_bytes());
        ctx.update(&[0]);
        ctx.update(random.as_bytes());
        let full = ctx.sign();
        let mut first = [0u8; 8];
        first.copy_from_slice(&full.as_ref()[..8]);
        base62(u64::from_be_bytes(first))
    }

    /// A new id for a `kind` of record: random letters and digits, then a tag only this secret can make.
    pub fn new_id(&self, kind: &str) -> Result<String, CryptoError> {
        let mut id = random_alphanumeric(ID_RANDOM)?;
        let tag = self.tag(kind, &id);
        id.extend(tag.iter().map(|b| char::from(*b)));
        Ok(id)
    }

    /// Whether this secret issued `id` for `kind`. Checked before the store is read, so an id nauth did not
    /// issue costs no request to the store.
    pub fn id_issued(&self, kind: &str, id: &str) -> bool {
        // all ASCII, so the split below is between characters
        if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        let (random, tag) = id.split_at(ID_RANDOM);
        // constant time, like every other comparison against a secret
        constant_time::verify_slices_are_equal(&self.tag(kind, random), tag.as_bytes()).is_ok()
    }

    /// The AES key for a purpose.
    fn key(&self, purpose: Purpose) -> &aead::LessSafeKey {
        match purpose {
            Purpose::SigningKey => &self.signing_key,
            Purpose::SignInState => &self.state,
            Purpose::ProviderToken => &self.provider,
        }
    }

    /// Encrypts under the key for `purpose` and a random nonce: with AES-256-GCM for a signing key, and with
    /// AES-256-GCM-SIV for sign-in state and a provider's tokens. Returns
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

/// The name of an email's index entry: the SHA-256 of the address as 64 hex digits. No key goes into it, so the
/// index does not depend on `NAUTH_SECRET`, and anyone who can list the store can test a guess at an address.
/// `email` is hashed as it is, so the caller passes it through `ops::normalize_email` first. Lowercasing here
/// would give two addresses that normalize differently (`É@x.com`, `é@x.com`) the same index entry.
pub fn email_index(email: &str) -> String {
    sha256_hex(email.as_bytes())
}

/// The SHA-256 of `data` as 64 hex digits.
pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    digest.as_ref().iter().fold(String::with_capacity(64), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// `n` bytes from the operating system's random source.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    rand::fill(&mut b).map_err(|_| CryptoError::Random)?;
    Ok(b)
}

/// The length of [`random_token`]. 43 letters and digits hold 256 bits, as 43 base64url characters do.
pub const TOKEN_LEN: usize = 43;

const ALPHANUMERIC: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The letter or digit for one random byte, or `None` for a byte to skip. 248 is the largest multiple of 62
/// that a byte can hold, so each of the 62 characters has four bytes below it; a byte from 248 up would make
/// the first eight characters more likely than the rest.
fn alphanumeric(byte: u8) -> Option<char> {
    (byte < 248).then(|| char::from(ALPHANUMERIC[usize::from(byte % 62)]))
}

/// `n` as 11 letters and digits, the most significant first. 62^11 is more than 2^64, so every `n` fits and
/// two different `n` give different text.
fn base62(mut n: u64) -> [u8; ID_TAG] {
    let mut out = [b'A'; ID_TAG];
    for c in out.iter_mut().rev() {
        *c = ALPHANUMERIC[usize::try_from(n % 62).unwrap_or(0)];
        n /= 62;
    }
    out
}

/// Reverses [`base62`]. `None` for text that it does not give.
fn from_base62(text: &[u8]) -> Option<u64> {
    let digit = |c: &u8| ALPHANUMERIC.iter().position(|a| a == c).and_then(|n| u64::try_from(n).ok());
    let n = text.iter().try_fold(0u64, |n, c| n.checked_mul(62)?.checked_add(digit(c)?))?;
    (base62(n) == text).then_some(n)
}

/// The length of [`uuid_text`].
pub const UUID_TEXT_LEN: usize = 2 * ID_TAG;

/// A UUID as [`UUID_TEXT_LEN`] letters and digits: each half in base 62.
pub fn uuid_text(id: uuid::Uuid) -> String {
    let (high, low) = id.as_u64_pair();
    [high, low].into_iter().flat_map(base62).map(char::from).collect()
}

/// Reverses [`uuid_text`]. `None` for text that it does not give.
pub fn uuid_from_text(text: &str) -> Option<uuid::Uuid> {
    let (high, low) = text.as_bytes().split_at_checked(ID_TAG)?;
    Some(uuid::Uuid::from_u64_pair(from_base62(high)?, from_base62(low)?))
}

/// Appends the letter or digit of each of `bytes` that has one to `out`, and stops when `out` has `len`
/// characters.
fn push_alphanumeric(out: &mut String, len: usize, bytes: &[u8]) {
    out.extend(bytes.iter().filter_map(|b| alphanumeric(*b)).take(len - out.len()));
}

/// `len` random letters and digits, for a `len` of at most 62.
fn random_alphanumeric(len: usize) -> Result<String, CryptoError> {
    let mut out = String::with_capacity(len);
    // 64 bytes give 62 characters on average, so the first round is nearly always enough. A source that has not
    // given `len` usable bytes in four rounds is broken, and an error is better than waiting on it for ever.
    for _ in 0..4 {
        let bytes = Zeroizing::new(random_bytes::<64>()?);
        push_alphanumeric(&mut out, len, bytes.as_slice());
        if out.len() == len {
            return Ok(out);
        }
    }
    Err(CryptoError::Random)
}

/// [`TOKEN_LEN`] random letters and digits: `NAUTH_SECRET` after its prefix, the secret of a key, and the `state`,
/// `nonce` and PKCE verifier of a sign-in. No other character, so that a terminal selects the whole of it as one word.
pub fn random_token() -> Result<String, CryptoError> {
    random_alphanumeric(TOKEN_LEN)
}

/// A random id for something never looked up from a request (a JWT id, a key id): 16 bytes,
/// base64url.
pub fn random_id() -> Result<String, CryptoError> {
    Ok(B64.encode(random_bytes::<16>()?))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every character is as likely as the others: each has exactly four of the 256 bytes.
    #[test]
    fn bytes_to_letters_and_digits() {
        let mut bytes_of = std::collections::BTreeMap::new();
        for byte in 0..=u8::MAX {
            match alphanumeric(byte) {
                Some(c) => *bytes_of.entry(c).or_insert(0) += 1,
                None => assert!(byte >= 248, "{byte}"),
            }
        }
        assert_eq!(bytes_of.len(), 62);
        assert!(bytes_of.keys().all(char::is_ascii_alphanumeric));
        assert!(bytes_of.values().all(|n| *n == 4), "{bytes_of:?}");
        assert_eq!(
            (alphanumeric(0), alphanumeric(61), alphanumeric(62), alphanumeric(247)),
            (Some('A'), Some('9'), Some('A'), Some('9'))
        );
    }

    /// Characters are taken over several rounds of bytes, skipping the bytes with none, and never past `len`.
    #[test]
    fn letters_and_digits_up_to_a_length() {
        let mut out = String::new();
        push_alphanumeric(&mut out, 5, &[0, 255, 1, 250]);
        assert_eq!(out, "AB");
        push_alphanumeric(&mut out, 5, &[2, 3, 4, 5, 6]);
        assert_eq!(out, "ABCDE");
        push_alphanumeric(&mut out, 5, &[7]);
        assert_eq!(out, "ABCDE");
    }

    #[test]
    fn numbers_as_letters_and_digits() {
        for (n, want) in [
            (0, "AAAAAAAAAAA"),
            (61, "AAAAAAAAAA9"),
            (62, "AAAAAAAAABA"),
            (62 * 62 + 5, "AAAAAAAABAF"),
            (u64::MAX, "V8qRkBGKRiP"),
        ] {
            assert_eq!(std::str::from_utf8(&base62(n)), Ok(want), "{n}");
            assert_eq!(from_base62(want.as_bytes()), Some(n));
        }
        // one more than the largest, a character that is not one, and text that is too short
        for bad in ["V8qRkBGKRiQ", "99999999999", "AAAAAAAAAA-", "A"] {
            assert_eq!(from_base62(bad.as_bytes()), None, "{bad}");
        }
    }
}
