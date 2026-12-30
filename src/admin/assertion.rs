//! OAuth client authentication with a signed JWT (`private_key_jwt`, RFC 7523 section 2.2).
//!
//! A client that has a key pair proves who it is with a short-lived JWT, an assertion, that names the server it is for.
//! The private key is never sent, and a server that gets an assertion can use it nowhere else. nauth stores only the
//! public key. [`PrivateKey`] is the client's half, which the CLI uses, and [`verify`] is the token endpoint's.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use serde_json::json;
use zeroize::Zeroizing;

use crate::gateway::model::PublicKey;
use crate::jwt::Expect;

/// The only `client_assertion_type`.
pub const TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// How long an assertion that nauth's CLI makes works, in seconds.
const LIFETIME: i64 = 60;

/// How far in the future `exp` may be, in seconds. Authlib gives its assertions an hour unless told otherwise.
const LONGEST: i64 = 3600;

/// The difference between the client's clock and this one that is allowed, in seconds.
const LEEWAY: i64 = 60;

/// The public exponent 65537, the only one accepted. With the exponent 1 anyone could make a signature.
const EXPONENT: &str = "AQAB";

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// An RSA private key that a client signs its assertions with.
pub struct PrivateKey(RsaKeyPair);

impl PrivateKey {
    /// Generates a 2048-bit key.
    pub fn generate() -> Result<Self, String> {
        RsaKeyPair::generate(KeySize::Rsa2048).map(Self).map_err(|e| format!("cannot generate a key: {e}"))
    }

    /// Reads a key from PKCS#8 PEM. The error does not quote the text.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let body = pem.trim().strip_prefix(PEM_BEGIN).and_then(|rest| rest.strip_suffix(PEM_END));
        let body: Zeroizing<String> = Zeroizing::new(body.ok_or("not a PEM private key")?.split_whitespace().collect());
        let der = STANDARD.decode(body.as_bytes()).map(Zeroizing::new).map_err(|_| "not a PEM private key")?;
        RsaKeyPair::from_pkcs8(&der).map(Self).map_err(|_| "not an RSA private key of at least 2048 bits".into())
    }

    /// The key as PKCS#8 PEM, with a newline at the end.
    pub fn to_pem(&self) -> Result<Zeroizing<String>, String> {
        let der = self.0.as_der().map_err(|e| format!("cannot write the key: {e}"))?;
        let body = Zeroizing::new(STANDARD.encode(der.as_ref()));
        // the size is known, so the text is not copied to a larger buffer, which would leave a part in freed memory
        let mut pem = Zeroizing::new(String::with_capacity(body.len() + body.len() / 64 + 80));
        pem.push_str(PEM_BEGIN);
        for (i, c) in body.chars().enumerate() {
            if i % 64 == 0 {
                pem.push('\n');
            }
            pem.push(c);
        }
        pem.push('\n');
        pem.push_str(PEM_END);
        pem.push('\n');
        Ok(pem)
    }

    /// The public half, which nauth stores.
    pub fn public(&self) -> PublicKey {
        let public: PublicKeyComponents<Vec<u8>> = self.0.public_key().into();
        PublicKey { n: B64.encode(&public.n), e: B64.encode(&public.e) }
    }

    /// An RS256 assertion that works for a minute from `at`.
    ///
    /// # Arguments
    /// * `client_id` - the client that signs
    /// * `audience` - the origin of the nauth it is for, which refuses an assertion for any other
    /// * `at` - the current time, in Unix seconds
    pub fn sign(&self, client_id: &str, audience: &str, at: i64) -> Result<String, String> {
        let header = json!({"alg": "RS256", "typ": "JWT"});
        let claims = json!({
            "iss": client_id, "sub": client_id, "aud": audience, "iat": at, "exp": at + LIFETIME,
            "jti": crate::gateway::keys::random_id().map_err(|e| e.to_string())?,
        });
        let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
        let mut signature = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut signature)
            .map_err(|_| "signing failed")?;
        Ok(format!("{input}.{}", B64.encode(signature)))
    }
}

/// Whether nauth accepts `key` for a client: RSA of 2048 to 8192 bits, with the exponent 65537.
pub fn acceptable(key: &PublicKey) -> bool {
    key.e == EXPONENT
        && B64.decode(&key.n).is_ok_and(|n| {
            // a modulus has no leading zero, and is odd
            (256..=1024).contains(&n.len())
                && n.first().is_some_and(|b| *b >= 0x80 || (*b > 0 && n.len() > 256))
                && n.last().is_some_and(|b| b % 2 == 1)
        })
}

/// The client that an assertion says it is from, which is not verified: only for finding the client's key.
pub fn claimed_client(assertion: &str) -> Option<String> {
    crate::jwt::decode_claims(assertion).ok()?["sub"].as_str().map(str::to_string)
}

/// Whether the client with this id and key signed `assertion` for this nauth.
///
/// Its `iss` and `sub` must be the client's id, and `exp` must be at most an hour away. Its `jti` is not recorded, so
/// it can be used again until it expires.
///
/// # Arguments
/// * `audiences` - the names of this nauth, of which `aud` must have one
/// * `now` - the current time, in Unix seconds
pub fn verify(assertion: &str, client_id: &str, key: &PublicKey, audiences: &[&str], now: i64) -> bool {
    let expect = Expect { issuers: &[client_id], audiences, leeway: LEEWAY };
    acceptable(key)
        && crate::jwt::verify(assertion, &key.n, &key.e, &expect, now).is_ok_and(|claims| {
            claims["sub"] == client_id && claims["exp"].as_i64().is_some_and(|exp| exp <= now + LONGEST + LEEWAY)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    fn only_an_assertion_for_this_client_and_server() {
        let (key, other) = (PrivateKey::generate().unwrap(), PrivateKey::generate().unwrap());
        let public = key.public();
        let ok = |assertion: &str, at: i64| verify(assertion, "c", &public, &["https://a", "https://b"], at);
        let good = key.sign("c", "https://b", NOW).unwrap();
        assert_eq!(claimed_client(&good).as_deref(), Some("c"));
        assert!(ok(&good, NOW) && ok(&good, NOW + 119) && !ok(&good, NOW + 120), "a minute, and one of leeway");
        // the server's clock is behind
        assert!(ok(&good, NOW - 3600) && !ok(&good, NOW - 3601), "at most an hour, and a minute of leeway");
        assert!(!ok(&other.sign("c", "https://b", NOW).unwrap(), NOW), "another key");
        assert!(!ok(&key.sign("d", "https://b", NOW).unwrap(), NOW), "another client");
        assert!(!ok(&key.sign("c", "https://c", NOW).unwrap(), NOW), "another server");
        assert!(!verify(&good, "c", &PublicKey { e: "AQ".into(), ..public.clone() }, &["https://b"], NOW));
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    fn pem_is_read_back() {
        let key = PrivateKey::generate().unwrap();
        let pem = key.to_pem().unwrap();
        let lines: Vec<&str> = pem.lines().collect();
        let (last, full) = lines[1..lines.len() - 1].split_last().unwrap();
        assert_eq!((lines[0], lines[lines.len() - 1]), (PEM_BEGIN, PEM_END));
        assert!(full.iter().all(|line| line.len() == 64) && (1..=64).contains(&last.len()) && pem.ends_with('\n'));
        let read = PrivateKey::from_pem(&pem).unwrap();
        assert!(read.public() == key.public() && acceptable(&key.public()));
        for bad in ["", "zzqq", &pem[..pem.len() / 2], &pem.replace("PRIVATE KEY", "PUBLIC KEY"), &pem.replace('M', "")]
        {
            let e = PrivateKey::from_pem(bad).err().unwrap();
            assert!(e.starts_with("not a"), "{e}");
        }
    }

    #[test]
    fn keys_that_are_not_acceptable() {
        let key = |n: Vec<u8>, e: &str| PublicKey { n: B64.encode(n), e: e.into() };
        let modulus = |len: usize, first: u8, last: u8| {
            let mut n = vec![1; len];
            n[0] = first;
            n[len - 1] = last;
            n
        };
        assert!(acceptable(&key(modulus(256, 0x80, 1), "AQAB")));
        assert!(acceptable(&key(modulus(257, 1, 1), "AQAB")) && acceptable(&key(modulus(1024, 0xff, 3), "AQAB")));
        for (why, bad) in [
            ("the exponent 1", key(modulus(256, 0x80, 1), "AQ")),
            ("no exponent", key(modulus(256, 0x80, 1), "")),
            ("2047 bits", key(modulus(256, 0x7f, 1), "AQAB")),
            ("too short", key(modulus(255, 0xff, 1), "AQAB")),
            ("too long", key(modulus(1025, 0xff, 1), "AQAB")),
            ("a leading zero", key(modulus(257, 0, 1), "AQAB")),
            ("even", key(modulus(256, 0x80, 2), "AQAB")),
            ("empty", key(vec![], "AQAB")),
            ("not base64url", PublicKey { n: "+/=".repeat(200), e: "AQAB".into() }),
        ] {
            assert!(!acceptable(&bad), "{why}");
        }
    }
}
