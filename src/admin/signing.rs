//! The JWT that an admin signs for each request to the admin API, and the key pair it signs with.
//!
//! The private key is never sent, and a server that gets a JWT can use it nowhere else, because `aud` names one admin
//! API. nauth stores only the public key. [`PrivateKey`] is the admin's half, which the command line uses, and
//! [`verify`] is the server's.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::jwt::Expect;

/// How long a JWT works, in seconds: what the command line signs, and the furthest that nauth lets `exp` be from now.
const LIFETIME: i64 = 60;

/// The difference between the admin's clock and this one that is allowed, in seconds.
const LEEWAY: i64 = 30;

/// An RSA public key, as the `n` and `e` of a JWK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    pub n: String,
    pub e: String,
}

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// An RSA private key that an admin signs with.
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

    /// An RS256 JWT for the admin API, which works for a minute from `at`.
    ///
    /// # Arguments
    /// * `admin` - the id of the admin that signs
    /// * `audience` - the URL of the admin API that it is for: the site's origin and `{prefix}/admin`
    /// * `at` - the current time, in Unix seconds
    pub fn sign(&self, admin: &str, audience: &str, at: i64) -> Result<String, String> {
        let header = json!({"alg": "RS256", "typ": "JWT"});
        let claims = json!({"iss": admin, "sub": admin, "aud": audience, "iat": at, "exp": at + LIFETIME});
        let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
        let mut signature = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut signature)
            .map_err(|_| "signing failed")?;
        Ok(format!("{input}.{}", B64.encode(signature)))
    }
}

/// Checks that the admin with this id and key signed `jwt` for this admin API. The error says why not, for the log.
///
/// `iss` and `sub` must both be the admin's id, and `exp` at most a minute away. nauth does not record a JWT, so one
/// can be used again until it expires.
///
/// # Arguments
/// * `audience` - the URL of this admin API
/// * `now` - the current time, in Unix seconds
pub fn verify(jwt: &str, admin: &str, key: &PublicKey, audience: &str, now: i64) -> Result<(), String> {
    let expect = Expect { issuers: &[admin], audiences: &[audience], leeway: LEEWAY };
    let claims = crate::jwt::verify(jwt, &key.n, &key.e, &expect, now)?;
    if claims["sub"] != admin {
        Err("sub is not iss".into())
    } else if claims["exp"].as_i64().is_none_or(|exp| exp > now + LIFETIME + LEEWAY) {
        Err("exp is more than 60 seconds away".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    fn only_a_jwt_for_this_admin_and_server() {
        let (key, other) = (PrivateKey::generate().unwrap(), PrivateKey::generate().unwrap());
        let public = key.public();
        let ok = |jwt: &str, at: i64| verify(jwt, "a", &public, "https://x/auth/admin", at).is_ok();
        let good = key.sign("a", "https://x/auth/admin", NOW).unwrap();
        assert!(ok(&good, NOW) && ok(&good, NOW + 89) && !ok(&good, NOW + 90), "a minute, and the leeway");
        // the server's clock is behind
        assert!(ok(&good, NOW - 30) && !ok(&good, NOW - 31), "at most a minute, and the leeway");
        assert!(!ok(&other.sign("a", "https://x/auth/admin", NOW).unwrap(), NOW), "another key");
        assert!(!ok(&key.sign("b", "https://x/auth/admin", NOW).unwrap(), NOW), "another admin");
        for audience in ["https://y/auth/admin", "https://x", "https://x/auth/admin/", ""] {
            assert!(!ok(&key.sign("a", audience, NOW).unwrap(), NOW), "{audience}");
        }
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
        assert_eq!(read.public(), key.public());
        for bad in ["", "zzqq", &pem[..pem.len() / 2], &pem.replace("PRIVATE KEY", "PUBLIC KEY"), &pem.replace('M', "")]
        {
            let e = PrivateKey::from_pem(bad).err().unwrap();
            assert!(e.starts_with("not a"), "{e}");
        }
    }
}
