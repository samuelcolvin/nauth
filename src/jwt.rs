//! Verifying RS256 JWTs: Google's ID tokens, and nauth's own in the tests. Only RS256 is accepted.

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct Header {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

/// What the claims must say.
pub struct Expect<'a> {
    /// `iss` must be one of these
    pub issuers: &'a [&'a str],
    /// `aud` must be this, or a list holding it
    pub audience: &'a str,
    /// seconds of clock difference allowed on `exp` and `nbf`
    pub leeway: i64,
}

/// Splits a compact JWT into its header, payload and signature. Fails unless there are exactly three parts.
fn parts(token: &str) -> Result<[&str; 3], String> {
    let mut it = token.split('.');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(p), Some(s), None) => Ok([h, p, s]),
        _ => Err("not a JWT".into()),
    }
}

/// Decodes one base64url part as JSON. `what` names the part in the error.
fn json<T: serde::de::DeserializeOwned>(part: &str, what: &str) -> Result<T, String> {
    let bytes = B64.decode(part).map_err(|_| format!("the {what} is not base64url"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("the {what}: {e}"))
}

/// The header, unverified: only for choosing the key.
pub fn decode_header(token: &str) -> Result<Header, String> {
    json(parts(token)?[0], "header")
}

/// Verifies an RS256 JWT's signature and claims, and returns the claims.
///
/// Fails unless `exp` is in the future, `nbf` (when present) has passed, `iss` and `aud` match `expect`, and `sub`
/// is a string.
///
/// # Arguments
/// * `token` - the compact JWT
/// * `n`, `e` - the RSA public key's modulus and exponent, base64url as in a JWK
/// * `expect` - the accepted issuers, the audience and the clock leeway
/// * `now` - the current time, in Unix seconds
pub fn verify(token: &str, n: &str, e: &str, expect: &Expect<'_>, now: i64) -> Result<Value, String> {
    let [h, p, s] = parts(token)?;
    let header: Header = json(h, "header")?;
    if header.alg != "RS256" {
        return Err(format!("unexpected algorithm {:?}", header.alg));
    }
    let key = |v: &str| B64.decode(v).map_err(|_| "the key is not base64url".to_string());
    let sig = B64.decode(s).map_err(|_| "the signature is not base64url")?;
    RsaPublicKeyComponents { n: key(n)?, e: key(e)? }
        .verify(&RSA_PKCS1_2048_8192_SHA256, format!("{h}.{p}").as_bytes(), &sig)
        .map_err(|_| "the signature does not verify")?;
    let claims: Value = json(p, "payload")?;
    let exp = claims["exp"].as_i64().ok_or("no exp")?;
    if exp.saturating_add(expect.leeway) <= now {
        return Err("expired".into());
    }
    if claims.get("nbf").is_some_and(|nbf| nbf.as_i64().is_none_or(|nbf| nbf.saturating_sub(expect.leeway) > now)) {
        return Err("not valid yet".into());
    }
    if !claims["iss"].as_str().is_some_and(|i| expect.issuers.contains(&i)) {
        return Err("wrong issuer".into());
    }
    let aud_ok = match &claims["aud"] {
        Value::String(a) => a == expect.audience,
        Value::Array(a) => a.iter().any(|x| x == expect.audience),
        _ => false,
    };
    if !aud_ok {
        return Err("wrong audience".into());
    }
    if !claims["sub"].is_string() {
        return Err("no sub".into());
    }
    Ok(claims)
}

// miri cannot call aws-lc, which is C, or open a socket
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
    use serde_json::json;

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn sign(k: &RsaKeyPair, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
        let mut sig = vec![0; k.public_modulus_len()];
        k.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", B64.encode(sig))
    }

    #[test]
    fn checks() {
        let k = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let p: PublicKeyComponents<Vec<u8>> = k.public_key().into();
        let (n, e) = (B64.encode(&p.n), B64.encode(&p.e));
        let header = json!({"alg": "RS256", "kid": "k1"});
        let good = json!({"iss": "https://i", "aud": "app", "sub": "s", "exp": NOW + 10});
        let expect = Expect { issuers: &["https://i", "i"], audience: "app", leeway: 60 };
        let check = |h: &Value, c: &Value| verify(&sign(&k, h, c), &n, &e, &expect, NOW);

        assert_eq!(check(&header, &good).unwrap()["sub"], "s");
        assert_eq!(decode_header(&sign(&k, &header, &good)).unwrap().kid.as_deref(), Some("k1"));
        let with = |k: &str, v: Value| {
            let mut c = good.clone();
            c[k] = v;
            c
        };
        assert!(check(&header, &with("exp", json!(NOW - 30))).is_ok(), "within the leeway");
        assert!(check(&header, &with("aud", json!(["x", "app"]))).is_ok());
        assert!(check(&header, &with("iss", json!("i"))).is_ok());
        let refused = [
            ("expired", header.clone(), with("exp", json!(NOW - 61))),
            ("exp not a number", header.clone(), with("exp", json!("soon"))),
            ("not valid yet", header.clone(), with("nbf", json!(NOW + 61))),
            ("issuer", header.clone(), with("iss", json!("https://evil"))),
            ("audience", header.clone(), with("aud", json!("other"))),
            ("audience list", header.clone(), with("aud", json!(["other"]))),
            ("no sub", header.clone(), with("sub", Value::Null)),
            ("alg", json!({"alg": "HS256"}), good.clone()),
        ];
        for (why, h, c) in refused {
            assert!(check(&h, &c).is_err(), "{why}");
        }

        let token = sign(&k, &header, &good);
        let [h, _, s] = parts(&token).unwrap();
        let forged = format!("{h}.{}.{s}", B64.encode(with("sub", json!("other")).to_string()));
        assert!(verify(&forged, &n, &e, &expect, NOW).is_err(), "a changed payload");
        let none = format!("{}.{}.", B64.encode(json!({"alg": "none"}).to_string()), B64.encode(good.to_string()));
        assert!(verify(&none, &n, &e, &expect, NOW).is_err(), "alg none");
        assert!(verify(&format!("{token}.x"), &n, &e, &expect, NOW).is_err(), "four parts");
        let other = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        assert!(verify(&sign(&other, &header, &good), &n, &e, &expect, NOW).is_err(), "another key");
    }
}
