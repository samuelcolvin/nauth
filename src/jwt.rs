//! Verifying RS256 JWTs: Google's ID tokens, the assertions of OAuth clients that have a key, and nauth's own in the
//! tests. Only RS256 is accepted.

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
    /// header parameters the verifier must understand (RFC 7515 section 4.1.11); nauth understands none
    pub crit: Option<Value>,
}

/// What the claims must say.
pub struct Expect<'a> {
    /// `iss` must be one of these
    pub issuers: &'a [&'a str],
    /// `aud` must be one of these, or a list holding one
    pub audiences: &'a [&'a str],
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

/// The claims, unverified: only for finding the key of the client that a JWT says it is from.
pub fn decode_claims(token: &str) -> Result<Value, String> {
    json(parts(token)?[1], "payload")
}

/// Verifies an RS256 JWT's signature and claims, and returns the claims.
///
/// Fails if the header has `crit`, and unless `exp` is in the future, `nbf` (when present) has passed, `iss` and
/// `aud` match `expect`, and `sub` is a string.
///
/// # Arguments
/// * `token` - the compact JWT
/// * `n`, `e` - the RSA public key's modulus and exponent, base64url as in a JWK
/// * `expect` - the accepted issuers and audiences, and the clock leeway
/// * `now` - the current time, in Unix seconds
pub fn verify(token: &str, n: &str, e: &str, expect: &Expect<'_>, now: i64) -> Result<Value, String> {
    let [h, p, s] = parts(token)?;
    let header: Header = json(h, "header")?;
    if header.alg != "RS256" {
        return Err(format!("unexpected algorithm {:?}", header.alg));
    }
    if header.crit.is_some() {
        return Err("a crit header nauth does not understand".into());
    }
    let key = |v: &str| B64.decode(v).map_err(|_| "the key is not base64url".to_string());
    let sig = B64.decode(s).map_err(|_| "the signature is not base64url")?;
    RsaPublicKeyComponents { n: key(n)?, e: key(e)? }
        // what was signed is the token up to its second dot
        .verify(&RSA_PKCS1_2048_8192_SHA256, &token.as_bytes()[..h.len() + 1 + p.len()], &sig)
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
    let accepted = |aud: &Value| aud.as_str().is_some_and(|a| expect.audiences.contains(&a));
    let aud_ok = match &claims["aud"] {
        Value::Array(list) => list.iter().any(accepted),
        aud => accepted(aud),
    };
    if !aud_ok {
        return Err("wrong audience".into());
    }
    if !claims["sub"].is_string() {
        return Err("no sub".into());
    }
    Ok(claims)
}
