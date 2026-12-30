//! How a client proves who it is at a token endpoint, with a secret or with a signed assertion.
//!
//! The OAuth server ([`crate::gateway::oauth`]) and the admin API ([`crate::admin::api`]) each have a token endpoint, for different
//! clients: [`authenticate`] refuses a client at the endpoint that is not its own. The JSON responses and the form
//! parser that both endpoints use are here too.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::response::IntoResponse;
use base64::Engine;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde_json::{Value, json};

use crate::admin::assertion;
use crate::endpoints::Shared;
use crate::gateway::model::{Client, ClientKind, now};

/// How a client may authenticate at the token and revocation endpoints. Only the method it was created with works.
pub const AUTH_METHODS: [&str; 4] = ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"];

/// A JSON response with `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 section 5.1).
pub fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

/// An OAuth error response: a JSON body with `error` and `error_description`.
pub fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response<Body> {
    json_response(status, &json!({"error": error, "error_description": description}))
}

/// Parses a form-encoded body. A parameter sent twice is a 400 `invalid_request`.
pub fn parse_form(body: &[u8]) -> Result<BTreeMap<String, String>, Response<Body>> {
    let mut out = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        // a parameter sent twice is an error (RFC 6749 section 3.2)
        if out.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "a parameter was sent more than once"));
        }
    }
    Ok(out)
}

/// How the caller identified itself at the token or revocation endpoint.
pub struct Caller {
    pub client: Client,
    /// false for a public client, which only names itself
    pub authenticated: bool,
}

/// The client id and secret from `Authorization: Basic`, each percent-decoded (RFC 6749 section 2.3.1).
fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (id, secret) = s.split_once(':')?;
    let dec = |x: &str| percent_encoding::percent_decode_str(x).decode_utf8().ok().map(std::borrow::Cow::into_owned);
    Some((dec(id)?, dec(secret)?))
}

/// Which of nauth's token endpoints a client is calling. Each client can use one of them ([`Client::for_admin_api`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// the OAuth server's, whose tokens are for the site
    Oauth,
    /// `{paths.admin}/token`, whose tokens are for the admin API
    Admin,
}

/// Finds the client. A client with a secret must present it, one with a key must sign an assertion, and a public one
/// only names itself. The id and secret come from `Authorization: Basic` or from the form, and the assertion from the
/// form. A request that has both a secret and an assertion is refused.
/// The error is a 401 `invalid_client` response, or a 400 `unauthorized_client` for a client of the other endpoint.
pub async fn authenticate(
    s: &Shared,
    headers: &HeaderMap,
    form: &BTreeMap<String, String>,
    endpoint: Endpoint,
) -> Result<Caller, Response<Body>> {
    let invalid = || {
        let mut r = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed");
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"nauth\""));
        r
    };
    let basic = basic(headers);
    let assertion = match (form.get("client_assertion_type"), form.get("client_assertion")) {
        (None, None) => None,
        (Some(kind), Some(jwt))
            if kind == assertion::TYPE && basic.is_none() && !form.contains_key("client_secret") =>
        {
            Some(jwt)
        }
        _ => return Err(invalid()),
    };
    // the form may leave out the client's id when it has an assertion (RFC 7521 section 4.2)
    let signed_id = assertion.and_then(|jwt| assertion::claimed_client(jwt));
    let (client_id, secret) = match (basic, form.get("client_id").or(signed_id.as_ref())) {
        (Some((id, secret)), body_id) => {
            if body_id.is_some_and(|b| *b != id) {
                return Err(invalid());
            }
            (id, Some(secret))
        }
        (None, Some(id)) => (id.clone(), form.get("client_secret").cloned()),
        (None, None) => return Err(invalid()),
    };
    let Ok(Some(client)) = s.auth.ops.client(&client_id).await else { return Err(invalid()) };
    let authenticated = match (&client.secret_hash, secret) {
        _ if client.public_key.is_some() || assertion.is_some() => {
            let (origin, paths) = (&s.config.site.origin, &s.config.paths);
            let prefix = if endpoint == Endpoint::Admin { paths.admin.clone() } else { paths.oauth() };
            // the issuer, also as a URL library writes it, or the token endpoint, which older clients name
            let audiences = [origin.as_str(), &format!("{origin}/"), &format!("{origin}{prefix}/token")];
            let signed = client.public_key.as_ref().zip(assertion).is_some_and(|(key, jwt)| {
                // the id in the form, if any, is then the one that is signed
                assertion::verify(jwt, &client.client_id, key, &audiences, now())
            });
            if !signed {
                return Err(invalid());
            }
            true
        }
        // an admin's record from before admins had keys
        (Some(_), _) if client.kind == ClientKind::Admin => return Err(invalid()),
        (Some(_), Some(sec)) => {
            if !s.auth.ops.client_secret_ok(&client, &sec) {
                return Err(invalid());
            }
            true
        }
        // a confidential client that sent no secret
        (Some(_), None) => return Err(invalid()),
        // a public client has no secret (claude.ai, which asks for client_secret_post, sends none), so one
        // that sends a secret is refused rather than pretended to be checked
        (None, Some(sec)) if !sec.is_empty() => return Err(invalid()),
        (None, _) => false,
    };
    // said only to a client that has proved who it is, or to a public one
    let refused = match endpoint {
        Endpoint::Oauth if client.for_admin_api() => Some("this client gets its tokens from the admin API"),
        Endpoint::Admin if !(authenticated && client.for_admin_api()) => Some("this client may not use the admin API"),
        _ => None,
    };
    match refused {
        Some(why) => Err(oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client", why)),
        None => Ok(Caller { client, authenticated }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth() {
        let mut h = HeaderMap::new();
        let v = base64::engine::general_purpose::STANDARD.encode("nauth_client_x:nauth_secret_y%2Ez");
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic {v}")).unwrap());
        assert_eq!(basic(&h), Some(("nauth_client_x".into(), "nauth_secret_y.z".into())));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        assert_eq!(basic(&h), None);
    }
}
