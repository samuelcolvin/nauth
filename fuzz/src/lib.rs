//! Models of how upstreams and browsers read what nauth forwards, shared by the fuzz targets.

use nauth::config::public_match;
use nauth::headers::COOKIE_NAME;
use percent_encoding::percent_decode_str;

pub const PUBLIC: [&str; 2] = ["/public/", "/healthz"];

/// Whether nauth treats the path as public when `site.public_paths` is [`PUBLIC`].
pub fn nauth_public(p: &str) -> bool {
    PUBLIC.iter().any(|pre| public_match(pre, p))
}

/// The path each kind of upstream routes on.
pub fn upstream_views(raw: &str) -> Vec<(&'static str, String)> {
    let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
    let no_params: String = raw.split('/').map(|seg| seg.split(';').next().unwrap_or("")).collect::<Vec<_>>().join("/");
    let resolve =
        |p: &str| url::Url::parse("http://h").unwrap().join(p).map(|u| u.path().to_string()).unwrap_or_default();
    vec![
        ("decoded (Python, Node, Go)", decode(raw)),
        ("WHATWG URL", decode(&resolve(raw))),
        ("path parameters removed (Java)", decode(&resolve(&no_params))),
        ("decoded twice", decode(&resolve(&decode(raw)))),
    ]
}

/// Whether a Cookie header value holds one of nauth's cookies, splitting on ';' and ','.
pub fn has_nauth_cookie(value: &str) -> bool {
    value.split([';', ',']).any(|p| p.split('=').next().unwrap_or("").trim().trim_matches('"').starts_with(COOKIE_NAME))
}

/// Whether a raw query holds an `auth` parameter, splitting on '&' and ';'.
pub fn has_auth_param(query: &str) -> bool {
    query.split(['&', ';']).any(|pair| {
        let name = pair.split('=').next().unwrap_or("").replace('+', " ");
        percent_decode_str(&name).decode_utf8_lossy() == "auth"
    })
}
