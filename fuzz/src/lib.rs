//! The checks the one fuzz target runs, and the models of how upstreams and browsers read what nauth forwards.
//!
//! [`functions`] checks the parsing functions on their own, and [`world`] sends raw bytes to a running nauth.

pub mod functions;
pub mod world;

use std::sync::LazyLock;

use nauth::access::Access;
use nauth::headers::COOKIE_NAME;
use percent_encoding::percent_decode_str;

/// `site.access` of the nauth that the target runs.
pub const ACCESS: [&str; 7] = [
    "open:/public/*",
    "open:/healthz",
    "open:/free*",
    "open:/shop/account/public/*",
    "auth:/shop/account/*",
    "auth:/shop/bill*",
    "open:/shop/*",
];

/// Headers the README says no client can send to the upstream: frameworks read them in place of the request's own
/// client address, host, path or method. Kept apart from nauth's own list, so a name dropped from that one fails.
pub const NEVER_FORWARDED: [&str; 25] = [
    "authorization",
    "forwarded",
    "proxy-authorization",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "client-ip",
    "x-cluster-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-forwarded",
    "forwarded-for",
    "x-host",
    "x-original-host",
    "x-http-host-override",
    "x-original-url",
    "x-rewrite-url",
    "x-original-uri",
    "x-original-method",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Whether nauth forwards the path with no credential when `site.access` is [`ACCESS`].
pub fn nauth_open(p: &str) -> bool {
    static PARSED: LazyLock<Access> = LazyLock::new(|| Access::parse(&ACCESS.map(String::from), |_| false).unwrap());
    PARSED.is_open(p)
}

/// Whether [`ACCESS`] means a path to be open, for the path as an upstream reads it. Written without nauth's own matcher.
/// nauth decodes a path twice, so a path that the upstream leaves encoded is tried decoded too.
pub fn meant_open(seen: &str) -> bool {
    let open = |path: &str| {
        let path = path.to_lowercase();
        let names: Vec<&str> = path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .split('/')
            .map(|s| s.split(';').next().unwrap_or("").trim_end_matches([' ', '.']))
            .filter(|s| !s.is_empty())
            .collect();
        match names[..] {
            ["public", ..] | ["healthz" | "shop"] | ["shop", "account", "public", ..] => true,
            ["shop", "account", ..] | [] => false,
            ["shop", name, ..] => !name.starts_with("bill"),
            [name, ..] => name.starts_with("free"),
        }
    };
    open(seen) || open(&percent_decode_str(seen).decode_utf8_lossy())
}

/// The path each kind of upstream routes on.
pub fn upstream_views(raw: &str) -> Vec<(&'static str, String)> {
    let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
    let no_params: String = raw.split('/').map(|seg| seg.split(';').next().unwrap_or("")).collect::<Vec<_>>().join("/");
    // joined as text: `Url::join` reads the `//` that `/;x/a` leaves as the start of a host
    let resolve = |p: &str| url::Url::parse(&format!("http://h{p}")).map(|u| u.path().to_string()).unwrap_or_default();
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

/// Whether a browser would store a `Set-Cookie` value under one of nauth's names. RFC 6265bis 5.6: the name
/// precedes the first '=' in the part before the first ';'. With no name, older browsers send the value back
/// alone, so it is stored as the value.
pub fn sets_nauth_cookie(value: &[u8]) -> bool {
    let s = String::from_utf8_lossy(value);
    let pair = s.split(';').next().unwrap_or("");
    let (name, value) = pair.split_once('=').unwrap_or(("", pair));
    let name = name.trim_matches([' ', '\t']);
    let stored_as = if name.is_empty() { value.trim_matches([' ', '\t']) } else { name };
    stored_as.starts_with(COOKIE_NAME)
}

/// Whether a raw query holds an `auth` parameter, splitting on '&' and ';'.
pub fn has_auth_param(query: &str) -> bool {
    query.split(['&', ';']).any(|pair| {
        let name = pair.split('=').next().unwrap_or("").replace('+', " ");
        percent_decode_str(&name).decode_utf8_lossy() == "auth"
    })
}

/// Whether `Cache-Control` values keep a response out of shared caches: one has `private` or `no-store`.
pub fn kept_from_shared_caches<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> bool {
    values.into_iter().flat_map(|v| v.split(|b| *b == b',')).any(|d| {
        let d = d.trim_ascii().to_ascii_lowercase();
        d == b"no-store" || d == b"private" || d.starts_with(b"private=")
    })
}
