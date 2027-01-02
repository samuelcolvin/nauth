//! The checks the one fuzz target runs, and the models of how upstreams and browsers read what nauth forwards.
//!
//! [`functions`] checks the parsing functions on their own, [`races`] runs operations on credentials against a model
//! of which must still work, and [`world`] sends raw bytes to a running nauth.

pub mod functions;
pub mod races;
pub mod wire;
pub mod world;

use std::sync::LazyLock;

use nauth::access::Access;
use nauth::headers::COOKIE_NAME;
use percent_encoding::percent_decode_str;

/// `site.access` of the nauth that the target runs.
pub const ACCESS: [&str; 8] = [
    "open:/public/*",
    "open:/healthz",
    "open:/free*",
    "open:/shop/account/public/*",
    "auth:/shop/account/*",
    "auth:/shop/bill*",
    "auth:/shop/orders/private/*",
    "open:/shop/*",
];

/// Headers `docs.md` says no client can send to the upstream: frameworks read them in place of the request's own
/// client address, host, path or method. Kept apart from nauth's own list, so a name dropped from that one fails.
pub const NEVER_FORWARDED: [&str; 25] = [
    "authorization",
    "expect",
    "proxy",
    "forwarded",
    "proxy-authorization",
    "x-real-ip",
    "x-client-ip",
    "client-ip",
    "x-cluster-client-ip",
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

/// Headers of other proxies, platforms and frameworks that nauth removes unless `upstream.block_known_headers` is
/// false, which the target leaves on. A sample of nauth's list, kept apart from it, so a name dropped from that one
/// fails.
pub const KNOWN_BLOCKED: [&str; 16] = [
    "cf-connecting-ip",
    "true-client-ip",
    "remote-user",
    "remote-groups",
    "x-remote-user",
    "x-user",
    "x-auth-user",
    "x-authenticated-userid",
    "teleport-jwt-assertion",
    "x-goog-iap-jwt-assertion",
    "client-cert",
    "x-script-name",
    "x-waws-unencoded-url",
    "x-matched-path",
    "x-middleware-subrequest",
    "x-accel-mapping",
];

/// The start of the names of header families that nauth removes with [`KNOWN_BLOCKED`].
pub const KNOWN_BLOCKED_PREFIXES: [&str; 12] = [
    "x-auth-request-",
    "x-authentik-",
    "x-pomerium-",
    "x-webauth-",
    "cf-access-",
    "x-goog-authenticated-user-",
    "x-amzn-oidc-",
    "x-ms-client-principal",
    "tailscale-",
    "x-envoy-",
    "x-astro-",
    "x-invoke-",
];

/// Whether a header name is in [`KNOWN_BLOCKED`] or starts with one of [`KNOWN_BLOCKED_PREFIXES`].
pub fn known_blocked(name: &str) -> bool {
    KNOWN_BLOCKED.contains(&name) || KNOWN_BLOCKED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Whether nauth forwards the path with no credential when `site.access` is [`ACCESS`].
pub fn nauth_open(p: &str) -> bool {
    static PARSED: LazyLock<Access> = LazyLock::new(|| Access::parse(&ACCESS.map(String::from), |_| false).unwrap());
    PARSED.is_open(p)
}

/// Whether [`ACCESS`] means a path to be open, for the path as an upstream reads it. Written without nauth's own
/// matcher, and with `/shop/account`, `/shop/bill*` and `/shop/orders/private` private in any case, as for an upstream
/// that ignores it.
pub fn meant_open(seen: &str) -> bool {
    let lower = seen.to_lowercase();
    let under =
        |path: &str, top: &str| path.strip_prefix(top).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    seen == "/healthz"
        || seen.starts_with("/free")
        || under(seen, "/public")
        || under(seen, "/shop/account/public")
        || (under(seen, "/shop")
            && !under(&lower, "/shop/account")
            && !lower.starts_with("/shop/bill")
            && !under(&lower, "/shop/orders/private"))
}

/// The paths of a token that is not for every path.
pub const LIMITED_PATHS: [&str; 2] = ["/doc", "/docs/*"];

/// Whether [`LIMITED_PATHS`] means to cover a path, as an upstream reads it. Written without nauth's own matcher.
pub fn in_limited(seen: &str) -> bool {
    seen == "/doc" || seen == "/docs" || seen.starts_with("/docs/")
}

/// The path each kind of upstream routes on.
pub fn upstream_views(raw: &str) -> Vec<(&'static str, String)> {
    let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
    let no_params: String = raw.split('/').map(|seg| seg.split(';').next().unwrap_or("")).collect::<Vec<_>>().join("/");
    let resolve =
        |p: &str| url::Url::parse("http://h").unwrap().join(p).map(|u| u.path().to_string()).unwrap_or_default();
    let twice = decode(&decode(raw));
    vec![
        ("decoded (Python, Node, Go)", decode(raw)),
        ("WHATWG URL", decode(&resolve(raw))),
        ("path parameters removed (Java)", decode(&resolve(&no_params))),
        ("decoded twice", decode(&resolve(&decode(raw)))),
        ("decoded twice and cut at a NUL", twice.split('\0').next().unwrap_or_default().to_string()),
        ("decoded twice, control characters dropped", twice.chars().filter(|c| !c.is_control()).collect()),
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

/// Whether `Cache-Control` values keep a response out of shared caches: one has `private` with no field names, or
/// `no-store` with no `must-understand` beside it. A comma in a quoted text ends no directive.
pub fn kept_from_shared_caches<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> bool {
    let mut directives = vec![Vec::new()];
    for value in values {
        let mut quoted = false;
        for b in value {
            quoted ^= *b == b'"';
            if *b == b',' && !quoted {
                directives.push(Vec::new());
            } else if let Some(last) = directives.last_mut() {
                last.push(b.to_ascii_lowercase());
            }
        }
        directives.push(Vec::new());
    }
    let has = |name: &[u8]| directives.iter().any(|d| d.trim_ascii() == name);
    has(b"private") || (has(b"no-store") && !has(b"must-understand"))
}

/// Whether a header says to one shared cache, or to those that support RFC 9213, what `Cache-Control` says to all. Such
/// a cache then does not look at `Cache-Control`. CDNs put their name in front of `CDN-Cache-Control`.
pub fn for_one_shared_cache(name: &str) -> bool {
    name.ends_with("cdn-cache-control") || ["surrogate-control", "x-accel-expires"].contains(&name)
}
