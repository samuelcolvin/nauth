//! Checks on the functions that parse what a client sends, called with the input and no running nauth.

use std::sync::LazyLock;

use http::{HeaderMap, HeaderName, HeaderValue, header};
use nauth::crypto::{Purpose, Secrets};
use nauth::front::BehindProxy;
use nauth::headers::{
    Blocked, COOKIE_NAME, Forwarding, JWT_HEADER, session_cookie, split_auth_param, to_client, to_upstream,
};

use crate::{
    KNOWN_BLOCKED, LIMITED_PATHS, NEVER_FORWARDED, has_auth_param, has_nauth_cookie, in_limited, known_blocked,
    meant_open, nauth_open, sets_nauth_cookie, upstream_views,
};

/// What nauth removes with no `[upstream]` setting for it.
static BLOCKED: Blocked = Blocked::known();

const SITE: &str = "https://app.example.com";

static SECRETS: LazyLock<Secrets> =
    LazyLock::new(|| Secrets::new("a fuzzing secret that is long enough to use").unwrap());

/// Runs every check on `data`: as headers whatever it holds, and as a path, a query, URLs and keys
/// when it is UTF-8.
pub fn check(data: &[u8]) {
    let (request, reply) = data.split_at(data.iter().position(|b| *b == 0).unwrap_or(data.len()));
    headers(request, reply);
    if let Ok(s) = std::str::from_utf8(data) {
        path(s);
        query(s);
        urls(s);
        decode(s);
    }
}

/// Lines of `name: value`.
fn header_map(data: &[u8]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for line in data.split(|b| *b == b'\n') {
        let Some(i) = line.iter().position(|b| *b == b':') else { continue };
        if let (Ok(n), Ok(v)) =
            (HeaderName::from_bytes(&line[..i]), HeaderValue::from_bytes(line[i + 1..].trim_ascii()))
        {
            h.append(n, v);
        }
    }
    h
}

/// Whatever headers a client sends, the upstream gets none of nauth's credentials and no forwarding header but
/// nauth's own. Whatever the upstream answers, the browser gets none of nauth's cookies.
///
/// # Arguments
/// * `request` - the client's headers, as lines of `name: value`
/// * `reply` - the upstream's headers, in the same form
pub fn headers(request: &[u8], reply: &[u8]) {
    let f = Forwarding {
        proto: "https",
        host: "app.example.com",
        peer: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        behind: None,
        jwt: Some("the.jwt"),
        traceparent: None,
        websocket: false,
        blocked: &BLOCKED,
    };
    let sent = header_map(request);

    // the session cookie is the one pair with exactly nauth's name, and none when there are two
    let named: Vec<&[u8]> = sent
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter_map(|pair| {
            let i = pair.iter().position(|b| *b == b'=')?;
            (pair[..i].trim_ascii() == COOKIE_NAME.as_bytes()).then(|| pair[i + 1..].trim_ascii())
        })
        .collect();
    let read = session_cookie(&sent);
    match named.as_slice() {
        [one] => assert_eq!(read.as_deref(), Some(String::from_utf8_lossy(one).trim_matches('"')), "{sent:?}"),
        _ => assert_eq!(read, None, "{sent:?}"),
    }

    behind_proxy(&sent, &f);
    let mut h = sent;
    // every name that is never forwarded is sent, whatever the input holds
    let families = ["x-auth-request-email", "x-amzn-oidc-data", "x-ms-client-principal-name", "x-astro-path"];
    let more = ["x-forwarded-for", "x-forwarded-port", "x_real_ip", JWT_HEADER];
    for name in NEVER_FORWARDED.into_iter().chain(KNOWN_BLOCKED).chain(families).chain(more) {
        h.append(HeaderName::from_static(name), HeaderValue::from_static("6.6.6.6"));
    }
    to_upstream(&mut h, &f);
    assert_eq!(h.get_all(JWT_HEADER).iter().collect::<Vec<_>>(), ["the.jwt"]);
    assert_eq!(h.get_all("x-forwarded-for").iter().collect::<Vec<_>>(), ["127.0.0.1"]);
    assert_eq!(h.get_all("x-forwarded-host").iter().collect::<Vec<_>>(), ["app.example.com"]);
    assert_eq!(h.get_all("x-forwarded-proto").iter().collect::<Vec<_>>(), ["https"]);
    for name in h.keys() {
        let n = name.as_str();
        assert!(!NEVER_FORWARDED.contains(&n), "{n} reached the upstream");
        assert!(!n.contains(|c: char| c != '-' && !c.is_ascii_alphanumeric()), "{n} reached the upstream");
        assert!(!known_blocked(n), "{n} reached the upstream");
        let ours = ["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"].contains(&n);
        assert!(ours || !n.starts_with("x-forwarded-"), "{n} reached the upstream");
        assert!(!["connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"].contains(&n), "{n}");
    }
    for v in h.get_all(header::COOKIE) {
        // a forwarded cookie may hold bytes that are not ASCII
        assert!(!has_nauth_cookie(&String::from_utf8_lossy(v.as_bytes())), "{v:?}");
    }

    let mut h = header_map(reply);
    to_client(&mut h, false);
    for v in h.get_all(header::SET_COOKIE) {
        assert!(!sets_nauth_cookie(v.as_bytes()), "{v:?} reached the browser");
    }
}

/// Behind another proxy the upstream gets one `X-Forwarded-For`, which is an address, and never a client's address
/// header that disagrees with it. What the proxy itself added is what counts, whatever the client sent before it.
fn behind_proxy(sent: &HeaderMap, f: &Forwarding<'_>) {
    static ALLOWED: std::sync::LazyLock<Blocked> = std::sync::LazyLock::new(|| {
        Blocked::parse(true, &nauth::front::CLOUDFLARE_HEADERS.map(str::to_string), &[]).unwrap()
    });
    // what each proxy adds to the client's header, with 203.0.113.7 as the client's address
    for (kind, blocked, added) in [
        (BehindProxy::Cloudflare, &*ALLOWED, None),
        (BehindProxy::GcpApplicationLb, f.blocked, Some("6.6.6.6,203.0.113.7,34.1.2.3")),
        (BehindProxy::XForwardedFor, f.blocked, Some("6.6.6.6, 203.0.113.7")),
    ] {
        let f = Forwarding { behind: Some(kind), blocked, ..*f };
        let mut h = sent.clone();
        to_upstream(&mut h, &f);
        let address = |h: &HeaderMap, name| -> std::net::IpAddr {
            let values: Vec<_> = h.get_all(name).iter().collect();
            assert_eq!(values.len(), 1, "{name}: {values:?}");
            values[0].to_str().unwrap().trim().parse().unwrap()
        };
        let client = address(&h, "x-forwarded-for");
        if h.contains_key("cf-connecting-ip") {
            assert_eq!(kind, BehindProxy::Cloudflare, "{sent:?}");
            assert_eq!(address(&h, "cf-connecting-ip"), client, "{sent:?}");
        }
        // a proxy that appends to the client's header
        let mut h = sent.clone();
        if let Some(added) = added {
            h.append("x-forwarded-for", HeaderValue::from_static(added));
            to_upstream(&mut h, &f);
            assert_eq!(address(&h, "x-forwarded-for").to_string(), "203.0.113.7", "{sent:?}");
        }
    }
}

/// Checks `s` as a path, and as what follows or precedes a dot segment under each prefix that matters.
///
/// `path::check` refuses `..` and each form an upstream reads as `..`, such as one cut short by `;` or
/// `%23`. A form it misses is a few bytes after the dots, and mutation rarely builds a whole path that ends
/// in them, so the input is also tried as those few bytes.
pub fn path(s: &str) {
    // the request target's path ends at '?'
    let s = s.split(['?', '#']).next().unwrap_or("");
    path_as_sent(&format!("/{s}"));
    for prefix in ["/public/", "/public/x/", "/free", "/shop/", "/shop/account/public/", "/doc/", "/docs/", "/docs/x/"]
    {
        for dots in ["..", "."] {
            path_as_sent(&format!("{prefix}{dots}{s}"));
            path_as_sent(&format!("{prefix}{s}{dots}"));
        }
    }
}

/// A token with the paths [`LIMITED_PATHS`].
static LIMITED: LazyLock<nauth::gateway::model::Token> = LazyLock::new(|| {
    let record = serde_json::json!({
        "send": "header", "hash": "", "user_id": "u", "paths": LIMITED_PATHS, "created": 0,
    });
    serde_json::from_value(record).unwrap()
});

/// A path nauth accepts as open is meant to be open however the upstream reads it, and decodes to UTF-8. One that a
/// token's paths allow is one of them however the upstream reads it.
fn path_as_sent(raw: &str) {
    // only what a request can carry: hyper parses the target with the http crate
    if http::uri::PathAndQuery::try_from(raw).is_err() || nauth::path::check(raw).is_err() {
        return;
    }
    assert!(percent_encoding::percent_decode_str(raw).decode_utf8().is_ok(), "{raw:?} is not UTF-8 once decoded");
    if nauth_open(raw) {
        for (how, seen) in upstream_views(raw) {
            assert!(meant_open(&seen), "{raw:?} is open to nauth, but {how} routes it to {seen:?}");
        }
    }
    // a token or link for /doc and /docs/* works only for what every upstream reads as one of those
    if LIMITED.allows(raw, &http::Method::GET) {
        for (how, seen) in upstream_views(raw) {
            assert!(
                in_limited(&seen),
                "a token for /doc and /docs/* works for {raw:?}, which {how} routes to {seen:?}"
            );
        }
    }
}

/// No `auth` parameter is left in the query nauth forwards, and taking it out again changes nothing.
pub fn query(s: &str) {
    let (kept, _) = split_auth_param(Some(s));
    if let Some(kept) = kept {
        assert!(!has_auth_param(&kept), "{s:?} forwarded as {kept:?}");
        let (again, found) = split_auth_param(Some(&kept));
        assert_eq!(again.as_deref(), Some(&*kept), "{s:?}");
        assert!(found.is_empty(), "{s:?}");
    }
}

/// URLs nauth accepts from clients: where to go after sign-in, OAuth redirect URIs and resources.
fn urls(s: &str) {
    let site = url::Url::parse(SITE).unwrap();

    let next = nauth::gateway::login::safe_next(Some(s), &nauth::config::Paths::default());
    let went = site.join("/x/").unwrap().join(&next).unwrap();
    assert_eq!(went.origin(), site.origin(), "{s:?} -> {next:?}");

    if nauth::gateway::oauth::redirect_uri_ok(s) {
        let u = url::Url::parse(s).unwrap();
        let handled = [
            "javascript",
            "data",
            "file",
            "blob",
            "about",
            "vbscript",
            "view-source",
            "smb",
            "mailto",
            "googlechromes",
            "microsoft-edge",
            "x-safari-https",
        ];
        assert!(!handled.contains(&u.scheme()), "{s:?}");
        // a program that is not a browser gets no web address to open
        if !matches!(u.scheme(), "http" | "https") {
            let text = s.to_ascii_lowercase();
            assert!(!text.contains("http:") && !text.contains("https:"), "{s:?}");
        }
        assert!(u.fragment().is_none() && u.username().is_empty() && u.password().is_none(), "{s:?}");
        if u.scheme() == "http" {
            let loopback = match u.host() {
                Some(url::Host::Domain(d)) => d == "localhost",
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            assert!(loopback, "{s:?}");
        }
    }

    if nauth::gateway::oauth::resource_ok(SITE, s) {
        assert_eq!(url::Url::parse(s).unwrap().origin(), site.origin(), "{s:?}");
    }
}

/// Values nauth decodes from clients, providers and admins: keys, sealed state, JWTs, email addresses, and the ids of
/// users.
fn decode(s: &str) {
    if let Some(k) = nauth::gateway::keys::Key::parse(s) {
        assert_eq!(k.reveal().as_str(), s);
        // the owner and the key's own id name objects in the store
        assert!(nauth::gateway::keys::valid_id(k.own_id()));
        assert!(k.owner().bytes().all(|b| b.is_ascii_alphanumeric()), "{s:?}");
        // the fuzzer does not have the secret, so it cannot make an id nauth issued
        assert!(!k.issued(&SECRETS), "{s:?} passes as an id nauth issued");
    }
    assert!(SECRETS.decrypt(Purpose::SignInState, "ctx", s).is_err(), "{s:?} decrypted");
    if let Ok(e) = nauth::gateway::manage::normalize_email(s) {
        assert_eq!(nauth::gateway::manage::normalize_email(&e).ok().as_deref(), Some(e.as_str()), "{s:?}");
        assert_eq!(e, e.to_ascii_lowercase());
    }
    user_id(s);
    // no input verifies as a JWT: the key is not one anything was signed with
    let _ = nauth::jwt::decode_header(s);
    let _ = nauth::jwt::decode_claims(s);
    let expect = nauth::jwt::Expect { issuers: &["https://i"], audiences: &["a"], leeway: 0 };
    assert!(nauth::jwt::verify(s, "AQAB", "AQAB", &expect, 0).is_err(), "{s:?} verified");
}

/// A user has one id, which is the provider and the account and nothing else, and a path in the store that no id can
/// lead out of.
fn user_id(s: &str) {
    use nauth::gateway::user_id::{provider_of, user_id};
    if let Some(method) = provider_of(s) {
        let (slug, account) = s.split_once(':').unwrap();
        assert_eq!((method.slug(), user_id(method, account).as_deref()), (slug, Some(s)));
        assert!(account.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)), "{s:?}");
        // another way to write the number would be a second user for one account
        assert!(slug != "github" || account.parse::<u64>().unwrap().to_string() == account, "{s:?}");
    }
    let path = nauth::gateway::model::User::path(s);
    let key = path.strip_prefix("users/").and_then(|rest| rest.strip_suffix(".json")).unwrap();
    assert!(key.len() == 22 && key.bytes().all(|b| b.is_ascii_alphanumeric()), "{s:?} is at {path}");
}
