//! Properties checked on generated input: wherever nauth and an upstream or a browser read the same bytes,
//! they must not disagree in a way that lets a request past nauth or leaks a key.

use std::net::SocketAddr;
use std::sync::LazyLock;

use http::{HeaderMap, HeaderValue, header};
use nauth::access::Access;
use nauth::front::BehindProxy;
use nauth::headers::{Blocked, COOKIE_NAME, Forwarding, split_auth_param, to_client, to_upstream};
use percent_encoding::percent_decode_str;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// Strings built from pieces that matter to the parsers, so the generator reaches the interesting cases.
fn pieces(set: &'static [&'static str], max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(prop_oneof![9 => prop::sample::select(set).prop_map(String::from), 1 => "[ -~]{1,3}"], 0..max)
        .prop_map(|v| v.concat())
}

const PATH: &[&str] = &[
    "/",
    "/",
    ".",
    "..",
    "%2e",
    "%2f",
    "%5c",
    "%25",
    "%3b",
    ";",
    "\\",
    "public",
    "admin",
    "healthz",
    "shop",
    "account",
    "%61ccount",
    "Account",
    "bill",
    "%62ill",
    "Bills",
    "free",
    "a",
    "x=1",
    "%20",
    "%c0%ae",
    "~",
    "+",
    "%00",
    "%252e",
    "%252f",
    "%255c",
    "%32",
    "%65",
    "%32%65",
    "%e0%80%ae",
    "%c3%a9",
    "%23",
    "%3f",
    "%3F",
    "..%20",
];
const COOKIE_BYTES: &[&[u8]] = &[
    b"__Host-nauth",
    b"__Host-nauth-signin",
    b"=",
    b";",
    b",",
    b" ",
    b"\"",
    b"a",
    b"b=1",
    b"\t",
    b"x",
    b"%5F",
    // bytes that are not ASCII, which `HeaderValue::to_str` refuses: valid UTF-8 and not
    b"\xc3\xa9",
    b"\xff",
];

/// Like [`pieces`], for bytes that need not be text.
fn byte_pieces(set: &'static [&'static [u8]], max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop::sample::select(set), 0..max).prop_map(|v| v.concat())
}
const COOKIE: &[&str] = &["__Host-nauth", "__Host-nauth-signin", "=", ";", ",", " ", "\"", "a", "b=1", "\t", "x"];
const QUERY: &[&str] = &["auth", "=", "&", ";", "a", "b=1", "%61uth", "+", "%26", "%3d", "nauth_link_k", "%20", "AUTH"];
const ACCESS: [&str; 8] = [
    "open:/public/*",
    "open:/healthz",
    "open:/free*",
    "open:/shop/account/public/*",
    "auth:/shop/account/*",
    "auth:/shop/bill*",
    "auth:/shop/orders/private/*",
    "open:/shop/*",
];

/// Whether nauth forwards the path with no credential when `site.access` is [`ACCESS`].
fn nauth_open(p: &str) -> bool {
    static PARSED: LazyLock<Access> = LazyLock::new(|| Access::parse(&ACCESS.map(String::from), |_| false).unwrap());
    PARSED.is_open(p)
}

/// Whether [`ACCESS`] means a path to be open, for the path as an upstream reads it. Written without nauth's own
/// matcher, and with `/shop/account`, `/shop/bill*` and `/shop/orders/private` private in any case, as for an upstream
/// that ignores it.
fn meant_open(seen: &str) -> bool {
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

/// The path an upstream routes on.
fn upstream_views(raw: &str) -> Vec<(&'static str, String)> {
    let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
    // Tomcat, Jetty and Spring: `;params` are removed from each segment, then dot segments resolved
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

fn forwarding() -> Forwarding<'static> {
    Forwarding {
        proto: "https",
        host: "app.example.com",
        peer: SocketAddr::from(([127, 0, 0, 1], 1)),
        behind: None,
        jwt: None,
        traceparent: None,
        websocket: false,
        blocked: &KNOWN,
    }
}

/// What nauth removes with no `[upstream]` setting for it.
static KNOWN: Blocked = Blocked::known();

/// The start of the names of header families that only a proxy or a platform sets. Kept apart from nauth's own
/// list, so a prefix dropped from that one fails.
const FAMILIES: &[&str] = &[
    "x-forwarded-",
    "x-auth-request-",
    "x-authentik-",
    "x-pomerium-",
    "x-webauth-",
    "cf-access-",
    "cf-cert-",
    "x-goog-authenticated-user-",
    "cloudfront-viewer-",
    "x-amzn-oidc-",
    "x-ms-client-principal",
    "tailscale-",
    "x-consumer-",
    "ssl-client-",
    "x-envoy-",
    "x-astro-",
    "x-invoke-",
];

/// Headers that nauth removes whatever the settings are, or sets itself. Kept apart from nauth's own lists.
const ALWAYS_REMOVED: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-",
    "forwarded",
    "nauth-jwt-assertion",
    "authorization",
    "cookie",
    "host",
    "traceparent",
    "connection",
    "transfer-encoding",
    "x-real-ip",
    "fastly-client-ip",
    "x-original-url",
    "x-http-method-override",
    "x-host",
    "x_forwarded_for",
];

/// Paths that some upstream reads as leaving the open prefix, each found by the fuzzer or the property below.
/// nauth refuses each, or else every upstream still reads it as open.
#[test]
fn paths_that_left_the_open_prefix() {
    for raw in [
        "/public/..;/admin",
        "/public/..%3B/admin",
        "/public/..%23555",
        "/public/..%3F/admin",
        // a URL parser drops the space from the end of the decoded path
        "/public/..%20",
        "/public/.%20",
        "/public/..%20%20",
        "/public/x/..%20",
    ] {
        if nauth::path::check(raw).is_ok() && nauth_open(raw) {
            for (how, seen) in upstream_views(raw) {
                assert!(meant_open(&seen), "{raw:?} is open to nauth, but {how} routes it to {seen:?}");
            }
        }
    }
}

/// Paths with an encoded `?` or `#` in `;params`. An upstream that drops `;params` before it decodes reads each as
/// under `auth:/shop/orders/private/*`, and one that decodes first ends the path before `private`.
#[test]
fn an_encoded_query_in_params_hides_no_private_path() {
    for raw in [
        "/shop/orders;%3F/private/x",
        "/shop/orders;%23/private/x",
        "/shop/orders;%253F/private",
        "/shop/orders;a%3Fb/private/x",
        "/shop/orders;%3F/Private/x",
    ] {
        assert_eq!(nauth::path::check(raw), Ok(()), "{raw}");
        assert!(upstream_views(raw).iter().any(|(_, seen)| !meant_open(seen)), "{raw:?} is private to no upstream");
        assert!(!nauth_open(raw), "{raw:?} is open");
    }
}

/// Every short text that can follow or precede a dot segment under an open prefix: each percent escape and each
/// printable ASCII character, alone and in pairs. nauth refuses the path, or every upstream still reads it as
/// open. The dot-segment forms nauth has missed were all one or two of these after the dots.
#[test]
fn nothing_around_a_dot_segment_leaves_the_open_prefix() {
    // not '?' or '#': the path of a request ends there
    let mut units: Vec<String> =
        (0x21..0x7f_u8).filter(|b| !b"?#".contains(b)).map(|b| char::from(b).to_string()).collect();
    units.extend((0..=255_u8).map(|b| format!("%{b:02x}")));
    units.extend((0..=255_u8).filter(|b| b % 16 > 9 || b / 16 > 9).map(|b| format!("%{b:02X}")));
    let mut around: Vec<String> = units.clone();
    around.extend(units.iter().flat_map(|a| units.iter().map(move |b| format!("{a}{b}"))));

    let accepted = |raw: &str| {
        http::uri::PathAndQuery::try_from(raw).is_ok() && nauth::path::check(raw).is_ok() && nauth_open(raw)
    };
    let mut left = Vec::new();
    for prefix in ["/public/", "/free", "/shop/", "/shop/account/public/"] {
        for dots in ["..", "."] {
            for text in &around {
                for raw in [format!("{prefix}{dots}{text}"), format!("{prefix}{text}{dots}")] {
                    let views = if accepted(&raw) { upstream_views(&raw) } else { Vec::new() };
                    if let Some((how, seen)) = views.into_iter().find(|(_, seen)| !meant_open(seen)) {
                        left.push(format!("{raw:?}: {how} routes it to {seen:?}"));
                    }
                }
            }
        }
    }
    let first = left[..left.len().min(40)].join("\n");
    assert!(left.is_empty(), "{} paths are open to nauth and not to an upstream, the first:\n{first}", left.len());
}

proptest! {
    // PROPTEST_CASES=500000 for a long run
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(5_000),
        // the seeds of past failures are in tests/properties.proptest-regressions; by default proptest would look for
        // them outside `tests/`, because of tests/main.rs
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    /// A path nauth treats as open is meant to be open however the upstream reads it.
    #[test]
    fn open_paths_agree_with_the_upstream(
        top in prop::sample::select(&["/", "/shop/", "/shop/account/", "/shop/bill", "/free"][..]),
        segs in prop::collection::vec(pieces(PATH, 3), 1..6),
    ) {
        let raw = format!("{top}{}", segs.join("/"));
        if nauth::path::check(&raw).is_ok() && nauth_open(&raw) {
            for (how, seen) in upstream_views(&raw) {
                prop_assert!(meant_open(&seen), "{raw:?} is open to nauth, but {how} routes it to {seen:?}");
            }
        }
    }

    /// No spelling of a path under `auth:` that some upstream routes there is open, although `open:/shop/*` is later.
    #[test]
    fn no_spelling_of_a_private_path_is_open(
        before in prop::sample::select(&["", "/;x", "/%20", "/...", "/;%3F", "/;%2523x"][..]),
        name in prop::sample::select(&["account", "bill", "bills"][..]),
        how in prop::collection::vec(0..4_u8, 7),
        after in prop::sample::select(
            &["", "/", "/x", ";x", ";x/y", "%3Bx", "%253Bx", "%20", ".", "%23x", "%3Fx/y", "%253Fx"][..]
        ),
    ) {
        let name: String = name.chars().zip(how).map(|(c, how)| match how {
            0 => c.to_string(),
            1 => c.to_uppercase().to_string(),
            2 => format!("%{:02x}", u32::from(c)),
            _ => format!("%25{:02x}", u32::from(c)),
        }).collect();
        let raw = format!("/shop{before}/{name}{after}");
        prop_assert_eq!(nauth::path::check(&raw), Ok(()), "{}", raw);
        prop_assert!(!nauth_open(&raw), "{raw:?} is open");
    }

    /// A token or a link for some paths works only for a path that every upstream reads as one of them.
    #[test]
    fn a_token_works_only_for_its_paths(
        top in prop::sample::select(&["/public", "/shop", "/admin", ""][..]),
        rest in pieces(PATH, 8),
    ) {
        use nauth::gateway::model::Token;
        let path = format!("{top}/{rest}");
        let token = |send: &str, paths: serde_json::Value| -> Token {
            let record = serde_json::json!({"send": send, "hash": "", "user_id": "u", "paths": paths, "created": 1});
            serde_json::from_value(record).unwrap()
        };
        let get = http::Method::GET;
        for send in ["header", "url"] {
            // no path at all, whether the list is empty, absent or not a list of patterns
            for none in [serde_json::json!([]), serde_json::json!(["public/*"]), serde_json::json!(["*"])] {
                prop_assert!(!token(send, none).allows(&path, &get));
            }
            let some = token(send, serde_json::json!(["/public/*", "/shop/account"]));
            if nauth::path::check(&path).is_ok() && some.allows(&path, &get) {
                for (how, seen) in upstream_views(&path) {
                    let meant = seen == "/public" || seen.starts_with("/public/") || seen == "/shop/account";
                    prop_assert!(meant, "{path:?} is allowed, but {how} routes it to {seen:?}");
                }
            }
        }
        prop_assert!(!token("url", serde_json::json!(["/*"])).allows(&path, &http::Method::POST));
    }

    /// A path nauth accepts is UTF-8 once decoded, so no overlong form of `.` or `/` reaches an upstream that
    /// would accept one.
    #[test]
    fn accepted_paths_decode_to_utf8(segs in prop::collection::vec(pieces(PATH, 3), 1..6)) {
        let raw = format!("/{}", segs.join("/"));
        if nauth::path::check(&raw).is_ok() {
            prop_assert!(percent_decode_str(&raw).decode_utf8().is_ok(), "{raw:?}");
        }
    }

    /// [`nauth_cookies_never_reach_the_upstream`] for header values that are not ASCII.
    #[test]
    fn nauth_cookies_never_reach_the_upstream_in_any_bytes(
        values in prop::collection::vec(byte_pieces(COOKIE_BYTES, 8), 1..3)
    ) {
        let mut h = HeaderMap::new();
        for v in &values {
            if let Ok(v) = HeaderValue::from_bytes(v) {
                h.append(header::COOKIE, v);
            }
        }
        to_upstream(&mut h, &forwarding());
        for v in h.get_all(header::COOKIE) {
            let s = String::from_utf8_lossy(v.as_bytes());
            for pair in s.split([';', ',']) {
                let name = pair.split('=').next().unwrap_or("").trim().trim_matches('"');
                prop_assert!(!name.starts_with(COOKIE_NAME), "{values:?} forwarded as {s:?}");
            }
        }
    }

    /// The session cookie is read whatever other cookies are beside it, unless it is sent twice.
    #[test]
    fn session_cookie_is_read_beside_any_bytes(
        before in byte_pieces(COOKIE_BYTES, 4),
        after in byte_pieces(COOKIE_BYTES, 4)
    ) {
        let mut value = before.clone();
        value.extend_from_slice(b"; __Host-nauth=the-session; ");
        value.extend_from_slice(&after);
        let Ok(hv) = HeaderValue::from_bytes(&value) else { return Ok(()) };
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, hv);
        let text = String::from_utf8_lossy(&value).into_owned();
        // a pair with no '=' has no name
        let named = |p: &&str| p.split_once('=').is_some_and(|(name, _)| name.trim_matches([' ', '\t']) == COOKIE_NAME);
        let sent = text.split(';').filter(named).count();
        let read = nauth::headers::session_cookie(&h);
        if sent == 1 {
            prop_assert_eq!(read.as_deref(), Some("the-session"), "{:?}", text);
        } else {
            prop_assert_eq!(read, None, "{:?}", text);
        }
    }

    /// [`upstream_cannot_set_nauth_cookies`] for header values that are not ASCII, and for a cookie with no name,
    /// which older browsers send back as its value alone.
    #[test]
    fn upstream_cannot_set_nauth_cookies_in_any_bytes(v in byte_pieces(COOKIE_BYTES, 8)) {
        let Ok(hv) = HeaderValue::from_bytes(&v) else { return Ok(()) };
        let mut h = HeaderMap::new();
        h.append(header::SET_COOKIE, hv);
        to_client(&mut h, false);
        let s = String::from_utf8_lossy(&v);
        let pair = s.split(';').next().unwrap_or("");
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        let name = name.trim_matches([' ', '\t']);
        let stored_as = if name.is_empty() { value.trim_matches([' ', '\t']) } else { name };
        if stored_as.starts_with(COOKIE_NAME) {
            prop_assert!(h.get(header::SET_COOKIE).is_none(), "{s:?} was passed to the browser");
        }
    }

    /// No cookie named like nauth's reaches the upstream, by any common way of splitting the header.
    #[test]
    fn nauth_cookies_never_reach_the_upstream(values in prop::collection::vec(pieces(COOKIE, 8), 1..3)) {
        let mut h = HeaderMap::new();
        for v in &values {
            if let Ok(v) = HeaderValue::from_str(v) {
                h.append(header::COOKIE, v);
            }
        }
        to_upstream(&mut h, &forwarding());
        for v in h.get_all(header::COOKIE) {
            let s = v.to_str().unwrap();
            for pair in s.split([';', ',']) {
                let name = pair.split('=').next().unwrap_or("").trim().trim_matches('"');
                prop_assert!(!name.starts_with(COOKIE_NAME), "{values:?} forwarded as {s:?}");
            }
        }
    }

    /// No header in a family that only a proxy or a platform sets reaches the upstream as the client sent it.
    #[test]
    fn header_families_never_reach_the_upstream(prefix in prop::sample::select(FAMILIES), rest in "[a-z0-9-]{0,12}") {
        let name = format!("{prefix}{rest}");
        let mut h = HeaderMap::new();
        h.append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), HeaderValue::from_static("the client's"));
        to_upstream(&mut h, &forwarding());
        // nauth sets three of the forwarding headers itself, to its own values
        prop_assert!(h.get_all(&name).iter().all(|v| v != "the client's"), "{name} was forwarded");
        let ours = ["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"].contains(&name.as_str());
        prop_assert_eq!(h.contains_key(&name), ours, "{}", name);
    }

    /// A header nauth removes is removed too when its hyphens are other characters, which CGI-style servers and PHP
    /// read as the same name.
    #[test]
    fn aliases_never_reach_the_upstream(
        name in prop::sample::select(
            [FAMILIES, ALWAYS_REMOVED].concat().into_iter().filter(|n| n.contains('-')).collect::<Vec<_>>()
        ),
        rest in "[a-z0-9]{0,8}",
        sep in prop::sample::select(&["_", ".", "~", "!", "+", "|", "'", "`", "^", "%", "&", "*", "#", "$"][..]),
        all in any::<bool>(),
    ) {
        let name = format!("{name}{rest}");
        let alias = if all { name.replace('-', sep) } else { name.replacen('-', sep, 1) };
        let mut h = HeaderMap::new();
        h.append(http::HeaderName::from_bytes(alias.as_bytes()).unwrap(), HeaderValue::from_static("the client's"));
        to_upstream(&mut h, &forwarding());
        prop_assert!(!h.contains_key(&alias), "{} was forwarded", alias);
    }

    /// `upstream.allow_headers` forwards the one family it names: a header of any other family is still removed,
    /// and no entry is accepted for a header that nauth removes whatever the settings are.
    #[test]
    fn allow_headers_forwards_only_what_it_names(
        allowed in prop::sample::select(&FAMILIES[1..]),
        prefix in prop::sample::select(FAMILIES),
        rest in "[a-z0-9-]{0,12}",
        always in prop::sample::select(ALWAYS_REMOVED),
    ) {
        let blocked = Blocked::parse(true, &[format!("{allowed}*")], &[]).unwrap();
        let name = format!("{prefix}{rest}");
        let mut h = HeaderMap::new();
        h.append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), HeaderValue::from_static("the client's"));
        to_upstream(&mut h, &Forwarding { blocked: &blocked, ..forwarding() });
        let forwarded = h.get_all(&name).iter().any(|v| v == "the client's");
        prop_assert_eq!(forwarded, name.starts_with(allowed), "{} with {}*", name, allowed);

        for entry in [always.to_string(), format!("{always}*"), always.to_uppercase()] {
            prop_assert!(Blocked::parse(true, std::slice::from_ref(&entry), &[]).is_err(), "{} was accepted", entry);
        }
    }

    /// Behind a proxy that appends to `X-Forwarded-For`, the upstream gets the address that proxy added and nothing
    /// that the client sent, whether the proxy adds to the client's header or sends another.
    #[test]
    fn x_forwarded_for_is_what_the_proxy_added(
        client in prop::collection::vec("[0-9a-f.:, \\[\\]]{0,24}", 0..4),
        added in any::<std::net::IpAddr>(),
        load_balancer in prop::option::of(any::<std::net::IpAddr>()),
        joined in any::<bool>(),
    ) {
        // Google's load balancer adds its own address after the client's
        let (kind, line) = match load_balancer {
            Some(own) => (BehindProxy::GcpApplicationLb, format!("{added},{own}")),
            None => (BehindProxy::XForwardedFor, added.to_string()),
        };
        let mut values = client;
        match values.last_mut() {
            Some(last) if joined => *last = format!("{last}, {line}"),
            _ => values.push(line),
        }
        let mut h = HeaderMap::new();
        for v in &values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        to_upstream(&mut h, &Forwarding { behind: Some(kind), ..forwarding() });
        let sent: Vec<_> = h.get_all("x-forwarded-for").iter().collect();
        let added = added.to_string();
        prop_assert_eq!(sent, [added.as_str()], "{:?}", values);
    }

    /// Behind Cloudflare the upstream reads one client address from `X-Forwarded-For` and `CF-Connecting-IP`: the
    /// latter is forwarded only when it is one address, and otherwise the former is the connection's.
    #[test]
    fn cloudflare_client_address(
        values in prop::collection::vec(
            prop_oneof![any::<std::net::IpAddr>().prop_map(|ip| ip.to_string()), "[0-9a-f.:, ]{0,16}"],
            0..3,
        ),
        forwarded in "[0-9.:, ]{0,16}",
    ) {
        let blocked = Blocked::parse(true, &nauth::front::CLOUDFLARE_HEADERS.map(str::to_string), &[]).unwrap();
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_str(&forwarded).unwrap());
        for v in &values {
            h.append("cf-connecting-ip", HeaderValue::from_str(v).unwrap());
        }
        to_upstream(&mut h, &Forwarding { behind: Some(BehindProxy::Cloudflare), blocked: &blocked, ..forwarding() });
        let one = match values.as_slice() {
            [one] => one.trim().parse::<std::net::IpAddr>().ok(),
            _ => None,
        };
        let sent: Vec<_> = h.get_all("x-forwarded-for").iter().collect();
        let want = one.unwrap_or(std::net::Ipv4Addr::LOCALHOST.into()).to_string();
        prop_assert_eq!(sent, [want.as_str()], "{:?}", values);
        prop_assert_eq!(h.get_all("cf-connecting-ip").iter().count(), usize::from(one.is_some()), "{:?}", values);
    }

    /// The upstream cannot set a cookie the browser would store under nauth's name.
    #[test]
    fn upstream_cannot_set_nauth_cookies(v in pieces(COOKIE, 8)) {
        let Ok(hv) = HeaderValue::from_str(&v) else { return Ok(()) };
        let mut h = HeaderMap::new();
        h.append(header::SET_COOKIE, hv);
        to_client(&mut h, false);
        // RFC 6265bis 5.6: the name is what precedes the first '=' in the part before the first ';'
        let pair = v.split(';').next().unwrap_or("");
        if let Some((name, _)) = pair.split_once('=') {
            let name = name.trim_matches([' ', '\t']);
            if name.starts_with(COOKIE_NAME) {
                prop_assert!(h.get(header::SET_COOKIE).is_none(), "{v:?} was passed to the browser");
            }
        }
    }

    /// No `auth` parameter reaches the upstream, by any common way of splitting the query.
    #[test]
    fn auth_parameter_never_reaches_the_upstream(q in pieces(QUERY, 10)) {
        let (kept, _) = split_auth_param(Some(&q));
        if let Some(kept) = kept {
            for pair in kept.split(['&', ';']) {
                let name = pair.split('=').next().unwrap_or("").replace('+', " ");
                let name = percent_decode_str(&name).decode_utf8_lossy();
                prop_assert!(name != "auth", "{q:?} forwarded as {kept:?}");
            }
        }
    }

    /// The sign-in page's notice is the fixed text or nothing, and it is there only for a parameter that a browser
    /// would also read as one named `signed_out`: not for the name inside a value or as part of another name.
    #[test]
    fn signed_out_notice_needs_its_own_parameter(
        q in pieces(&["signed_out", "signed%5Fout", "Signed_out", "=", "&", "next", "%26", "%3D", "+", "<b>", "/", "x"], 8),
    ) {
        let named = q.split('&').any(|pair| {
            let name = pair.split('=').next().unwrap_or("").replace('+', " ");
            percent_decode_str(&name).decode_utf8_lossy() == "signed_out"
        });
        let notice = nauth::gateway::login::notice(Some(&q));
        prop_assert_eq!(notice.is_some(), named, "{:?}", q);
        prop_assert!(notice.is_none_or(|text| text == "You have signed out."), "{:?}", q);
    }

    /// A `next` nauth accepts stays on the site when a browser resolves it.
    #[test]
    fn next_stays_on_the_site(n in pieces(&["/", "\\", ".", "..", "%2f", "%5c", "evil.com", ":", "@", "?", "#", "%09", "a"], 8)) {
        let kept = nauth::gateway::login::safe_next(Some(&n), &nauth::config::Paths::default());
        let u = url::Url::parse("https://app.example.com/x/").unwrap().join(kept).unwrap();
        prop_assert_eq!(u.origin(), url::Url::parse("https://app.example.com").unwrap().origin(), "{:?}", n);
    }

    /// A redirect URI nauth accepts can never run script or read files in the browser.
    #[test]
    fn redirect_uris_are_inert(u in pieces(&["https", "http", "javascript", "data", "file", "JavaScript", ":", "//", "/", ".", "localhost", "127.0.0.1", "[::1]", "evil.com", "@", "#", "%", "\t", " ", "a"], 8)) {
        if nauth::gateway::oauth::redirect_uri_ok(&u) {
            let parsed = url::Url::parse(&u).unwrap();
            prop_assert!(!["javascript", "data", "file", "blob", "about", "vbscript"].contains(&parsed.scheme()), "{u:?}");
            prop_assert!(parsed.fragment().is_none());
            if parsed.scheme() == "http" {
                prop_assert!(matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")), "{u:?}");
            }
        }
    }

    /// A resource nauth accepts is on the site.
    #[test]
    fn resources_are_on_the_site(r in pieces(&["https://", "http://", "app.example.com", "APP.EXAMPLE.COM", "evil.com", ":443", ":8443", "/", "@", "#", ".", "%2e", "\\"], 6)) {
        if nauth::gateway::oauth::resource_ok("https://app.example.com", &r) {
            let u = url::Url::parse(&r).unwrap();
            prop_assert_eq!(u.origin(), url::Url::parse("https://app.example.com").unwrap().origin(), "{:?}", r);
        }
    }

    #[test]
    fn keys_parse_only_their_own_format(
        s in "nauth_((token|link|invitation|admin|x)_[A-Za-z0-9]{73,76}|session_[A-Za-z0-9]{95,98}|(access|refresh|code)_[A-Za-z0-9]{105,108})[A-Za-z0-9_=.-]{0,2}",
    ) {
        use nauth::gateway::keys::{Kind, Key};
        // the user's id is in front of a session's own id, and the grant's in front of an OAuth key's
        let owner = |kind| match kind {
            Kind::Session => 22,
            Kind::Access | Kind::Refresh | Kind::Code => 32,
            Kind::Token | Kind::Link | Kind::Invitation => 0,
        };
        let (kind, rest) = s["nauth_".len()..].split_once('_').unwrap();
        let well_formed = Kind::parse(kind).is_some_and(|kind| rest.len() == owner(kind) + 75)
            && rest.bytes().all(|b| b.is_ascii_alphanumeric());
        prop_assert_eq!(Key::parse(&s).is_some(), well_formed);
        if let Some(k) = nauth::gateway::keys::Key::parse(&s) {
            let shown = k.reveal();
            prop_assert_eq!(shown.as_str(), s.as_str());
            // the id and the secret are letters and digits of fixed length, so the split has one reading
            let rest = format!("{}{}", k.id, k.secret.as_str());
            prop_assert_eq!((k.owner().len(), k.own_id().len(), k.secret.len()), (owner(k.kind), 32, 43));
            prop_assert!(rest.bytes().all(|b| b.is_ascii_alphanumeric()));
            prop_assert!(s.ends_with(&rest));
        }
    }

    #[test]
    fn decrypt_refuses_what_it_did_not_seal(s in "[A-Za-z0-9_-]{0,120}") {
        let secrets = nauth::crypto::Secrets::new("a test secret that is long enough to be used").unwrap();
        prop_assert!(secrets.decrypt(nauth::crypto::Purpose::SignInState, "ctx", &s).is_err());
    }

    #[test]
    fn email_normalization_is_stable(e in "[ a-zA-Z0-9.@İß<\"-]{1,20}") {
        if let Ok(n) = nauth::gateway::manage::normalize_email(&e) {
            prop_assert_eq!(nauth::gateway::manage::normalize_email(&n).unwrap(), n);
        }
    }
}

proptest! {
    /// The plain HTTP listener of a site with `tls.acme` redirects to the site, whatever the request's target: the
    /// `Location` is the site's origin followed by a path, so no target sends a browser to another host.
    #[test]
    fn plain_http_redirect_stays_on_the_site(path in pieces(PATH, 12), query in proptest::option::of(pieces(PATH, 6))) {
        let origin = "https://app.example.com";
        let target = match &query {
            Some(query) => format!("/{path}?{query}"),
            None => format!("/{path}"),
        };
        for target in [target.clone(), format!("http://evil.example{target}"), format!("/{target}"), path.clone()] {
            let Ok(uri) = target.parse::<http::Uri>() else { continue };
            let location = nauth::server::https_location(origin, &uri);
            let location = location.to_str().unwrap();
            prop_assert!(location.starts_with("https://app.example.com/"), "{target:?} gives {location:?}");
            let parsed = url::Url::parse(location).unwrap();
            prop_assert_eq!(parsed.host_str(), Some("app.example.com"));
            prop_assert_eq!(parsed.scheme(), "https");
            prop_assert!(parsed.username().is_empty() && parsed.password().is_none());
            // the path and query are the request's, unchanged
            // (`http::Uri` drops a fragment, which a client does not send)
            if target.starts_with('/') && !target.contains('#') {
                prop_assert_eq!(location, format!("{origin}{target}"));
            }
        }
    }
}
