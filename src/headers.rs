//! Header and query rewriting between the client and the upstream.
//!
//! [`to_upstream`] removes hop-by-hop headers, `Authorization`, nauth's cookies and every forwarding or override
//! header a client could have set, then adds `X-Forwarded-*`, the identity JWT and `traceparent`.
//! [`to_client`] removes hop-by-hop headers and any `Set-Cookie` for one of nauth's cookies from the response.
//! [`split_auth_param`] takes the `auth` parameter out of the query.

use std::borrow::Cow;
use std::net::SocketAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

pub const JWT_HEADER: &str = "nauth-jwt-assertion";
pub const COOKIE_NAME: &str = "__Host-nauth";

/// Headers that only a proxy in front should set, which some frameworks read in place of the request's own method,
/// path, host or client: IIS and Symfony (`X-Original-URL`, `X-Rewrite-URL`), nginx auth_request setups
/// (`X-Original-URI`, `X-Original-Method`), method overrides (Express, Rails, Laravel and others), host overrides,
/// and the client address headers that servers and client-address libraries read when `X-Forwarded-For` holds a
/// private address. A link is limited to its methods, so a GET link must not become a POST.
///
/// The last seven are headers that an application may trust from a proxy other than nauth: the person's name from
/// Apache, nginx or Grafana's auth proxy (`Remote-User`, `X-Remote-User`, `X-WebAuth-User`), the assertions of
/// Cloudflare Access and Google IAP, the header by which Next.js skips its middleware, and Envoy's record of the
/// path before a rewrite.
const OVERRIDES: [&str; 29] = [
    "x-original-url",
    "x-rewrite-url",
    "x-original-uri",
    "x-original-method",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "x-forwarded",
    "forwarded-for",
    "client-ip",
    "x-cluster-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-host",
    "x-original-host",
    "x-http-host-override",
    "remote-user",
    "x-remote-user",
    "x-webauth-user",
    "cf-access-jwt-assertion",
    "x-goog-iap-jwt-assertion",
    "x-middleware-subrequest",
    "x-envoy-original-path",
];

/// The start of the names of headers that only a proxy in front should set. Every header whose name starts with
/// one is removed: `X-Forwarded-*`, and the headers in which oauth2-proxy (`X-Auth-Request-*`), Google IAP, an AWS
/// load balancer and Azure App Service name the person who signed in.
const PREFIXES: [&str; 5] =
    ["x-forwarded-", "x-auth-request-", "x-goog-authenticated-user-", "x-amzn-oidc-", "x-ms-client-principal"];

/// Hop-by-hop headers (RFC 9110 section 7.6.1), plus the proxy ones that have no business at an origin.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Removes the headers in [`HOP_BY_HOP`] and every header named in `Connection`.
fn remove_hop_by_hop(headers: &mut HeaderMap) {
    // headers named in Connection are hop-by-hop too
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for n in named {
        headers.remove(n);
    }
    for h in HOP_BY_HOP {
        headers.remove(h);
    }
}

/// Whether this is a WebSocket handshake: a GET with no body asking to upgrade to `websocket`.
///
/// Nothing else is upgraded. Any other `Upgrade` (`h2c` above all) is removed as a hop-by-hop header, because
/// after a 101 nauth only copies bytes: an upstream that switched to HTTP/2 would take any number of further
/// requests, for any path, that nauth never sees.
pub fn is_websocket_upgrade(method: &http::Method, headers: &HeaderMap) -> bool {
    let wants = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let websocket = headers.get_all(header::UPGRADE).iter().count() == 1
        && headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let no_body = !headers.contains_key(header::TRANSFER_ENCODING)
        && headers.get(header::CONTENT_LENGTH).is_none_or(|v| v.as_bytes() == b"0");
    *method == http::Method::GET && wants && websocket && no_body
}

/// Whether a cookie name is one of nauth's. Cookie names are case-sensitive and never decoded by browsers, but some
/// application frameworks lowercase or percent-decode them (`%5F_Host-nauth`), so this errs towards nauth's.
/// The name is bytes because a header value may hold bytes that are not ASCII, and those must not hide a name.
fn is_nauth_cookie(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name);
    let decoded = percent_encoding::percent_decode_str(name.trim().trim_matches('"')).decode_utf8_lossy();
    decoded.as_bytes().get(..COOKIE_NAME.len()).is_some_and(|start| start.eq_ignore_ascii_case(COOKIE_NAME.as_bytes()))
}

/// Whether a browser would store a `Set-Cookie` value under one of nauth's names. The name is what precedes the
/// first `=` of the part before the first `;`. With an empty name (`=__Host-nauth=x`) older browsers send the
/// value back as the whole pair, so the value is checked in its place.
fn sets_nauth_cookie(value: &[u8]) -> bool {
    let pair = value.split(|b| *b == b';').next().unwrap_or_default();
    let mut parts = pair.splitn(2, |b| *b == b'=');
    let name = parts.next().unwrap_or_default();
    if name.trim_ascii().is_empty() { is_nauth_cookie(parts.next().unwrap_or_default()) } else { is_nauth_cookie(name) }
}

/// Removes nauth's cookies from `Cookie`, keeping every other pair as it was.
pub fn strip_session_cookie(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::COOKIE);
    let mut kept: Vec<&[u8]> = Vec::new();
    for v in &values {
        // split as bytes: a cookie with a byte that is not ASCII neither hides nauth's nor costs the other cookies
        for pair in v.as_bytes().split(|b| *b == b';') {
            // the session and the sign-in state: every cookie nauth sets starts with this. Parsers that follow
            // RFC 2109 (Java's legacy one) also split on ',', so a pair is dropped if any part of it is nauth's.
            let nauths =
                pair.split(|b| *b == b',').any(|p| is_nauth_cookie(p.split(|b| *b == b'=').next().unwrap_or_default()));
            let pair = pair.trim_ascii();
            if !nauths && !pair.is_empty() {
                kept.push(pair);
            }
        }
    }
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
    {
        headers.insert(header::COOKIE, v);
    }
}

/// The value of nauth's session cookie, if one was sent. Two values is treated as none (and as tampering).
pub fn session_cookie(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let mut found = None;
    for v in headers.get_all(header::COOKIE) {
        for (name, value) in cookie_pairs(v) {
            if name == COOKIE_NAME.as_bytes() {
                if found.is_some() {
                    return None;
                }
                found = Some(match String::from_utf8_lossy(value) {
                    Cow::Borrowed(v) => Cow::Borrowed(v.trim_matches('"')),
                    Cow::Owned(v) => Cow::Owned(v.trim_matches('"').to_string()),
                });
            }
        }
    }
    found
}

/// The `name=value` pairs of one `Cookie` header value, each side trimmed of ASCII whitespace. The value is split
/// as bytes, so a cookie with a byte that is not ASCII does not hide the pairs beside it.
pub fn cookie_pairs(value: &HeaderValue) -> impl Iterator<Item = (&[u8], &[u8])> {
    value.as_bytes().split(|b| *b == b';').filter_map(|pair| {
        let i = pair.iter().position(|b| *b == b'=')?;
        Some((pair[..i].trim_ascii(), pair[i + 1..].trim_ascii()))
    })
}

pub struct Forwarding<'a> {
    pub proto: &'a str,
    pub host: &'a str,
    pub peer: SocketAddr,
    pub jwt: Option<&'a str>,
    pub traceparent: Option<&'a str>,
    /// keep `Connection: upgrade` and `Upgrade: websocket` for a WebSocket handshake
    pub websocket: bool,
}

/// Rewrites a client's request headers for the upstream.
///
/// Removes hop-by-hop headers, `Authorization`, nauth's cookies, and the headers only nauth or a proxy sets:
/// `Forwarded`, the identity header, `traceparent`, `tracestate`, those in `OVERRIDES`, any name that starts with
/// one of `PREFIXES` and any name with an underscore. Then sets `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For`, and the
/// identity JWT and `traceparent` when `f` has them.
pub fn to_upstream(headers: &mut HeaderMap, f: &Forwarding<'_>) {
    remove_hop_by_hop(headers);
    // may hold a nauth key the upstream must never see
    headers.remove(header::AUTHORIZATION);
    // only nauth sets these
    headers.remove(JWT_HEADER);
    headers.remove("traceparent");
    headers.remove("tracestate");
    // trust no forwarding header, and no other proxy's identity header, whoever sent it
    let forwarded: Vec<HeaderName> =
        headers.keys().filter(|k| PREFIXES.iter().any(|p| k.as_str().starts_with(p))).cloned().collect();
    for k in forwarded {
        headers.remove(k);
    }
    headers.remove(header::FORWARDED);
    for h in OVERRIDES {
        headers.remove(h);
    }
    // CGI, WSGI, PHP and others turn `-` into `_`, so `X_Forwarded_For` or `Nauth_Jwt_Assertion` would reach the
    // application as the header nauth removed. nginx drops these names by default too.
    let underscored: Vec<HeaderName> = headers.keys().filter(|k| k.as_str().contains('_')).cloned().collect();
    for k in underscored {
        headers.remove(k);
    }
    strip_session_cookie(headers);

    if let Ok(v) = HeaderValue::from_str(f.proto) {
        headers.insert("x-forwarded-proto", v);
    }
    if let Ok(v) = HeaderValue::from_str(f.host) {
        headers.insert("x-forwarded-host", v);
    }
    if let Ok(v) = HeaderValue::try_from(f.peer.ip().to_string()) {
        headers.insert("x-forwarded-for", v);
    }
    if let Some(jwt) = f.jwt
        && let Ok(v) = HeaderValue::from_str(jwt)
    {
        headers.insert(JWT_HEADER, v);
    }
    if let Some(tp) = f.traceparent
        && let Ok(v) = HeaderValue::from_str(tp)
    {
        headers.insert("traceparent", v);
    }
    if f.websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

/// Rewrites the upstream's response headers for the client: removes hop-by-hop headers and any `Set-Cookie`
/// whose name is one of nauth's. With `websocket`, sets `Connection: upgrade` and `Upgrade: websocket` for the 101.
pub fn to_client(headers: &mut HeaderMap, websocket: bool) {
    remove_hop_by_hop(headers);
    if websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    // the upstream may not set nauth's cookie (that would let it fix a session)
    let cookies: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().cloned().collect();
    if !cookies.is_empty() {
        headers.remove(header::SET_COOKIE);
        for c in cookies {
            if !sets_nauth_cookie(c.as_bytes()) {
                headers.append(header::SET_COOKIE, c);
            }
        }
    }
}

/// One form-encoded name or value, decoded: `+` is a space, then the percent escapes, with invalid UTF-8 replaced.
/// Borrows `s` when it has neither.
fn form_decode(s: &str) -> Cow<'_, str> {
    if s.contains('+') {
        Cow::Owned(percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned())
    } else {
        percent_encoding::percent_decode_str(s).decode_utf8_lossy()
    }
}

/// Removes every `auth` parameter from a raw query. Each pair that is kept is unchanged, and empty pairs (`a&&b`,
/// a trailing `&`) are dropped. Returns the new query (`None` when empty) and the `auth` values found.
/// The query is borrowed when no pair was dropped.
pub fn split_auth_param(query: Option<&str>) -> (Option<Cow<'_, str>>, Vec<String>) {
    let Some(q) = query else {
        return (None, Vec::new());
    };
    let mut kept = Vec::new();
    let mut found = Vec::new();
    for pair in q.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if form_decode(name) == "auth" {
            found.push(form_decode(value).into_owned());
        } else if pair.contains(';')
            && pair.split(';').any(|p| form_decode(p.split('=').next().unwrap_or("")) == "auth")
        {
            // Rack and older Python split a query on ';' too, which would make this an `auth` parameter the
            // upstream sees. It is dropped, and counts as a credential that is not valid.
            found.push(String::new());
        } else if !pair.is_empty() {
            kept.push(pair);
        }
    }
    let q = if kept.is_empty() {
        None
    } else if kept.len() == q.split('&').count() {
        Some(Cow::Borrowed(q))
    } else {
        Some(Cow::Owned(kept.join("&")))
    };
    (q, found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        m
    }

    fn fwd<'a>() -> Forwarding<'a> {
        Forwarding {
            proto: "https",
            host: "app.example.com",
            peer: "10.0.0.1:5555".parse().unwrap(),
            jwt: Some("jwt.value.here"),
            traceparent: Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
            websocket: false,
        }
    }

    #[test]
    fn strips_and_sets() {
        let mut m = h(&[
            ("authorization", "Bearer nauth_token_x"),
            ("nauth-jwt-assertion", "forged"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-host", "evil.com"),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-prefix", "/x"),
            ("forwarded", "for=1.2.3.4"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "hop"),
            ("keep-alive", "timeout=5"),
            ("te", "trailers"),
            ("traceparent", "00-11111111111111111111111111111111-2222222222222222-01"),
            ("cookie", "a=1; __Host-nauth=nauth_session_x; b=2"),
            ("accept", "text/html"),
            ("x_forwarded_for", "6.6.6.6"),
            ("nauth_jwt_assertion", "forged"),
            ("x-original-url", "/admin"),
            ("x-http-method-override", "DELETE"),
            ("x-real-ip", "6.6.6.6"),
        ]);
        to_upstream(&mut m, &fwd());
        for gone in ["x_forwarded_for", "nauth_jwt_assertion", "x-original-url", "x-http-method-override", "x-real-ip"]
        {
            assert!(m.get(gone).is_none(), "{gone}");
        }
        assert!(m.get("authorization").is_none());
        assert_eq!(m.get("nauth-jwt-assertion").unwrap(), "jwt.value.here");
        assert_eq!(m.get("x-forwarded-for").unwrap(), "10.0.0.1");
        assert_eq!(m.get("x-forwarded-host").unwrap(), "app.example.com");
        assert_eq!(m.get("x-forwarded-proto").unwrap(), "https");
        assert!(m.get("x-forwarded-prefix").is_none());
        assert!(m.get("forwarded").is_none());
        assert!(m.get("connection").is_none());
        assert!(m.get("x-secret").is_none());
        assert!(m.get("keep-alive").is_none());
        assert!(m.get("te").is_none());
        assert_eq!(m.get("traceparent").unwrap(), "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01");
        assert_eq!(m.get("cookie").unwrap(), "a=1; b=2");
        assert_eq!(m.get("accept").unwrap(), "text/html");
    }

    #[test]
    fn no_jwt_no_header() {
        let mut m = h(&[("nauth-jwt-assertion", "forged")]);
        let mut f = fwd();
        f.jwt = None;
        f.traceparent = None;
        to_upstream(&mut m, &f);
        assert!(m.get("nauth-jwt-assertion").is_none());
        assert!(m.get("traceparent").is_none());
    }

    #[test]
    fn cookie_only_session_removed_entirely() {
        let mut m = h(&[("cookie", "__Host-nauth=abc")]);
        strip_session_cookie(&mut m);
        assert!(m.get("cookie").is_none());
        let mut m = h(&[("cookie", "x=1"), ("cookie", "__Host-nauth=abc; __Host-nauth-signin=s")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1");
        // RFC 2109 parsers split on ',' as well
        let mut m = h(&[("cookie", "x=1; a=b,__Host-nauth=abc; y=2")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1; y=2");
        // frameworks that lowercase or percent-decode cookie names would read these as nauth's
        let mut m = h(&[("cookie", "x=1; %5F_Host-nauth=abc; __host-NAUTH=d; y=2")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1; y=2");
    }

    #[test]
    fn session_cookie_read() {
        assert_eq!(session_cookie(&h(&[("cookie", "a=1; __Host-nauth=abc")])).as_deref(), Some("abc"));
        assert_eq!(session_cookie(&h(&[("cookie", "a=1")])), None);
        assert_eq!(session_cookie(&h(&[("cookie", "__Host-nauth=a; __Host-nauth=b")])), None);
        assert_eq!(session_cookie(&h(&[("cookie", "x__Host-nauth=a")])), None);
    }

    #[test]
    fn websocket_kept() {
        let get = http::Method::GET;
        let mut m = h(&[("connection", "Upgrade"), ("upgrade", "WebSocket")]);
        assert!(is_websocket_upgrade(&get, &m));
        let mut f = fwd();
        f.websocket = true;
        to_upstream(&mut m, &f);
        assert_eq!(m.get("connection").unwrap(), "upgrade");
        assert_eq!(m.get("upgrade").unwrap(), "websocket");
        assert!(!is_websocket_upgrade(&get, &h(&[("upgrade", "websocket")])), "no Connection: upgrade");
    }

    #[test]
    fn only_websocket_upgrades() {
        let get = http::Method::GET;
        let up = |extra: &[(&str, &str)]| {
            let mut pairs = vec![("connection", "upgrade")];
            pairs.extend_from_slice(extra);
            h(&pairs)
        };
        assert!(!is_websocket_upgrade(&get, &up(&[("upgrade", "h2c")])));
        assert!(!is_websocket_upgrade(&get, &up(&[("upgrade", "websocket, h2c")])));
        assert!(!is_websocket_upgrade(&get, &up(&[("upgrade", "websocket"), ("upgrade", "h2c")])));
        assert!(!is_websocket_upgrade(&http::Method::POST, &up(&[("upgrade", "websocket")])));
        assert!(!is_websocket_upgrade(&get, &up(&[("upgrade", "websocket"), ("content-length", "5")])));
        assert!(!is_websocket_upgrade(&get, &up(&[("upgrade", "websocket"), ("transfer-encoding", "chunked")])));
        assert!(is_websocket_upgrade(&get, &up(&[("upgrade", "websocket"), ("content-length", "0")])));
        // anything else is a plain request: Connection and Upgrade go as hop-by-hop headers
        let mut m = up(&[("upgrade", "h2c"), ("http2-settings", "AAMAAABkAAQAAP__")]);
        m.insert(header::CONNECTION, HeaderValue::from_static("Upgrade, HTTP2-Settings"));
        to_upstream(&mut m, &fwd());
        assert!(m.get("upgrade").is_none());
        assert!(m.get("http2-settings").is_none());
    }

    #[test]
    fn response_cookie_filtered() {
        let mut m = h(&[
            ("set-cookie", "__Host-nauth=fixated; Path=/"),
            ("set-cookie", "__Host-nauth-signin=x; Path=/"),
            ("set-cookie", "__host-NAUTH=x; Path=/"),
            ("set-cookie", "app=1"),
            ("connection", "close"),
            ("transfer-encoding", "chunked"),
        ]);
        to_client(&mut m, false);
        let cookies: Vec<_> = m.get_all("set-cookie").iter().collect();
        assert_eq!(cookies, vec!["app=1"]);
        assert!(m.get("connection").is_none());
        assert!(m.get("transfer-encoding").is_none());
    }

    #[test]
    fn auth_param() {
        assert_eq!(split_auth_param(None), (None, vec![]));
        assert_eq!(split_auth_param(Some("auth=k")), (None, vec!["k".to_string()]));
        assert_eq!(split_auth_param(Some("a=1&auth=k&b=%20x")), (Some("a=1&b=%20x".into()), vec!["k".to_string()]));
        assert_eq!(split_auth_param(Some("au%74h=k")).1, vec!["k".to_string()], "encoded name still counts");
        // an `auth` parameter to parsers that split on ';' is removed, and is not a usable credential
        assert_eq!(split_auth_param(Some("a=1&x=1;auth=k")), (Some("a=1".into()), vec![String::new()]));
        assert_eq!(split_auth_param(Some("a=1;b=2")), (Some("a=1;b=2".into()), vec![]));
        assert_eq!(split_auth_param(Some("auth=a&auth=b")).1.len(), 2);
        assert_eq!(split_auth_param(Some("authx=1&xauth=2")), (Some("authx=1&xauth=2".into()), vec![]));
    }

    /// A header map with one value given as bytes, for values that are not ASCII.
    fn hb(name: &'static str, value: &[u8]) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.append(name, HeaderValue::from_bytes(value).unwrap());
        m
    }

    #[test]
    fn set_cookie_filter_reads_bytes() {
        let nauths: [&[u8]; 8] = [
            b"__Host-nauth=fixated; Path=/; Secure",
            // a byte that is not ASCII anywhere in the line must not let it through
            b"__Host-nauth=fixated; Path=/; Secure; x=\xff",
            b"__Host-nauth=\xc3\xa9",
            b"__Host-nauth\xff=x",
            b"__Host-nauth-signin=s",
            b"__Host-nauth",
            // no name: older browsers send the value back as the whole pair
            b"=__Host-nauth=x",
            b" = __Host-nauth=x; Path=/",
        ];
        for value in nauths {
            let mut m = hb("set-cookie", value);
            to_client(&mut m, false);
            assert!(m.get("set-cookie").is_none(), "{:?}", String::from_utf8_lossy(value));
        }
        let kept: [&[u8]; 5] =
            [b"app=1; x=\xff", b"=plain", b"a=__Host-nauth=x", b"x__Host-nauth=1", b"a=1; __Host-nauth=x"];
        for value in kept {
            let mut m = hb("set-cookie", value);
            to_client(&mut m, false);
            assert_eq!(m.get("set-cookie").unwrap().as_bytes(), value);
        }
    }

    #[test]
    fn cookies_that_are_not_ascii() {
        // such a cookie beside nauth's neither hides the session nor costs the application its other cookies
        let mut m = hb("cookie", b"lang=\xc3\xa9; __Host-nauth=abc; b=2");
        assert_eq!(session_cookie(&m).as_deref(), Some("abc"));
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap().as_bytes(), b"lang=\xc3\xa9; b=2");
        // and one in the name of nauth's cookie does not get it past the filter
        let mut m = hb("cookie", b"__Host-nauth\xff=abc; a=\xff");
        assert_eq!(session_cookie(&m), None);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap().as_bytes(), b"a=\xff");
        // two session cookies are still none, whatever is beside them
        assert_eq!(session_cookie(&hb("cookie", b"__Host-nauth=a; x=\xff; __Host-nauth=b")), None);
    }

    #[test]
    fn cookie_pairs_split() {
        let v = HeaderValue::from_bytes(b" a=1 ;b = 2=3; novalue; =x; c=\xff").unwrap();
        let pairs: Vec<(&[u8], &[u8])> = cookie_pairs(&v).collect();
        let want: [(&[u8], &[u8]); 4] = [(b"a", b"1"), (b"b", b"2=3"), (b"", b"x"), (b"c", b"\xff")];
        assert_eq!(pairs, want);
    }

    #[test]
    fn host_and_client_address_headers_removed() {
        let names = [
            "x-forwarded",
            "forwarded-for",
            "client-ip",
            "x-cluster-client-ip",
            "cf-connecting-ip",
            "fastly-client-ip",
            "x-originating-ip",
            "x-remote-ip",
            "x-remote-addr",
            "x-host",
            "x-original-host",
            "x-http-host-override",
            "x-rewrite-url",
            "x-original-uri",
            "x-original-method",
            "x-http-method",
            "x-method-override",
            "x-client-ip",
            "true-client-ip",
            "proxy-authorization",
        ];
        let mut m = HeaderMap::new();
        for n in names {
            m.insert(n, HeaderValue::from_static("6.6.6.6"));
        }
        m.insert("x-custom", HeaderValue::from_static("kept"));
        to_upstream(&mut m, &fwd());
        for n in names {
            assert!(m.get(n).is_none(), "{n}");
        }
        assert_eq!(m.get("x-custom").unwrap(), "kept");
    }

    /// An application that was behind another authenticating proxy may still read that proxy's identity header.
    #[test]
    fn identity_headers_of_other_proxies_removed() {
        let names = [
            "remote-user",
            "x-remote-user",
            "x-webauth-user",
            "cf-access-jwt-assertion",
            "x-goog-iap-jwt-assertion",
            "x-middleware-subrequest",
            "x-envoy-original-path",
            "x-auth-request-user",
            "x-auth-request-email",
            "x-auth-request-access-token",
            "x-goog-authenticated-user-email",
            "x-goog-authenticated-user-id",
            "x-amzn-oidc-data",
            "x-amzn-oidc-identity",
            "x-amzn-oidc-accesstoken",
            "x-ms-client-principal",
            "x-ms-client-principal-name",
            "x-ms-client-principal-id",
        ];
        let mut m = HeaderMap::new();
        for n in names {
            m.insert(n, HeaderValue::from_static("admin@example.com"));
        }
        // names that only look like them stay
        let kept = ["x-auth-request", "x-amzn-trace-id", "x-goog-api-client", "x-ms-request-id", "x-remote-user-agent"];
        for n in kept {
            m.insert(n, HeaderValue::from_static("kept"));
        }
        to_upstream(&mut m, &fwd());
        for n in names {
            assert!(m.get(n).is_none(), "{n}");
        }
        for n in kept {
            assert_eq!(m.get(n).unwrap(), "kept", "{n}");
        }
    }

    #[test]
    fn proxy_authenticate_not_passed_to_the_client() {
        let mut m = h(&[("proxy-authenticate", "Basic"), ("www-authenticate", "Basic")]);
        to_client(&mut m, false);
        assert!(m.get("proxy-authenticate").is_none());
        assert!(m.get("www-authenticate").is_some());
    }
}
