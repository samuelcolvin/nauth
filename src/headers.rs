//! Header and query rewriting between the client and the upstream.
//!
//! [`to_upstream`] removes hop-by-hop headers, `Authorization`, nauth's cookies and every forwarding or override
//! header a client could have set, then adds `X-Forwarded-*`, the identity JWT and `traceparent`.
//! [`to_client`] removes hop-by-hop headers and any `Set-Cookie` for one of nauth's cookies from the response.
//! [`split_auth_param`] takes the `auth` parameter out of the query.

use std::net::SocketAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

pub const JWT_HEADER: &str = "nauth-jwt-assertion";
pub const COOKIE_NAME: &str = "__Host-nauth";

/// Headers that only a proxy in front should set, which some frameworks read in place of the request's own method,
/// path or client: IIS and Symfony (`X-Original-URL`, `X-Rewrite-URL`), nginx auth_request setups
/// (`X-Original-URI`, `X-Original-Method`), method overrides (Express, Rails, Laravel and others), and the client
/// address headers some servers trust. A link is limited to its methods, so a GET link must not become a POST.
const OVERRIDES: [&str; 10] = [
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
];

/// Hop-by-hop headers (RFC 9110 section 7.6.1), plus the proxy ones that have no business at an origin.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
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
fn is_nauth_cookie(name: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(name.trim().trim_matches('"')).decode_utf8_lossy();
    decoded.to_ascii_lowercase().starts_with(&COOKIE_NAME.to_ascii_lowercase())
}

/// Removes nauth's cookies from `Cookie`, keeping every other pair as it was.
pub fn strip_session_cookie(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::COOKIE);
    let mut kept: Vec<String> = Vec::new();
    for v in values {
        let Ok(s) = v.to_str() else { continue };
        for pair in s.split(';') {
            // the session and the sign-in state: every cookie nauth sets starts with this. Parsers that follow
            // RFC 2109 (Java's legacy one) also split on ',', so a pair is dropped if any part of it is nauth's.
            let nauths = pair.split(',').any(|p| is_nauth_cookie(p.split('=').next().unwrap_or("")));
            if !nauths && !pair.trim().is_empty() {
                kept.push(pair.trim().to_string());
            }
        }
    }
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(header::COOKIE, v);
    }
}

/// The value of nauth's session cookie, if one was sent. Two values is treated as none (and as tampering).
pub fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let mut found = None;
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for pair in s.split(';') {
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == COOKIE_NAME
            {
                if found.is_some() {
                    return None;
                }
                found = Some(value.trim().trim_matches('"').to_string());
            }
        }
    }
    found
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
/// `Forwarded`, `X-Forwarded-*`, the identity header, `traceparent`, `tracestate`, those in `OVERRIDES` and any
/// name with an underscore. Then sets `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For`, and the
/// identity JWT and `traceparent` when `f` has them.
pub fn to_upstream(headers: &mut HeaderMap, f: &Forwarding<'_>) {
    remove_hop_by_hop(headers);
    // may hold a nauth key the upstream must never see
    headers.remove(header::AUTHORIZATION);
    // only nauth sets these
    headers.remove(JWT_HEADER);
    headers.remove("traceparent");
    headers.remove("tracestate");
    // trust no forwarding header, whoever sent it
    let forwarded: Vec<HeaderName> =
        headers.keys().filter(|k| k.as_str().starts_with("x-forwarded-")).cloned().collect();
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
    if let Ok(v) = HeaderValue::from_str(&f.peer.ip().to_string()) {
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
            let name = c.to_str().ok().and_then(|s| s.split('=').next());
            if !name.is_some_and(is_nauth_cookie) {
                headers.append(header::SET_COOKIE, c);
            }
        }
    }
}

/// Removes every `auth` parameter from a raw query, keeping the rest byte for byte. Returns the new query
/// (`None` when empty) and the `auth` values found.
pub fn split_auth_param(query: Option<&str>) -> (Option<String>, Vec<String>) {
    let Some(q) = query else {
        return (None, Vec::new());
    };
    let mut kept = Vec::new();
    let mut found = Vec::new();
    for pair in q.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded_name =
            percent_encoding::percent_decode_str(&name.replace('+', " ")).decode_utf8_lossy().into_owned();
        if decoded_name == "auth" {
            found.push(percent_encoding::percent_decode_str(&value.replace('+', " ")).decode_utf8_lossy().into_owned());
        } else if pair.contains(';')
            && pair.split(';').any(|p| {
                let n = p.split('=').next().unwrap_or("").replace('+', " ");
                percent_encoding::percent_decode_str(&n).decode_utf8_lossy() == "auth"
            })
        {
            // Rack and older Python split a query on ';' too, which would make this an `auth` parameter the
            // upstream sees. It is dropped, and counts as a credential that is not valid.
            found.push(String::new());
        } else if !pair.is_empty() {
            kept.push(pair);
        }
    }
    let q = if kept.is_empty() { None } else { Some(kept.join("&")) };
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
        assert_eq!(
            split_auth_param(Some("a=1&auth=k&b=%20x")),
            (Some("a=1&b=%20x".to_string()), vec!["k".to_string()])
        );
        assert_eq!(split_auth_param(Some("au%74h=k")).1, vec!["k".to_string()], "encoded name still counts");
        // an `auth` parameter to parsers that split on ';' is removed, and is not a usable credential
        assert_eq!(split_auth_param(Some("a=1&x=1;auth=k")), (Some("a=1".into()), vec![String::new()]));
        assert_eq!(split_auth_param(Some("a=1;b=2")), (Some("a=1;b=2".into()), vec![]));
        assert_eq!(split_auth_param(Some("auth=a&auth=b")).1.len(), 2);
        assert_eq!(split_auth_param(Some("authx=1&xauth=2")), (Some("authx=1&xauth=2".to_string()), vec![]));
    }
}
