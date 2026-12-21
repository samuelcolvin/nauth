#![no_main]
//! Whatever headers a client sends, the upstream sees none of nauth's credentials or forwarding headers but
//! nauth's own; whatever the upstream answers, the browser gets none of nauth's cookies.

use http::{HeaderMap, HeaderName, HeaderValue, header};
use libfuzzer_sys::fuzz_target;
use nauth::headers::{COOKIE_NAME, Forwarding, JWT_HEADER, split_auth_param, to_client, to_upstream};
use nauth_fuzz::{has_auth_param, has_nauth_cookie};

/// Lines of `name: value`.
fn headers(data: &[u8]) -> HeaderMap {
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

fuzz_target!(|data: &[u8]| {
    let (first, rest) = data.split_at(data.iter().position(|b| *b == 0).unwrap_or(data.len()));
    let f = Forwarding {
        proto: "https",
        host: "app.example.com",
        peer: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        jwt: Some("the.jwt"),
        traceparent: None,
        websocket: false,
    };
    let mut h = headers(first);
    to_upstream(&mut h, &f);
    assert!(h.get(header::AUTHORIZATION).is_none());
    assert_eq!(h.get_all(JWT_HEADER).iter().collect::<Vec<_>>(), ["the.jwt"]);
    assert_eq!(h.get_all("x-forwarded-for").iter().collect::<Vec<_>>(), ["127.0.0.1"]);
    assert_eq!(h.get_all("x-forwarded-host").iter().collect::<Vec<_>>(), ["app.example.com"]);
    assert!(h.get(header::FORWARDED).is_none() && h.get("x-real-ip").is_none());
    for v in h.get_all(header::COOKIE) {
        // a forwarded cookie may hold bytes that are not ASCII
        assert!(!has_nauth_cookie(&String::from_utf8_lossy(v.as_bytes())), "{v:?}");
    }

    let mut h = headers(rest);
    to_client(&mut h, false);
    for v in h.get_all(header::SET_COOKIE) {
        let s = String::from_utf8_lossy(v.as_bytes());
        // RFC 6265bis 5.6: the name precedes the first '=' in the part before the first ';'. With no name, older
        // browsers send the value back alone, so it is stored as the value.
        let pair = s.split(';').next().unwrap_or("");
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        let name = name.trim_matches([' ', '\t']);
        let stored_as = if name.is_empty() { value.trim_matches([' ', '\t']) } else { name };
        assert!(!stored_as.starts_with(COOKIE_NAME), "{s:?} reached the browser");
    }

    if let Ok(q) = std::str::from_utf8(first) {
        if let (Some(kept), _) = split_auth_param(Some(q)) {
            assert!(!has_auth_param(&kept), "{q:?} forwarded as {kept:?}");
        }
    }
});
