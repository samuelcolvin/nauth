//! Checks on request paths: [`check`] refuses any path that is not already normalised, [`check_ambiguous`] one that
//! servers read in different ways, and [`is_reserved`] matches the fixed paths nauth answers itself.
//!
//! nauth never rewrites a path: a path is either already normal, and then exactly that string is matched and
//! forwarded, or it is refused with a 400. So nauth and the upstream cannot disagree about which path was asked
//! for.

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("the path must start with /")]
    NotAbsolute,
    #[error("the path has an empty segment")]
    EmptySegment,
    #[error(
        "the path has a . or .. segment, or one followed by a character that is not a letter, a digit or one of ._-~"
    )]
    DotSegment,
    #[error("the path has an encoded slash, dot or backslash, encoded once or twice")]
    EncodedSeparator,
    #[error("the path has a ;, which some servers cut a segment at")]
    Semicolon,
    #[error("the path is percent-encoded twice, and some servers decode it twice")]
    EncodedTwice,
    #[error("the path has a backslash")]
    Backslash,
    #[error("the path has a control character")]
    Control,
    #[error("the path has a malformed percent escape")]
    BadEscape,
    #[error("the path does not decode to UTF-8")]
    NotUtf8,
}

/// The value of one ASCII hex digit.
fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether a byte may follow the dots at the start of a segment: an ASCII letter or digit, or one of `._-~`.
/// These are the unreserved characters of a URL (RFC 3986 section 2.3), which no parser reads as the end of a
/// segment. A byte of a character that is not ASCII is refused too.
fn name_character(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~')
}

/// Checks a raw request path (no query). `Ok` means it is normal and may be used as it is.
pub fn check(path: &str) -> Result<(), PathError> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(PathError::NotAbsolute);
    }
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\\' => return Err(PathError::Backslash),
            0..=0x1f | 0x7f => return Err(PathError::Control),
            b'%' => {
                let (Some(h), Some(l)) =
                    (bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex))
                else {
                    return Err(PathError::BadEscape);
                };
                let decoded = h * 16 + l;
                match decoded {
                    b'/' | b'.' | b'\\' => return Err(PathError::EncodedSeparator),
                    0..=0x1f | 0x7f => return Err(PathError::Control),
                    _ => {}
                }
                escaped = true;
                // mutants-timeout: `+= with -=` goes back to the same escape and never ends
                i += 3;
                continue;
            }
            _ => {}
        }
        // mutants-timeout: `+= with *=` leaves the index where it is and never ends
        i += 1;
    }
    if escaped {
        let once: Vec<u8> = percent_encoding::percent_decode(bytes).collect();
        // an upstream that decodes twice reads `%252e`, or `%25%32%65`, as `.`
        let separator_escape = |w: &[u8]| {
            w[0] == b'%'
                && matches!((hex(w[1]), hex(w[2])), (Some(h), Some(l)) if matches!(h * 16 + l, b'/' | b'.' | b'\\'))
        };
        if once.windows(3).any(separator_escape) {
            return Err(PathError::EncodedSeparator);
        }
        // an upstream that accepts overlong UTF-8 reads `%c0%ae` as `.`; no valid UTF-8 has that form
        if std::str::from_utf8(&once).is_err() {
            return Err(PathError::NotUtf8);
        }
    }
    // segments: everything between slashes, the last one may be empty (a trailing slash)
    let mut segments = path[1..].split('/').peekable();
    while let Some(seg) = segments.next() {
        let last = segments.peek().is_none();
        if seg.is_empty() && !last {
            return Err(PathError::EmptySegment);
        }
        // A segment that starts with one or two dots must go on with a character of a name. Upstreams end a
        // segment early in ways of their own: Tomcat, Jetty and Spring drop `;params`, some after decoding
        // (`..%3B`); one that parses the decoded path as a URL again ends the path at `%23` or `%3F` and drops
        // `%20` at its end. Each of those reads `..;x`, `..%23x` or `..%20` as `..`. Naming the characters that
        // may follow, and not the ones that may not, also refuses the ones nobody has listed.
        let after_dots = seg.strip_prefix("..").or_else(|| seg.strip_prefix('.'));
        if after_dots.is_some_and(|rest| !rest.bytes().next().is_some_and(name_character)) {
            return Err(PathError::DotSegment);
        }
    }
    Ok(())
}

/// Refuses a path that servers read in different ways: one with a `;`, plain or encoded, or that is percent-encoded
/// twice. Requests go through it unless `site.ambiguous_path_error` is false. `path` must have passed [`check`], which
/// refuses the forms of these that hide a dot segment or a separator in any case.
pub fn check_ambiguous(path: &str) -> Result<(), PathError> {
    let once: Vec<u8> = percent_encoding::percent_decode_str(path).collect();
    if once.contains(&b';') {
        // Tomcat, Jetty and Spring drop `;params` from a segment before routing, and most others do not
        Err(PathError::Semicolon)
    } else if once.windows(3).any(|w| w[0] == b'%' && hex(w[1]).is_some() && hex(w[2]).is_some()) {
        // `%2561`, or `%25%36%31`, is the text `%61`: RFC 3986 section 2.4 allows one decoding. Some upstreams, or a
        // proxy and an upstream together, decode twice and read `a`
        Err(PathError::EncodedTwice)
    } else {
        Ok(())
    }
}

/// Where the public signing keys are served. Not a registered well-known name, but where a JWKS usually is.
pub const JWKS: &str = "/.well-known/jwks.json";

/// The fixed paths nauth answers itself. `config::Paths::is_reserved` adds the configured ones.
pub fn is_reserved(path: &str) -> bool {
    path == JWKS
        || path == "/.well-known/oauth-authorization-server"
        || path.starts_with("/.well-known/oauth-authorization-server/")
        || path == "/.well-known/oauth-protected-resource"
        || path.starts_with("/.well-known/oauth-protected-resource/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted() {
        let ok = [
            "/",
            "/a",
            "/a/",
            "/a/b.c",
            "/a/..b",
            "/a/.b",
            "/%20x",
            "/a%2Bb",
            "/~user",
            "/a/b/c/",
            // an encoded percent sign that is not the start of an encoded separator
            "/100%25",
            "/a%2541",
            "/a%25zz",
            "/a%252",
            // an encoded `#` or `?` after something other than a dot segment
            "/a%23b",
            "/a/..b%3Fc",
            // dots at the start of a name: each character that may follow them
            "/.well-known/x",
            "/a/..b/c",
            "/a/.9",
            "/a/..9",
            "/a/...",
            "/a/....",
            "/a/.-x",
            "/a/.._x",
            "/a/.~x",
            // an encoded space, or dots, anywhere but straight after the dots at the start of a segment
            "/a%20",
            "/a/%20",
            "/a/%20../b",
            "/a/x..%20",
            "/a/...%20",
            // UTF-8, encoded and raw
            "/jos%C3%A9",
            "/jos\u{e9}",
            "/%E2%82%AC/%F0%9F%98%80",
        ];
        for p in ok {
            assert_eq!(check(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn refused() {
        let cases = [
            ("", PathError::NotAbsolute),
            ("a", PathError::NotAbsolute),
            ("//", PathError::EmptySegment),
            ("/a//b", PathError::EmptySegment),
            ("//a", PathError::EmptySegment),
            ("/.", PathError::DotSegment),
            ("/..", PathError::DotSegment),
            ("/a/../b", PathError::DotSegment),
            ("/a/./b", PathError::DotSegment),
            ("/a/..", PathError::DotSegment),
            ("/public/..;/admin", PathError::DotSegment),
            ("/a/.;x/b", PathError::DotSegment),
            ("/public/..%3B/admin", PathError::DotSegment),
            ("/public/..%3bx/admin", PathError::DotSegment),
            ("/healthz/..%23555", PathError::DotSegment),
            ("/public/..%3F/admin", PathError::DotSegment),
            ("/public/..%3fx=1/admin", PathError::DotSegment),
            ("/a/.%23/b", PathError::DotSegment),
            // spaces at the end of a dot segment, which a URL parser drops at the end of the path
            ("/healthz/..%20", PathError::DotSegment),
            ("/healthz/.%20", PathError::DotSegment),
            ("/public/..%20%20", PathError::DotSegment),
            ("/public/..%20/admin", PathError::DotSegment),
            ("/public/..%20%23x", PathError::DotSegment),
            ("/public/..%20;x/admin", PathError::DotSegment),
            // dots followed by anything that is not a letter, a digit or one of `._-~`, known to be read as the
            // end of the segment or not
            ("/a/..%20b", PathError::DotSegment),
            ("/a/.%41", PathError::DotSegment),
            ("/a/..!", PathError::DotSegment),
            ("/a/..@x/b", PathError::DotSegment),
            ("/a/.=", PathError::DotSegment),
            ("/a/..+", PathError::DotSegment),
            ("/a/..:x", PathError::DotSegment),
            ("/a/.,", PathError::DotSegment),
            ("/a/..(1)", PathError::DotSegment),
            ("/a/..%C3%A9", PathError::DotSegment),
            ("/a/..\u{e9}", PathError::DotSegment),
            ("/a/.\u{ff0e}", PathError::DotSegment),
            ("/a%2fb", PathError::EncodedSeparator),
            ("/a%2Fb", PathError::EncodedSeparator),
            ("/%2e%2e/x", PathError::EncodedSeparator),
            ("/a%5cb", PathError::EncodedSeparator),
            ("/a\\b", PathError::Backslash),
            ("/a\tb", PathError::Control),
            ("/a%00b", PathError::Control),
            ("/a%7f", PathError::Control),
            ("/a%", PathError::BadEscape),
            ("/a%2", PathError::BadEscape),
            ("/a%zz", PathError::BadEscape),
            // encoded twice: an upstream that decodes twice would read a separator
            ("/public/%252e%252e/admin", PathError::EncodedSeparator),
            ("/public/%252E%252E/admin", PathError::EncodedSeparator),
            ("/a%252fb", PathError::EncodedSeparator),
            ("/a%255cb", PathError::EncodedSeparator),
            ("/public/%25%32%65%25%32%65/admin", PathError::EncodedSeparator),
            ("/a%252%65", PathError::EncodedSeparator),
            // not UTF-8 once decoded: overlong forms of `.` and `/`, a lone continuation byte, Latin-1
            ("/public/%c0%ae%c0%ae/admin", PathError::NotUtf8),
            ("/a%c0%afb", PathError::NotUtf8),
            ("/a%e0%80%aeb", PathError::NotUtf8),
            ("/a%80", PathError::NotUtf8),
            ("/jos%E9", PathError::NotUtf8),
            ("/a%ff", PathError::NotUtf8),
            // the bytes after an escape are still checked
            ("/abc%41x\\y", PathError::Backslash),
            ("/abc%41%42x%00", PathError::Control),
        ];
        for (p, e) in cases {
            assert_eq!(check(p), Err(e), "{p:?}");
        }
    }

    #[test]
    fn ambiguous() {
        for p in ["/", "/a%20b", "/a%3Fb", "/100%25", "/a%25zz", "/a%25z1", "/a%251z", "/a%252", "/jos%C3%A9"] {
            assert_eq!(check_ambiguous(p), Ok(()), "{p}");
        }
        for (p, e) in [
            ("/a;x=1/b", PathError::Semicolon),
            ("/a;", PathError::Semicolon),
            ("/a%3Bx", PathError::Semicolon),
            ("/a%2541", PathError::EncodedTwice),
            ("/a%25%34%31", PathError::EncodedTwice),
            ("/a%253Bx", PathError::EncodedTwice),
        ] {
            assert_eq!(check(p), Ok(()), "{p}");
            assert_eq!(check_ambiguous(p), Err(e), "{p}");
        }
    }

    #[test]
    fn reserved() {
        assert!(!is_reserved("/.nauth"));
        assert!(!is_reserved("/.nauth/static/nauth.css"));
        assert!(is_reserved("/.well-known/jwks.json"));
        assert!(!is_reserved("/.well-known/jwks.json/x"));
        assert!(!is_reserved("/.well-known/jwks.jsonx"));
        assert!(is_reserved("/.well-known/oauth-protected-resource"));
        assert!(is_reserved("/.well-known/oauth-protected-resource/mcp"));
        assert!(is_reserved("/.well-known/oauth-authorization-server"));
        assert!(!is_reserved("/.well-known/security.txt"));
        assert!(!is_reserved("/.well-known/oauth-protected-resourcex"));
    }

    /// Every path `check` accepts is one the `url` crate leaves unchanged, so nauth and a standard parser agree.
    #[test]
    fn agrees_with_url_crate() {
        for p in ["/", "/a/b/", "/a%20b", "/x.y", "/~a", "/a%2Bb"] {
            let u = url::Url::parse(&format!("http://h{p}")).unwrap();
            assert_eq!(u.path(), p);
        }
    }
}
