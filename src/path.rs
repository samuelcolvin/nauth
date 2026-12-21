//! Checks on request paths: [`check`] refuses any path that is not already normalised, and [`is_reserved`]
//! matches the fixed paths nauth answers itself.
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
    #[error("the path has a . or .. segment")]
    DotSegment,
    #[error("the path has an encoded slash, dot or backslash")]
    EncodedSeparator,
    #[error("the path has a backslash")]
    Backslash,
    #[error("the path has a control character")]
    Control,
    #[error("the path has a malformed percent escape")]
    BadEscape,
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

/// Checks a raw request path (no query). `Ok` means it is normal and may be used as it is.
pub fn check(path: &str) -> Result<(), PathError> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(PathError::NotAbsolute);
    }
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
                // mutants-timeout: `+= with -=` goes back to the same escape and never ends
                i += 3;
                continue;
            }
            _ => {}
        }
        // mutants-timeout: `+= with *=` leaves the index where it is and never ends
        i += 1;
    }
    // segments: everything between slashes, the last one may be empty (a trailing slash)
    let mut segments = path[1..].split('/').peekable();
    while let Some(seg) = segments.next() {
        let last = segments.peek().is_none();
        if seg.is_empty() && !last {
            return Err(PathError::EmptySegment);
        }
        // Tomcat, Jetty and Spring drop `;params` before resolving dot segments, so `..;x` is `..` to them
        // and some decode before they do, so `..%3B` counts the same
        let bare = seg.split(';').next().unwrap_or("");
        let bare = bare.split("%3B").next().unwrap_or("").split("%3b").next().unwrap_or("");
        if bare == "." || bare == ".." {
            return Err(PathError::DotSegment);
        }
    }
    Ok(())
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
        for p in ["/", "/a", "/a/", "/a/b.c", "/a/..b", "/a/.b", "/%20x", "/a%2Bb", "/~user", "/a/b/c/"] {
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
            // the bytes after an escape are still checked
            ("/abc%41x\\y", PathError::Backslash),
            ("/abc%41%42x%00", PathError::Control),
        ];
        for (p, e) in cases {
            assert_eq!(check(p), Err(e), "{p:?}");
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
