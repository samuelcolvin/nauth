//! `site.access`: which paths of the application need a credential, and which are open to anyone.
//!
//! Each entry is `open:` or `auth:` and a path, and the first entry that matches a request decides. A path that no
//! entry matches needs a credential. A path ending in `/*` stands for everything under it, and any other is exact.
//!
//! The two kinds match differently, so that a path nauth and the upstream read differently needs a credential. An
//! `open:` entry matches only the path as it is written. An `auth:` entry also matches the other spellings that an
//! upstream may route to the same place, see [`segments`].

use percent_encoding::{percent_decode, percent_decode_str};

/// One entry of `site.access`.
#[derive(Debug, Clone)]
struct Entry {
    /// the entry as the file has it
    text: String,
    open: bool,
    /// the path without its `*`, so it ends in `/` when `wildcard` is set
    path: String,
    wildcard: bool,
    /// [`segments`] of `path`
    segments: Vec<String>,
}

/// The entries of `site.access` in order. The default has none, so every path needs a credential.
#[derive(Debug, Clone, Default)]
pub struct Access(Vec<Entry>);

/// The segments of a path in one spelling for all the ways that upstreams read it: percent-decoded twice, in lower
/// case, ended at an encoded `?` or `#`, and each segment without its `;params` and without spaces and dots at its end.
/// Segments that are then empty are left out, so a `/` at the end makes no difference.
fn segments(path: &str) -> Vec<String> {
    let once: Vec<u8> = percent_decode_str(path).collect();
    let twice = percent_decode(&once).decode_utf8_lossy();
    let path = twice.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .map(|s| s.split(';').next().unwrap_or_default().trim_end_matches([' ', '.']).to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

impl Entry {
    /// Parses an entry such as `open:/docs/*`. The error says what is wrong with it, without naming the entry.
    fn parse(text: &str) -> Result<Self, String> {
        let (open, path) = match text.split_once(':') {
            Some(("open", path)) => (true, path),
            Some(("auth", path)) => (false, path),
            _ => return Err("it must start with open: or auth:".into()),
        };
        let (path, wildcard) = match path.strip_suffix('*') {
            Some(under) if under.ends_with('/') => (under, true),
            _ => (path, false),
        };
        if path.contains('*') {
            return Err("it may have a * only as its last segment, as in /docs/*".into());
        }
        // a request path never holds these, so such an entry would match nothing
        if path.contains(['?', '#']) {
            return Err("it must be a path, with no query or fragment".into());
        }
        crate::path::check(path).map_err(|e| e.to_string())?;
        Ok(Self { text: text.into(), open, path: path.into(), wildcard, segments: segments(path) })
    }

    /// Whether the entry applies to a request for `path`. `/docs/*` matches `/docs` itself only for `auth:`.
    fn matches(&self, path: &str) -> bool {
        match (self.open, self.wildcard) {
            (true, true) => path.starts_with(&self.path),
            (true, false) => path == self.path,
            (false, true) => segments(path).starts_with(&self.segments),
            (false, false) => segments(path) == self.segments,
        }
    }

    /// Whether this entry matches every path that `later` is written for, so that `later` can never apply.
    fn hides(&self, later: &Self) -> bool {
        (self.wildcard || !later.wildcard) && self.matches(&later.path)
    }
}

impl Access {
    /// Parses the entries of `site.access`. The error names the entry that is malformed, that is for one of nauth's own
    /// paths, or that can never apply because an earlier one matches the same paths.
    ///
    /// # Arguments
    /// * `reserved` - whether a path is one that nauth answers itself
    pub fn parse(entries: &[String], reserved: impl Fn(&str) -> bool) -> Result<Self, String> {
        let mut parsed: Vec<Entry> = Vec::with_capacity(entries.len());
        for text in entries {
            let entry = Entry::parse(text).map_err(|e| format!("site.access entry {text:?}: {e}"))?;
            // `/*` is allowed although nauth's own paths are under it: nauth answers those before it looks here
            if reserved(&entry.path) {
                return Err(format!("site.access entry {text:?} overlaps nauth's own paths"));
            }
            if let Some(earlier) = parsed.iter().find(|earlier| earlier.hides(&entry)) {
                return Err(format!(
                    "site.access entry {text:?} can never apply: the first match wins, and {:?} before it matches the \
                     same paths",
                    earlier.text
                ));
            }
            parsed.push(entry);
        }
        Ok(Self(parsed))
    }

    /// Whether a request for `path` is forwarded without a credential: the first entry that matches it is `open:`.
    /// `path` must have passed [`crate::path::check`].
    pub fn is_open(&self, path: &str) -> bool {
        self.0.iter().find(|entry| entry.matches(path)).is_some_and(|entry| entry.open)
    }

    /// The entries as the file has them.
    pub fn entries(&self) -> Vec<String> {
        self.0.iter().map(|entry| entry.text.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(entries: &[&str]) -> Result<Access, String> {
        let entries: Vec<String> = entries.iter().map(ToString::to_string).collect();
        Access::parse(&entries, |p| p.starts_with("/auth/"))
    }

    /// Checks which of `paths` are open with these entries.
    fn check(entries: &[&str], paths: &[(&str, bool)]) {
        let access = parse(entries).unwrap();
        for (path, open) in paths {
            assert_eq!(access.is_open(path), *open, "{path} with {entries:?}");
        }
    }

    #[test]
    fn first_match_wins() {
        check(&[], &[("/", false), ("/x", false)]);
        check(&["open:/*"], &[("/", true), ("/x/y", true)]);
        check(
            &["open:/account/public/*", "auth:/account/*", "open:/*"],
            &[
                ("/", true),
                ("/accounts", true),
                ("/account/public/x", true),
                ("/account/public/", true),
                ("/account/public", false),
                ("/account/x", false),
                ("/account/", false),
                ("/account", false),
            ],
        );
        // the reverse: private with an open part, and an open page at the top of a private area
        check(&["open:/api/status", "auth:/api/*"], &[("/api/status", true), ("/api/x", false), ("/x", false)]);
        check(&["open:/docs", "auth:/docs/*", "open:/*"], &[("/docs", true), ("/docs/", false), ("/docs/x", false)]);
    }

    /// Without a `*` an entry is for one path, of either kind.
    #[test]
    fn exact_entries() {
        check(
            &["open:/favicon.ico", "open:/docs/", "open:/"],
            &[
                ("/favicon.ico", true),
                ("/favicon.ico/other-thing/", false),
                ("/favicon.icon", false),
                ("/docs/", true),
                ("/docs", false),
                ("/docs/x", false),
                ("/", true),
                ("/x", false),
            ],
        );
        check(&["auth:/a", "open:/*"], &[("/a", false), ("/a/", false), ("/a/b", true), ("/ab", true)]);
        check(&["auth:/", "open:/*"], &[("/", false), ("/a", true)]);
    }

    /// Other spellings of a path under `auth:` need a credential, and other spellings of an `open:` path do too.
    #[test]
    fn other_spellings_need_a_credential() {
        let access = parse(&["open:/account/public/*", "auth:/account/*", "open:/*"]).unwrap();
        for path in [
            "/%61ccount/x",
            "/%2561ccount/x",
            "/Account/x",
            "/%41CCOUNT",
            "/account;x=1/y",
            "/account%3Bx/y",
            "/account%253Bx",
            "/;x/account/y",
            "/account%20/x",
            "/account./x",
            "/account%23x",
            "/account%3Fx",
            "/account/Public/x",
            "/account/%70ublic/x",
            "/account/public;x/y",
        ] {
            assert_eq!(crate::path::check(path), Ok(()), "{path}");
            assert!(!access.is_open(path), "{path}");
        }
        assert!(!parse(&["open:/docs/*"]).unwrap().is_open("/Docs/x"));
    }

    #[test]
    fn entries_that_can_never_apply() {
        for (entries, hidden, by) in [
            (&["open:/*", "auth:/account/*"][..], "auth:/account/*", "open:/*"),
            (&["open:/*", "auth:/account/*", "open:/account/public/*"], "auth:/account/*", "open:/*"),
            (&["open:/a/*", "open:/x", "auth:/a/b"], "auth:/a/b", "open:/a/*"),
            (&["auth:/a/*", "open:/a/b/*"], "open:/a/b/*", "auth:/a/*"),
            (&["auth:/a/*", "open:/a"], "open:/a", "auth:/a/*"),
            (&["auth:/a/*", "open:/A/b"], "open:/A/b", "auth:/a/*"),
            (&["open:/a", "auth:/a"], "auth:/a", "open:/a"),
            (&["open:/a/*", "auth:/a/*"], "auth:/a/*", "open:/a/*"),
            (&["open:/a/*", "open:/a/*"], "open:/a/*", "open:/a/*"),
        ] {
            let e = parse(entries).unwrap_err();
            assert!(e.contains(&format!("{hidden:?} can never apply")) && e.contains(&format!("{by:?} before")), "{e}");
        }
        for entries in [
            &["auth:/a", "auth:/a/*"][..],
            &["open:/a", "open:/a/*"],
            &["open:/a/*", "open:/a"],
            &["open:/a/b/*", "auth:/a/*", "open:/*"],
            &["open:/a/*", "auth:/*"],
        ] {
            assert_eq!(parse(entries).unwrap().entries(), entries);
        }
    }

    #[test]
    fn malformed_entries() {
        for (entry, why) in [
            ("/a", "must start with open: or auth:"),
            ("public:/a", "must start with open: or auth:"),
            ("open:", "must start with /"),
            ("open: /a", "must start with /"),
            ("open:*", "only as its last segment"),
            ("open:/a*", "only as its last segment"),
            ("open:/*/a", "only as its last segment"),
            ("auth:/*/*", "only as its last segment"),
            ("open:/a/**", "only as its last segment"),
            ("open:/a?x=1", "no query or fragment"),
            ("open:/a#b", "no query or fragment"),
            ("open:/a/../b", "segment"),
            ("open:/a//b", "empty segment"),
            ("auth:/auth/static/*", "overlaps nauth's own paths"),
        ] {
            let e = parse(&[entry]).unwrap_err();
            assert!(e.contains(&format!("{entry:?}")) && e.contains(why), "{e}");
        }
    }
}
