//! `site.access`: which paths of the application need a credential, and which are open to anyone.
//!
//! Each entry is `open:` or `auth:` and a path, and the first entry that matches a request decides. A path that no
//! entry matches needs a credential. A path that ends in `*` stands for every path that starts with the text before it,
//! and one that ends in `/*` also for the path without that `/`. Any other path is exact.
//!
//! The two kinds match differently, so that a path nauth and the upstream read differently needs a credential. An
//! `open:` entry matches only the path as it is written. An `auth:` entry also matches the other spellings that an
//! upstream may route to the same place: other letter case, percent-encodings, `;params`, and spaces and dots at the
//! end of a segment.

use percent_encoding::{percent_decode, percent_decode_str};

/// One entry of `site.access`.
#[derive(Debug, Clone)]
struct Entry {
    /// the entry as the file has it
    text: String,
    open: bool,
    /// the path without its `*`
    path: String,
    wildcard: bool,
    /// the [`segments`] of `path` that a request must have whole, each without what [`trim`] removes
    whole: Vec<String>,
    /// how the next segment must start: the text between the last `/` and the `*`, empty for `/*` and with no `*`
    start: String,
}

/// The entries of `site.access` in order. The default has none, so every path needs a credential.
#[derive(Debug, Clone, Default)]
pub struct Access(Vec<Entry>);

/// The segments of a path in one spelling for the ways that upstreams read it: percent-decoded twice, in lower case,
/// ended at an encoded `?` or `#`, and each segment without its `;params`.
fn segments(path: &str) -> Vec<String> {
    let once: Vec<u8> = percent_decode_str(path).collect();
    let twice = percent_decode(&once).decode_utf8_lossy();
    let path = twice.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .map(|s| s.split(';').next().unwrap_or_default())
        // by way of upper case, which makes one letter of the two forms of a lower-case sigma
        .map(|s| s.chars().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect())
        .collect()
}

/// A segment without the spaces and dots at its end, which some upstreams drop. They skip one that is then empty.
fn trim(segment: &str) -> &str {
    segment.trim_end_matches([' ', '.'])
}

impl Entry {
    /// Parses an entry such as `open:/docs/*`. The error says what is wrong with it, without naming the entry.
    fn parse(text: &str) -> Result<Self, String> {
        let (open, path) = match text.split_once(':') {
            Some(("open", path)) => (true, path),
            Some(("auth", path)) => (false, path),
            _ => return Err("it must start with open: or auth:".into()),
        };
        let (path, wildcard) = path.strip_suffix('*').map_or((path, false), |before| (before, true));
        if path.contains('*') {
            return Err("it may have a * only at its end, as in /docs/* or /docs*".into());
        }
        // a request path never holds these, so such an entry would match nothing
        if path.contains(['?', '#']) {
            return Err("it must be a path, with no query or fragment".into());
        }
        // with a letter in place of the `*`, so that `/.*` is not taken for a dot segment
        let example = if wildcard { format!("{path}x") } else { path.into() };
        crate::path::check(&example).map_err(|e| e.to_string())?;

        // `segments` drops the text after these, or decodes it, so an `auth:` entry would match more than it says
        let once = percent_decode_str(path).decode_utf8_lossy();
        if once.contains([';', '?', '#']) || percent_decode_str(&once).decode_utf8_lossy() != once {
            return Err("it may not have a ; or an encoded ? or #, or be percent-encoded twice".into());
        }

        let mut whole = segments(path);
        let start = if wildcard { whole.pop().unwrap_or_default() } else { String::new() };
        // the text after such a % decides what it decodes to, so there is no one spelling to compare
        if start.contains('%') {
            return Err("it may not have an encoded % in the segment that ends in *".into());
        }
        // requests are matched without such segments, so `auth:/%20/*` would match every path
        if whole.iter().any(|s| !s.is_empty() && trim(s).is_empty()) {
            return Err("it may not have a segment of only spaces and dots".into());
        }
        let whole = whole.iter().map(|s| trim(s).to_string()).filter(|s| !s.is_empty()).collect();
        Ok(Self { text: text.into(), open, path: path.into(), wildcard, whole, start })
    }

    /// Whether the entry applies to a request for `path`.
    fn matches(&self, path: &str) -> bool {
        let as_written = if self.wildcard {
            path.starts_with(&self.path) || self.path.strip_suffix('/') == Some(path)
        } else {
            path == self.path
        };
        as_written || (!self.open && self.matches_respelled(path))
    }

    /// Whether some upstream may read `path` as one that the entry is written for, see [`segments`] and [`trim`].
    fn matches_respelled(&self, path: &str) -> bool {
        let segments = segments(path);
        let mut rest = segments.iter().map(String::as_str);
        let skipped = |s: &str| trim(s).is_empty();
        self.whole.iter().all(|w| rest.by_ref().find(|s| !skipped(s)).is_some_and(|s| trim(s) == w))
            && if !self.wildcard {
                rest.all(skipped)
            } else if self.start.is_empty() {
                true
            } else {
                rest.find(|s| s.starts_with(&self.start) || !skipped(s)).is_some_and(|s| s.starts_with(&self.start))
            }
    }

    /// Whether this entry matches every path that `later` is written for, so that `later` can never apply.
    fn hides(&self, later: &Self) -> bool {
        if later.wildcard {
            // `/a/*` matches `/a` but not `/ax`, so it does not hide `/a*`
            self.wildcard && self.matches(&later.path) && self.matches(&format!("{}x", later.path))
        } else {
            self.matches(&later.path)
        }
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
                ("/account/public", true),
                ("/account/publicity", false),
                ("/account/x", false),
                ("/account/", false),
                ("/account", false),
            ],
        );
        // the reverse: private with an open part, and an open page at the top of a private area
        check(&["open:/api/status", "auth:/api/*"], &[("/api/status", true), ("/api/x", false), ("/x", false)]);
        check(&["open:/docs", "auth:/docs/*", "open:/*"], &[("/docs", true), ("/docs/", false), ("/docs/x", false)]);
    }

    /// `/a*` is every path that starts with `/a`, and `/a/*` is `/a` and what is under it, for both kinds.
    #[test]
    fn wildcards() {
        let paths = |open: bool| {
            [
                ("/account", open),
                ("/accounts", open),
                ("/account.json", open),
                ("/account/", open),
                ("/account/sausage", open),
                ("/acc", !open),
                ("/x/account", !open),
            ]
        };
        check(&["open:/account*"], &paths(true));
        check(&["auth:/account*", "open:/*"], &paths(false));
        for (entries, open) in [(&["open:/a/*"][..], true), (&["auth:/a/*", "open:/*"], false)] {
            check(entries, &[("/a", open), ("/a/", open), ("/a/b", open), ("/ab", !open), ("/a.json", !open)]);
        }
        check(
            &["auth:/a/b*", "open:/*"],
            &[("/a", true), ("/a/", true), ("/a/c", true), ("/a/b", false), ("/a/bc/d", false)],
        );
        // a dot before the `*` is part of the text to match
        check(&["auth:/v1.*", "open:/*"], &[("/v1.2", false), ("/V1.2/x", false), ("/v10", true), ("/v1", true)]);
        check(&["auth:/.*", "open:/*"], &[("/.env", false), ("/.git/x", false), ("/;x/.env", false), ("/env", true)]);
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

    /// An `open:` entry opens the path as it is written and no other spelling, which some servers route elsewhere.
    #[test]
    fn open_entries_are_literal() {
        let access = parse(&["open:/healthz", "open:/", "open:/about", "open:/docs/*", "open:/info*"]).unwrap();
        for path in [
            "/healthz%3Fx/anything",
            "/healthz/",
            "/healthz;x",
            "/healthz.",
            "/HEALTHZ",
            "/%68ealthz",
            "/%2568ealthz",
            "/%3Fx/private",
            "/%20",
            "/...",
            "/%20/about",
            "/;x/about",
            "/docs;x/y",
            "/docs%20",
            "/Docs/x",
            "/%C4%B1nfo",
        ] {
            assert_eq!(crate::path::check(path), Ok(()), "{path}");
            assert!(!access.is_open(path), "{path}");
        }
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

        let access = parse(&["auth:/account*", "auth:/a/b c*", "auth:/%CE%91%CE%A3*", "open:/*"]).unwrap();
        for path in [
            "/%61ccounts",
            "/%2561ccounts/x",
            "/ACCOUNTS",
            "/;x/accounts",
            "/%20/accounts",
            "/account;x",
            "/a;x/b%20cd",
            // the sigma ends the word in the entry and not here
            "/%CE%B1%CF%83%CE%B1",
            // the final form of a lower-case sigma
            "/%CE%B1%CF%82",
        ] {
            assert_eq!(crate::path::check(path), Ok(()), "{path}");
            assert!(!access.is_open(path), "{path}");
        }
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
            (&["open:/a/*", "open:/a"], "open:/a", "open:/a/*"),
            (&["open:/a*", "auth:/a/*"], "auth:/a/*", "open:/a*"),
            (&["open:/a*", "auth:/ab*"], "auth:/ab*", "open:/a*"),
            (&["auth:/a*", "open:/a/b"], "open:/a/b", "auth:/a*"),
        ] {
            let e = parse(entries).unwrap_err();
            assert!(e.contains(&format!("{hidden:?} can never apply")) && e.contains(&format!("{by:?} before")), "{e}");
        }
        for entries in [
            &["auth:/a", "auth:/a/*"][..],
            &["open:/a", "open:/a/*"],
            &["open:/a/*", "auth:/a*"],
            &["auth:/a/*", "open:/a*"],
            &["auth:/a/x*", "open:/a/*"],
            &["open:/ab*", "auth:/a*"],
            &["open:/a", "auth:/a*"],
            &["open:/a/b/*", "auth:/a/*", "open:/*"],
            &["open:/a/*", "auth:/*"],
            // an `auth:` entry in another spelling still covers paths that the `open:` one does not
            &["open:/a/*", "auth:/A/b"],
            &["open:/a", "auth:/a/"],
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
            ("open:*", "must start with /"),
            ("open:/*/a", "only at its end"),
            ("auth:/*/*", "only at its end"),
            ("open:/a/**", "only at its end"),
            ("auth:/a%25*", "encoded %"),
            ("auth:/a%2*", "percent escape"),
            ("auth:/a;b", "may not have a ;"),
            ("auth:/a%3Bb/*", "may not have a ;"),
            ("auth:/a%3Fb", "encoded ? or #"),
            ("auth:/a%23b/*", "encoded ? or #"),
            ("auth:/a%2561", "percent-encoded twice"),
            ("auth:/%20/*", "only spaces and dots"),
            ("auth:/a/...", "only spaces and dots"),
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
