//! `site.access`: which paths of the application need a credential, and which are open to anyone.
//!
//! Each entry is `open:` or `auth:` and a path, and the first entry that matches a request decides. A path that no
//! entry matches needs a credential. A path that ends in `*` stands for every path that starts with the text before it,
//! and one that ends in `/*` also for the path without that `/`. Any other path is exact.
//!
//! The two kinds match differently, so that a path nauth and the upstream read differently needs a credential. An
//! `open:` entry matches only the path as it is written. An `auth:` entry also matches the other spellings that an
//! upstream may route to the same place: other letter case, percent-encodings, `;params`, and spaces and dots at the
//! end of a segment. Upstreams differ on an encoded `?` or `#`: one ends the path there, and one that drops `;params`
//! first never decodes it. An `auth:` entry matches a path that either reading puts under it.
//!
//! The paths of a token are [`Pattern`]s too, and match as an `open:` entry does.

use percent_encoding::{percent_decode, percent_decode_str};

/// The path of an entry of `site.access`, or of a token: one path, or every path that starts with the text before a
/// `*`.
#[derive(Debug, Clone)]
pub struct Pattern {
    /// the path without its `*`
    path: String,
    wildcard: bool,
    /// `path` as [`Pattern::matches_respelled`] builds the path of a request, up to the `*` if there is one
    respelled: String,
}

/// One entry of `site.access`.
#[derive(Debug, Clone)]
struct Entry {
    /// the entry as the file has it
    text: String,
    open: bool,
    pattern: Pattern,
}

/// The entries of `site.access` in order. The default has none, so every path needs a credential.
#[derive(Debug, Clone, Default)]
pub struct Access(Vec<Entry>);

/// The path percent-decoded twice.
fn decode(path: &str) -> String {
    let once: Vec<u8> = percent_decode_str(path).collect();
    percent_decode(&once).decode_utf8_lossy().into_owned()
}

/// A path in lower case, by way of upper case, which makes one letter of the two forms of a lower-case sigma.
fn fold(path: &str) -> String {
    path.chars().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect()
}

/// A segment without the spaces and dots at its end, which some upstreams drop. They skip one that is then empty.
fn trim(segment: &str) -> &str {
    segment.trim_end_matches([' ', '.'])
}

/// Adds a segment and a `/` to a path that ends in `/`. An empty segment adds nothing.
fn push(path: &mut String, segment: &str) {
    if !segment.is_empty() {
        path.push_str(segment);
        path.push('/');
    }
}

/// The pattern as the configuration has it, such as `/docs/*`.
impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.path, if self.wildcard { "*" } else { "" })
    }
}

impl Pattern {
    /// Parses a pattern such as `/docs/*`. The error says what is wrong with it, without naming the pattern.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (path, wildcard) = text.strip_suffix('*').map_or((text, false), |before| (before, true));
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

        // requests are matched without the text after these, or decoded again, so an `auth:` entry would match more
        // than it says
        let once = percent_decode_str(path).decode_utf8_lossy();
        if once.contains([';', '?', '#']) || percent_decode_str(&once).decode_utf8_lossy() != once {
            return Err("it may not have a ; or an encoded ? or #, or be percent-encoded twice".into());
        }

        let folded = fold(&decode(path));
        // `start` is the text between the last `/` and the `*`
        let (whole, start) = if wildcard { folded.rsplit_once('/').unwrap_or_default() } else { (&*folded, "") };
        // the text after such a % decides what it decodes to, so there is no one spelling to compare
        if start.contains('%') {
            return Err("it may not have an encoded % in the segment that ends in *".into());
        }
        // requests are matched without such segments, so `auth:/%20/*` would match every path
        if whole.split('/').any(|s| !s.is_empty() && trim(s).is_empty()) {
            return Err("it may not have a segment of only spaces and dots".into());
        }
        let mut respelled = String::from("/");
        for segment in whole.split('/') {
            push(&mut respelled, trim(segment));
        }
        respelled.push_str(start);
        Ok(Self { path: path.into(), wildcard, respelled })
    }

    /// The path without its `*`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether the pattern matches `path` as it is written. Another spelling of the path does not match.
    pub fn matches_as_written(&self, path: &str) -> bool {
        if self.wildcard {
            path.starts_with(&self.path) || self.path.strip_suffix('/') == Some(path)
        } else {
            path == self.path
        }
    }

    /// Whether some upstream may read `path` as one that the pattern is written for. Builds the path in one spelling,
    /// without what upstreams drop from the end of each segment, and compares it with `respelled`.
    fn matches_respelled(&self, path: &str) -> bool {
        let mut read = String::from("/");
        for segment in fold(&decode(path)).split('/') {
            let before = read.len();
            let name = segment.split(';').next().unwrap_or_default();
            // the `*` may come after a space or dot, as in `/v1.*`, so the name is also compared untrimmed
            push(&mut read, name);
            if self.wildcard && self.covers(&read) {
                return true;
            }
            read.truncate(before);
            // an upstream may end the path at an encoded `?` or `#`
            if segment.contains(['?', '#']) {
                push(&mut read, trim(segment.split([';', '?', '#']).next().unwrap_or_default()));
                if self.covers(&read) {
                    return true;
                }
                read.truncate(before);
            }
            push(&mut read, trim(name));
        }
        self.covers(&read)
    }

    /// Whether the pattern matches a path that [`Pattern::matches_respelled`] has built.
    fn covers(&self, read: &str) -> bool {
        if self.wildcard { read.starts_with(&self.respelled) } else { read == self.respelled }
    }
}

impl Entry {
    /// Parses an entry such as `open:/docs/*`. The error says what is wrong with it, without naming the entry.
    fn parse(text: &str) -> Result<Self, String> {
        let (open, path) = match text.split_once(':') {
            Some(("open", path)) => (true, path),
            Some(("auth", path)) => (false, path),
            _ => return Err("it must start with open: or auth:".into()),
        };
        Ok(Self { text: text.into(), open, pattern: Pattern::parse(path)? })
    }

    /// Whether the entry applies to a request for `path`.
    fn matches(&self, path: &str) -> bool {
        self.pattern.matches_as_written(path) || (!self.open && self.pattern.matches_respelled(path))
    }

    /// Whether this entry matches every path that `later` is written for, so that `later` can never apply.
    fn hides(&self, later: &Self) -> bool {
        let Pattern { path, wildcard, .. } = &later.pattern;
        if *wildcard {
            // `/a/*` matches `/a` but not `/ax`, so it does not hide `/a*`
            self.pattern.wildcard && self.matches(path) && self.matches(&format!("{path}x"))
        } else {
            self.matches(path)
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
            if reserved(entry.pattern.path()) {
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
