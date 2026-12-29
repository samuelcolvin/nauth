//! The entries of `site.access`: which paths each matches, and which entries nauth refuses.

use nauth::access::Access;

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
        assert_eq!(nauth::path::check(path), Ok(()), "{path}");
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
        assert_eq!(nauth::path::check(path), Ok(()), "{path}");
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
        assert_eq!(nauth::path::check(path), Ok(()), "{path}");
        assert!(!access.is_open(path), "{path}");
    }
}

/// Tomcat, Jetty and Spring drop `;params` before they decode, so an encoded `?` or `#` in them ends nothing.
/// An upstream that decodes first ends the path there. Each entry covers both.
#[test]
fn an_encoded_query_in_params() {
    for entries in [&["auth:/a/b/*", "open:/*"][..], &["auth:/a/b", "open:/*"], &["auth:/a/b*", "open:/*"]] {
        let access = parse(entries).unwrap();
        for path in [
            "/a;%3F/b",
            "/a;%23/b",
            "/a;%253F/b",
            "/a;x%3Fy/b",
            "/;%3F/a/b",
            "/a/;%23x/b",
            "/a;%3F/b;%23",
            "/a/b%3Fx/y",
            "/a/b;%23x/y",
        ] {
            assert_eq!(nauth::path::check(path), Ok(()), "{path}");
            assert!(!access.is_open(path), "{path} with {entries:?}");
        }
        for path in ["/a;%3F/c", "/a%3F/b", "/c;%3F/a/b", "/a/c%3F/b", "/a/%3F/b"] {
            assert_eq!(nauth::path::check(path), Ok(()), "{path}");
            assert!(access.is_open(path), "{path} with {entries:?}");
        }
    }
    // what follows the entry's path decides, in either reading
    check(
        &["auth:/a/b", "open:/*"],
        &[("/a/b/c%3Fx", true), ("/a/b/%3Fx", false), ("/a/b/;%3F/c", false), ("/a/b/x;%3F", true)],
    );
    check(&["auth:/a/b*", "open:/*"], &[("/a/%3F/bx", true), ("/a/;%3F/bx", false), ("/a/...%3F/bx", true)]);
    check(&["auth:/a/b/*", "open:/*"], &[("/a/b/c%3Fx", false), ("/a/b%3F", false), ("/a%3F", true)]);
    // an upstream that decodes once ends the path at the second `?`, and not at the one that is encoded twice
    check(&["auth:/a/b", "open:/*"], &[("/a;%253F/b;%3F/c", false), ("/a;%253F/b%20%3F/c", false)]);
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
