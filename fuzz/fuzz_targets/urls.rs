#![no_main]
//! URLs nauth accepts from clients: where to go after sign-in, OAuth redirect URIs and resources.

use libfuzzer_sys::fuzz_target;

const SITE: &str = "https://app.example.com";

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let site = url::Url::parse(SITE).unwrap();

    let next = nauth::login::safe_next(Some(s), &nauth::config::Paths::default());
    let went = site.join("/x/").unwrap().join(&next).unwrap();
    assert_eq!(went.origin(), site.origin(), "{s:?} -> {next:?}");

    if nauth::oauth::redirect_uri_ok(s) {
        let u = url::Url::parse(s).unwrap();
        assert!(!["javascript", "data", "file", "blob", "about", "vbscript"].contains(&u.scheme()), "{s:?}");
        assert!(u.fragment().is_none() && u.username().is_empty() && u.password().is_none(), "{s:?}");
        if u.scheme() == "http" {
            assert!(matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")), "{s:?}");
        }
    }

    if nauth::oauth::resource_ok(SITE, s) {
        assert_eq!(url::Url::parse(s).unwrap().origin(), site.origin(), "{s:?}");
    }
});
