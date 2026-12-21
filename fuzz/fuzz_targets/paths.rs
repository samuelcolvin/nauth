#![no_main]
//! A path nauth accepts as public is public however the upstream reads it.

use libfuzzer_sys::fuzz_target;
use nauth_fuzz::{nauth_public, upstream_views};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    // the request target's path ends at '?'
    let raw = format!("/{}", s.split(['?', '#']).next().unwrap_or(""));
    // only what a request can carry: hyper parses the target with the http crate
    if http::uri::PathAndQuery::try_from(raw.as_str()).is_err() {
        return;
    }
    if nauth::path::check(&raw).is_ok() && nauth_public(&raw) {
        for (how, seen) in upstream_views(&raw) {
            assert!(nauth_public(&seen), "{raw:?} is public to nauth, but {how} routes it to {seen:?}");
        }
    }
});
