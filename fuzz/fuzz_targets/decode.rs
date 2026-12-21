#![no_main]
//! Values nauth decodes from clients: keys, sealed state and email addresses.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use nauth::crypto::{Purpose, Secrets};

static SECRETS: LazyLock<Secrets> =
    LazyLock::new(|| Secrets::new("a fuzzing secret that is long enough to use").unwrap());

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Some(k) = nauth::keys::Key::parse(s) {
        assert_eq!(k.reveal().as_str(), s);
        assert!(nauth::keys::valid_id(&k.id));
    }
    assert!(SECRETS.decrypt(Purpose::SignInState, "ctx", s).is_err(), "{s:?} decrypted");
    if let Ok(e) = nauth::ops::normalise_email(s) {
        assert_eq!(nauth::ops::normalise_email(&e).ok().as_deref(), Some(e.as_str()), "{s:?}");
    }
});
