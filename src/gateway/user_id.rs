//! The id of a user: the sign-in provider and the account's permanent id there, such as `github:583231`.
//!
//! GitHub's part is the numeric id of the account, and Google's the `sub` of its ID tokens. Neither is a username or an
//! email address, which their owner can change and which can later be another person's. A person who signs in with both
//! providers is two users.
//!
//! Store paths and keys do not have the id itself but [`store_key`], which is letters and digits of a fixed length.

use crate::crypto::{SHORT_HASH_LEN, short_hash};
use crate::gateway::login::Method;

/// The length of [`store_key`].
pub const STORE_KEY_LEN: usize = SHORT_HASH_LEN;

/// The most characters in the `sub` of an ID token (OpenID Connect Core, section 2).
const MOST_SUB: usize = 255;

/// Whether `account` has the form of a permanent id at the provider. For GitHub that is a number written without
/// leading zeros, so that an account has one id. For Google it is letters, digits, `-`, `_` and `.`: Google sends only
/// digits, but documents only the length.
fn valid_account(method: Method, account: &str) -> bool {
    match method {
        Method::Github => account.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == account),
        Method::Google => {
            (1..=MOST_SUB).contains(&account.len())
                && account.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        }
    }
}

/// The id of the user with this account at the provider. `None` if `account` has not the form of a permanent id.
pub fn user_id(method: Method, account: &str) -> Option<String> {
    valid_account(method, account).then(|| format!("{}:{account}", method.slug()))
}

/// The provider in a user's id. `None` if `id` is not one that [`user_id`] gives.
pub fn provider_of(id: &str) -> Option<Method> {
    let (slug, account) = id.split_once(':')?;
    Method::from_slug(slug).filter(|method| valid_account(*method, account))
}

/// What names a user in store paths and in the ids of their sessions: a hash of the id. `NAUTH_SECRET` is not part of
/// it, because `nauth reset-secret` keeps the users.
pub fn store_key(id: &str) -> String {
    short_hash(id)
}

/// Whether `text` has the form of a [`store_key`].
pub fn is_store_key(text: &str) -> bool {
    text.len() == STORE_KEY_LEN && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert_eq!(user_id(Method::Github, "583231").as_deref(), Some("github:583231"));
        assert_eq!(user_id(Method::Google, "110248495921238986420").as_deref(), Some("google:110248495921238986420"));
        assert_eq!(provider_of("github:1"), Some(Method::Github));
        assert_eq!(provider_of("google:1"), Some(Method::Google));
        for bad in ["", "0", "01", "+1", "-1", " 1", "1 ", "1.0", "octocat", "1/2", "18446744073709551616", "１"] {
            assert_eq!(user_id(Method::Github, bad), None, "{bad:?}");
            assert_eq!(provider_of(&format!("github:{bad}")), None, "{bad:?}");
        }
        for bad in ["", "a b", "a/b", "a:b", "ada@example.com", "a\n", "é", "a%2f"] {
            assert_eq!(user_id(Method::Google, bad), None, "{bad:?}");
        }
        assert!(user_id(Method::Google, &"1".repeat(255)).is_some());
        assert!(user_id(Method::Google, &"1".repeat(256)).is_none());
        for bad in ["", "github", "583231", "GitHub:1", "gitlab:1", ":1", " github:1", "github:1:2", "ada@example.com"]
        {
            assert_eq!(provider_of(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn store_keys() {
        assert!(is_store_key(&"aZ9".repeat(8)[..22]));
        for bad in ["", "a", &"a".repeat(21), &"a".repeat(23), &"-".repeat(22), "0192f0c1-2d3e-7a4b-8c5d-6e7f8091a2b3"]
        {
            assert!(!is_store_key(bad), "{bad:?}");
        }
    }

    /// The same number at the two providers is two users, whose records and keys are apart.
    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    fn providers_have_their_own_keys() {
        assert!(is_store_key(&store_key("github:1")));
        assert_ne!(store_key("github:1"), store_key("google:1"));
    }
}
