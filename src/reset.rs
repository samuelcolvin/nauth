//! `nauth reset-secret`: makes a store usable again after `NAUTH_SECRET` was lost.
//!
//! It is the one operation on the records of both the admin side and the gateway side, and only the command line calls
//! it, with the store's credentials.

use serde::Serialize;

use crate::admin::admins::{ADMINS, ID_KIND};
use crate::crypto::Purpose;
use crate::gateway::keys::Kind;
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::model::{APP_KIND, APPS, GRANT_KIND, SigningKeys, TOKENS, User};

/// What [`reset_secret`] kept and deleted, or would delete with `confirm`.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct SecretReset {
    /// false when nothing was changed and the numbers say what a run with `confirm` would do
    pub done: bool,
    /// the users, which are kept
    pub users: usize,
    pub admins: usize,
    /// the OAuth apps that registered themselves
    pub apps: usize,
    /// the tokens, links, OAuth grants and sessions that are deleted
    pub credentials: usize,
    pub signing_keys: usize,
}

/// Whether this secret made one of the user's sessions.
fn has_session_made_here(ops: &Ops, user: &User) -> bool {
    uuid::Uuid::parse_str(&user.id).map(crate::crypto::uuid_text).is_ok_and(|owner| {
        user.sessions.keys().any(|own_id| Kind::Session.issued(&ops.secrets, &format!("{owner}{own_id}")))
    })
}

/// Whether this secret issued the id in the name of the record at `path`.
fn issued_here(ops: &Ops, path: &str) -> bool {
    let Some((dir, file)) = path.split_once('/') else { return false };
    let kinds = match dir {
        ADMINS => &[ID_KIND][..],
        APPS => &[APP_KIND],
        "grants" => &[GRANT_KIND],
        TOKENS => &[Kind::Token.as_str(), Kind::Link.as_str()],
        _ => &[],
    };
    file.strip_suffix(".json").is_some_and(|id| kinds.iter().any(|kind| ops.secrets.id_issued(kind, id)))
}

/// Makes a store that was written under a lost `NAUTH_SECRET` usable under this one, keeping the users.
///
/// Deletes what only the old secret could use: every admin, app, credential and signing key, and the provider tokens in
/// each user's record, so that every user counts again as one who has not signed in. The rest of a user's record and
/// the email index do not depend on the secret. Without `confirm` it counts and changes nothing. Refuses with
/// `Conflict` when anything in the store was made under this secret.
pub async fn reset_secret(ops: &Ops, confirm: bool) -> Result<SecretReset, OpError> {
    let store = &ops.store;
    let signing_keys = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await?;
    let signing_keys = signing_keys.map(|(record, _)| record.keys).unwrap_or_default();
    let admins = store.list(ADMINS).await?;
    let apps = store.list(APPS).await?;
    let credentials = [store.list(TOKENS).await?, store.list("grants").await?].concat();
    let users = ops.list_users().await?;
    let sessions = users.iter().map(|user| user.sessions.len()).sum::<usize>();
    let current = admins.iter().chain(&apps).chain(&credentials).any(|path| issued_here(ops, path))
        || users.iter().any(|user| has_session_made_here(ops, user))
        || signing_keys
            .iter()
            .any(|key| ops.secrets.decrypt(Purpose::SigningKey, &key.kid, &key.private_sealed).is_ok());
    if current {
        return Err(OpError::Conflict(
            "this NAUTH_SECRET made a signing key, admin, app or credential in the store, so there is nothing to reset"
                .into(),
        ));
    }
    let out = SecretReset {
        done: confirm,
        users: users.len(),
        admins: admins.len(),
        apps: apps.len(),
        credentials: credentials.len() + sessions,
        signing_keys: signing_keys.len(),
    };
    if confirm {
        // a run that stopped part way left nothing made under this secret, so the next run is not refused
        let index = store.list("index").await?;
        store.delete_all(&[credentials, index, admins, apps].concat()).await?;
        store.delete(SigningKeys::PATH).await?;
        for user in users.iter().filter(|user| !user.providers.is_empty() || !user.sessions.is_empty()) {
            ops.update_user_retrying(&user.id, |u| {
                u.providers.clear();
                u.end_sessions();
                u.deleting_keys = false;
            })
            .await?;
        }
    }
    Ok(out)
}
