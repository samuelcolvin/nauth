//! Making the credentials that sign-in and OAuth give a user, finding the record of one that a request presents, and
//! taking a use of an invitation that a sign-in presents.
//!
//! Only the gateway side uses this module. The admin side changes records with [`crate::gateway::manage`], which takes
//! no credential.

use std::time::Duration;

use crate::clock::{now, secs};
use crate::gateway::keys::{Key, Kind};
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::model::{Code, GRANT_KIND, Grant, Held, Invitation, SentIn, SignIn, Token, Use, User, index_path};
use crate::store::{StoreError, Version};

/// What a record holds of `key`, which lives for `ttl` from now, or for ever.
pub fn held(ops: &Ops, key: &Key, ttl: Option<Duration>) -> Held {
    let created = now();
    Held {
        hash: ops.secrets.hash_secret(key.kind.as_str(), &key.id, key.secret.as_str()),
        created,
        expires: ttl.map(|t| created.saturating_add(secs(t))),
        sign_in: None,
    }
}

/// Whether `hash` is the stored form of the key's secret.
pub fn is_secret_of(ops: &Ops, key: &Key, hash: &str) -> bool {
    ops.secrets.verify_secret(key.kind.as_str(), &key.id, &key.secret, hash)
}

/// A new session key for a user, and what their record is to hold of it ([`User::add_session`]). Nothing is written.
pub fn new_session(ops: &Ops, user_id: &str, ttl: Option<Duration>, from: SignIn) -> Result<(Key, Held), OpError> {
    let key = Key::for_session(user_id, &ops.secrets)?;
    let held = Held { sign_in: Some(from), ..held(ops, &key, ttl) };
    Ok((key, held))
}

/// What a user allowed an app: the start of a [`Grant`].
#[derive(Debug, Clone, Default)]
pub struct Consent {
    pub user_id: String,
    /// [`User::record`] of the record that the user's session was checked with
    pub user_record: String,
    /// [`User::revocations`] in that record
    pub revocations: u64,
    /// the app's
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub resource: Option<String>,
}

/// Makes a grant that holds one authorization code, and an index marker under its user. It works until the user's
/// grants are ended ([`User::revocations`]) or the user is deleted.
pub async fn start_grant(ops: &Ops, consent: Consent, ttl: Duration) -> Result<Key, OpError> {
    let id = ops.secrets.new_id(GRANT_KIND)?;
    let key = Key::generate_for(Kind::Code, &id, &ops.secrets)?;
    let code = held(ops, &key, Some(ttl));
    let grant = Grant {
        id,
        client_id: consent.client_id,
        user_id: consent.user_id,
        user_record: consent.user_record,
        revocations: consent.revocations,
        created: code.created,
        resource: consent.resource,
        code: Some(Code {
            id: key.own_id().to_string(),
            key: code,
            redirect_uri: Some(consent.redirect_uri),
            challenge: Some(consent.code_challenge),
            used: false,
        }),
        ..Grant::default()
    };
    // the record is written first, so that a marker never names a record still to be written
    ops.store.create(&Grant::path(&grant.id), &grant).await?;
    ops.store.create_marker(&index_path(&grant.user_id, GRANT_KIND, &grant.id)).await?;
    Ok(key)
}

/// The record at `path` if it holds the key `own_id`: from the store itself with `fresh`, else through the cache.
async fn holding<T: serde::de::DeserializeOwned>(
    ops: &Ops,
    path: &str,
    own_id: &str,
    fresh: bool,
    holds: impl Fn(&T) -> bool + Send,
) -> Result<Option<(T, Version)>, StoreError> {
    if fresh {
        Ok(ops.store.get_fresh::<T>(path).await?.filter(|(record, _)| holds(record)))
    } else {
        ops.store.get_holding(path, own_id, holds).await
    }
}

/// The user whose record holds the presented session, and what it holds. `None` unless nauth issued the key, it is
/// still in the record and its secret is right. Its expiry and whether the user is active are not looked at.
/// `fresh` reads the store itself, not the cache.
pub async fn session(ops: &Ops, key: &Key, fresh: bool) -> Result<Option<(User, Version, Held)>, OpError> {
    if key.kind != Kind::Session || !key.issued(&ops.secrets) {
        return Ok(None);
    }
    let own_id = key.own_id();
    let read = holding(ops, &key.path(), own_id, fresh, |u: &User| u.sessions.contains_key(own_id)).await?;
    let found = read.and_then(|(user, version)| user.sessions.get(own_id).cloned().map(|held| (user, version, held)));
    Ok(found.filter(|(.., held)| is_secret_of(ops, key, &held.hash)))
}

/// The grant that holds the presented access token, and what it holds of it, under the conditions of [`session`].
pub async fn access(ops: &Ops, key: &Key, fresh: bool) -> Result<Option<(Grant, Held)>, OpError> {
    if key.kind != Kind::Access || !key.issued(&ops.secrets) {
        return Ok(None);
    }
    let own_id = key.own_id();
    let read = holding(ops, &key.path(), own_id, fresh, |g: &Grant| g.access.contains_key(own_id)).await?;
    let found = read.and_then(|(grant, _)| grant.access.get(own_id).cloned().map(|held| (grant, held)));
    Ok(found.filter(|(_, held)| is_secret_of(ops, key, &held.hash)))
}

/// The record of the presented token or link, under the conditions of [`session`]. `None` too if the record says that
/// the token is sent in the other way than the key's prefix does.
pub async fn token(ops: &Ops, key: &Key, fresh: bool) -> Result<Option<Token>, OpError> {
    let send = match key.kind {
        Kind::Token => SentIn::Header,
        Kind::Link => SentIn::Url,
        _ => return Ok(None),
    };
    if !key.issued(&ops.secrets) {
        return Ok(None);
    }
    let read = if fresh {
        ops.store.get_fresh::<Token>(&key.path()).await?.map(|(token, _)| token)
    } else {
        ops.store.get::<Token>(&key.path()).await?
    };
    Ok(read.filter(|token| token.send == send && is_secret_of(ops, key, &token.hash)))
}

/// Whether the presented invitation may admit somebody, for the page that its link opens. The answer can come from the
/// cache: [`take_use`] decides. It is true too while someone has taken a use and is not admitted yet, because their
/// sign-in stopped and they can open the link again.
pub async fn is_open_invitation(ops: &Ops, key: &Key) -> Result<bool, OpError> {
    if key.kind != Kind::Invitation || !key.issued(&ops.secrets) {
        return Ok(false);
    }
    let found = ops.store.get::<Invitation>(&key.path()).await?;
    let Some(i) = found.filter(|i| is_secret_of(ops, key, &i.hash) && !i.expired(now())) else { return Ok(false) };
    if i.has_free_use() {
        return Ok(true);
    }
    let taken: Vec<_> = i.used_by.iter().filter(|u| !u.user_deleted).collect();
    let users = ops.store.get_all::<User>(&taken.iter().map(|u| User::path(&u.user_id)).collect::<Vec<_>>()).await?;
    Ok(taken.iter().zip(users).any(|(u, user)| match user {
        Some(user) => user.invitation.is_none() && u.user_record.as_ref() == Some(&user.record),
        None => u.user_record.is_none(),
    }))
}

/// Takes one use of the presented invitation for a person whom their provider has confirmed. False if nauth did not
/// issue it, its secret is wrong, it is gone or expired, or no use is left. A person who has a use already
/// ([`Invitation::has_use_of`]) keeps it, and nothing is written. An error says nothing about the invitation, and the
/// person can try again.
///
/// # Arguments
/// * `record` - [`User::record`] of the user with this id, or `None` if there is none
pub async fn take_use(ops: &Ops, key: &Key, user_id: &str, record: Option<&str>) -> Result<bool, OpError> {
    if key.kind != Kind::Invitation || !key.issued(&ops.secrets) {
        return Ok(false);
    }
    let taken = ops.change_invitation(&key.id, |i| {
        if !is_secret_of(ops, key, &i.hash) || i.expired(now()) {
            (false, false)
        } else if i.has_use_of(user_id, record) {
            (false, true)
        } else if i.has_free_use() {
            let user_record = record.map(ToString::to_string);
            i.used_by.push(Use { user_id: user_id.into(), user_record, user_deleted: false });
            (true, true)
        } else {
            (false, false)
        }
    });
    Ok(taken.await?.unwrap_or(false))
}

/// Whether the invitation is still there and the use that [`take_use`] took for a new person still counts. It does not
/// once a user with their id was deleted.
pub async fn holds_use(ops: &Ops, key: &Key, user_id: &str) -> Result<bool, OpError> {
    let read = ops.store.get_fresh::<Invitation>(&key.path()).await?;
    Ok(read.is_some_and(|(i, _)| i.has_use_of(user_id, None)))
}

/// Ends a session that its holder presents, and returns the user's id. `None` if nauth did not issue the key, its
/// secret is wrong, or the session is gone. Whether the user is active is not looked at, so a person whom nauth
/// refuses at the moment can still end their session.
pub async fn end_session(ops: &Ops, key: &Key) -> Result<Option<String>, OpError> {
    match session(ops, key, false).await? {
        Some((user, version, _)) => {
            let id = user.id.clone();
            ops.remove_session((user, version), key.own_id()).await?;
            Ok(Some(id))
        }
        None => Ok(None),
    }
}
