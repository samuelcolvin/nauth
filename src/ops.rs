//! Operations on the records in the store: creating, listing, changing and deleting users, credentials (bearer
//! tokens, sessions, links) and OAuth clients.
//!
//! The CLI and the HTTP admin API both call these, so neither can do anything the other cannot.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::crypto::{CryptoError, Secrets};
use crate::keys::{Key, Kind};
use crate::model::{
    CLIENT_KIND, Client, ClientKind, Cred, EmailIndex, ProviderLink, SigningKey, User, index_path, index_prefix, now,
    secs,
};
use crate::store::{Store, StoreError, Version};

#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Invalid(String),
}

/// What [`Ops::reset_secret`] kept and deleted, or would delete with `confirm`.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct SecretReset {
    /// false when nothing was changed and the numbers say what a run with `confirm` would do
    pub done: bool,
    /// the users, which are kept
    pub users: usize,
    /// the objects under `cred/` that are deleted: sessions, tokens, links and OAuth grants
    pub credentials: usize,
    pub clients: usize,
    pub signing_keys: usize,
}

/// Everything an operation needs.
#[derive(Clone)]
pub struct Ops {
    pub store: Store,
    pub secrets: Arc<Secrets>,
}

/// A key just created: the secret is in `key`, shown once.
#[derive(Debug, Serialize)]
pub struct Created<T> {
    pub key: String,
    #[serde(flatten)]
    pub record: T,
}

/// What listing a credential shows: never the hash.
#[derive(Debug, Clone, Serialize)]
pub struct CredInfo {
    pub kind: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub created: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub prefix: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl CredInfo {
    /// Copies the fields of a record that may be listed. `id` is the key's id, which the record does not hold.
    fn new(id: &str, c: &Cred) -> Self {
        Self {
            kind: c.kind.clone(),
            id: id.to_string(),
            user_id: c.user_id.clone(),
            client_id: c.client_id.clone(),
            name: c.name.clone(),
            created: c.created,
            expires: c.expires,
            scopes: c.scopes.clone(),
            path: c.path.clone(),
            prefix: c.prefix,
            methods: c.methods.clone(),
            data: c.data.clone(),
        }
    }
}

/// Trims and ASCII-lowercases an email address and checks its form: at most 254 characters, one `@`, a non-empty
/// local part, a domain with a dot, and no whitespace, control character, `<`, `>` or `"`.
pub fn normalise_email(email: &str) -> Result<String, OpError> {
    // ASCII only: Unicode lowercasing maps distinct addresses together (the Kelvin sign K to k, for one)
    let e = email.trim().to_ascii_lowercase();
    let valid = e.len() <= 254
        && e.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'))
        && !e.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>' || c == '"')
        && e.matches('@').count() == 1;
    if valid { Ok(e) } else { Err(OpError::Invalid(format!("not an email address: {email:?}"))) }
}

#[derive(Debug, Clone, Default)]
pub struct NewUser {
    pub email: String,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    pub github_orgs: Option<Vec<String>>,
    pub signed_up: bool,
    pub active: bool,
}

impl Ops {
    /// Operations on `store`, using the keys derived from `NAUTH_SECRET`.
    pub fn new(store: Store, secrets: Arc<Secrets>) -> Self {
        Self { store, secrets }
    }

    // ---- users ----

    /// The user with that id. `None` if there is none, or if `id` is not a UUID.
    pub async fn user(&self, id: &str) -> Result<Option<User>, OpError> {
        if uuid::Uuid::parse_str(id).is_ok() { Ok(self.store.get(&User::path(id)).await?) } else { Ok(None) }
    }

    /// The user with that email, found through the email index. `None` if there is none, or the address is not valid.
    pub async fn user_by_email(&self, email: &str) -> Result<Option<User>, OpError> {
        Ok(self.user_by_email_versioned(email).await?.map(|(user, _)| user))
    }

    /// [`Ops::user_by_email`], with the version of the record, for [`Ops::update_user_from`].
    pub async fn user_by_email_versioned(&self, email: &str) -> Result<Option<(User, Version)>, OpError> {
        let Ok(email) = normalise_email(email) else { return Ok(None) };
        let Some(ix) = self.store.get::<EmailIndex>(&EmailIndex::path(&crate::crypto::email_index(&email))).await?
        else {
            return Ok(None);
        };
        // an entry that was released names no user
        if uuid::Uuid::parse_str(&ix.user_id).is_ok() {
            Ok(self.store.get_versioned::<User>(&User::path(&ix.user_id)).await?.filter(|(u, _)| u.email == email))
        } else {
            Ok(None)
        }
    }

    /// A user by id or email.
    pub async fn find_user(&self, who: &str) -> Result<User, OpError> {
        let u = if who.contains('@') { self.user_by_email(who).await? } else { self.user(who).await? };
        u.ok_or_else(|| OpError::NotFound(format!("user {who}")))
    }

    /// Creates a user with a new UUIDv7 id. Fails with `Conflict` if another user has the email.
    ///
    /// The user record is written before the email index entry. So an entry always names a record that exists,
    /// unless a deletion stopped half way, and only such an entry is taken over.
    pub async fn create_user(&self, new: NewUser) -> Result<User, OpError> {
        self.create_user_linked(new, |_| Ok(BTreeMap::new())).await
    }

    /// [`Ops::create_user`], with the sign-in providers that `links` gives for the new user's id. The provider's
    /// tokens are encrypted for that id.
    pub async fn create_user_linked<F>(&self, new: NewUser, links: F) -> Result<User, OpError>
    where
        F: FnOnce(&str) -> Result<BTreeMap<String, ProviderLink>, OpError>,
    {
        let email = normalise_email(&new.email)?;
        let ix_path = EmailIndex::path(&crate::crypto::email_index(&email));
        let t = now();
        let id = uuid::Uuid::now_v7().to_string();
        let user = User {
            providers: links(&id)?,
            id,
            email,
            name: new.name,
            given_name: new.given_name,
            family_name: new.family_name,
            picture: new.picture,
            github_orgs: new.github_orgs,
            signed_up: new.signed_up,
            active: new.active,
            created: t,
            updated: t,
        };
        let path = User::path(&user.id);
        self.store.create(&path, &user).await?;
        // the email index entry, created only if absent, is what makes an email unique
        let entry = EmailIndex { user_id: user.id.clone() };
        let claimed = match self.store.create(&ix_path, &entry).await {
            Ok(()) => Ok(true),
            Err(StoreError::AlreadyExists) => self.take_over_index(&ix_path, &entry).await,
            Err(e) => Err(e.into()),
        };
        match claimed {
            Ok(true) => Ok(user),
            Ok(false) => {
                self.store.delete(&path).await?;
                Err(OpError::Conflict(format!("a user with email {} already exists", user.email)))
            }
            Err(e) => {
                let _ = self.store.delete(&path).await;
                Err(e)
            }
        }
    }

    /// Points an existing email index entry at `entry`'s user, if the user it names has no record. Returns
    /// false when that user exists, or another caller changed the entry first.
    async fn take_over_index(&self, ix_path: &str, entry: &EmailIndex) -> Result<bool, OpError> {
        let Some((existing, version)) = self.store.get_fresh::<EmailIndex>(ix_path).await? else {
            // deleted since the create was refused
            return match self.store.create(ix_path, entry).await {
                Ok(()) => Ok(true),
                Err(StoreError::AlreadyExists) => Ok(false),
                Err(e) => Err(e.into()),
            };
        };
        // A record with another email is a user whose change of address is in progress: the entry is theirs.
        if self.store.get_fresh::<User>(&User::path(&existing.user_id)).await?.is_some() {
            return Ok(false);
        }
        match self.store.update(ix_path, entry, version).await {
            Ok(()) => Ok(true),
            Err(StoreError::Precondition) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Gives up an email index entry that `user_id` reserved, if it still names them. When the user was deleted
    /// after reserving it, another user may have taken the entry over, and theirs must stay.
    ///
    /// The entry is not deleted, because the store cannot delete only if unchanged. It is pointed at no user, and
    /// written only if it has not changed since it was read; [`Ops::take_over_index`] gives such an entry to
    /// the next user who wants the address.
    async fn release_index(&self, ix_path: &str, user_id: &str) -> Result<(), OpError> {
        let Some((entry, version)) = self.store.get_fresh::<EmailIndex>(ix_path).await? else { return Ok(()) };
        if entry.user_id != user_id {
            return Ok(());
        }
        match self.store.update(ix_path, &EmailIndex { user_id: String::new() }, version).await {
            // changed since it was read: it is someone else's now
            Ok(()) | Err(StoreError::Precondition) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Makes a store that was written under a lost `NAUTH_SECRET` usable under this one, keeping the users.
    /// Deletes what only the old secret could use: every credential, client and signing key, and the provider
    /// tokens in each user's record, so that every user counts again as one who has not signed in. The rest of a
    /// user's record and the email index do not depend on the secret. Without `confirm` it counts and changes nothing.
    /// Refuses with `Conflict` when a signing key, client or credential in the store was made under this secret.
    pub async fn reset_secret(&self, confirm: bool) -> Result<SecretReset, OpError> {
        let signing_keys = self.store.list("keys").await?;
        let clients = self.store.list("clients").await?;
        let credentials = self.store.list("cred").await?;
        let mut current = clients.iter().chain(&credentials).any(|path| self.issued_here(path));
        for path in &signing_keys {
            if let Some((key, _)) = self.store.get_fresh::<SigningKey>(path).await? {
                current |=
                    self.secrets.decrypt(crate::crypto::Purpose::SigningKey, &key.kid, &key.private_sealed).is_ok();
            }
        }
        if current {
            return Err(OpError::Conflict(
                "this NAUTH_SECRET made a signing key, client or credential in the store, so there is nothing to reset"
                    .into(),
            ));
        }
        if confirm {
            // a run that stopped part way left nothing made under this secret, so the next run is not refused
            let index = self.store.list("index").await?;
            for path in credentials.iter().chain(&index).chain(&clients).chain(&signing_keys) {
                self.store.delete(path).await?;
            }
            for user in self.list_users().await? {
                if !user.providers.is_empty() {
                    self.update_user(&user.id, |u| {
                        u.providers.clear();
                        Ok(())
                    })
                    .await?;
                }
            }
        }
        Ok(SecretReset {
            done: confirm,
            users: self.store.list("users").await?.len(),
            credentials: credentials.len(),
            clients: clients.len(),
            signing_keys: signing_keys.len(),
        })
    }

    /// Whether the record at `path`, a client's or a credential's, has an id that this secret issued.
    fn issued_here(&self, path: &str) -> bool {
        let mut parts = path.split('/');
        let (dir, second, third) = (parts.next(), parts.next().unwrap_or_default(), parts.next());
        match (dir, third) {
            (Some("clients"), None) => second
                .strip_suffix(".json")
                .and_then(Client::id_part)
                .is_some_and(|id| self.secrets.id_issued(CLIENT_KIND, id)),
            (Some("cred"), Some(file)) => {
                file.strip_suffix(".json").is_some_and(|id| self.secrets.id_issued(second, id))
            }
            _ => false,
        }
    }

    /// Every user, sorted by email.
    pub async fn list_users(&self) -> Result<Vec<User>, OpError> {
        let mut users: Vec<User> = self.store.list_records("users").await?;
        users.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(users)
    }

    /// Changes a user, refusing to overwrite a concurrent change. Moving to an email that is taken is a conflict.
    /// `change` edits the record; a change it makes to `id` is discarded. Making the user inactive revokes every key
    /// they hold.
    pub async fn update_user<F>(&self, id: &str, change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        match self.store.get_fresh::<User>(&User::path(id)).await? {
            Some(read) => self.write_user(read, change).await,
            None => Err(OpError::NotFound(format!("user {id}"))),
        }
    }

    /// What [`Ops::update_user`] does with the record once it is read.
    async fn write_user<F>(&self, (mut user, version): (User, Version), change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        let path = User::path(&user.id);
        let before = user.clone();
        change(&mut user)?;
        user.id = before.id.clone();
        user.email = normalise_email(&user.email)?;
        user.updated = now();
        let new_ix = (user.email != before.email).then(|| EmailIndex::path(&crate::crypto::email_index(&user.email)));
        if let Some(ix) = &new_ix {
            let entry = EmailIndex { user_id: user.id.clone() };
            let claimed = match self.store.create(ix, &entry).await {
                Ok(()) => true,
                // an entry that names no user is free: a deleted user's, or one released below
                Err(StoreError::AlreadyExists) => self.take_over_index(ix, &entry).await?,
                Err(e) => return Err(e.into()),
            };
            if !claimed {
                return Err(OpError::Conflict(format!("a user with email {} already exists", user.email)));
            }
        }
        match self.store.update(&path, &user, version).await {
            Ok(()) => {}
            Err(StoreError::Precondition) => {
                // The record was not written, so the entry made above names a user with another address, and
                // `take_over_index` would keep that address from everyone. After any other error the record may
                // have been written, and the entry stays.
                if let Some(ix) = &new_ix {
                    self.release_index(ix, &user.id).await?;
                }
                return Err(OpError::Conflict("the user changed; try again".into()));
            }
            Err(e) => return Err(e.into()),
        }
        if new_ix.is_some() {
            self.store.delete(&EmailIndex::path(&crate::crypto::email_index(&before.email))).await?;
        }
        if before.active && !user.active {
            self.revoke_all(&user.id).await?;
        }
        Ok(user)
    }

    /// [`Ops::update_user`] for a change that cannot fail, made up to three times when another writer changed the
    /// record in between. `change` runs once for each try, on the record as the store then has it.
    pub async fn update_user_retrying<F>(&self, id: &str, change: F) -> Result<User, OpError>
    where
        F: Fn(&mut User) + Send + Sync,
    {
        let mut last = OpError::Conflict("the user changed; try again".into());
        for _ in 0..3 {
            let tried = self
                .update_user(id, |u| {
                    change(u);
                    Ok(())
                })
                .await;
            match tried {
                Err(e @ OpError::Conflict(_)) => last = e,
                other => return other,
            }
        }
        Err(last)
    }

    /// [`Ops::update_user_retrying`] for a record that is already read, which may be from the cache: it is read again
    /// only when it has changed since. A local directory cannot tell, so there it is always read again, and a user
    /// made inactive in between stays inactive.
    pub async fn update_user_from<F>(&self, read: (User, Version), change: F) -> Result<User, OpError>
    where
        F: Fn(&mut User) + Send + Sync,
    {
        let id = read.0.id.clone();
        if self.store.checks_versions() {
            let written = self.write_user(read, |u| {
                change(u);
                Ok(())
            });
            match written.await {
                Err(OpError::Conflict(_)) => {}
                other => return other,
            }
        }
        self.update_user_retrying(&id, change).await
    }

    /// Deletes a user: revokes every key they hold, then deletes the record and the email index entry.
    pub async fn delete_user(&self, id: &str) -> Result<(), OpError> {
        let Some(user) = self.user(id).await? else { return Err(OpError::NotFound(format!("user {id}"))) };
        self.revoke_all(&user.id).await?;
        self.store.delete(&User::path(&user.id)).await?;
        let ix = EmailIndex::path(&crate::crypto::email_index(&user.email));
        if self.store.get_fresh::<EmailIndex>(&ix).await?.is_some_and(|(e, _)| e.user_id == user.id) {
            self.store.delete(&ix).await?;
        }
        Ok(())
    }

    // ---- credentials ----

    /// Creates a key and stores its record, with an index marker under each of the user, the client and the refresh
    /// chain named in `cred`. The record is written first, so a marker never names a record still to be written,
    /// which a listing would take for one that is gone and remove.
    ///
    /// # Arguments
    /// * `kind` - the kind of key
    /// * `cred` - the record's fields; `kind`, `hash`, `created` and `expires` are set here
    /// * `ttl` - how long the key is valid, or `None` for a key that does not expire
    pub async fn issue(&self, kind: Kind, mut cred: Cred, ttl: Option<Duration>) -> Result<Key, OpError> {
        let key = Key::generate(kind, &self.secrets)?;
        cred.kind = kind.as_str().to_string();
        cred.hash = self.secrets.hash_secret(kind.as_str(), &key.id, key.secret.as_str());
        cred.created = now();
        cred.expires = ttl.map(|t| cred.created.saturating_add(secs(t)));
        self.store.create(&key.path(), &cred).await?;
        // indexed under the user, the client and the refresh chain, so any of them can revoke it
        for o in cred.user_id.iter().chain(cred.client_id.iter()).chain(cred.family.iter()) {
            self.store.create_marker(&index_path(o, kind, &key.id)).await?;
        }
        Ok(key)
    }

    /// Deletes a key's record and its index markers. Returns false if `id` was not issued under this `NAUTH_SECRET`,
    /// or the record is already gone.
    pub async fn revoke(&self, kind: Kind, id: &str) -> Result<bool, OpError> {
        if !self.secrets.id_issued(kind.as_str(), id) {
            return Ok(false);
        }
        let path = crate::keys::record_path(kind, id);
        let Some((cred, _)) = self.store.get_fresh::<Cred>(&path).await? else { return Ok(false) };
        self.delete_key(kind, id, &cred).await?;
        Ok(true)
    }

    /// Revokes a key that its holder presents, and returns its record. `None` if nauth did not issue the key, its
    /// secret is wrong, or its record is gone. The user is not looked at, so a person whom nauth refuses at the
    /// moment can still end their session.
    pub async fn revoke_presented(&self, key: &Key) -> Result<Option<Cred>, OpError> {
        let kind = key.kind.as_str();
        if !self.secrets.id_issued(kind, &key.id) {
            return Ok(None);
        }
        match self.store.get::<Cred>(&key.path()).await? {
            Some(cred) if cred.kind == kind && self.secrets.verify_secret(kind, &key.id, &key.secret, &cred.hash) => {
                self.delete_key(key.kind, &key.id, &cred).await?;
                Ok(Some(cred))
            }
            _ => Ok(None),
        }
    }

    /// Deletes a key's record, then its index markers.
    async fn delete_key(&self, kind: Kind, id: &str, cred: &Cred) -> Result<(), OpError> {
        self.store.delete_consumed(&crate::keys::record_path(kind, id)).await?;
        for o in cred.user_id.iter().chain(cred.client_id.iter()).chain(cred.family.iter()) {
            self.store.delete(&index_path(o, kind, id)).await?;
        }
        Ok(())
    }

    /// The keys held by a user or client, optionally of one kind.
    pub async fn creds_of(&self, owner: &str, kind: Option<Kind>) -> Result<Vec<CredInfo>, OpError> {
        let mut out = Vec::new();
        for p in self.store.list(&index_prefix(owner)).await? {
            let mut parts = p.rsplit('/');
            let (Some(id), Some(k)) = (parts.next(), parts.next()) else { continue };
            let Some(k) = Kind::parse(k) else { continue };
            if kind.is_some_and(|want| want != k) {
                continue;
            }
            match self.store.get::<Cred>(&crate::keys::record_path(k, id)).await? {
                Some(c) => out.push(CredInfo::new(id, &c)),
                // the key went (expired and swept, or revoked half way): tidy the marker
                None => self.store.delete(&p).await?,
            }
        }
        out.sort_by_key(|c| c.created);
        Ok(out)
    }

    /// Revokes every key a user or client holds.
    pub async fn revoke_all(&self, owner: &str) -> Result<usize, OpError> {
        let mut n = 0;
        for p in self.store.list(&index_prefix(owner)).await? {
            let mut parts = p.rsplit('/');
            if let (Some(id), Some(k)) = (parts.next(), parts.next())
                && let Some(k) = Kind::parse(k)
                && self.revoke(k, id).await?
            {
                n += 1;
            }
            self.store.delete(&p).await?;
        }
        Ok(n)
    }

    // ---- static bearer tokens ----

    /// Creates a bearer token for a user, given by id or email. `name` must not be empty, and a `ttl` of `None` gives
    /// a token that does not expire. The returned `key` is the only copy of the secret.
    pub async fn create_token(
        &self,
        user: &str,
        name: &str,
        ttl: Option<Duration>,
    ) -> Result<Created<CredInfo>, OpError> {
        let user = self.find_user(user).await?;
        if name.trim().is_empty() {
            return Err(OpError::Invalid("a token needs a name".into()));
        }
        let cred = Cred { user_id: Some(user.id), name: Some(name.trim().to_string()), ..Cred::default() };
        let key = self.issue(Kind::Token, cred.clone(), ttl).await?;
        let rec = self.store.get::<Cred>(&key.path()).await?.unwrap_or(cred);
        Ok(Created { key: key.reveal().to_string(), record: CredInfo::new(&key.id, &rec) })
    }

    /// Every bearer token, or only those of one user (an id or an email), oldest first.
    pub async fn list_tokens(&self, user: Option<&str>) -> Result<Vec<CredInfo>, OpError> {
        match user {
            Some(u) => {
                let user = self.find_user(u).await?;
                self.creds_of(&user.id, Some(Kind::Token)).await
            }
            None => self.list_kind(Kind::Token).await,
        }
    }

    // ---- sessions and grants ----

    /// A user's sessions and OAuth grants (access and refresh tokens).
    pub async fn sessions(&self, user: &str) -> Result<Vec<CredInfo>, OpError> {
        let user = self.find_user(user).await?;
        let mut out = Vec::new();
        for k in [Kind::Session, Kind::Access, Kind::Refresh] {
            out.extend(self.creds_of(&user.id, Some(k)).await?);
        }
        out.sort_by_key(|c| c.created);
        Ok(out)
    }

    /// Revokes a user's sessions, access tokens, refresh tokens and authorization codes, and returns how many.
    /// Codes are included because one made in a session just before it was revoked could still be exchanged for
    /// tokens.
    pub async fn revoke_sessions(&self, user: &str) -> Result<usize, OpError> {
        let user = self.find_user(user).await?;
        let mut n = 0;
        for kind in [Kind::Session, Kind::Access, Kind::Refresh, Kind::Code] {
            for c in self.creds_of(&user.id, Some(kind)).await? {
                if self.revoke(kind, &c.id).await? {
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    // ---- temporary links ----

    /// Creates a link: a key that, sent as the `auth` query parameter, authenticates as `user` on one path.
    ///
    /// # Arguments
    /// * `user` - the id or email of an active user
    /// * `path` - the path the link is for, which may not be one of nauth's own
    /// * `prefix` - also allow every path under `path`
    /// * `methods` - the HTTP methods allowed; empty means GET and HEAD
    /// * `ttl` - how long the link is valid: more than zero and at most `max`
    /// * `max` - `lifetimes.link_max`
    /// * `paths` - the configured `[paths]`, used to refuse a reserved `path`
    /// * `data` - JSON given to the upstream in the `nauth_link` claim, at most 4 KiB
    #[allow(clippy::too_many_arguments)]
    pub async fn create_link(
        &self,
        user: &str,
        path: &str,
        prefix: bool,
        methods: Vec<String>,
        ttl: Duration,
        max: Duration,
        paths: &crate::config::Paths,
        data: Option<serde_json::Value>,
    ) -> Result<Created<CredInfo>, OpError> {
        let user = self.find_user(user).await?;
        if !user.active {
            return Err(OpError::Invalid(format!("{} is not active", user.email)));
        }
        crate::path::check(path).map_err(|e| OpError::Invalid(format!("path {path:?}: {e}")))?;
        if paths.is_reserved(path) {
            return Err(OpError::Invalid(format!("{path} is nauth's own")));
        }
        // a request path never holds these, so the link would match nothing and its URL would be misread
        if path.contains(['?', '#']) {
            return Err(OpError::Invalid(format!("path {path:?} must be a path, with no query or fragment")));
        }
        if ttl.is_zero() || ttl > max {
            return Err(OpError::Invalid(format!("a link must expire within {}s", max.as_secs())));
        }
        let methods: Vec<String> = methods.into_iter().map(|m| m.to_ascii_uppercase()).collect();
        if methods.iter().any(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err(OpError::Invalid("methods must be HTTP method names".into()));
        }
        if data.as_ref().is_some_and(|d| d.to_string().len() > 4096) {
            return Err(OpError::Invalid("a link's data must be at most 4 KiB of JSON".into()));
        }
        let cred =
            Cred { user_id: Some(user.id), path: Some(path.to_string()), prefix, methods, data, ..Cred::default() };
        let key = self.issue(Kind::Link, cred.clone(), Some(ttl)).await?;
        let rec = self.store.get::<Cred>(&key.path()).await?.unwrap_or(cred);
        Ok(Created { key: key.reveal().to_string(), record: CredInfo::new(&key.id, &rec) })
    }

    /// Every link, or only those of one user (an id or an email), oldest first.
    pub async fn list_links(&self, user: Option<&str>) -> Result<Vec<CredInfo>, OpError> {
        match user {
            Some(u) => {
                let user = self.find_user(u).await?;
                self.creds_of(&user.id, Some(Kind::Link)).await
            }
            None => self.list_kind(Kind::Link).await,
        }
    }

    /// Every credential of one kind, oldest first, from a listing of `cred/<kind>/`.
    async fn list_kind(&self, kind: Kind) -> Result<Vec<CredInfo>, OpError> {
        let mut out = Vec::new();
        for p in self.store.list(&format!("cred/{}", kind.as_str())).await? {
            if let Some(id) = p.rsplit('/').next().and_then(|f| f.strip_suffix(".json"))
                && let Some(c) = self.store.get::<Cred>(&p).await?
            {
                out.push(CredInfo::new(id, &c));
            }
        }
        out.sort_by_key(|c| c.created);
        Ok(out)
    }

    // ---- clients ----

    /// The client with that id. `None` if there is none, or if the id was not issued under this `NAUTH_SECRET`.
    pub async fn client(&self, client_id: &str) -> Result<Option<Client>, OpError> {
        if Client::id_part(client_id).is_some_and(|id| self.secrets.id_issued(CLIENT_KIND, id)) {
            Ok(self.store.get(&Client::path(client_id)).await?)
        } else {
            Ok(None)
        }
    }

    /// Creates a confidential client with a secret, shown once. `scopes` may hold only `nauth:admin` and
    /// `nauth:links`, and an admin's name must not be that of another admin.
    pub async fn create_client(
        &self,
        kind: ClientKind,
        name: &str,
        scopes: Vec<String>,
    ) -> Result<Created<Client>, OpError> {
        if name.trim().is_empty() {
            return Err(OpError::Invalid("a client needs a name".into()));
        }
        for s in &scopes {
            if !crate::model::SCOPES.contains(&s.as_str()) {
                return Err(OpError::Invalid(format!("unknown scope {s}")));
            }
        }
        if kind == ClientKind::Admin
            && self.list_clients().await?.iter().any(|c| c.kind == ClientKind::Admin && c.name == name.trim())
        {
            return Err(OpError::Conflict(format!("an admin named {name} already exists")));
        }
        let id = self.secrets.new_id(CLIENT_KIND)?;
        let client_id = format!("{}{id}", crate::model::CLIENT_PREFIX);
        let secret = Key::generate(Kind::Secret, &self.secrets)?;
        let client = Client {
            secret_hash: Some(self.secrets.hash_secret(Kind::Secret.as_str(), &client_id, &secret.reveal())),
            client_id: client_id.clone(),
            kind,
            name: name.trim().to_string(),
            redirect_uris: Vec::new(),
            scopes,
            created: now(),
            last_token_expires: None,
        };
        self.store.create(&Client::path(&client_id), &client).await?;
        Ok(Created { key: secret.reveal().to_string(), record: client })
    }

    /// Whether `secret` is the client's secret. Always false for a dynamic client, which has none.
    pub fn client_secret_ok(&self, client: &Client, secret: &str) -> bool {
        // only something in nauth's own format is checked at all
        Key::parse(secret).is_some_and(|k| k.kind == Kind::Secret)
            && client
                .secret_hash
                .as_deref()
                .is_some_and(|h| self.secrets.verify_secret(Kind::Secret.as_str(), &client.client_id, secret, h))
    }

    /// Every client of every kind, oldest first.
    pub async fn list_clients(&self) -> Result<Vec<Client>, OpError> {
        let mut c: Vec<Client> = self.store.list_records("clients").await?;
        c.sort_by_key(|c| c.created);
        Ok(c)
    }

    /// Deletes a client and revokes every key issued to it. `NotFound` if there is no such client.
    pub async fn delete_client(&self, client_id: &str) -> Result<(), OpError> {
        if self.client(client_id).await?.is_none() {
            return Err(OpError::NotFound(format!("client {client_id}")));
        }
        self.revoke_all(client_id).await?;
        self.store.delete(&Client::path(client_id)).await?;
        Ok(())
    }

    /// The admin client with that name or client id.
    pub async fn find_admin(&self, name: &str) -> Result<Client, OpError> {
        self.list_clients()
            .await?
            .into_iter()
            .find(|c| c.kind == ClientKind::Admin && (c.name == name || c.client_id == name))
            .ok_or_else(|| OpError::NotFound(format!("admin {name}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user reserves an address, is deleted, and another user registers the address before the first one's
    /// change fails. Releasing the reservation must leave the entry with its new owner.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn releasing_a_reservation_leaves_another_users_entry() {
        let store = crate::store::Store::memory();
        let ops = Ops::new(store.clone(), std::sync::Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap()));
        let new = |email: &str| NewUser { email: email.into(), active: true, ..NewUser::default() };
        let ix = EmailIndex::path(&crate::crypto::email_index("b@example.com"));

        // what `update_user` has done when it is about to write a's record with the new address
        let a = ops.create_user(new("a@example.com")).await.unwrap();
        store.create(&ix, &EmailIndex { user_id: a.id.clone() }).await.unwrap();
        // meanwhile a is deleted, and b registers the address, taking over the entry
        ops.delete_user(&a.id).await.unwrap();
        let b = ops.create_user(new("b@example.com")).await.unwrap();
        // a's write fails, and its reservation is released
        ops.release_index(&ix, &a.id).await.unwrap();
        assert_eq!(store.get_fresh::<EmailIndex>(&ix).await.unwrap().unwrap().0.user_id, b.id);
        assert_eq!(ops.user_by_email("b@example.com").await.unwrap().unwrap().id, b.id);
        let again = ops.create_user(new("b@example.com")).await;
        assert!(matches!(again, Err(OpError::Conflict(_))), "{again:?}");

        // a reservation that is still its user's own is released: the address is free and found for nobody
        let c = ops.create_user(new("c@example.com")).await.unwrap();
        let ix = EmailIndex::path(&crate::crypto::email_index("d@example.com"));
        store.create(&ix, &EmailIndex { user_id: c.id.clone() }).await.unwrap();
        ops.release_index(&ix, &c.id).await.unwrap();
        assert!(ops.user_by_email("d@example.com").await.unwrap().is_none());
        let d = ops.create_user(new("d@example.com")).await.unwrap();
        assert_eq!(ops.user_by_email("d@example.com").await.unwrap().unwrap().id, d.id);
        // and releasing an entry that is not there is not an error
        ops.release_index(&EmailIndex::path("none"), &c.id).await.unwrap();
    }

    #[test]
    fn email_characters() {
        for bad in ["a<b@c.com", "a>b@c.com", "a\"b@c.com", "a\u{1}b@c.com", "a b@c.com"] {
            assert!(normalise_email(bad).is_err(), "{bad:?}");
        }
    }
}
