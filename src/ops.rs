//! Operations on the records in the store: creating, listing, changing and deleting users, credentials (bearer
//! tokens, sessions, links) and OAuth clients.
//!
//! The admin API calls these. The CLI calls those for admins and [`Ops::reset_secret`] itself, which the API does not
//! offer, and reaches the others through the API ([`crate::client`]).

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::crypto::{CryptoError, Secrets};
use crate::keys::{Key, Kind};
use crate::model::{
    CLIENT_KIND, Client, ClientKind, Code, Cred, EmailIndex, GRANT_KIND, Grant, Held, PublicKey, SigningKeys, User,
    grant_index_path, index_path, index_prefix, now, secs,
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
    /// the tokens, links, OAuth grants and sessions that are deleted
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

/// How long a link works when its creator gives no lifetime, or `lifetimes.link_max` if that is shorter.
pub const DEFAULT_LINK_TTL: Duration = Duration::from_hours(1);

/// A token or a link to create with [`Ops::create_cred`].
pub enum NewCred<'a> {
    /// A bearer token, for every path and method. `name` must not be empty, and with a `ttl` of `None` the token does
    /// not expire.
    Token { name: &'a str, ttl: Option<Duration> },
    /// A key that works as the `auth` query parameter, on one path.
    Link(NewLink<'a>),
}

/// What a new link allows, and the configured limits it is checked against.
pub struct NewLink<'a> {
    /// the path the link is for, which may not be one of nauth's own
    pub path: &'a str,
    /// also allow every path under `path`
    pub prefix: bool,
    /// the HTTP methods allowed; empty means GET and HEAD
    pub methods: Vec<String>,
    /// JSON given to the upstream in the `nauth_link` claim, at most 4 KiB
    pub data: Option<serde_json::Value>,
    /// how long the link works: more than zero and at most `max`; `None` is [`DEFAULT_LINK_TTL`]
    pub ttl: Option<Duration>,
    /// `lifetimes.link_max`
    pub max: Duration,
    /// the configured `[paths]`, used to refuse a reserved `path`
    pub paths: &'a crate::config::Paths,
}

impl NewLink<'_> {
    /// The link's record, without its user, and its lifetime. `Invalid` if a field breaks its rule.
    fn checked(self) -> Result<(Cred, Duration), OpError> {
        let Self { path, prefix, methods, data, ttl, max, paths } = self;
        crate::path::check(path).map_err(|e| OpError::Invalid(format!("path {path:?}: {e}")))?;
        if paths.is_reserved(path) {
            return Err(OpError::Invalid(format!("{path} is nauth's own")));
        }
        // a request path never holds these, so the link would match nothing and its URL would be misread
        if path.contains(['?', '#']) {
            return Err(OpError::Invalid(format!("path {path:?} must be a path, with no query or fragment")));
        }
        let ttl = ttl.unwrap_or(DEFAULT_LINK_TTL.min(max));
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
        Ok((Cred { path: Some(path.to_string()), prefix, methods, data, ..Cred::default() }, ttl))
    }
}

/// A key that someone presents, as the store has it: [`Ops::presented`].
pub struct Presented {
    pub cred: Cred,
    /// for a key of a grant, [`User::revocations`] when the grant was made: it works while the user's is the same
    pub revocations: Option<u64>,
    /// for a session, the user whose record holds it
    pub user: Option<(User, Version)>,
}

/// `cred` with what a record holds of a key of `kind`.
fn with(cred: Cred, kind: Kind, held: Held) -> Cred {
    Cred { kind: kind.as_str().to_string(), hash: held.hash, created: held.created, expires: held.expires, ..cred }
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

/// How many records a listing returns when the caller does not say.
pub const PAGE_SIZE: usize = 50;

/// Which records of a listing to return. They are in the order of their ids.
#[derive(Debug, Clone)]
pub struct Listing {
    /// the most records to return, at least 1
    pub limit: usize,
    pub start: Start,
}

/// Where the returned part of a listing starts.
#[derive(Debug, Clone)]
pub enum Start {
    /// the page with this number, from 1
    Page(usize),
    /// after the record with this id, which need not exist any more
    After(String),
}

impl Default for Listing {
    fn default() -> Self {
        Self { limit: PAGE_SIZE, start: Start::Page(1) }
    }
}

/// Part of a listing.
#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// the number of this page and how many there are, when it was asked for by number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pages: Option<usize>,
    /// the id to give to [`Start::After`] for the records after these; `None` when there are none
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

impl<T> Page<T> {
    /// The same page with other items.
    pub fn with<U>(self, items: Vec<U>) -> Page<U> {
        Page { items, page: self.page, pages: self.pages, next: self.next }
    }
}

/// The id that the path of a record or of an index marker ends with.
fn id_of(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or_default();
    name.strip_suffix(".json").unwrap_or(name)
}

impl Listing {
    /// The part of `paths` to return. The paths are sorted, and so are their ids, which all have one length.
    fn part_of(&self, paths: Vec<String>) -> Page<String> {
        let total = paths.len();
        let (first, page, pages) = match &self.start {
            Start::Page(page) => {
                let first = page.saturating_sub(1).saturating_mul(self.limit);
                (first, Some(*page), Some(total.div_ceil(self.limit).max(1)))
            }
            Start::After(id) => (paths.partition_point(|path| id_of(path) <= id.as_str()), None, None),
        };
        let items: Vec<String> = paths.into_iter().skip(first).take(self.limit).collect();
        let more = first.saturating_add(items.len()) < total;
        let next = items.last().filter(|_| more).map(|path| id_of(path).to_string());
        Page { items, page, pages, next }
    }
}

/// Trims and ASCII-lowercases an email address and checks its form: at most 254 characters, one `@`, a non-empty
/// local part, a domain with a dot, and no whitespace, control character, `<`, `>` or `"`.
pub fn normalize_email(email: &str) -> Result<String, OpError> {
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
        let Ok(email) = normalize_email(email) else { return Ok(None) };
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
        self.create_user_with(new, |_| Ok(())).await
    }

    /// [`Ops::create_user`], where `fill` adds to the record before it is written what depends on the user's new id:
    /// the link to a sign-in provider and the first session.
    pub async fn create_user_with<F>(&self, new: NewUser, fill: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        let email = normalize_email(&new.email)?;
        let ix_path = EmailIndex::path(&crate::crypto::email_index(&email));
        let t = now();
        let id = uuid::Uuid::now_v7().to_string();
        let mut user = User {
            providers: std::collections::BTreeMap::new(),
            sessions: std::collections::BTreeMap::new(),
            revocations: 0,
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
        fill(&mut user)?;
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
        let signing_keys = self.store.get_fresh::<SigningKeys>(SigningKeys::PATH).await?;
        let signing_keys = signing_keys.map(|(record, _)| record.keys).unwrap_or_default();
        let clients = self.store.list("clients").await?;
        let credentials = [self.store.list("cred").await?, self.store.list("grants").await?].concat();
        let users = self.list_users().await?;
        let sessions = users.iter().map(|user| user.sessions.len()).sum::<usize>();
        let current = clients.iter().chain(&credentials).any(|path| self.issued_here(path))
            || users.iter().any(|user| self.has_session_made_here(user))
            || signing_keys.iter().any(|key| {
                self.secrets.decrypt(crate::crypto::Purpose::SigningKey, &key.kid, &key.private_sealed).is_ok()
            });
        if current {
            return Err(OpError::Conflict(
                "this NAUTH_SECRET made a signing key, client or credential in the store, so there is nothing to reset"
                    .into(),
            ));
        }
        if confirm {
            // a run that stopped part way left nothing made under this secret, so the next run is not refused
            let index = self.store.list("index").await?;
            self.store.delete_all(&[credentials.clone(), index, clients.clone()].concat()).await?;
            self.store.delete(SigningKeys::PATH).await?;
            for user in users.iter().filter(|user| !user.providers.is_empty() || !user.sessions.is_empty()) {
                self.update_user_retrying(&user.id, |u| {
                    u.providers.clear();
                    u.end_sessions();
                })
                .await?;
            }
        }
        Ok(SecretReset {
            done: confirm,
            users: users.len(),
            credentials: credentials.len() + sessions,
            clients: clients.len(),
            signing_keys: signing_keys.len(),
        })
    }

    /// Whether this secret made one of the user's sessions.
    fn has_session_made_here(&self, user: &User) -> bool {
        uuid::Uuid::parse_str(&user.id).map(crate::crypto::uuid_text).is_ok_and(|owner| {
            user.sessions.keys().any(|own_id| Kind::Session.issued(&self.secrets, &format!("{owner}{own_id}")))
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
            (Some("grants"), None) => {
                second.strip_suffix(".json").is_some_and(|id| self.secrets.id_issued(GRANT_KIND, id))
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

    /// Part of the users. An id is a UUIDv7, so they are in the order in which they were created.
    pub async fn page_of_users(&self, listing: &Listing) -> Result<Page<User>, OpError> {
        let part = listing.part_of(self.store.list_record_paths("users").await?);
        let users = self.store.get_all::<User>(&part.items).await?;
        Ok(part.with(users.into_iter().flatten().collect()))
    }

    /// Activates or deactivates a user, given by id or email. Deactivating revokes everything they hold. When that
    /// stopped part way, tokens and links are left which would work again, so activating a user who is not active
    /// deletes them first.
    pub async fn set_active(&self, who: &str, active: bool) -> Result<User, OpError> {
        let User { id, active: was_active, .. } = self.current_user(who).await?;
        if active && !was_active {
            self.delete_keys(&id).await?;
        }
        let user = self.update_user_retrying(&id, |u| u.active = active).await?;
        if !active {
            // `update_user` did this if the user was active, but not if an earlier try had made them inactive
            self.delete_keys(&id).await?;
        }
        Ok(user)
    }

    /// Changes a user, refusing to overwrite a concurrent change. Moving to an email that is taken is a conflict.
    /// `change` edits the record; a change it makes to `id` is discarded. Making the user inactive ends their sessions
    /// and grants in the same write, and then deletes their tokens and links.
    pub async fn update_user<F>(&self, id: &str, change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        match self.store.get_fresh::<User>(&User::path(id)).await? {
            Some(read) => self.write_user(id, read, change).await,
            None => Err(OpError::NotFound(format!("user {id}"))),
        }
    }

    /// What [`Ops::update_user`] does with the record once it is read.
    async fn write_user<F>(&self, id: &str, (mut user, version): (User, Version), change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        let path = User::path(id);
        let before = user.clone();
        change(&mut user)?;
        user.id = before.id.clone();
        user.email = normalize_email(&user.email)?;
        user.updated = now();
        let ended = before.active && !user.active;
        if ended {
            user.end_sessions();
        }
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
        if ended {
            self.delete_keys(&user.id).await?;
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
    /// only when it has changed since.
    pub async fn update_user_from<F>(&self, id: &str, read: (User, Version), change: F) -> Result<User, OpError>
    where
        F: Fn(&mut User) + Send + Sync,
    {
        let written = self.write_user(id, read, |u| {
            change(u);
            Ok(())
        });
        match written.await {
            Err(OpError::Conflict(_)) => self.update_user_retrying(id, change).await,
            other => other,
        }
    }

    /// Deletes a user: revokes every key they hold, then deletes the record and the email index entry.
    pub async fn delete_user(&self, id: &str) -> Result<(), OpError> {
        let user = self.current_user(id).await?;
        self.delete_keys(&user.id).await?;
        self.store.delete(&User::path(&user.id)).await?;
        let ix = EmailIndex::path(&crate::crypto::email_index(&user.email));
        if self.store.get_fresh::<EmailIndex>(&ix).await?.is_some_and(|(e, _)| e.user_id == user.id) {
            self.store.delete(&ix).await?;
        }
        Ok(())
    }

    // ---- credentials ----

    /// What a record holds of `key`, which lives for `ttl` from now, or for ever.
    pub fn held(&self, key: &Key, ttl: Option<Duration>) -> Held {
        let created = now();
        Held {
            hash: self.secrets.hash_secret(key.kind.as_str(), &key.id, key.secret.as_str()),
            created,
            expires: ttl.map(|t| created.saturating_add(secs(t))),
        }
    }

    /// Creates a key and stores it: a session in its user's record, an OAuth code or token in the record of a new
    /// grant, and a token or a link in a record of its own.
    ///
    /// # Arguments
    /// * `kind` - the kind of key
    /// * `cred` - who holds the key and what it is for; `kind`, `hash`, `created` and `expires` are set here
    /// * `ttl` - how long the key is valid, or `None` for a key that does not expire
    pub async fn issue(&self, kind: Kind, mut cred: Cred, ttl: Option<Duration>) -> Result<Key, OpError> {
        match kind {
            Kind::Session => {
                let id = cred.user_id.unwrap_or_default();
                let no_user = || OpError::NotFound(format!("user {id}"));
                let key = Key::for_session(&id, &self.secrets)?.ok_or_else(no_user)?;
                let read = self.store.get_versioned::<User>(&User::path(&id)).await?.ok_or_else(no_user)?;
                let held = self.held(&key, ttl);
                self.update_user_from(&id, read, |u| u.add_session(key.own_id(), held.clone())).await?;
                Ok(key)
            }
            Kind::Code | Kind::Access | Kind::Refresh => self.issue_grant(kind, cred, ttl).await,
            Kind::Token | Kind::Link | Kind::Secret => {
                let key = Key::generate(kind, &self.secrets)?;
                let held = self.held(&key, ttl);
                cred.kind = kind.as_str().to_string();
                (cred.hash, cred.created, cred.expires) = (held.hash, held.created, held.expires);
                // The record is written first, so a marker never names a record still to be written, which a listing
                // would take for one that is gone and remove.
                self.store.create(&key.path(), &cred).await?;
                if let Some(user) = &cred.user_id {
                    self.store.create_marker(&index_path(user, kind, &key.id)).await?;
                }
                Ok(key)
            }
        }
    }

    /// Makes a grant that holds one key, with an index marker under its user. It works until the user's grants are
    /// ended ([`User::revocations`]).
    async fn issue_grant(&self, kind: Kind, cred: Cred, ttl: Option<Duration>) -> Result<Key, OpError> {
        let id = self.secrets.new_id(GRANT_KIND)?;
        let key = Key::generate_for(kind, &id, &self.secrets)?;
        let held = self.held(&key, ttl);
        let revocations = match &cred.user_id {
            Some(user) => self.find_user(user).await?.revocations,
            None => 0,
        };
        let mut grant = Grant {
            id,
            client_id: cred.client_id.unwrap_or_default(),
            user_id: cred.user_id,
            revocations,
            created: held.created,
            scopes: cred.scopes,
            resource: cred.resource,
            ..Grant::default()
        };
        let own_id = key.own_id().to_string();
        match kind {
            Kind::Code => {
                let (redirect_uri, challenge) = (cred.redirect_uri, cred.code_challenge);
                grant.code = Some(Code { id: own_id, key: held, redirect_uri, challenge, used: false });
            }
            Kind::Refresh => grant.refresh = Some((own_id, held)),
            _ => grant.add_access(&own_id, held),
        }
        self.store.create(&Grant::path(&grant.id), &grant).await?;
        if let Some(user) = &grant.user_id {
            self.store.create_marker(&grant_index_path(user, &grant.id)).await?;
        }
        Ok(key)
    }

    /// The record of a key that someone presents, when nauth issued it, it is still in the store and its secret is
    /// right. Its expiry, its user and its client are not looked at. An OAuth code or refresh token gives `None`.
    /// `fresh` reads the store itself, not the cache.
    pub async fn presented(&self, key: &Key, fresh: bool) -> Result<Option<Presented>, OpError> {
        if !key.issued(&self.secrets) {
            return Ok(None);
        }
        let (path, own_id) = (key.path(), key.own_id());
        let read = match key.kind {
            Kind::Session => {
                let read = self.holding(&path, own_id, fresh, |u: &User| u.sessions.contains_key(own_id)).await?;
                read.map(|(user, version)| {
                    let held = user.sessions.get(own_id).cloned().unwrap_or_default();
                    let cred = Cred { user_id: Some(user.id.clone()), ..Cred::default() };
                    Presented { cred: with(cred, key.kind, held), revocations: None, user: Some((user, version)) }
                })
            }
            Kind::Access => {
                let read = self.holding(&path, own_id, fresh, |g: &Grant| g.access.contains_key(own_id)).await?;
                read.map(|(mut grant, _)| {
                    let held = grant.access.remove(own_id).unwrap_or_default();
                    let cred = Cred {
                        client_id: Some(grant.client_id),
                        scopes: grant.scopes,
                        user_id: grant.user_id,
                        ..Cred::default()
                    };
                    Presented { cred: with(cred, key.kind, held), revocations: Some(grant.revocations), user: None }
                })
            }
            Kind::Token | Kind::Link => {
                let read = if fresh {
                    self.store.get_fresh::<Cred>(&path).await?.map(|(cred, _)| cred)
                } else {
                    self.store.get::<Cred>(&path).await?
                };
                read.map(|cred| Presented { cred, revocations: None, user: None })
            }
            Kind::Code | Kind::Refresh | Kind::Secret => None,
        };
        Ok(read.filter(|p| p.cred.kind == key.kind.as_str() && self.is_secret_of(key, &p.cred.hash)))
    }

    /// The record at `path` if it holds the key `own_id`: from the store itself with `fresh`, else through the cache.
    async fn holding<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        own_id: &str,
        fresh: bool,
        holds: impl Fn(&T) -> bool + Send,
    ) -> Result<Option<(T, Version)>, StoreError> {
        if fresh {
            Ok(self.store.get_fresh::<T>(path).await?.filter(|(record, _)| holds(record)))
        } else {
            self.store.get_holding(path, own_id, holds).await
        }
    }

    /// Whether `hash` is the stored form of the key's secret.
    pub fn is_secret_of(&self, key: &Key, hash: &str) -> bool {
        self.secrets.verify_secret(key.kind.as_str(), &key.id, &key.secret, hash)
    }

    /// Ends a session, or deletes a token or a link. Returns false if `id` was not issued under this `NAUTH_SECRET`,
    /// or the key is already gone.
    pub async fn revoke(&self, kind: Kind, id: &str) -> Result<bool, OpError> {
        if !kind.issued(&self.secrets, id) {
            return Ok(false);
        }
        let path = crate::keys::record_path(kind, id);
        match kind {
            Kind::Session => match self.store.get_fresh::<User>(&path).await? {
                Some(read) => self.end_session(read, id).await,
                None => Ok(false),
            },
            Kind::Token | Kind::Link => {
                let Some((cred, _)) = self.store.get_fresh::<Cred>(&path).await? else { return Ok(false) };
                let markers: Vec<String> = cred.user_id.iter().map(|user| index_path(user, kind, id)).collect();
                self.store.delete_indexed(&path, &markers).await?;
                Ok(true)
            }
            Kind::Access | Kind::Refresh | Kind::Code | Kind::Secret => Ok(false),
        }
    }

    /// Removes the session with this key id from its user's record, which was `read`. False when it is not there.
    async fn end_session(&self, read: (User, Version), id: &str) -> Result<bool, OpError> {
        let own_id = id.get(crate::crypto::UUID_TEXT_LEN..).unwrap_or_default();
        let there = read.0.sessions.contains_key(own_id);
        if there {
            let user_id = read.0.id.clone();
            let ended = self.update_user_from(&user_id, read, |u| {
                u.sessions.remove(own_id);
            });
            match ended.await {
                // the user was deleted meanwhile, and the session with them
                Ok(_) | Err(OpError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(there)
    }

    /// Ends a session that its holder presents, and returns its record. `None` if nauth did not issue the key, its
    /// secret is wrong, or the session is gone. Whether the user is active is not looked at, so a person whom nauth
    /// refuses at the moment can still end their session.
    pub async fn end_presented(&self, key: &Key) -> Result<Option<Cred>, OpError> {
        match self.presented(key, false).await? {
            Some(Presented { cred, user: Some(read), .. }) => {
                self.end_session(read, &key.id).await?;
                Ok(Some(cred))
            }
            _ => Ok(None),
        }
    }

    /// The OAuth grants of a user that still work.
    async fn grants_of(&self, user: &User) -> Result<Vec<Grant>, OpError> {
        let mut out = Vec::new();
        for marker in self.store.list(&format!("{}/{GRANT_KIND}", index_prefix(&user.id))).await? {
            let id = marker.rsplit('/').next().unwrap_or_default();
            match self.store.get_fresh::<Grant>(&Grant::path(id)).await? {
                Some((grant, _)) => {
                    let ended = grant.revocations != user.revocations || grant.expired(now());
                    if !ended && self.client(&grant.client_id).await?.is_some() {
                        out.push(grant);
                    }
                }
                None => self.store.delete(&marker).await?,
            }
        }
        Ok(out)
    }

    /// Deletes a grant, which ends its code and every token issued from it.
    pub async fn delete_grant(&self, grant: &Grant) -> Result<(), OpError> {
        let markers: Vec<String> = grant.user_id.iter().map(|user| grant_index_path(user, &grant.id)).collect();
        Ok(self.store.delete_indexed(&Grant::path(&grant.id), &markers).await?)
    }

    /// [`Ops::delete_grant`] by id. False if there is no such grant.
    pub async fn revoke_grant(&self, id: &str) -> Result<bool, OpError> {
        if !self.secrets.id_issued(GRANT_KIND, id) {
            return Ok(false);
        }
        let Some((grant, _)) = self.store.get_fresh::<Grant>(&Grant::path(id)).await? else { return Ok(false) };
        self.delete_grant(&grant).await?;
        Ok(true)
    }

    /// Deletes the records of a user's tokens, links and grants, and returns how many. The caller has ended the
    /// grants already, by changing the user's record.
    pub async fn delete_keys(&self, user_id: &str) -> Result<usize, OpError> {
        let markers = self.store.list(&index_prefix(user_id)).await?;
        let record = |marker: &String| {
            let mut parts = marker.rsplit('/');
            let (id, kind) = (parts.next()?, parts.next()?);
            match Kind::parse(kind) {
                Some(kind @ (Kind::Token | Kind::Link)) => Some(crate::keys::record_path(kind, id)),
                _ => (kind == GRANT_KIND).then(|| Grant::path(id)),
            }
        };
        let records: Vec<String> = markers.iter().filter_map(record).collect();
        // the markers go last: while a record is left, its marker is how the next try finds it
        self.store.delete_all(&records).await?;
        self.store.delete_all(&markers).await?;
        Ok(records.len())
    }

    // ---- tokens and links ----

    /// Creates a bearer token or a link for a user, given by id or email. The returned `key` is the only copy of the
    /// secret. Both are refused for a user who is not active: [`Ops::set_active`] deletes what such a user holds.
    pub async fn create_cred(&self, user: &str, new: NewCred<'_>) -> Result<Created<CredInfo>, OpError> {
        // not from the cache, in which the user can still be active, or have an email that is now another user's
        let user = self.current_user(user).await?;
        if !user.active {
            return Err(OpError::Invalid(format!("{} is not active", user.email)));
        }
        let (kind, cred, ttl) = match new {
            NewCred::Token { name, .. } if name.trim().is_empty() => {
                return Err(OpError::Invalid("a token needs a name".into()));
            }
            NewCred::Token { name, ttl } => {
                (Kind::Token, Cred { name: Some(name.trim().to_string()), ..Cred::default() }, ttl)
            }
            NewCred::Link(link) => {
                let (cred, ttl) = link.checked()?;
                (Kind::Link, cred, Some(ttl))
            }
        };
        let cred = Cred { user_id: Some(user.id), ..cred };
        let key = self.issue(kind, cred.clone(), ttl).await?;
        let rec = self.store.get::<Cred>(&key.path()).await?.unwrap_or(cred);
        Ok(Created { key: key.reveal().to_string(), record: CredInfo::new(&key.id, &rec) })
    }

    /// Part of the tokens or the links: all of them, or only those of one user (an id or an email). `kind` is
    /// [`Kind::Token`] or [`Kind::Link`]: keys of the other kinds have no records of their own to list.
    pub async fn list_creds(
        &self,
        kind: Kind,
        user: Option<&str>,
        listing: &Listing,
    ) -> Result<Page<CredInfo>, OpError> {
        let paths = match user {
            Some(who) => {
                let owner = self.find_user(who).await?.id;
                self.store.list(&format!("{}/{kind}", index_prefix(&owner))).await?
            }
            None => self.store.list_record_paths(&format!("cred/{kind}")).await?,
        };
        let part = listing.part_of(paths);
        let records: Vec<String> = part.items.iter().map(|p| crate::keys::record_path(kind, id_of(p))).collect();
        let mut out = Vec::with_capacity(records.len());
        for (path, cred) in part.items.iter().zip(self.store.get_all::<Cred>(&records).await?) {
            match cred {
                Some(c) => out.push(CredInfo::new(id_of(path), &c)),
                // the key went (expired and swept, or revoked half way): tidy the marker
                // mutants-equivalent: `user.is_some() with true` then `path` is the record's, which is not there
                None if user.is_some() => self.store.delete(path).await?,
                None => {}
            }
        }
        Ok(part.with(out))
    }

    // ---- sessions and grants ----

    /// A user's sessions and OAuth grants that still work, oldest first.
    pub async fn sessions(&self, user: &str) -> Result<Vec<CredInfo>, OpError> {
        let user = self.current_user(user).await?;
        let owner = uuid::Uuid::parse_str(&user.id).map(crate::crypto::uuid_text).unwrap_or_default();
        let sessions = user.sessions.iter().filter(|(_, held)| !held.expired(now())).map(|(own_id, held)| {
            let cred = Cred { user_id: Some(user.id.clone()), ..Cred::default() };
            CredInfo::new(&format!("{owner}{own_id}"), &with(cred, Kind::Session, held.clone()))
        });
        let mut out: Vec<CredInfo> = sessions.collect();
        for grant in self.grants_of(&user).await? {
            let cred = Cred {
                kind: GRANT_KIND.into(),
                created: grant.created,
                expires: grant.expires(),
                user_id: grant.user_id,
                client_id: Some(grant.client_id),
                ..Cred::default()
            };
            out.push(CredInfo::new(&grant.id, &cred));
        }
        out.sort_by_key(|c| c.created);
        Ok(out)
    }

    /// Ends a user's sessions and OAuth grants, and returns how many. One write to the user's record ends them all;
    /// the records of the grants are deleted after it.
    pub async fn revoke_sessions(&self, user: &str) -> Result<usize, OpError> {
        let user = self.current_user(user).await?;
        let sessions = user.sessions.values().filter(|held| !held.expired(now())).count();
        self.update_user_retrying(&user.id, User::end_sessions).await?;
        let grants = self.grants_of(&user).await?;
        for grant in &grants {
            self.delete_grant(grant).await?;
        }
        Ok(sessions + grants.len())
    }

    /// [`Ops::find_user`], as the store has the record now. `NotFound` if the user has moved to another email than
    /// the one given, which the cached record may still have.
    pub async fn current_user(&self, who: &str) -> Result<User, OpError> {
        let id = self.find_user(who).await?.id;
        let read = self.store.get_fresh::<User>(&User::path(&id)).await?.map(|(user, _)| user);
        let is_theirs = |u: &User| !who.contains('@') || normalize_email(who).is_ok_and(|email| email == u.email);
        read.filter(is_theirs).ok_or_else(|| OpError::NotFound(format!("user {who}")))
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

    /// Creates a service client with a secret, shown once. `scopes` may hold only `nauth:admin` and `nauth:links`.
    pub async fn create_client(&self, name: &str, scopes: Vec<String>) -> Result<Created<Client>, OpError> {
        let secret = Key::generate(Kind::Secret, &self.secrets)?;
        let mut client = self.new_client(ClientKind::Service, name, scopes)?;
        client.secret_hash = Some(self.secrets.hash_secret(Kind::Secret.as_str(), &client.client_id, &secret.reveal()));
        self.store.create(&Client::path(&client.client_id), &client).await?;
        Ok(Created { key: secret.reveal().to_string(), record: client })
    }

    /// Creates an admin or a service client that signs its assertions with the private half of `public_key`. An
    /// admin's name must not be that of another admin.
    pub async fn create_key_client(
        &self,
        kind: ClientKind,
        name: &str,
        scopes: Vec<String>,
        public_key: PublicKey,
    ) -> Result<Client, OpError> {
        if !crate::assertion::acceptable(&public_key) {
            return Err(OpError::Invalid(
                "the public key must be RSA of 2048 to 8192 bits with the exponent 65537 (AQAB)".into(),
            ));
        }
        let client = Client { public_key: Some(public_key), ..self.new_client(kind, name, scopes)? };
        if kind == ClientKind::Admin
            && self.list_clients().await?.iter().any(|c| c.kind == ClientKind::Admin && c.name == client.name)
        {
            return Err(OpError::Conflict(format!("an admin named {name} already exists")));
        }
        self.store.create(&Client::path(&client.client_id), &client).await?;
        Ok(client)
    }

    /// The record of a new client that has no credential yet, after checking its name and scopes.
    fn new_client(&self, kind: ClientKind, name: &str, scopes: Vec<String>) -> Result<Client, OpError> {
        if name.trim().is_empty() {
            Err(OpError::Invalid("a client needs a name".into()))
        } else if let Some(s) = scopes.iter().find(|s| !crate::model::SCOPES.contains(&s.as_str())) {
            Err(OpError::Invalid(format!("unknown scope {s}")))
        } else {
            Ok(Client {
                client_id: format!("{}{}", crate::model::CLIENT_PREFIX, self.secrets.new_id(CLIENT_KIND)?),
                kind,
                name: name.trim().to_string(),
                redirect_uris: Vec::new(),
                scopes,
                secret_hash: None,
                public_key: None,
                created: now(),
                last_token_expires: None,
            })
        }
    }

    /// Whether `secret` is the client's secret. Always false for a client that has none.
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

    /// Part of the dynamic and service clients. Admins are left out once they are read, so a page that has more after
    /// it can hold fewer clients than `listing.limit`.
    pub async fn page_of_clients(&self, listing: &Listing) -> Result<Page<Client>, OpError> {
        let part = listing.part_of(self.store.list_record_paths("clients").await?);
        let clients = self.store.get_all::<Client>(&part.items).await?;
        Ok(part.with(clients.into_iter().flatten().filter(|c| c.kind != ClientKind::Admin).collect()))
    }

    /// Deletes a client, which ends every grant made to it: a grant works only while its client exists. The sweep
    /// deletes the grants' records once they have expired. `NotFound` if there is no such client.
    pub async fn delete_client(&self, client_id: &str) -> Result<(), OpError> {
        if self.client(client_id).await?.is_none() {
            return Err(OpError::NotFound(format!("client {client_id}")));
        }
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
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
    }
}
