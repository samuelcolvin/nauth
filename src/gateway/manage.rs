//! Changing the gateway side's records: users, their tokens and sessions, and the keys that sign the identity JWT.
//!
//! This is the only module of the gateway side that the admin side uses. A function here takes ids and returns records:
//! none takes a credential, or says whether a caller is allowed to do what it does.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::access::Pattern;
use crate::clock::now;
use crate::config::Paths;
use crate::crypto::{CryptoError, ID_LEN, Secrets, UUID_TEXT_LEN};
use crate::gateway::credentials;
use crate::gateway::identity::IdentityError;
use crate::gateway::keys::{Key, Kind};
use crate::gateway::model::{
    APP_KIND, App, EmailIndex, GRANT_KIND, Grant, SignIn, SigningKey, SigningKeys, TOKEN_KIND, TOKENS, Token,
    index_path, index_prefix,
};
pub use crate::gateway::model::{CreatedBy, SentIn, User};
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

/// Everything an operation needs.
#[derive(Clone)]
pub struct Ops {
    pub store: Store,
    pub secrets: Arc<Secrets>,
}

/// How long a link works when the caller does not say, unless `lifetimes.link_max` is less.
pub const DEFAULT_LINK_TTL: Duration = Duration::from_hours(1);

/// The most bytes of JSON in a token's `paths`, and in its `data`. The record is read for each request that uses it.
const MOST_JSON: usize = 4096;

/// The most characters in the name that an admin gives a user or a token. A user's name is in the identity JWT of each
/// request, and an upstream refuses a request whose headers are too large.
const MOST_NAME: usize = 200;

/// A token to create. With `link` it is sent in the URL, and without it in the `Authorization` header.
#[derive(Debug, Clone, Default)]
pub struct NewToken<'a> {
    /// the page that a link opens
    pub link: Option<&'a str>,
    /// to recognize the token by; only a link may have none
    pub name: Option<&'a str>,
    /// the [`Pattern`]s of the paths it works for. `None` is every path, and for a link the page that it opens.
    pub paths: Option<Vec<String>>,
    /// how long it works; `None` is for ever, and [`DEFAULT_LINK_TTL`] for a link
    pub ttl: Option<Duration>,
    /// JSON given to the upstream in the `nauth_link` claim, which only a link may have
    pub data: Option<serde_json::Value>,
    pub created_by: Option<CreatedBy>,
}

/// What the configuration says about tokens.
#[derive(Debug, Clone, Copy)]
pub struct TokenLimits<'a> {
    /// `lifetimes.link_max`
    pub link_max: Duration,
    /// nauth's own paths, which no token is for
    pub own_paths: &'a Paths,
}

/// An error for a value that the caller gave.
fn invalid<T>(why: impl Into<String>) -> Result<T, OpError> {
    Err(OpError::Invalid(why.into()))
}

/// Whether `value` takes more than [`MOST_JSON`] bytes as JSON.
fn too_long(value: &impl Serialize) -> bool {
    serde_json::to_string(value).is_ok_and(|json| json.len() > MOST_JSON)
}

/// Refuses a name of more than [`MOST_NAME`] characters.
fn check_name(name: Option<&str>) -> Result<(), OpError> {
    if name.is_some_and(|name| name.chars().count() > MOST_NAME) {
        invalid(format!("a name must be at most {MOST_NAME} characters"))
    } else {
        Ok(())
    }
}

/// Parses the paths of a new token. The error names the one that is malformed or that is for one of nauth's own paths.
fn patterns(paths: &[String], own: &Paths) -> Result<Vec<Pattern>, OpError> {
    let parsed = paths.iter().map(|text| {
        let pattern = Pattern::parse(text).map_err(|e| OpError::Invalid(format!("path {text:?}: {e}")))?;
        // `/*` is allowed although nauth's own paths are under it: nauth answers those before it looks at a token
        if own.is_reserved(pattern.path()) { invalid(format!("path {text:?} is nauth's own")) } else { Ok(pattern) }
    });
    parsed.collect()
}

impl NewToken<'_> {
    /// Checks the token and gives its record, without its hash and user, and its lifetime. `Invalid` if a field breaks
    /// its rule.
    fn checked(self, limits: &TokenLimits<'_>) -> Result<(Token, Option<Duration>), OpError> {
        let name = self.name.map(str::trim).filter(|name| !name.is_empty()).map(str::to_string);
        check_name(name.as_deref())?;
        if self.paths.as_ref().is_some_and(Vec::is_empty) {
            return invalid("paths must name at least one path; /* is every path");
        }
        let (send, paths, ttl) = match self.link {
            None if name.is_none() => return invalid("a token needs a name"),
            None if self.data.is_some() => return invalid("only a link has data"),
            None => (SentIn::Header, self.paths.unwrap_or_else(|| vec!["/*".into()]), self.ttl),
            Some(page) => {
                crate::path::check(page).map_err(|e| OpError::Invalid(format!("page {page:?}: {e}")))?;
                if limits.own_paths.is_reserved(page) {
                    return invalid(format!("{page} is nauth's own"));
                }
                // a request path never holds these, so the link's URL would be misread
                if page.contains(['?', '#']) {
                    return invalid(format!("page {page:?} must be a path, with no query or fragment"));
                }
                // as a pattern, such a page would stand for others too
                if self.paths.is_none() && page.contains('*') {
                    return invalid(format!("page {page:?} has a *, so say which paths the link is for"));
                }
                let ttl = self.ttl.unwrap_or(DEFAULT_LINK_TTL.min(limits.link_max));
                if ttl.is_zero() || ttl > limits.link_max {
                    return invalid(format!("a link must expire within {}s", limits.link_max.as_secs()));
                }
                (SentIn::Url, self.paths.unwrap_or_else(|| vec![page.to_string()]), Some(ttl))
            }
        };
        let parsed = patterns(&paths, limits.own_paths)?;
        if self.link.is_some_and(|page| !parsed.iter().any(|pattern| pattern.matches_as_written(page))) {
            return invalid("the link's own page is not one of its paths");
        }
        if too_long(&paths) || self.data.as_ref().is_some_and(too_long) {
            return invalid("a token's paths and a link's data must each be at most 4 KiB of JSON");
        }
        let token = Token {
            send,
            hash: String::new(),
            user_id: String::new(),
            paths,
            name,
            data: self.data,
            created_by: self.created_by,
            created: 0,
            expires: None,
        };
        Ok((token, ttl))
    }
}

/// A token just created. `key` is the only copy of its secret.
#[derive(Debug, Serialize)]
pub struct CreatedToken {
    pub key: String,
    pub token: TokenInfo,
}

/// What listing a token or a link shows: never the hash.
#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub id: String,
    pub send: SentIn,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<CreatedBy>,
    pub created: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

impl TokenInfo {
    /// The fields of a record that may be listed. `id` is the key's id, which the record does not hold.
    fn new(id: &str, token: Token) -> Self {
        let Token { send, hash: _, user_id, paths, name, data, created_by, created, expires } = token;
        Self { id: id.to_string(), send, user_id, name, paths, data, created_by, created, expires }
    }
}

/// What listing the sessions shows of a session, or of an OAuth grant.
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    /// `session` or `grant`
    pub kind: &'static str,
    pub id: String,
    pub user_id: String,
    pub email: String,
    pub created: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// for a session, how and from where it was made
    #[serde(flatten)]
    pub sign_in: Option<SignIn>,
    /// for a grant, the app that has it
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// for a grant, the name that the app gave itself, which nobody checked
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
}

impl SessionInfo {
    /// The sessions in a user's record that have not expired.
    fn of_user(user: &User) -> Vec<Self> {
        let owner = uuid::Uuid::parse_str(&user.id).map(crate::crypto::uuid_text).unwrap_or_default();
        let open = user.sessions.iter().filter(|(_, held)| !held.expired(now()));
        let info = open.map(|(own_id, held)| Self {
            kind: Kind::Session.as_str(),
            id: format!("{owner}{own_id}"),
            user_id: user.id.clone(),
            email: user.email.clone(),
            created: held.created,
            expires: held.expires,
            sign_in: held.sign_in.clone(),
            client_id: None,
            app_name: None,
        });
        info.collect()
    }

    /// A grant of a user to an app.
    fn of_grant(user: &User, grant: &Grant, app: &App) -> Self {
        Self {
            kind: GRANT_KIND,
            id: grant.id.clone(),
            user_id: user.id.clone(),
            email: user.email.clone(),
            created: grant.created,
            expires: grant.expires(),
            sign_in: None,
            client_id: Some(app.client_id.clone()),
            app_name: Some(app.name.clone()),
        }
    }
}

/// A key that signs the identity JWT, without its private half.
#[derive(Debug, Clone, Serialize)]
pub struct SigningKeyInfo {
    pub kid: String,
    pub created: i64,
    /// when it leaves the JWKS; `None` for the one that signs now
    pub retire_after: Option<i64>,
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
    /// the admin that adds the user; `None` when the user signs up
    pub created_by: Option<CreatedBy>,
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

    /// Creates a user with a new UUIDv7 id. Fails with `Conflict` if another user has the email, and with `Invalid` if
    /// the name is too long.
    ///
    /// The user record is written before the email index entry. So an entry always names a record that exists,
    /// unless a deletion stopped half way, and only such an entry is taken over.
    pub async fn create_user(&self, new: NewUser) -> Result<User, OpError> {
        // not for a sign-in, which uses `create_user_with`: a long name at the provider must not lock its owner out
        check_name(new.name.as_deref())?;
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
            providers: BTreeMap::new(),
            deleting_keys: false,
            sessions: BTreeMap::new(),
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
            created_by: new.created_by,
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
        // also when their record has another email, which an earlier version of nauth could change
        if self.store.get_fresh::<User>(&User::path(&existing.user_id)).await?.is_some() {
            return Ok(false);
        }
        match self.store.update(ix_path, entry, version).await {
            Ok(()) => Ok(true),
            Err(StoreError::Precondition) => Ok(false),
            Err(e) => Err(e.into()),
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

    /// Changes a user, refusing to overwrite a concurrent change. `change` edits the record; a change it makes to `id`
    /// or `email` is discarded. Making the user inactive ends their sessions and grants in the same write, and then
    /// deletes their tokens.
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
    async fn write_user<F>(&self, (before, version): (User, Version), change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        let mut user = before.clone();
        change(&mut user)?;
        user.id = before.id;
        user.email = before.email;
        user.updated = now();
        let ended = before.active && !user.active;
        if ended {
            user.end_sessions();
        }
        match self.store.update(&User::path(&user.id), &user, version).await {
            Ok(()) => {}
            Err(StoreError::Precondition) => return Err(OpError::Conflict("the user changed; try again".into())),
            Err(e) => return Err(e.into()),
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
        let written = self.write_user(read, |u| {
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

    // ---- sessions and grants ----

    /// Removes the session called `own_id` from its user's record, which was `read`. False when it is not there.
    pub async fn remove_session(&self, read: (User, Version), own_id: &str) -> Result<bool, OpError> {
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

    /// Ends one session, or one OAuth grant with every token in it, by the id that a listing shows. Returns the kind,
    /// or `None` if `id` was not issued under this `NAUTH_SECRET`, or is already gone.
    pub async fn end_one(&self, id: &str) -> Result<Option<&'static str>, OpError> {
        if id.len() == ID_LEN {
            return Ok(self.revoke_grant(id).await?.then_some(GRANT_KIND));
        }
        if !Kind::Session.issued(&self.secrets, id) {
            return Ok(None);
        }
        let path = crate::gateway::keys::record_path(Kind::Session, id);
        let Some(read) = self.store.get_fresh::<User>(&path).await? else { return Ok(None) };
        let ended = self.remove_session(read, id.get(UUID_TEXT_LEN..).unwrap_or_default()).await?;
        Ok(ended.then_some(Kind::Session.as_str()))
    }

    /// Whether a grant still works for its user: they have not ended it, and a key of it can be used.
    fn is_open(user: &User, grant: &Grant) -> bool {
        grant.revocations == user.revocations && !grant.expired(now())
    }

    /// The OAuth grants of a user that still work, each with its app.
    async fn grants_of(&self, user: &User) -> Result<Vec<(Grant, App)>, OpError> {
        let mut out = Vec::new();
        for marker in self.store.list(&format!("{}/{GRANT_KIND}", index_prefix(&user.id))).await? {
            if let Some((grant, _)) = self.store.get_fresh::<Grant>(&Grant::path(id_of(&marker))).await?
                && Self::is_open(user, &grant)
                && let Some(app) = self.app(&grant.client_id).await?
            {
                out.push((grant, app));
            }
        }
        Ok(out)
    }

    /// Deletes a grant, which ends its code and every token issued from it.
    pub async fn delete_grant(&self, grant: &Grant) -> Result<(), OpError> {
        let marker = index_path(&grant.user_id, GRANT_KIND, &grant.id);
        Ok(self.store.delete_indexed(&Grant::path(&grant.id), &[marker]).await?)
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

    /// Deletes the records of a user's tokens and grants, and returns how many. The caller has ended the
    /// grants already, by changing the user's record.
    pub async fn delete_keys(&self, user_id: &str) -> Result<usize, OpError> {
        let markers = self.store.list(&index_prefix(user_id)).await?;
        let record = |marker: &String| {
            let mut parts = marker.rsplit('/');
            let (id, kind) = (parts.next()?, parts.next()?);
            match kind {
                TOKEN_KIND => Some(Token::path(id)),
                GRANT_KIND => Some(Grant::path(id)),
                _ => None,
            }
        };
        let records: Vec<String> = markers.iter().filter_map(record).collect();
        // the markers go last: while a record is left, its marker is how the next try finds it
        self.store.delete_all(&records).await?;
        self.store.delete_all(&markers).await?;
        Ok(records.len())
    }

    // ---- tokens ----

    /// Creates a token or a link for a user, given by id or email. Refused for a user who is not active:
    /// [`Ops::set_active`] deletes what such a user holds.
    pub async fn create_token(
        &self,
        user: &str,
        new: NewToken<'_>,
        limits: &TokenLimits<'_>,
    ) -> Result<CreatedToken, OpError> {
        // not from the cache, in which the user can still be active
        let user = self.current_user(user).await?;
        if !user.active {
            return Err(OpError::Invalid(format!("{} is not active", user.email)));
        }
        let (token, ttl) = new.checked(limits)?;
        let kind = if token.send == SentIn::Url { Kind::Link } else { Kind::Token };
        let key = Key::generate(kind, &self.secrets)?;
        let held = credentials::held(self, &key, ttl);
        let token = Token { hash: held.hash, user_id: user.id, created: held.created, expires: held.expires, ..token };
        // The record is written first, so that a marker never names a record still to be written.
        self.store.create(&Token::path(&key.id), &token).await?;
        self.store.create_marker(&index_path(&token.user_id, TOKEN_KIND, &key.id)).await?;
        Ok(CreatedToken { key: key.reveal().to_string(), token: TokenInfo::new(&key.id, token) })
    }

    /// Part of the tokens and links: of all of them, or only of those of one user (an id or an email).
    pub async fn list_tokens(&self, user: Option<&str>, listing: &Listing) -> Result<Page<TokenInfo>, OpError> {
        let paths = match user {
            Some(who) => {
                let owner = self.find_user(who).await?.id;
                self.store.list(&format!("{}/{TOKEN_KIND}", index_prefix(&owner))).await?
            }
            None => self.store.list_record_paths(TOKENS).await?,
        };
        let part = listing.part_of(paths);
        let records: Vec<String> = part.items.iter().map(|p| Token::path(id_of(p))).collect();
        // a marker whose token is gone is left for the sweep: a listing writes nothing
        let tokens = part.items.iter().zip(self.store.get_all::<Token>(&records).await?);
        let tokens = tokens.filter_map(|(path, token)| token.map(|t| TokenInfo::new(id_of(path), t))).collect();
        Ok(part.with(tokens))
    }

    /// Deletes a token or a link. Returns false if `id` was not issued under this `NAUTH_SECRET`, or it is already
    /// gone.
    pub async fn revoke_token(&self, id: &str) -> Result<bool, OpError> {
        if !(Kind::Token.issued(&self.secrets, id) || Kind::Link.issued(&self.secrets, id)) {
            return Ok(false);
        }
        let path = Token::path(id);
        let Some((token, _)) = self.store.get_fresh::<Token>(&path).await? else { return Ok(false) };
        self.store.delete_indexed(&path, &[index_path(&token.user_id, TOKEN_KIND, id)]).await?;
        Ok(true)
    }

    // ---- lists of sessions ----

    /// A user's sessions and OAuth grants that still work, oldest first.
    pub async fn sessions(&self, user: &str) -> Result<Vec<SessionInfo>, OpError> {
        let user = self.current_user(user).await?;
        let mut out = SessionInfo::of_user(&user);
        out.extend(self.grants_of(&user).await?.iter().map(|(grant, app)| SessionInfo::of_grant(&user, grant, app)));
        out.sort_by_key(|s| s.created);
        Ok(out)
    }

    /// The sessions and OAuth grants of the users that `listing` picks, user by user. A page counts users, not
    /// sessions, because sessions are in the users' records.
    ///
    /// Nothing that it reads is put in the cache, where it could push out the records that requests use. The grants
    /// are found with one listing of the index from the page's first user on, and not one for each user.
    pub async fn all_sessions(&self, listing: &Listing) -> Result<Page<SessionInfo>, OpError> {
        let part = listing.part_of(self.store.list_record_paths("users").await?);
        let users: Vec<User> = self.store.get_all_uncached(&part.items).await?.into_iter().flatten().collect();
        let Some(first) = part.items.first().map(|path| id_of(path).to_string()) else {
            return Ok(part.with(Vec::new()));
        };
        let mut grants: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for marker in self.store.list_after("index", &index_prefix(&first)).await? {
            let mut parts = marker.split('/').skip(1);
            if let (Some(user), Some(GRANT_KIND), Some(id)) = (parts.next(), parts.next(), parts.next())
                && users.iter().any(|u| u.id == user)
            {
                grants.entry(user.to_string()).or_default().push(Grant::path(id));
            }
        }
        let mut apps: BTreeMap<String, Option<App>> = BTreeMap::new();
        let mut out = Vec::new();
        for user in &users {
            let mut sessions = SessionInfo::of_user(user);
            let paths = grants.remove(&user.id).unwrap_or_default();
            let read = self.store.get_all_uncached::<Grant>(&paths).await?;
            for grant in read.into_iter().flatten().filter(|grant| Self::is_open(user, grant)) {
                if !apps.contains_key(&grant.client_id) {
                    let path: Vec<String> = App::path(&grant.client_id).into_iter().collect();
                    let app = self.store.get_all_uncached(&path).await?.into_iter().flatten().next();
                    apps.insert(grant.client_id.clone(), app);
                }
                if let Some(Some(app)) = apps.get(&grant.client_id) {
                    sessions.push(SessionInfo::of_grant(user, &grant, app));
                }
            }
            sessions.sort_by_key(|s| s.created);
            out.append(&mut sessions);
        }
        Ok(part.with(out))
    }

    /// Ends a user's sessions and OAuth grants, and returns how many. One write to the user's record ends them all;
    /// the records of the grants are deleted after it.
    pub async fn revoke_sessions(&self, user: &str) -> Result<usize, OpError> {
        let user = self.current_user(user).await?;
        let sessions = user.sessions.values().filter(|held| !held.expired(now())).count();
        self.update_user_retrying(&user.id, User::end_sessions).await?;
        let grants = self.grants_of(&user).await?;
        for (grant, _) in &grants {
            self.delete_grant(grant).await?;
        }
        Ok(sessions + grants.len())
    }

    /// [`Ops::find_user`], as the store has the record now.
    pub async fn current_user(&self, who: &str) -> Result<User, OpError> {
        let id = self.find_user(who).await?.id;
        let read = self.store.get_fresh::<User>(&User::path(&id)).await?;
        read.map(|(user, _)| user).ok_or_else(|| OpError::NotFound(format!("user {who}")))
    }

    // ---- apps ----

    /// The app with that `client_id`. `None` if there is none, or if this `NAUTH_SECRET` did not issue the id.
    pub async fn app(&self, client_id: &str) -> Result<Option<App>, OpError> {
        match App::path(client_id) {
            Some(path) if App::id_part(client_id).is_some_and(|id| self.secrets.id_issued(APP_KIND, id)) => {
                Ok(self.store.get(&path).await?)
            }
            _ => Ok(None),
        }
    }

    // ---- signing keys ----

    /// The keys that sign the identity JWT, newest first.
    pub async fn signing_keys(&self) -> Result<Vec<SigningKeyInfo>, OpError> {
        let mut keys = self.store.get::<SigningKeys>(SigningKeys::PATH).await?.unwrap_or_default().keys;
        // the key that signs comes first, also when it was made in the same second as the one it replaced
        keys.sort_by_key(|key| (key.retire_after.is_some(), std::cmp::Reverse(key.created)));
        let info =
            |key: SigningKey| SigningKeyInfo { kid: key.kid, created: key.created, retire_after: key.retire_after };
        Ok(keys.into_iter().map(info).collect())
    }

    /// Adds a signing key and retires the others ([`crate::gateway::identity::rotate`]). Returns the new key's `kid`.
    /// This instance signs with the new key at once.
    pub async fn rotate_signing_keys(&self, lifetime: Duration, cache: Duration) -> Result<String, IdentityError> {
        crate::gateway::identity::rotate(&self.store, &self.secrets, lifetime, cache).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_characters() {
        for bad in ["a<b@c.com", "a>b@c.com", "a\"b@c.com", "a\u{1}b@c.com", "a b@c.com"] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
    }
}
