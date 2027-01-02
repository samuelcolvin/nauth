//! Changing the gateway side's records: users, tokens, invitations, sessions, and the keys that sign the identity JWT.
//!
//! This is the only module of the gateway side that the admin side uses. A function here takes ids and returns records:
//! none takes a credential, or says whether a caller is allowed to do what it does.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::access::Pattern;
use crate::clock::{now, secs};
use crate::config::Paths;
use crate::crypto::{CryptoError, ID_LEN, Secrets, random_bytes, random_id};
use crate::gateway::credentials;
use crate::gateway::identity::IdentityError;
use crate::gateway::keys::{Key, Kind};
use crate::gateway::model::{
    APP_KIND, App, GRANT_KIND, Grant, Held, INVITATIONS, Invitation, MAX_GRANTS, ProviderLink, SignIn, SigningKey,
    SigningKeys, TOKEN_KIND, TOKENS, Token, USERS, index_path, index_prefix,
};
pub use crate::gateway::model::{CreatedBy, SentIn, User};
use crate::gateway::user_id::{STORE_KEY_LEN, is_store_key, provider_of, store_key};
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

/// How long an invitation works when the caller does not say.
pub const DEFAULT_INVITATION_TTL: Duration = Duration::from_hours(7 * 24);

/// The most uses of an invitation. Its record names everyone who has used it, and is written again for each of them.
pub const MOST_USES: u32 = 100;

/// How many times a change to a user is tried when others change the record at the same time, such as sign-ins and
/// sign-outs of the same person. [`retry_delay`] is waited in between, which is 1.9 seconds at most in all.
const USER_TRIES: u32 = 8;

/// How many times a change to an invitation is tried when others change it at the same time, and for how long: as many
/// people as it has uses can open one link at once. A person waits for it at a sign-in, and a proxy in front of nauth
/// can give up after 30 seconds, which the provider's answers need some of.
const INVITATION_TRIES: u32 = 25;
const INVITATION_WAIT: Duration = Duration::from_secs(10);

/// How long to wait after the try with this number, from 0: a random part of 20 ms, doubled with each try up to 640 ms.
///
/// # Arguments
/// * `random` - which part, of 65536
fn retry_delay(tried: u32, random: u16) -> Duration {
    Duration::from_millis(20 << tried.min(5)) * u32::from(random) / 65536
}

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

/// Refuses a name of more than `MOST_NAME` characters.
pub fn check_name(name: Option<&str>) -> Result<(), OpError> {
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
            user_record: String::new(),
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
        let Token { send, hash: _, user_id, user_record: _, paths, name, data, created_by, created, expires } = token;
        Self { id: id.to_string(), send, user_id, name, paths, data, created_by, created, expires }
    }
}

/// An invitation just created. `key` is the only copy of its secret.
#[derive(Debug, Serialize)]
pub struct CreatedInvitation {
    pub key: String,
    pub invitation: InvitationInfo,
}

/// What listing an invitation shows: never the hash.
#[derive(Debug, Clone, Serialize)]
pub struct InvitationInfo {
    pub id: String,
    /// how many people it admits
    pub uses: u32,
    /// how many of the uses are taken
    pub used: usize,
    /// the ids of the users who took them, oldest first
    pub used_by: Vec<String>,
    pub created_by: CreatedBy,
    pub created: i64,
    pub expires: i64,
}

impl InvitationInfo {
    /// The fields of a record that may be listed. `id` is the key's id, which the record does not hold.
    fn new(id: &str, invitation: Invitation) -> Self {
        let Invitation { hash: _, uses, used_by, created_by, created, expires } = invitation;
        let used_by: Vec<_> = used_by.into_iter().map(|u| u.user_id).collect();
        Self { id: id.to_string(), uses, used: used_by.len(), used_by, created_by, created, expires }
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
        let owner = store_key(&user.id);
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

/// Which records of a listing to return. They are in the order of the names of their records in the store.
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
    /// after the record with this name, a [`Page::next`]. The record need not exist any more.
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
    /// what to give to [`Start::After`] for the records after these; `None` when there are none
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

impl<T> Page<T> {
    /// The same page with other items.
    pub fn with<U>(self, items: Vec<U>) -> Page<U> {
        Page { items, page: self.page, pages: self.pages, next: self.next }
    }
}

/// The name that the path of a record or of an index marker ends with: the id of a token or a grant.
fn id_of(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or_default();
    name.strip_suffix(".json").unwrap_or(name)
}

impl Listing {
    /// The part of `paths` to return. The paths are sorted, and so are their names, which all have one length.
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

/// A user to create at their first sign-in. They are active.
#[derive(Debug, Clone, Default)]
pub struct NewUser {
    /// [`User::id`]
    pub id: String,
    /// normalized
    pub email: String,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    pub github_orgs: Option<Vec<String>>,
    /// [`User::invitation`]
    pub invitation: Option<String>,
    pub link: Option<ProviderLink>,
    /// the session of this sign-in, as [`User::add_session`] takes it
    pub session: Option<(String, Held)>,
    /// the version of the deleted user's record that this one replaces ([`User::remains`]). `None` when there was no
    /// record.
    pub replaces: Option<Version>,
}

impl Ops {
    /// Operations on `store`, using the keys derived from `NAUTH_SECRET`.
    pub fn new(store: Store, secrets: Arc<Secrets>) -> Self {
        Self { store, secrets }
    }

    // ---- users ----

    /// The user with that id, as the store has the record now. `Invalid` for text that is not a user's id, such as an
    /// email address.
    pub async fn current_user(&self, id: &str) -> Result<User, OpError> {
        Self::check_id(id)?;
        Ok(self.live_user(id).await?.0)
    }

    /// `Invalid` for text that is not a user's id.
    fn check_id(id: &str) -> Result<(), OpError> {
        if provider_of(id).is_none() {
            invalid(format!("{id:?} is not a user's id, such as github:583231; the list of users shows them"))
        } else {
            Ok(())
        }
    }

    /// The user's record as the store has it now, and its version. `NotFound` for a deleted user too.
    async fn live_user(&self, id: &str) -> Result<(User, Version), OpError> {
        let read = self.store.get_fresh::<User>(&User::path(id)).await?;
        read.filter(|(user, _)| !user.deleted).ok_or_else(|| OpError::NotFound(format!("user {id}")))
    }

    /// Creates a user. `Invalid` if the id is not one, and `Conflict` if the record is not as the caller read it: there
    /// was none, or that of a deleted user in [`NewUser::replaces`].
    ///
    /// Tokens and grants of a deleted user can be left. They do not work for the new record ([`User::record`]), no list
    /// shows them as the new user's, and the sweep deletes them.
    pub async fn create_user(&self, new: NewUser) -> Result<User, OpError> {
        if provider_of(&new.id).is_none() {
            return invalid(format!("{:?} is not a user's id", new.id));
        }
        let t = now();
        let mut user = User {
            id: new.id,
            record: random_id()?,
            email: new.email,
            name: new.name,
            given_name: new.given_name,
            family_name: new.family_name,
            picture: new.picture,
            github_orgs: new.github_orgs,
            invitation: new.invitation,
            link: new.link,
            active: true,
            deleted: false,
            sessions: BTreeMap::new(),
            revocations: 0,
            created: t,
            updated: t,
        };
        if let Some((own_id, held)) = new.session {
            user.add_session(&own_id, held);
        }
        let path = User::path(&user.id);
        let written = match new.replaces {
            Some(version) => self.store.update(&path, &user, version).await,
            None => self.store.create(&path, &user).await,
        };
        match written {
            Ok(()) => Ok(user),
            Err(StoreError::AlreadyExists | StoreError::Precondition) => {
                Err(OpError::Conflict(format!("user {} was created or deleted meanwhile", user.id)))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Every user.
    pub async fn list_users(&self) -> Result<Vec<User>, OpError> {
        let users: Vec<User> = self.store.list_records(USERS).await?;
        Ok(users.into_iter().filter(|user| !user.deleted).collect())
    }

    /// Refuses a store with users of an earlier version of nauth, whose ids were not a provider's. Nothing is changed.
    pub async fn check_users(&self) -> Result<(), OpError> {
        let old = |path: &String| !is_store_key(id_of(path));
        let found = self.store.list_record_paths(USERS).await?.iter().filter(|path| old(path)).count();
        if found == 0 {
            Ok(())
        } else {
            Err(OpError::Conflict(format!(
                "the store has {found} users that an earlier version of nauth made, which this version cannot read: a \
                 user's id is now that of their GitHub or Google account. nauth has changed nothing. Set store.url to \
                 an empty store, then run `nauth admins add` and invite the people again"
            )))
        }
    }

    /// Part of the users, in the order of the hashes that name their records ([`store_key`]). A part counts the records
    /// of deleted users, and leaves them out.
    pub async fn page_of_users(&self, listing: &Listing) -> Result<Page<User>, OpError> {
        let part = listing.part_of(self.store.list_record_paths(USERS).await?);
        let users = self.store.get_all::<User>(&part.items).await?;
        Ok(part.with(users.into_iter().flatten().filter(|user| !user.deleted).collect()))
    }

    /// Activates or deactivates a user. Deactivating ends everything they hold in one write (`Ops::write_user`), and
    /// activating brings none of it back.
    pub async fn set_active(&self, id: &str, active: bool) -> Result<User, OpError> {
        Self::check_id(id)?;
        self.update_user_retrying(id, |u| u.active = active).await
    }

    /// Changes a user, refusing to overwrite a concurrent change. `change` edits the record; a change it makes to `id`
    /// or `record` is discarded.
    pub async fn update_user<F>(&self, id: &str, change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        self.write_user(self.live_user(id).await?, change).await
    }

    /// What [`Ops::update_user`] does with the record once it is read.
    ///
    /// A change that makes the user inactive, or their link refused, gives the record a new [`User::record`], so
    /// every token and grant of the user stops working in this write, and stays so when the user is active again.
    /// Making the user inactive ends their sessions in it too. The records of the tokens and grants are deleted after
    /// the write ([`Ops::delete_left`]).
    async fn write_user<F>(&self, (before, version): (User, Version), change: F) -> Result<User, OpError>
    where
        F: FnOnce(&mut User) -> Result<(), OpError>,
    {
        let mut user = before.clone();
        change(&mut user)?;
        let refused = |u: &User| u.link.as_ref().is_some_and(|link| link.refused);
        let ended = before.active && !user.active;
        let revoked = ended || (!refused(&before) && refused(&user));
        user.id = before.id;
        user.record = if revoked { random_id()? } else { before.record };
        user.updated = now();
        if ended {
            user.end_sessions();
        }
        // listed before the write, so that none of them is a key that was made for the new `record`
        let keys = if revoked { self.keys_to_delete(&user.id).await } else { Vec::new() };
        match self.store.update(&User::path(&user.id), &user, version).await {
            Ok(()) => {}
            Err(StoreError::Precondition) => return Err(OpError::Conflict("the user changed; try again".into())),
            Err(e) => return Err(e.into()),
        }
        self.delete_left(&user.id, &keys).await;
        Ok(user)
    }

    /// [`Ops::update_user`] for a change that cannot fail, made up to `USER_TRIES` times when another writer changed
    /// the record in between, with a random and growing delay before each new try. `change` runs once for each try, on
    /// the record as the store then has it.
    pub async fn update_user_retrying<F>(&self, id: &str, change: F) -> Result<User, OpError>
    where
        F: Fn(&mut User) + Send + Sync,
    {
        let mut last = OpError::Conflict("the user changed; try again".into());
        for tried in 0..USER_TRIES {
            if let Some(before) = tried.checked_sub(1) {
                tokio::time::sleep(retry_delay(before, u16::from_ne_bytes(random_bytes()?))).await;
            }
            let written = self
                .update_user(id, |u| {
                    change(u);
                    Ok(())
                })
                .await;
            match written {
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

    /// Deletes a user, and leaves [`User::remains`] in place of the record. `NotFound` if there is no such user.
    ///
    /// The write has no condition, so that nothing the user does can make it fail: each of their sign-ins and
    /// sign-outs writes the record. It deletes whoever has the id when it is applied, which is a user who joined again
    /// if another deletion came between the read and the write. The tokens and grants do not work after the write,
    /// and their records are deleted after it (`Ops::delete_left`).
    pub async fn delete_user(&self, id: &str) -> Result<(), OpError> {
        Self::check_id(id)?;
        // listed before the read, so that none of them is a key of someone who joins again after the write
        let keys = self.keys_to_delete(id).await;
        let (user, _) = self.live_user(id).await?;
        self.store.overwrite(&User::path(id), &user.remains(now(), random_id()?)).await?;
        self.delete_left(id, &keys).await;
        Ok(())
    }

    /// Whether a token or a grant does not work any more because of its user's record: the user is deleted, or the
    /// record has another [`User::record`] than the one the token or grant was made for.
    ///
    /// # Arguments
    /// * `record` - [`User::record`] in the token or the grant
    pub async fn is_left_over(&self, user_id: &str, record: &str) -> Result<bool, OpError> {
        let path = User::path(user_id);
        let gone = |user: &User| user.deleted || user.record != record;
        // the cached record can be older than the key, so it does not decide that the key goes
        let maybe = self.store.get::<User>(&path).await?.is_some_and(|user| gone(&user));
        Ok(maybe && self.store.get_fresh::<User>(&path).await?.is_some_and(|(user, _)| gone(&user)))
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
        let ended = self.remove_session(read, id.get(STORE_KEY_LEN..).unwrap_or_default()).await?;
        Ok(ended.then_some(Kind::Session.as_str()))
    }

    /// Whether a grant still works for its user: it was made for this record of them, they have not ended it, and a key
    /// of it can be used.
    fn is_open(user: &User, grant: &Grant) -> bool {
        grant.user_record == user.record && grant.revocations == user.revocations && !grant.expired(now())
    }

    /// The index markers of a user's grants, and the grant that each names, read from the store itself and several at a
    /// time. `None` for a marker whose grant is gone.
    async fn grants_marked(&self, user_id: &str) -> Result<Vec<(String, Option<Grant>)>, OpError> {
        let markers = self.store.list(&format!("{}/{GRANT_KIND}", index_prefix(&store_key(user_id)))).await?;
        let paths: Vec<String> = markers.iter().map(|marker| Grant::path(id_of(marker))).collect();
        let grants = self.store.get_all_uncached::<Grant>(&paths).await?;
        Ok(markers.into_iter().zip(grants).collect())
    }

    /// The OAuth grants of a user that still work, each with its app.
    async fn grants_of(&self, user: &User) -> Result<Vec<(Grant, App)>, OpError> {
        let mut out = Vec::new();
        for grant in self.grants_marked(&user.id).await?.into_iter().filter_map(|(_, grant)| grant) {
            if Self::is_open(user, &grant)
                && let Some(app) = self.app(&grant.client_id).await?
            {
                out.push((grant, app));
            }
        }
        Ok(out)
    }

    /// Deletes grants of a user until one more leaves them with at most [`MAX_GRANTS`]. A marker whose grant is gone
    /// goes first, then the grants that do not work for the user's record with this `record` and `revocations`, then
    /// the oldest. Two consents at the same time both count before either has written, so the user can then have one
    /// grant more.
    pub async fn make_room_for_grant(&self, user_id: &str, record: &str, revocations: u64) -> Result<(), OpError> {
        let mut grants = self.grants_marked(user_id).await?;
        let excess = (grants.len() + 1).saturating_sub(MAX_GRANTS);
        let at = now();
        let works = |g: &Grant| g.user_record == record && g.revocations == revocations && !g.expired(at);
        grants.sort_by_key(|(_, grant)| grant.as_ref().map(|g| (works(g), g.created)));
        for (marker, grant) in grants.into_iter().take(excess) {
            match grant {
                Some(grant) => self.delete_grant(&grant).await?,
                None => self.store.delete(&marker).await?,
            }
        }
        Ok(())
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

    /// The index markers of a user's tokens and grants.
    async fn keys_of(&self, user_id: &str) -> Result<Vec<String>, StoreError> {
        self.store.list(&index_prefix(&store_key(user_id))).await
    }

    /// [`Ops::keys_of`] for [`Ops::delete_left`]. When the listing fails, the error is logged and there are none.
    async fn keys_to_delete(&self, user_id: &str) -> Vec<String> {
        self.keys_of(user_id).await.unwrap_or_else(|e| {
            tracing::warn!(user = user_id, error = %e, "listing a user's tokens and grants failed; the sweep deletes them");
            Vec::new()
        })
    }

    /// Deletes the tokens and grants that `markers` name, after the write to their user's record that ended them: the
    /// record has another [`User::record`] now, or says that the user is deleted. This only frees space, so a failure
    /// is logged and is no error of the caller: the sweep deletes what is left.
    async fn delete_left(&self, user_id: &str, markers: &[String]) {
        if let Err(e) = self.delete_marked(markers).await {
            tracing::warn!(user = user_id, error = %e, "deleting a user's tokens and grants failed; the sweep deletes them");
        }
    }

    /// Deletes these index markers and the tokens and grants that they name, and returns how many.
    async fn delete_marked(&self, markers: &[String]) -> Result<usize, OpError> {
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
        self.store.delete_all(markers).await?;
        Ok(records.len())
    }

    // ---- tokens ----

    /// Creates a token or a link for a user. Refused for a user who is not active, so that no token is waiting for
    /// the user to be activated.
    pub async fn create_token(
        &self,
        user_id: &str,
        new: NewToken<'_>,
        limits: &TokenLimits<'_>,
    ) -> Result<CreatedToken, OpError> {
        // not from the cache, in which the user can still be active
        let user = self.current_user(user_id).await?;
        if !user.active {
            return Err(OpError::Invalid(format!("{} is not active", user.id)));
        }
        let (token, ttl) = new.checked(limits)?;
        let kind = if token.send == SentIn::Url { Kind::Link } else { Kind::Token };
        let key = Key::generate(kind, &self.secrets)?;
        let held = credentials::held(self, &key, ttl);
        let token = Token {
            hash: held.hash,
            user_id: user.id,
            user_record: user.record,
            created: held.created,
            expires: held.expires,
            ..token
        };
        // The record is written first, so that a marker never names a record still to be written.
        self.store.create(&Token::path(&key.id), &token).await?;
        self.store.create_marker(&index_path(&token.user_id, TOKEN_KIND, &key.id)).await?;
        Ok(CreatedToken { key: key.reveal().to_string(), token: TokenInfo::new(&key.id, token) })
    }

    /// Part of the tokens and links: of all of them, or only of those of the user with this id. A token that does not
    /// work any more because its user's record has another [`User::record`], or says that the user is deleted, is left
    /// out: its record is there until it is deleted, which the sweep does if nothing else has.
    pub async fn list_tokens(&self, user: Option<&str>, listing: &Listing) -> Result<Page<TokenInfo>, OpError> {
        let user = match user {
            Some(id) => Some(self.current_user(id).await?),
            None => None,
        };
        let paths = match &user {
            Some(user) => self.store.list(&format!("{}/{TOKEN_KIND}", index_prefix(&store_key(&user.id)))).await?,
            None => self.store.list_record_paths(TOKENS).await?,
        };
        let part = listing.part_of(paths);
        let records: Vec<String> = part.items.iter().map(|p| Token::path(id_of(p))).collect();
        // a marker whose token is gone is left for the sweep: a listing writes nothing
        let tokens = part.items.iter().zip(self.store.get_all::<Token>(&records).await?);
        let tokens: Vec<(&String, Token)> = tokens.filter_map(|(path, token)| Some((path, token?))).collect();
        let current = match user {
            Some(user) => BTreeMap::from([(user.id, user.record)]),
            None => self.records_of(tokens.iter().map(|(_, token)| token.user_id.as_str()).collect()).await?,
        };
        let works = |t: &Token| current.get(&t.user_id) == Some(&t.user_record);
        let tokens = tokens.into_iter().filter(|(_, t)| works(t)).map(|(path, t)| TokenInfo::new(id_of(path), t));
        let tokens: Vec<TokenInfo> = tokens.collect();
        Ok(part.with(tokens))
    }

    /// [`User::record`] of each of these users who is not deleted, by their id. The records are read from the store
    /// itself, one request for each user, and the cache stays as it is.
    async fn records_of(&self, ids: std::collections::BTreeSet<&str>) -> Result<BTreeMap<String, String>, OpError> {
        let paths: Vec<String> = ids.iter().map(|id| User::path(id)).collect();
        let users = self.store.get_all_uncached::<User>(&paths).await?;
        Ok(users.into_iter().flatten().filter(|user| !user.deleted).map(|user| (user.id, user.record)).collect())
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

    // ---- invitations ----

    /// Creates an invitation. `Invalid` if it would admit nobody, or more than [`MOST_USES`] people.
    ///
    /// # Arguments
    /// * `uses` - how many people it admits; 1 when the caller does not say
    /// * `ttl` - how long it works; [`DEFAULT_INVITATION_TTL`] when the caller does not say
    pub async fn create_invitation(
        &self,
        uses: Option<u32>,
        ttl: Option<Duration>,
        created_by: CreatedBy,
    ) -> Result<CreatedInvitation, OpError> {
        let (uses, ttl) = (uses.unwrap_or(1), ttl.unwrap_or(DEFAULT_INVITATION_TTL));
        if !(1..=MOST_USES).contains(&uses) {
            return invalid(format!("an invitation can have from 1 to {MOST_USES} uses"));
        }
        if ttl.is_zero() {
            return invalid("an invitation must expire after more than zero seconds");
        }
        let key = Key::generate(Kind::Invitation, &self.secrets)?;
        let Held { hash, created, .. } = credentials::held(self, &key, None);
        let expires = created.saturating_add(secs(ttl));
        let invitation = Invitation { hash, uses, used_by: Vec::new(), created_by, created, expires };
        self.store.create(&Invitation::path(&key.id), &invitation).await?;
        let invitation = InvitationInfo::new(&key.id, invitation);
        Ok(CreatedInvitation { key: key.reveal().to_string(), invitation })
    }

    /// Part of the invitations. One that is used up or expired is among them until the sweep or an admin deletes it.
    pub async fn list_invitations(&self, listing: &Listing) -> Result<Page<InvitationInfo>, OpError> {
        let part = listing.part_of(self.store.list_record_paths(INVITATIONS).await?);
        let read = part.items.iter().zip(self.store.get_all::<Invitation>(&part.items).await?);
        let items = read.filter_map(|(path, found)| found.map(|i| InvitationInfo::new(id_of(path), i))).collect();
        Ok(part.with(items))
    }

    /// Deletes an invitation, so that it admits nobody else. The users whom it admitted stay. Returns false if `id` was
    /// not issued under this `NAUTH_SECRET`, or it is already gone.
    pub async fn revoke_invitation(&self, id: &str) -> Result<bool, OpError> {
        let path = Invitation::path(id);
        let found =
            Kind::Invitation.issued(&self.secrets, id) && self.store.get_fresh::<Invitation>(&path).await?.is_some();
        if found {
            self.store.delete(&path).await?;
        }
        Ok(found)
    }

    /// Changes the record of an invitation, on the condition that nobody else has since it was read. When somebody has,
    /// it reads the new record and tries again, up to `INVITATION_TRIES` times and for at most `INVITATION_WAIT`,
    /// with a random and growing delay in between. `None` if there is no such invitation.
    ///
    /// # Arguments
    /// * `change` - edits the record, and returns whether it is to be written, and what to return
    pub async fn change_invitation<T, F>(&self, id: &str, change: F) -> Result<Option<T>, OpError>
    where
        F: Fn(&mut Invitation) -> (bool, T) + Send + Sync,
        T: Send,
    {
        let path = Invitation::path(id);
        let tries = async {
            for tried in 0..INVITATION_TRIES {
                let Some((mut invitation, version)) = self.store.get_fresh::<Invitation>(&path).await? else {
                    return Ok(None);
                };
                let (write, out) = change(&mut invitation);
                if !write {
                    return Ok(Some(out));
                }
                match self.store.update(&path, &invitation, version).await {
                    Ok(()) => return Ok(Some(out)),
                    Err(StoreError::Precondition) => {}
                    Err(e) => return Err(e.into()),
                }
                tokio::time::sleep(retry_delay(tried, u16::from_ne_bytes(random_bytes()?))).await;
            }
            Err(OpError::Conflict("the invitation is in use by others; try again".into()))
        };
        // the store's own retries, when it limits the rate, go on for longer than a person waits
        let ended = tokio::time::timeout(INVITATION_WAIT, tries).await;
        ended.unwrap_or(Err(OpError::Store(StoreError::TimedOut(INVITATION_WAIT))))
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
        let part = listing.part_of(self.store.list_record_paths(USERS).await?);
        let users = self.store.get_all_uncached::<User>(&part.items).await?;
        let users: Vec<User> = users.into_iter().flatten().filter(|user| !user.deleted).collect();
        let Some(first) = part.items.first().map(|path| id_of(path).to_string()) else {
            return Ok(part.with(Vec::new()));
        };
        // with an entry for each user of the page
        let mut grants: BTreeMap<String, Vec<String>> =
            users.iter().map(|user| (store_key(&user.id), Vec::new())).collect();
        for marker in self.store.list_after("index", &index_prefix(&first)).await? {
            let mut parts = marker.split('/').skip(1);
            if let (Some(user), Some(GRANT_KIND), Some(id)) = (parts.next(), parts.next(), parts.next())
                && let Some(grants) = grants.get_mut(user)
            {
                grants.push(Grant::path(id));
            }
        }
        let mut apps: BTreeMap<String, Option<App>> = BTreeMap::new();
        let mut out = Vec::new();
        for user in &users {
            let mut sessions = SessionInfo::of_user(user);
            let paths = grants.remove(&store_key(&user.id)).unwrap_or_default();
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

    #[test]
    fn the_delay_between_tries_grows() {
        let half = |tried| retry_delay(tried, 32768).as_millis();
        assert_eq!([0, 1, 4, 5, 6, 24].map(half), [10, 20, 160, 320, 320, 320]);
        assert_eq!((retry_delay(3, 0), retry_delay(24, u16::MAX).as_millis()), (Duration::ZERO, 639));
    }

    /// A deletion is tried again when somebody else changed the user during it.
    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(miri, ignore = "miri cannot start a tokio runtime")]
    async fn a_deletion_during_other_changes() {
        for round in 0..200 {
            let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap()));
            ops.create_user(NewUser { id: "google:1".into(), ..NewUser::default() }).await.unwrap();
            let other = ops.clone();
            let changes = tokio::spawn(async move {
                for _ in 0..3 {
                    let _ = other
                        .update_user("google:1", |u| {
                            u.revocations += 1;
                            Ok(())
                        })
                        .await;
                }
            });
            ops.delete_user("google:1").await.unwrap();
            changes.await.unwrap();
            assert_eq!(ops.list_users().await.unwrap(), vec![], "{round}");
        }
    }
}
