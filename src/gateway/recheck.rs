//! Asking a sign-in provider again whether a person still stands, after they signed in.
//!
//! A user's record keeps a [`ProviderLink`] from their sign-in. [`Rechecker::confirm`] runs for every key that names a
//! user, whatever its kind. Once the link was not confirmed within `lifetimes.recheck`, it asks the provider with the
//! tokens kept at sign-in. When the provider refuses, the link is marked and the user's keys are revoked. A
//! confirmation is kept in memory, and written to the user's record only when something in it changed or the one there
//! is half of `lifetimes.recheck_limit` old, for the other instances and the next start. A provider that gives no
//! answer changes nothing until `lifetimes.recheck_limit` has passed since the last confirmation; from then the user is
//! refused, and their keys are kept for when the provider answers again.
//!
//! An answer also gives the person's address and GitHub organizations as they are now.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use tracing::Instrument as _;

use crate::clock::{now, secs, within};
use crate::config::Config;
use crate::gateway::login::{Failure, Login, Method, ProviderTokens};
use crate::gateway::manage::{OpError, Ops, normalize_email};
use crate::gateway::model::{ProviderLink, User};
use crate::store::Version;

/// How long one step of asking a provider may take before the answer counts as none.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one instance has to replace a link's tokens before another may try, in seconds.
const CLAIM_SECS: i64 = 300;

/// Marks a link as having its tokens replaced from `at`, and returns whether this caller may replace them.
/// It may not when the link's tokens are no longer `read`, the ones the caller holds, or when another caller
/// marked the link less than five minutes ago.
pub fn claim(link: &mut ProviderLink, read: &str, at: i64) -> bool {
    let free = link.sealed == read && link.rotating.is_none_or(|since| at.saturating_sub(since) >= CLAIM_SECS);
    if free {
        link.rotating = Some(at);
    }
    free
}

/// Where a user stands with their provider at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// the user has never signed in, so nauth has no tokens to ask with
    NoLink,
    /// the provider confirmed the person within `recheck`
    Confirmed,
    /// the last confirmation is not recent enough, but is within `limit`
    Due,
    /// the last confirmation is older than `limit`
    Overdue,
    /// the provider has refused
    Refused,
}

/// The [`Standing`] that a user's link gives at `at` (Unix seconds).
pub fn standing(link: Option<&ProviderLink>, at: i64, recheck: i64, limit: i64) -> Standing {
    match link {
        None => Standing::NoLink,
        Some(link) if link.refused => Standing::Refused,
        Some(link) => match at.saturating_sub(link.checked) {
            age if age < recheck => Standing::Confirmed,
            age if age < limit => Standing::Due,
            _ => Standing::Overdue,
        },
    }
}

/// Why a key, or every key of a user, does not work now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inactive {
    /// the key is not valid, the user is gone or deactivated, or the provider has refused them
    Ended,
    /// nothing says so: the store failed, or the provider has not answered for `lifetimes.recheck_limit`. The keys are
    /// kept, and may work again.
    Unknown,
}

/// The user, if they are active, else [`Inactive::Ended`].
fn active(user: User) -> Result<User, Inactive> {
    if user.active { Ok(user) } else { Err(Inactive::Ended) }
}

/// What asking the provider about a user gave.
struct Asked {
    /// the link's tokens as this instance last read or wrote them, to tell whether another has replaced them since
    read: String,
    answer: Result<Confirmation, Failure>,
    /// the link still has this instance's mark that its tokens are being replaced, which goes with the next write
    claimed: bool,
}

/// What a provider that confirms a person says about them now.
struct Confirmation {
    email: String,
    github_orgs: Option<Vec<String>>,
}

/// When the store last failed to give a user's record to a request that held the user's lock.
type Unread = Option<Instant>;

/// What stands in for Google and GitHub in the fuzz target ([`Rechecker::asking`]): given a user, whether their
/// provider confirms them (`Some(true)`), refuses them (`Some(false)`) or gives no answer (`None`).
pub type Provider = Arc<dyn Fn(&User) -> futures_util::future::BoxFuture<'static, Option<bool>> + Send + Sync>;

pub struct Rechecker {
    config: Arc<Config>,
    login: Arc<Login>,
    /// by user id, the lock held while a user is asked about, so that concurrent requests for one user ask once.
    /// An entry whose lock nobody holds or waits for is removed when the next lock is taken.
    asking: Mutex<HashMap<String, Weak<tokio::sync::Mutex<Unread>>>>,
    /// when a user's provider was last asked without a confirmation, so that a provider that is down is not asked again
    /// by every request. Holds only the attempts of the last retry time.
    attempted: Mutex<HashMap<String, Instant>>,
    /// by user id, the tokens with which this instance last had the person confirmed, and when
    confirmed: Mutex<HashMap<String, (String, i64)>>,
    /// asked in place of the provider, by the fuzz target only
    provider: Option<Provider>,
}

impl Rechecker {
    /// A rechecker for the providers in `config`, sending its requests with `login`'s HTTP client.
    pub fn new(config: Arc<Config>, login: Arc<Login>) -> Self {
        Self {
            config,
            login,
            asking: Mutex::default(),
            attempted: Mutex::default(),
            confirmed: Mutex::default(),
            provider: None,
        }
    }

    /// A rechecker that asks `provider` and sends no request, for the fuzz target: it runs other operations on the
    /// user between the question and the answer. The tokens in a user's link are not read.
    pub fn asking(config: Arc<Config>, login: Arc<Login>, provider: Provider) -> Self {
        Self { provider: Some(provider), ..Self::new(config, login) }
    }

    /// The times in `lifetimes`, in seconds.
    fn spans(&self) -> (i64, i64) {
        (secs(self.config.lifetimes.recheck), secs(self.config.lifetimes.recheck_limit))
    }

    /// Remembers that the provider confirmed a user at `at`, with these tokens.
    fn remember(&self, user_id: &str, sealed: &str, at: i64) {
        let (recheck, limit) = self.spans();
        let mut confirmed = self.confirmed.lock().unwrap_or_else(PoisonError::into_inner);
        confirmed.retain(|_, (_, checked)| at.saturating_sub(*checked) < recheck.max(limit));
        confirmed.insert(user_id.to_string(), (sealed.to_string(), at));
    }

    /// Puts the confirmation that this instance remembers into a user's record, if the link's tokens are the same.
    fn recall(&self, user: &mut User) {
        let confirmed = self.confirmed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(link) = &mut user.link
            && let Some((sealed, at)) = confirmed.get(&user.id)
            && *sealed == link.sealed
        {
            link.checked = link.checked.max(*at);
        }
    }

    /// Whether a user's keys work now: the user's current record, or why not.
    ///
    /// A user confirmed within `lifetimes.recheck`, or one with no link, passes without a request. Otherwise the
    /// provider is asked, at most once at a time for a user and at most once in `lifetimes.recheck` (a minute, if that
    /// is longer) after an attempt that confirmed nothing.
    pub async fn confirm(self: &Arc<Self>, ops: &Ops, mut user: User) -> Result<User, Inactive> {
        let (recheck, limit) = self.spans();
        self.recall(&mut user);
        match standing(user.link.as_ref(), now(), recheck, limit) {
            Standing::NoLink | Standing::Confirmed => active(user),
            Standing::Refused => Err(Inactive::Ended),
            // These two save the lock and a read of the store; `ask` gives the same answers.
            Standing::Due if self.attempted_lately(&user.id) => active(user),
            Standing::Overdue if self.attempted_lately(&user.id) => Err(Inactive::Unknown),
            Standing::Due | Standing::Overdue => {
                let began = Instant::now();
                let mut asking = self.lock_for(&user.id).lock_owned().await;
                // requests that waited for one whose read failed share its result: with a read each, one after the
                // other, a store that does not answer would hold the last of them for the sum of the waits
                if asking.is_some_and(|failed| failed >= began) {
                    return Err(Inactive::Unknown);
                }
                let (this, ops) = (self.clone(), ops.clone());
                // A task of its own, because the request's future is dropped when the client disconnects. That
                // would lose the tokens a provider has just issued in place of the ones nauth holds.
                let asked = async move { this.ask(&ops, &user.id, &mut asking).await };
                tokio::spawn(asked.in_current_span()).await.unwrap_or(Err(Inactive::Unknown))
            }
        }
    }

    /// How long after an attempt that confirmed nothing the next one waits: `lifetimes.recheck`, at most a minute.
    fn retry(&self) -> Duration {
        self.config.lifetimes.recheck.min(Duration::from_secs(60))
    }

    /// Whether an attempt for this user confirmed nothing less than the retry time ago.
    fn attempted_lately(&self, user_id: &str) -> bool {
        let retry = self.retry();
        self.attempted.lock().is_ok_and(|a| a.get(user_id).is_some_and(|at| within(*at, retry)))
    }

    /// Remembers, or forgets, that an attempt for this user confirmed nothing.
    fn note_attempt(&self, user_id: &str, failed: bool) {
        let retry = self.retry();
        if let Ok(mut attempted) = self.attempted.lock() {
            if failed {
                attempted.retain(|_, at| within(*at, retry));
                attempted.insert(user_id.to_string(), Instant::now());
            } else {
                attempted.remove(user_id);
            }
        }
    }

    /// The lock that serializes the asking about this user.
    fn lock_for(&self, user_id: &str) -> Arc<tokio::sync::Mutex<Unread>> {
        let mut asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
        asking.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = asking.get(user_id).and_then(Weak::upgrade) {
            lock
        } else {
            let lock = Arc::default();
            asking.insert(user_id.to_string(), Arc::downgrade(&lock));
            lock
        }
    }

    /// Asks the provider about a user, writes what it said to the user's record, and returns the user if their keys
    /// work now. The caller holds the user's lock, and `unread` is what that holds.
    async fn ask(&self, ops: &Ops, user_id: &str, unread: &mut Unread) -> Result<User, Inactive> {
        let (recheck, limit) = self.spans();
        // the record as the store has it: another request or instance may have changed it while this one waited
        let (stored, version) = match ops.store.get_fresh::<User>(&User::path(user_id)).await {
            Ok(Some(read)) => read,
            Ok(None) => return Err(Inactive::Ended),
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                *unread = Some(Instant::now());
                return Err(Inactive::Unknown);
            }
        };
        *unread = None;
        let mut user = stored.clone();
        self.recall(&mut user);
        let (method, link) = match standing(user.link.as_ref(), now(), recheck, limit) {
            // the user may have been deactivated since the cached record was read
            Standing::NoLink | Standing::Confirmed => return active(user),
            Standing::Refused => return Err(Inactive::Ended),
            // the request that held the lock before this one has asked, and learnt nothing
            Standing::Due if self.attempted_lately(user_id) => return active(user),
            Standing::Overdue if self.attempted_lately(user_id) => return Err(Inactive::Unknown),
            Standing::Due | Standing::Overdue => match (user.provider(), &user.link) {
                (Some(method), Some(link)) => (method, link),
                _ => return Err(Inactive::Unknown),
            },
        };
        let asked = self.ask_provider(ops, &user, method, link).await;
        let provider = method.slug();
        match &asked.answer {
            Ok(_) => self.remember(user_id, &asked.read, now()),
            Err(Failure::Refused(why)) => {
                tracing::info!(user = user_id, provider, reason = %why, "the provider refused");
            }
            Err(Failure::Unknown(why)) => {
                tracing::warn!(user = user_id, provider, error = %why, "the provider gave no answer");
            }
        }
        let refused = matches!(asked.answer, Err(Failure::Refused(_)));
        let mut user = match apply(ops, (stored, version), asked, now(), limit / 2).await {
            Ok(user) => user,
            Err(e) => {
                tracing::error!(error = %e, "writing the provider's answer failed");
                if refused {
                    // the record does not say so, and the next request asks again
                    return Err(Inactive::Unknown);
                }
                user
            }
        };
        self.recall(&mut user);
        let stands = standing(user.link.as_ref(), now(), recheck, limit);
        self.note_attempt(user_id, stands != Standing::Confirmed);
        match stands {
            Standing::NoLink | Standing::Confirmed | Standing::Due => active(user),
            Standing::Overdue => Err(Inactive::Unknown),
            Standing::Refused => {
                // the write of the refusal ended what the person holds, as when a user is deactivated
                tracing::info!(user = user_id, "the provider does not confirm the user");
                Err(Inactive::Ended)
            }
        }
    }

    /// Asks the provider about a user, and applies the rule a sign-in applies to the answer: it must be about the same
    /// account and have a verified address, which can be a new one, and a user that a sign-in created must still pass
    /// `signup.mode`.
    /// Tokens that the provider issues in place of the link's are written to the store before anything else is
    /// asked, because the provider may no longer accept the old ones.
    async fn ask_provider(&self, ops: &Ops, user: &User, method: Method, link: &ProviderLink) -> Asked {
        let failed = |why: Failure, claimed: bool| Asked { read: link.sealed.clone(), answer: Err(why), claimed };
        if let Some(provider) = &self.provider {
            return match provider(user).await {
                Some(true) => {
                    let now = Confirmation { email: user.email.clone(), github_orgs: user.github_orgs.clone() };
                    Asked { read: link.sealed.clone(), answer: Ok(now), claimed: false }
                }
                Some(false) => failed(Failure::Refused("the provider of the fuzz target refused".into()), false),
                None => failed(Failure::Unknown("the provider of the fuzz target gave no answer".into()), false),
            };
        }
        let late = || Failure::Unknown("the provider did not answer in time".into());
        let Some(p) = crate::gateway::login::provider(&self.config, method) else {
            return failed(Failure::Unknown(format!("login.{} is not configured", method.slug())), false);
        };
        let Some(tokens) = ProviderTokens::open(&ops.secrets, &user.id, method, &link.sealed) else {
            return failed(Failure::Refused("the kept tokens cannot be read".into()), false);
        };
        // GitHub accepts a refresh token once. The instance whose conditional write marks the link uses it, and
        // any other learns nothing this time: a second use would be refused, and read as GitHub refusing the person.
        let claimed = crate::gateway::login::access_expired(&tokens);
        if claimed {
            let (read, at) = (link.sealed.clone(), now());
            let marked = ops
                .update_user(&user.id, move |u| {
                    if u.link.as_mut().is_some_and(|link| claim(link, &read, at)) {
                        Ok(())
                    } else {
                        Err(OpError::Conflict("another instance is replacing the provider's tokens".into()))
                    }
                })
                .await;
            if let Err(e) = marked {
                return failed(Failure::Unknown(e.to_string()), false);
            }
        }
        let renewing = crate::gateway::login::renew(&self.login, p, method, tokens);
        let renewed = if claimed {
            // only the HTTP client's timeout: giving up on an answer that is on its way would lose the new tokens
            renewing.await
        } else {
            tokio::time::timeout(ASK_TIMEOUT, renewing).await.unwrap_or_else(|_| Err(late()))
        };
        let renewed = match renewed {
            Ok(renewed) => renewed,
            Err(why) => return failed(why, claimed),
        };
        let read = if renewed.replaced {
            match keep_tokens(&untimed(ops), &user.id, method, &link.sealed, &renewed.tokens).await {
                Ok(sealed) => sealed,
                Err(e) => return failed(Failure::Unknown(format!("keeping the new tokens failed: {e}")), claimed),
            }
        } else {
            link.sealed.clone()
        };
        let reading = crate::gateway::login::read_person(&self.login, p, method, &renewed);
        let answer = tokio::time::timeout(ASK_TIMEOUT, reading).await.unwrap_or_else(|_| Err(late())).and_then(|v| {
            let email = normalize_email(&v.email).ok().filter(|_| v.email_verified);
            match email {
                _ if v.user_id != user.id => Err(Failure::Refused("the kept tokens are for another account".into())),
                None => Err(Failure::Refused("the provider no longer gives a verified address".into())),
                Some(email)
                    if user.invitation.is_none()
                        && !crate::gateway::login::passes(&self.config, method, &email, &v) =>
                {
                    Err(Failure::Refused("signup.mode no longer admits the user".into()))
                }
                Some(email) => Ok(Confirmation { email, github_orgs: v.github_orgs }),
            }
        });
        // a claim is only made to replace the tokens, and writing them removed the mark
        Asked { read, answer, claimed: false }
    }
}

/// `ops` without the time limit of the credential check, for keeping the tokens that a provider has just issued. That
/// must not be given up half way, since the provider may no longer accept the ones before.
fn untimed(ops: &Ops) -> Ops {
    Ops { store: ops.store.unlimited(), ..ops.clone() }
}

/// Writes tokens that a provider issued in place of the ones in a user's link, removes the mark that they are being
/// replaced, and returns them as the link holds them. A link whose tokens are no longer `read` is left alone: the
/// person has signed in again since.
async fn keep_tokens(
    ops: &Ops,
    user_id: &str,
    method: Method,
    read: &str,
    tokens: &ProviderTokens,
) -> Result<String, OpError> {
    let sealed = tokens.seal(&ops.secrets, user_id, method)?;
    ops.update_user_retrying(user_id, |u| {
        if let Some(link) = u.link.as_mut().filter(|link| link.sealed == read) {
            link.sealed.clone_from(&sealed);
            link.rotating = None;
        }
    })
    .await?;
    Ok(sealed)
}

/// Writes what the provider said to a user's record, which was `read` before it was asked, and returns the record as
/// written.
///
/// Nothing is written to a link whose tokens are no longer the ones that were used: another instance has replaced
/// them, and what the provider said about the old ones says nothing about the new. A user whom the provider has
/// refused loses their sessions and the list of their organizations in the same write, which also gives the record a
/// new [`User::record`] (`Ops::write_user`), so that their tokens and grants do not work again after a new sign-in.
///
/// # Arguments
/// * `at` - when the provider answered
/// * `keep_for` - a confirmation that changes nothing else is written only when the one in the record is this many
///   seconds old
async fn apply(ops: &Ops, read: (User, Version), asked: Asked, at: i64, keep_for: i64) -> Result<User, OpError> {
    let id = read.0.id.clone();
    // replacing the tokens wrote the record, so `read` is no longer the current one
    let rewritten = asked.claimed || read.0.link.as_ref().is_some_and(|link| link.sealed != asked.read);
    let write = move |u: &mut User| {
        let Some(link) = u.link.as_mut().filter(|link| link.sealed == asked.read) else { return };
        if asked.claimed {
            link.rotating = None;
        }
        match &asked.answer {
            Ok(now) => {
                if at.saturating_sub(link.checked) >= keep_for {
                    link.checked = at;
                }
                u.email.clone_from(&now.email);
                if now.github_orgs.is_some() {
                    u.github_orgs.clone_from(&now.github_orgs);
                }
            }
            Err(Failure::Refused(_)) => {
                link.refused = true;
                u.github_orgs = None;
                u.end_sessions();
            }
            Err(Failure::Unknown(_)) => {}
        }
    };
    let mut result = read.0.clone();
    write(&mut result);
    if result == read.0 && !rewritten {
        return Ok(result);
    }
    if rewritten { ops.update_user_retrying(&id, write).await } else { ops.update_user_from(&id, read, write).await }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rechecker() -> Rechecker {
        let text = "[site]\nurl = \"https://app.example.com\"\n[store]\nurl = \"memory://\"\n";
        let config = Config::parse(text, std::path::Path::new("nauth.toml"), &crate::config::Env::default()).unwrap();
        let http = crate::outbound::Http::new(reqwest::Client::new(), false);
        Rechecker::new(Arc::new(config), Arc::new(Login::new(http)))
    }

    fn ops() -> Ops {
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        Ops::new(crate::store::Store::memory(), secrets)
    }

    fn user(id: &str, link: Option<ProviderLink>) -> User {
        let record = serde_json::json!({
            "id": id, "record": "r", "email": "a@b.com", "active": true, "created": 0, "updated": 0,
        });
        User { link, ..serde_json::from_value(record).unwrap() }
    }

    fn checked(at: i64) -> ProviderLink {
        ProviderLink { sealed: "tokens".into(), checked: at, ..ProviderLink::default() }
    }

    /// With a recheck time of 10 and a limit of 30, at time 100.
    #[test]
    fn standings() {
        let at = |checked, refused| {
            standing(Some(&ProviderLink { checked, refused, ..ProviderLink::default() }), 100, 10, 30)
        };
        assert_eq!(standing(None, 100, 10, 30), Standing::NoLink);
        assert_eq!(at(91, false), Standing::Confirmed);
        assert_eq!(at(90, false), Standing::Due);
        assert_eq!(at(71, false), Standing::Due);
        assert_eq!(at(70, false), Standing::Overdue);
        assert_eq!(at(0, false), Standing::Overdue);
        assert_eq!(at(99, true), Standing::Refused);
        assert_eq!(at(0, true), Standing::Refused);
        // a time in the future is not older than anything
        assert_eq!(at(500, false), Standing::Confirmed);
    }

    /// A confirmation counts for the link whose tokens it was made with, and stays when another user is confirmed.
    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    fn confirmations_are_remembered() {
        let rechecker = rechecker();
        rechecker.remember("google:1", "tokens", 1000);
        rechecker.remember("google:2", "tokens", 1010);
        let recalled = |id: &str, sealed: &str| {
            let mut user = user(id, Some(ProviderLink { sealed: sealed.into(), ..checked(5) }));
            rechecker.recall(&mut user);
            user.link.unwrap().checked
        };
        assert_eq!([recalled("google:1", "tokens"), recalled("google:2", "tokens")], [1000, 1010]);
        assert_eq!([recalled("google:1", "newer tokens"), recalled("google:3", "tokens")], [5, 5]);
        // one is forgotten when it is as old as the longer of the two times, after which it would count for nothing
        let (recheck, limit) = rechecker.spans();
        rechecker.remember("google:3", "tokens", 1000 + recheck.max(limit));
        assert_eq!([recalled("google:1", "tokens"), recalled("google:2", "tokens")], [5, 1010]);
    }

    /// The locks of users whom nobody is asking about are dropped, so that they do not fill the memory.
    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    fn unused_locks_are_dropped() {
        let rechecker = rechecker();
        let held = rechecker.lock_for("ada");
        assert!(Arc::ptr_eq(&held, &rechecker.lock_for("ada")));
        drop(rechecker.lock_for("bob"));
        drop(rechecker.lock_for("eve"));
        let asking = rechecker.asking.lock().unwrap();
        let mut users: Vec<&String> = asking.keys().collect();
        users.sort();
        assert_eq!(users, ["ada", "eve"]);
    }

    /// After an attempt that confirmed nothing, a user's requests read nothing from the store until the next attempt:
    /// they pass until `recheck_limit`, and are refused after it.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    async fn requests_after_a_failed_attempt_read_nothing() {
        let (rechecker, ops) = (Arc::new(rechecker()), ops());
        let (recheck, limit) = rechecker.spans();
        rechecker.note_attempt("ada", true);
        for (age, passes) in [(recheck, true), (limit, false)] {
            let found = rechecker.confirm(&ops, user("ada", Some(checked(now() - age)))).await;
            assert_eq!(found.is_ok(), passes, "confirmed {age} s ago");
            assert!(passes || matches!(found, Err(Inactive::Unknown)));
        }
        assert_eq!(ops.store.reads(), 0);
    }

    /// With a store that answers late, a check gives up reading at its time limit, and nauth then uses no refresh
    /// token. Once the provider has issued new tokens they are kept, however long the store takes.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn only_new_tokens_wait_for_a_slow_store() {
        use axum::http::{Method as Verb, StatusCode, Uri};
        const LIMIT: Duration = Duration::from_secs(1);
        // how long each read of the record takes, and whether GitHub then replaces the tokens
        for (delays, replaced) in [([0, 60_000], false), ([0, 0], true)] {
            let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
            let tokens = |access: &str| ProviderTokens {
                access: Some(access.into()),
                access_expires: Some(1),
                refresh: Some("refresh".into()),
            };
            let link = ProviderLink {
                sealed: tokens("old").seal(&secrets, "github:1", Method::Github).unwrap(),
                checked: now() - 400,
                ..ProviderLink::default()
            };
            let ada = user("github:1", Some(link));
            // the store's one record with its version, how often it was read, and how often the refresh token was used
            let state = Arc::new(Mutex::new((serde_json::to_vec(&ada).unwrap(), 0_usize, 0_usize, 0_usize)));
            let shared = state.clone();
            let server = axum::Router::new().fallback(move |verb: Verb, uri: Uri, body: axum::body::Bytes| {
                let state = shared.clone();
                async move {
                    let delay = {
                        let mut s = state.lock().unwrap();
                        if uri.path() == "/token" {
                            s.3 += 1;
                            return (StatusCode::OK, [("etag", String::new())], br#"{"access_token": "new"}"#.to_vec());
                        }
                        if !uri.path().starts_with("/bucket/") {
                            return (StatusCode::NOT_FOUND, [("etag", String::new())], Vec::new());
                        }
                        if verb == Verb::PUT {
                            (s.0, s.1) = (body.to_vec(), s.1 + 1);
                            return (StatusCode::OK, [("etag", format!("\"{}\"", s.1))], Vec::new());
                        }
                        s.2 += 1;
                        // the reads after the tokens were replaced take longer than the limit
                        if s.3 > 0 { 1500 } else { delays[(s.2 - 1).min(1)] }
                    };
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let s = state.lock().unwrap();
                    (StatusCode::OK, [("etag", format!("\"{}\"", s.1))], s.0.clone())
                }
            });
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, server).await.unwrap() });

            let options = [
                ("endpoint", format!("http://{addr}")),
                ("allow_http", "true".into()),
                ("region", "us-east-1".into()),
                ("access_key_id", "id".into()),
                ("secret_access_key", "secret".into()),
            ];
            let options = options.map(|(name, value)| (name.to_string(), value));
            let store = crate::store::Store::open("s3://bucket", &options, Duration::ZERO).unwrap();
            let ops = Ops::new(store.reads_within(LIMIT), secrets.clone());
            let text = format!(
                "[site]\nurl = \"https://app.example.com\"\n[store]\nurl = \"memory://\"\n\
                 [login.github]\nclient_id = \"id\"\nclient_secret = \"s\"\n\
                 token_url = \"http://{addr}/token\"\napi_url = \"http://{addr}/api\"\n"
            );
            let env = crate::config::Env::default();
            let config = Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap();
            let http = crate::outbound::Http::new(reqwest::Client::new(), false);
            let rechecker = Arc::new(Rechecker::new(Arc::new(config), Arc::new(Login::new(http))));

            let check = tokio::time::timeout(Duration::from_secs(20), rechecker.confirm(&ops, ada));
            assert!(check.await.expect("the check waits for the store").is_ok(), "the user stands until recheck_limit");
            let s = state.lock().unwrap();
            assert_eq!(s.3, usize::from(replaced), "uses of the refresh token");
            let stored: User = serde_json::from_slice(&s.0).unwrap();
            let kept = ProviderTokens::open(&secrets, "github:1", Method::Github, &stored.link.unwrap().sealed);
            assert_eq!(kept.unwrap().access.unwrap(), if replaced { "new" } else { "old" });
        }
    }

    /// A user whom a provider confirmed within `recheck` passes with no request to the store or a provider.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    async fn requests_after_a_confirmation_read_nothing() {
        let (rechecker, ops) = (Arc::new(rechecker()), ops());
        let found = rechecker.confirm(&ops, user("ada", Some(checked(now())))).await;
        assert!(found.is_ok());
        assert_eq!(ops.store.reads(), 0);
    }

    /// The answer is written with one request, also when replacing the tokens has written the record since it was read.
    /// A confirmation that says nothing new is written only when the one in the record is old enough.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn an_answer_is_one_write() {
        let email = || "new@example.com".to_string();
        for (replaced, keep_for, writes) in [(false, 1000, 1), (true, 1000, 1), (false, 1001, 0)] {
            let ops = ops();
            let path = User::path("google:1");
            let before = User { email: email(), ..user("google:1", Some(checked(0))) };
            ops.store.create(&path, &before).await.unwrap();
            let read = ops.store.get_fresh::<User>(&path).await.unwrap().unwrap();
            let sealed = if replaced { "new" } else { "tokens" };
            if replaced {
                let change = |u: &mut User| u.link.as_mut().unwrap().sealed = sealed.into();
                ops.update_user_retrying("google:1", change).await.unwrap();
            }
            let answer = Ok(Confirmation { email: email(), github_orgs: None });
            let asked = Asked { read: sealed.into(), answer, claimed: false };
            let puts = ops.store.puts();
            let link = apply(&ops, read, asked, 1000, keep_for).await.unwrap().link.unwrap();
            assert_eq!((link.checked, link.sealed.as_str()), (if writes == 1 { 1000 } else { 0 }, sealed));
            assert_eq!(ops.store.puts() - puts, writes, "replaced: {replaced}");
        }
    }

    /// What the provider said about tokens that another instance has replaced is not written, and a refusal of the
    /// current ones ends everything in one write.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn a_refusal_is_for_the_tokens_it_is_about() {
        let ops = ops();
        let path = User::path("github:1");
        let before = User { github_orgs: Some(vec!["acme".into()]), ..user("github:1", Some(checked(5))) };
        ops.store.create(&path, &before).await.unwrap();
        for (read, refused) in [("older tokens", false), ("tokens", true)] {
            let stored = ops.store.get_fresh::<User>(&path).await.unwrap().unwrap();
            let asked = Asked { read: read.into(), answer: Err(Failure::Refused("no".into())), claimed: false };
            let before = stored.0.record.clone();
            let after = apply(&ops, stored, asked, 1000, 0).await.unwrap();
            assert_eq!((after.link.unwrap().refused, after.record != before), (refused, refused));
            assert_eq!((after.github_orgs.is_none(), after.revocations), (refused, u64::from(refused)));
        }
    }

    /// A rechecker of the fuzz target asks its own provider: a confirmation keeps the user, a refusal ends what they
    /// hold, and no answer changes nothing while the last confirmation is within `lifetimes.recheck_limit`.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn the_fuzz_targets_provider_is_asked() {
        for (says, keeps, refused) in [(Some(true), true, false), (Some(false), false, true), (None, true, false)] {
            let ops = ops();
            let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = asked.clone();
            let provider: Provider = Arc::new(move |user: &User| {
                assert_eq!(user.id, "github:1");
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Box::pin(async move { says })
            });
            let plain = rechecker();
            let r = Arc::new(Rechecker::asking(plain.config.clone(), plain.login.clone(), provider));
            // confirmed ten minutes ago, which is longer than `lifetimes.recheck` and shorter than its limit
            let due = user("github:1", Some(checked(now() - 600)));
            ops.store.create(&User::path("github:1"), &due).await.unwrap();
            let confirmed = r.confirm(&ops, due.clone()).await;
            assert_eq!(confirmed.is_ok(), keeps, "{says:?}");
            assert_eq!(confirmed.err(), (!keeps).then_some(Inactive::Ended), "{says:?}");
            assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
            let stored = ops.current_user("github:1").await.unwrap();
            assert_eq!(stored.link.is_some_and(|link| link.refused), refused, "{says:?}");
            assert_eq!(stored.record != due.record, refused, "{says:?}");
        }
    }

    /// A link is claimed by the first caller that holds its current tokens, and again only five minutes later.
    #[test]
    fn claims() {
        let link = |rotating| ProviderLink { sealed: "now".into(), rotating, ..ProviderLink::default() };
        let mut free = link(None);
        assert!(claim(&mut free, "now", 1000));
        assert_eq!(free.rotating, Some(1000));
        assert!(!claim(&mut free, "now", 1299));
        assert_eq!(free.rotating, Some(1000));
        assert!(claim(&mut free, "now", 1300));
        assert_eq!(free.rotating, Some(1300));
        // tokens that another instance has replaced are not this caller's to use
        for rotating in [None, Some(1000), Some(0)] {
            let mut replaced = link(rotating);
            assert!(!claim(&mut replaced, "before", 2000));
            assert_eq!(replaced.rotating, rotating);
        }
    }
}
