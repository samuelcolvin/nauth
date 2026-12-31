//! Asking a sign-in provider again whether a person still stands, after they signed in.
//!
//! A user's record keeps a [`ProviderLink`] for each provider they have signed in with. [`Rechecker::confirm`] runs
//! for every key that names a user, whatever its kind. Once no link was confirmed within `lifetimes.recheck`, it
//! asks the providers with the tokens kept at sign-in. A provider that refuses has its link marked, and when every
//! link is refused the user's keys are revoked. A confirmation is kept in memory, and written to the user's record
//! only once the one there is half of `lifetimes.recheck_limit` old, for the other instances and the next start. A
//! provider that gives no answer changes nothing until `lifetimes.recheck_limit` has passed since the last
//! confirmation; from then the user is refused, and their keys are kept for when the provider answers again.
//!
//! One provider that confirms the person is enough for their keys. Only GitHub can say which organizations they are in,
//! so it is asked for those after `lifetimes.recheck` also when Google has confirmed the person.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use tracing::Instrument as _;

use crate::clock::{now, secs, within};
use crate::config::{Config, ReadOrgs};
use crate::gateway::login::{Failure, Login, Method, ProviderTokens, Verified};
use crate::gateway::manage::{OpError, Ops};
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

/// Where a user stands with their providers at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// the user has never signed in, so there is nobody to ask
    NoLinks,
    /// a provider confirmed the person within `recheck`
    Confirmed,
    /// no confirmation is recent enough, but one is within `limit`
    Due,
    /// the last confirmation of every link still open is older than `limit`
    Overdue,
    /// every provider has refused
    Refused,
}

/// The [`Standing`] that a user's links give at `at` (Unix seconds).
pub fn standing(links: &BTreeMap<String, ProviderLink>, at: i64, recheck: i64, limit: i64) -> Standing {
    let age = links.values().filter(|link| !link.refused).map(|link| at.saturating_sub(link.checked)).min();
    match age {
        None if links.is_empty() => Standing::NoLinks,
        None => Standing::Refused,
        Some(age) if age < recheck => Standing::Confirmed,
        Some(age) if age < limit => Standing::Due,
        Some(_) => Standing::Overdue,
    }
}

/// Why a key, or every key of a user, does not work now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inactive {
    /// the key is not valid, the user is gone or deactivated, or every provider has refused them
    Ended,
    /// nothing says so: the store failed, or no provider has answered for `lifetimes.recheck_limit`. The keys are
    /// kept, and may work again.
    Unknown,
}

/// The user, if they are active, else [`Inactive::Ended`].
fn active(user: User) -> Result<User, Inactive> {
    if user.active { Ok(user) } else { Err(Inactive::Ended) }
}

/// What [`Rechecker::note_attempt`] calls the attempts to read a user's organizations from GitHub, which are counted
/// apart from the attempts to have the user confirmed.
fn orgs_attempt(user_id: &str) -> String {
    format!("{user_id}/github_orgs")
}

/// What one provider's answer changes in a user's link to it.
#[derive(Clone)]
struct Change {
    slug: &'static str,
    /// the link's tokens as this instance last read or wrote them, to tell whether another has replaced them since
    read: String,
    confirmed: bool,
    refused: bool,
    /// this instance marked the link as having its tokens replaced, and the mark goes with this write
    claimed: bool,
    github_orgs: Option<Vec<String>>,
}

impl Change {
    /// What an answer changes in the link.
    fn new(slug: &'static str, asked: Asked) -> Self {
        let refused = matches!(asked.answer, Err(Failure::Refused(_)));
        let (confirmed, github_orgs) = match asked.answer {
            Ok(v) => (true, v.github_orgs),
            Err(_) => (false, None),
        };
        Self { slug, read: asked.read, confirmed, refused, claimed: asked.claimed, github_orgs }
    }
}

/// What asking one provider about a user gave.
struct Asked {
    /// the link's tokens as the store has them after asking
    read: String,
    answer: Result<Verified, Failure>,
    /// the link still has this instance's mark that its tokens are being replaced
    claimed: bool,
}

pub struct Rechecker {
    config: Arc<Config>,
    login: Arc<Login>,
    /// by user id, the lock held while a user is asked about, so that concurrent requests for one user ask once.
    /// An entry whose lock nobody holds or waits for is removed when the next lock is taken.
    asking: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    /// when a user's providers were last asked without a confirmation, so that a provider that is down is not
    /// asked again by every request. Also by [`orgs_attempt`], when GitHub last gave no organizations. Holds only the
    /// attempts of the last retry time.
    attempted: Mutex<HashMap<String, Instant>>,
    /// by user id and provider, the tokens with which this instance last had the person confirmed, and when
    confirmed: Mutex<HashMap<(String, String), (String, i64)>>,
}

impl Rechecker {
    /// A rechecker for the providers in `config`, sending its requests with `login`'s HTTP client.
    pub fn new(config: Arc<Config>, login: Arc<Login>) -> Self {
        Self { config, login, asking: Mutex::default(), attempted: Mutex::default(), confirmed: Mutex::default() }
    }

    /// The times in `lifetimes`, in seconds.
    fn spans(&self) -> (i64, i64) {
        (secs(self.config.lifetimes.recheck), secs(self.config.lifetimes.recheck_limit))
    }

    /// Remembers that a provider confirmed a user at `at`, with these tokens.
    fn remember(&self, user_id: &str, slug: &str, sealed: &str, at: i64) {
        let (recheck, limit) = self.spans();
        let mut confirmed = self.confirmed.lock().unwrap_or_else(PoisonError::into_inner);
        confirmed.retain(|_, (_, checked)| at.saturating_sub(*checked) < recheck.max(limit));
        confirmed.insert((user_id.to_string(), slug.to_string()), (sealed.to_string(), at));
    }

    /// Puts the confirmations that this instance remembers into a user's record, for links whose tokens are the same.
    fn recall(&self, user: &mut User) {
        let confirmed = self.confirmed.lock().unwrap_or_else(PoisonError::into_inner);
        for (slug, link) in &mut user.providers {
            if let Some((sealed, at)) = confirmed.get(&(user.id.clone(), slug.clone()))
                && *sealed == link.sealed
            {
                link.checked = link.checked.max(*at);
            }
        }
    }

    /// Whether to ask GitHub for the user's organizations now, although another provider may have confirmed the user.
    /// The identity JWT lists them only when `login.github.read_orgs` is on.
    fn orgs_due(&self, user: &User) -> bool {
        self.config.github.as_ref().is_some_and(|p| p.read_orgs != ReadOrgs::Off)
            && user.github_orgs_due(now(), self.spans().0)
            && !self.attempted_lately(&orgs_attempt(&user.id))
    }

    /// The user, if they are active, without organizations that are too old to tell the application.
    fn passed(&self, mut user: User) -> Result<User, Inactive> {
        if user.github_orgs_outdated(now(), self.spans().1) {
            user.github_orgs = None;
        }
        active(user)
    }

    /// Whether a user's keys work now: the user's current record, or why not.
    ///
    /// A user confirmed within `lifetimes.recheck`, or one with no links, passes without a request, unless GitHub's
    /// answer about their organizations is older than that. Otherwise the providers are asked, at most once at a time
    /// for a user and at most once in `lifetimes.recheck` (a minute, if that is longer) after an attempt that confirmed
    /// nothing.
    pub async fn confirm(self: &Arc<Self>, ops: &Ops, mut user: User) -> Result<User, Inactive> {
        let (recheck, limit) = self.spans();
        self.recall(&mut user);
        match standing(&user.providers, now(), recheck, limit) {
            Standing::NoLinks | Standing::Confirmed if !self.orgs_due(&user) => self.passed(user),
            Standing::Refused => Err(Inactive::Ended),
            // These two save the lock and a read of the store; `ask_all` gives the same answers.
            Standing::Due if self.attempted_lately(&user.id) => self.passed(user),
            Standing::Overdue if self.attempted_lately(&user.id) => Err(Inactive::Unknown),
            Standing::NoLinks | Standing::Confirmed | Standing::Due | Standing::Overdue => {
                let asking = self.lock_for(&user.id).lock_owned().await;
                let (this, ops) = (self.clone(), ops.clone());
                // A task of its own, because the request's future is dropped when the client disconnects. That
                // would lose the tokens a provider has just issued in place of the ones nauth holds.
                let asked = async move {
                    let _asking = asking;
                    this.ask_all(&ops, &user.id).await
                };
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
    fn lock_for(&self, user_id: &str) -> Arc<tokio::sync::Mutex<()>> {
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

    /// Asks the providers about a user, most recently confirmed first, until one confirms, and GitHub also when the
    /// user's organizations are due; writes what they said to the user's record; and returns the user if their keys
    /// work now. The caller holds the user's lock.
    async fn ask_all(&self, ops: &Ops, user_id: &str) -> Result<User, Inactive> {
        let (recheck, limit) = self.spans();
        // the record as the store has it: another request or instance may have changed it while this one waited
        let (stored, version) = match ops.store.get_fresh::<User>(&User::path(user_id)).await {
            Ok(Some(read)) => read,
            Ok(None) => return Err(Inactive::Ended),
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                return Err(Inactive::Unknown);
            }
        };
        let mut user = stored.clone();
        self.recall(&mut user);
        let stands = standing(&user.providers, now(), recheck, limit);
        let orgs_due = self.orgs_due(&user);
        match stands {
            // the user may have been deactivated since the cached record was read
            // mutants-equivalent: `replace match guard !orgs_due with false` nobody is then asked, and nothing written
            Standing::NoLinks | Standing::Confirmed if !orgs_due => return self.passed(user),
            Standing::Refused => return Err(Inactive::Ended),
            // the request that held the lock before this one has asked, and learnt nothing
            Standing::Due if self.attempted_lately(user_id) => return self.passed(user),
            Standing::Overdue if self.attempted_lately(user_id) => return Err(Inactive::Unknown),
            Standing::NoLinks | Standing::Confirmed | Standing::Due | Standing::Overdue => {}
        }
        let mut open: Vec<(&String, &ProviderLink)> = user.providers.iter().filter(|(_, link)| !link.refused).collect();
        open.sort_by_key(|(_, link)| std::cmp::Reverse(link.checked));
        let mut changes = Vec::new();
        let mut confirmed = stands == Standing::Confirmed;
        for (slug, link) in open {
            let Some(method) = Method::from_slug(slug) else { continue };
            if confirmed && !(orgs_due && method == Method::Github) {
                continue;
            }
            let asked = self.ask_one(ops, &user, method, link).await;
            match &asked.answer {
                Ok(_) => {}
                Err(Failure::Refused(why)) => {
                    tracing::info!(user = %user.id, provider = slug.as_str(), reason = %why, "the provider refused");
                }
                Err(Failure::Unknown(why)) => {
                    let provider = slug.as_str();
                    tracing::warn!(user = %user.id, provider, error = %why, "the provider gave no answer");
                }
            }
            confirmed |= asked.answer.is_ok();
            changes.push(Change::new(method.slug(), asked));
        }
        let at = now();
        for change in changes.iter().filter(|change| change.confirmed) {
            self.remember(&user.id, change.slug, &change.read, at);
        }
        let no_orgs = changes.iter().any(|change| change.refused && change.slug == Method::Github.slug());
        let mut user = match apply(ops, (stored, version), changes, at, limit / 2).await {
            Ok(user) => user,
            Err(e) => {
                // nothing was written, so the next request asks again
                tracing::error!(error = %e, "writing a provider's answer failed");
                // without the refused list no attempt is noted below, so that the next request asks GitHub again too
                user.github_orgs = user.github_orgs.take().filter(|_| !no_orgs);
                user
            }
        };
        self.recall(&mut user);
        let now_stands = standing(&user.providers, now(), recheck, limit);
        self.note_attempt(&user.id, now_stands != Standing::Confirmed);
        if orgs_due {
            self.note_attempt(&orgs_attempt(&user.id), user.github_orgs_due(now(), recheck));
        }
        match now_stands {
            Standing::NoLinks | Standing::Confirmed | Standing::Due => self.passed(user),
            Standing::Overdue => Err(Inactive::Unknown),
            Standing::Refused => {
                // every provider has said no: what the person holds goes, as when a user is deactivated
                let deleted = async {
                    let n = ops.delete_keys(&user.id).await?;
                    ops.update_user_retrying(&user.id, |u| u.deleting_keys = false).await?;
                    Ok::<_, OpError>(n)
                };
                match deleted.await {
                    Ok(n) => tracing::info!(user = %user.id, revoked = n, "no provider confirms the user any more"),
                    // the record says so, and the person's next sign-in deletes what is left
                    Err(e) => tracing::error!(error = %e, "revoking a user's keys failed"),
                }
                Err(Inactive::Ended)
            }
        }
    }

    /// Asks one provider about a user, and applies the rule a sign-in applies to the answer: the provider must
    /// still give the user's address as verified, and a user that a sign-in created must still pass `signup.mode`.
    /// Tokens that the provider issues in place of the link's are written to the store before anything else is
    /// asked, because the provider may no longer accept the old ones.
    async fn ask_one(&self, ops: &Ops, user: &User, method: Method, link: &ProviderLink) -> Asked {
        let failed = |why: Failure, claimed: bool| Asked { read: link.sealed.clone(), answer: Err(why), claimed };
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
            let (slug, read, at) = (method.slug(), link.sealed.clone(), now());
            let marked = ops
                .update_user(&user.id, move |u| {
                    if u.providers.get_mut(slug).is_some_and(|link| claim(link, &read, at)) {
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
            match keep_tokens(ops, &user.id, method, &link.sealed, &renewed.tokens).await {
                Ok(sealed) => sealed,
                Err(e) => return failed(Failure::Unknown(format!("keeping the new tokens failed: {e}")), claimed),
            }
        } else {
            link.sealed.clone()
        };
        let reading = crate::gateway::login::read_person(&self.login, p, method, &renewed);
        let answer = tokio::time::timeout(ASK_TIMEOUT, reading).await.unwrap_or_else(|_| Err(late())).and_then(|v| {
            let same =
                v.email_verified && crate::gateway::manage::normalize_email(&v.email).is_ok_and(|e| e == user.email);
            if !same {
                Err(Failure::Refused("the provider no longer gives the user's address as verified".into()))
            } else if user.signed_up && !crate::gateway::login::passes(&self.config, method, &user.email, &v) {
                Err(Failure::Refused("signup.mode no longer admits the user".into()))
            } else {
                Ok(v)
            }
        });
        // a claim is only made to replace the tokens, and writing them removed the mark
        Asked { read, answer, claimed: false }
    }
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
        if let Some(link) = u.providers.get_mut(method.slug()).filter(|link| link.sealed == read) {
            link.sealed.clone_from(&sealed);
            link.rotating = None;
        }
    })
    .await?;
    Ok(sealed)
}

/// Writes what the providers said to a user's record, which was `read` before they were asked, and returns the record
/// as written.
///
/// Nothing is written to a link whose tokens are no longer the ones that were used: another instance has
/// replaced them, and what the provider said about the old ones says nothing about the new.
/// A user whom every provider has refused loses their sessions and grants in the same write, which also sets
/// [`User::deleting_keys`]. A refusal by GitHub removes the organizations it listed.
///
/// # Arguments
/// * `at` - when the providers answered
/// * `keep_for` - a confirmation alone is written only when the one in the record is this many seconds old
async fn apply(
    ops: &Ops,
    read: (User, Version),
    changes: Vec<Change>,
    at: i64,
    keep_for: i64,
) -> Result<User, OpError> {
    let id = read.0.id.clone();
    // replacing the tokens wrote the record, so `read` is no longer the current one
    let rewritten =
        changes.iter().any(|c| c.claimed || read.0.providers.get(c.slug).is_some_and(|link| link.sealed != c.read));
    let write = move |u: &mut User| {
        for change in &changes {
            let Some(link) = u.providers.get_mut(change.slug) else { continue };
            if link.sealed != change.read {
                continue;
            }
            if change.claimed {
                link.rotating = None;
            }
            if change.refused {
                link.refused = true;
                if change.slug == Method::Github.slug() {
                    u.github_orgs = None;
                }
            }
            if change.confirmed {
                if at.saturating_sub(link.checked) >= keep_for {
                    link.checked = at;
                }
                if change.github_orgs.is_some() {
                    u.github_orgs.clone_from(&change.github_orgs);
                }
            }
        }
        let open = u.providers.values().any(|link| !link.refused);
        if !open && changes.iter().any(|c| c.refused) {
            u.end_sessions();
            u.deleting_keys = true;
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

    fn user(id: &str, providers: BTreeMap<String, ProviderLink>) -> User {
        let record = serde_json::json!({"id": id, "email": "", "active": true, "created": 0, "updated": 0});
        User { providers, ..serde_json::from_value(record).unwrap() }
    }

    fn links(of: &[(i64, bool)]) -> BTreeMap<String, ProviderLink> {
        of.iter()
            .enumerate()
            .map(|(i, (checked, refused))| {
                (i.to_string(), ProviderLink { checked: *checked, refused: *refused, ..ProviderLink::default() })
            })
            .collect()
    }

    /// With a recheck time of 10 and a limit of 30, at time 100.
    #[test]
    fn standings() {
        let at = |of: &[(i64, bool)]| standing(&links(of), 100, 10, 30);
        assert_eq!(at(&[]), Standing::NoLinks);
        assert_eq!(at(&[(91, false)]), Standing::Confirmed);
        assert_eq!(at(&[(90, false)]), Standing::Due);
        assert_eq!(at(&[(71, false)]), Standing::Due);
        assert_eq!(at(&[(70, false)]), Standing::Overdue);
        assert_eq!(at(&[(0, false)]), Standing::Overdue);
        assert_eq!(at(&[(99, true)]), Standing::Refused);
        // one provider that still confirms is enough, and a refused link counts for nothing
        assert_eq!(at(&[(0, false), (95, false)]), Standing::Confirmed);
        assert_eq!(at(&[(99, true), (80, false)]), Standing::Due);
        assert_eq!(at(&[(99, true), (10, false)]), Standing::Overdue);
        assert_eq!(at(&[(99, true), (99, true)]), Standing::Refused);
        // a time in the future is not older than anything
        assert_eq!(at(&[(500, false)]), Standing::Confirmed);
    }

    /// A confirmation counts for the link whose tokens it was made with, and stays when another user is confirmed.
    #[test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    fn confirmations_are_remembered() {
        let rechecker = rechecker();
        rechecker.remember("ada", "google", "tokens", 1000);
        rechecker.remember("bob", "google", "tokens", 1010);
        let checked = |id: &str, sealed: &str| {
            let link = ProviderLink { sealed: sealed.into(), checked: 5, ..ProviderLink::default() };
            let providers = BTreeMap::from([("google".to_string(), link)]);
            let mut user = user(id, providers);
            rechecker.recall(&mut user);
            user.providers["google"].checked
        };
        assert_eq!([checked("ada", "tokens"), checked("bob", "tokens")], [1000, 1010]);
        assert_eq!([checked("ada", "newer tokens"), checked("eve", "tokens")], [5, 5]);
        // one is forgotten when it is as old as the longer of the two times, after which it would count for nothing
        let (recheck, limit) = rechecker.spans();
        rechecker.remember("eve", "google", "tokens", 1000 + recheck.max(limit));
        assert_eq!([checked("ada", "tokens"), checked("bob", "tokens")], [5, 1010]);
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
            let link = ProviderLink { checked: now() - age, ..ProviderLink::default() };
            let found = rechecker.confirm(&ops, user("ada", BTreeMap::from([("google".into(), link)]))).await;
            assert_eq!(found.is_ok(), passes, "confirmed {age} s ago");
            assert!(passes || matches!(found, Err(Inactive::Unknown)));
        }
        assert_eq!(ops.store.reads(), 0);
    }

    /// A user whom a provider confirmed within `recheck` passes with no request to the store or a provider.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which the HTTP client uses")]
    async fn requests_after_a_confirmation_read_nothing() {
        let (rechecker, ops) = (Arc::new(rechecker()), ops());
        let link = ProviderLink { checked: now(), ..ProviderLink::default() };
        let found = rechecker.confirm(&ops, user("ada", BTreeMap::from([("google".into(), link)]))).await;
        assert!(found.is_ok());
        assert_eq!(ops.store.reads(), 0);
    }

    /// The answer is written with one request, also when replacing the tokens has written the record since it was read.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn an_answer_is_one_write() {
        for replaced in [false, true] {
            let ops = ops();
            let link = ProviderLink { sealed: "old".into(), ..ProviderLink::default() };
            let path = User::path("ada");
            ops.store.create(&path, &user("ada", BTreeMap::from([("google".into(), link)]))).await.unwrap();
            let read = ops.store.get_fresh::<User>(&path).await.unwrap().unwrap();
            let sealed = if replaced { "new" } else { "old" };
            if replaced {
                let change = |u: &mut User| u.providers.get_mut("google").unwrap().sealed = sealed.into();
                ops.update_user_retrying("ada", change).await.unwrap();
            }
            let confirmed = Change {
                slug: "google",
                read: sealed.into(),
                confirmed: true,
                refused: false,
                claimed: false,
                github_orgs: None,
            };
            let before = ops.store.puts();
            let after = apply(&ops, read, vec![confirmed], 1000, 0).await.unwrap();
            assert_eq!((after.providers["google"].checked, after.providers["google"].sealed.as_str()), (1000, sealed));
            assert_eq!(ops.store.puts() - before, 1, "replaced: {replaced}");
        }
    }

    /// With a recheck time of 10 and a limit of 30, at time 100.
    #[test]
    fn ages_of_github_organizations() {
        let at = |slug: &str, checked, refused, orgs: Option<&str>| {
            let link = ProviderLink { checked, refused, ..ProviderLink::default() };
            let github_orgs = orgs.map(|org| vec![org.to_string()]);
            let user = User { github_orgs, ..user("ada", BTreeMap::from([(slug.to_string(), link)])) };
            (user.github_orgs_due(100, 10), user.github_orgs_outdated(100, 30))
        };
        assert_eq!(at("github", 91, false, Some("acme")), (false, false));
        assert_eq!(at("github", 90, false, Some("acme")), (true, false));
        assert_eq!(at("github", 71, false, Some("acme")), (true, false));
        assert_eq!(at("github", 70, false, Some("acme")), (true, true));
        assert_eq!(at("github", 99, true, Some("acme")), (false, true));
        assert_eq!(at("github", 0, true, Some("acme")), (false, true));
        // nothing to ask GitHub for
        assert_eq!(at("github", 71, false, None), (false, false));
        assert_eq!(at("google", 0, false, Some("acme")), (false, true));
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
