//! Asking a sign-in provider again whether a person still stands, after they signed in.
//!
//! A user's record keeps a [`ProviderLink`] for each provider they have signed in with. [`Rechecker::confirm`] runs
//! for every key that names a user, whatever its kind. Once no link was confirmed within `lifetimes.recheck`, it
//! asks the providers with the tokens kept at sign-in. A provider that refuses has its link marked, and when every
//! link is refused the user's keys are revoked. A provider that gives no answer changes nothing until
//! `lifetimes.recheck_limit` has passed since the last confirmation; from then the user is refused, and their keys
//! are kept for when the provider answers again.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::login::{Failure, Login, Method, ProviderTokens, Verified};
use crate::model::{ProviderLink, User, now, secs};
use crate::ops::{OpError, Ops};

/// How long one provider may take to answer before the answer counts as none.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How many users may have a failed attempt remembered before the old ones are dropped.
const ATTEMPTS_KEPT: usize = 10_000;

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

/// What one provider's answer changes in a user's link to it.
#[derive(Clone)]
struct Change {
    slug: &'static str,
    /// the link's tokens as they were read, to tell whether another instance has replaced them since
    read: String,
    /// the tokens that replace them
    sealed: Option<String>,
    confirmed: bool,
    refused: bool,
    github_orgs: Option<Vec<String>>,
}

pub struct Rechecker {
    config: Arc<Config>,
    login: Arc<Login>,
    /// one lock for each user being asked about, so that concurrent requests ask once
    asking: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// when a user's providers were last asked without a confirmation, so that a provider that is down is not
    /// asked again by every request
    attempted: Mutex<HashMap<String, Instant>>,
}

impl Rechecker {
    /// A rechecker for the providers in `config`, sending its requests with `login`'s HTTP client.
    pub fn new(config: Arc<Config>, login: Arc<Login>) -> Self {
        Self { config, login, asking: Mutex::default(), attempted: Mutex::default() }
    }

    /// The times in `lifetimes`, in seconds.
    fn spans(&self) -> (i64, i64) {
        (secs(self.config.lifetimes.recheck), secs(self.config.lifetimes.recheck_limit))
    }

    /// Whether a user's keys work now: `Some` with the user's current record, or `None`.
    ///
    /// A user confirmed within `lifetimes.recheck`, or one with no links, passes without a request. Otherwise the
    /// providers are asked, at most once at a time for a user and at most once in `lifetimes.recheck` (a minute, if
    /// that is longer) after an attempt that confirmed nothing.
    pub async fn confirm(&self, ops: &Ops, user: User) -> Option<User> {
        let (recheck, limit) = self.spans();
        match standing(&user.providers, now(), recheck, limit) {
            Standing::NoLinks | Standing::Confirmed => Some(user),
            Standing::Refused => None,
            was @ (Standing::Due | Standing::Overdue) => {
                if self.attempted_lately(&user.id) {
                    (was == Standing::Due).then_some(user)
                } else {
                    let lock = self.lock_for(&user.id);
                    let guard = lock.lock().await;
                    let out = self.ask_all(ops, &user.id).await;
                    drop(guard);
                    self.unlock(&user.id);
                    out
                }
            }
        }
    }

    /// Whether an attempt for this user confirmed nothing less than the retry time ago.
    fn attempted_lately(&self, user_id: &str) -> bool {
        let retry = self.config.lifetimes.recheck.min(Duration::from_secs(60));
        self.attempted.lock().is_ok_and(|a| a.get(user_id).is_some_and(|at| at.elapsed() < retry))
    }

    /// Remembers, or forgets, that an attempt for this user confirmed nothing.
    fn note_attempt(&self, user_id: &str, failed: bool) {
        if let Ok(mut attempted) = self.attempted.lock() {
            if failed {
                if attempted.len() >= ATTEMPTS_KEPT {
                    let limit = self.config.lifetimes.recheck_limit;
                    attempted.retain(|_, at| at.elapsed() < limit);
                }
                if attempted.len() < ATTEMPTS_KEPT {
                    attempted.insert(user_id.to_string(), Instant::now());
                }
            } else {
                attempted.remove(user_id);
            }
        }
    }

    /// The lock that serialises the asking about one user.
    fn lock_for(&self, user_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        match self.asking.lock() {
            Ok(mut asking) => asking.entry(user_id.to_string()).or_default().clone(),
            Err(_) => Arc::default(),
        }
    }

    /// Drops a user's lock once nobody else waits for it.
    fn unlock(&self, user_id: &str) {
        if let Ok(mut asking) = self.asking.lock()
            && asking.get(user_id).is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            asking.remove(user_id);
        }
    }

    /// Asks the providers about a user, most recently confirmed first, until one confirms; writes what they said
    /// to the user's record; and returns the user if their keys work now.
    async fn ask_all(&self, ops: &Ops, user_id: &str) -> Option<User> {
        let (recheck, limit) = self.spans();
        // the record as the store has it: another request or instance may have asked while this one waited
        let user = match ops.store.get_fresh::<User>(&User::path(user_id)).await {
            Ok(Some((user, _))) if user.active => user,
            Ok(_) => return None,
            Err(e) => {
                tracing::error!(error = %e, "reading a user failed");
                return None;
            }
        };
        match standing(&user.providers, now(), recheck, limit) {
            Standing::NoLinks | Standing::Confirmed => return Some(user),
            Standing::Refused => return None,
            Standing::Due | Standing::Overdue => {}
        }
        let mut open: Vec<(&String, &ProviderLink)> = user.providers.iter().filter(|(_, link)| !link.refused).collect();
        open.sort_by_key(|(_, link)| std::cmp::Reverse(link.checked));
        let mut changes = Vec::new();
        for (slug, link) in open {
            let Some(method) = Method::from_slug(slug) else { continue };
            let (rotated, answer) = self.ask_one(ops, &user, method, link).await;
            let sealed = rotated.and_then(|t| t.seal(&ops.secrets, &user.id, method).ok());
            let mut change = Change {
                slug: method.slug(),
                read: link.sealed.clone(),
                sealed,
                confirmed: false,
                refused: false,
                github_orgs: None,
            };
            match answer {
                Ok(v) => {
                    change.confirmed = true;
                    change.github_orgs = v.github_orgs;
                }
                Err(Failure::Refused(why)) => {
                    tracing::info!(user = %user.id, provider = slug.as_str(), reason = %why, "the provider refused");
                    change.refused = true;
                }
                Err(Failure::Unknown(why)) => {
                    tracing::warn!(user = %user.id, provider = slug.as_str(), error = %why, "the provider gave no answer");
                }
            }
            let confirmed = change.confirmed;
            if change.confirmed || change.refused || change.sealed.is_some() {
                changes.push(change);
            }
            if confirmed {
                break;
            }
        }
        let user = if changes.is_empty() {
            user
        } else {
            match apply(ops, &user.id, changes).await {
                Ok(user) => user,
                Err(e) => {
                    // nothing was written, so the next request asks again
                    tracing::error!(error = %e, "writing a provider's answer failed");
                    user
                }
            }
        };
        let now_stands = standing(&user.providers, now(), recheck, limit);
        self.note_attempt(&user.id, now_stands != Standing::Confirmed);
        match now_stands {
            Standing::NoLinks | Standing::Confirmed | Standing::Due => user.active.then_some(user),
            Standing::Overdue => None,
            Standing::Refused => {
                // every provider has said no: what the person holds goes, as when a user is deactivated
                match ops.revoke_all(&user.id).await {
                    Ok(n) => tracing::info!(user = %user.id, revoked = n, "no provider confirms the user any more"),
                    Err(e) => tracing::error!(error = %e, "revoking a user's keys failed"),
                }
                None
            }
        }
    }

    /// Asks one provider about a user, and applies the rule a sign-in applies to the answer: the provider must
    /// still give the user's address as verified, and a user that a sign-in created must still pass `signup.mode`.
    async fn ask_one(
        &self,
        ops: &Ops,
        user: &User,
        method: Method,
        link: &ProviderLink,
    ) -> (Option<ProviderTokens>, Result<Verified, Failure>) {
        let Some(p) = crate::login::provider(&self.config, method) else {
            return (None, Err(Failure::Unknown(format!("login.{} is not configured", method.slug()))));
        };
        let Some(tokens) = ProviderTokens::open(&ops.secrets, &user.id, method, &link.sealed) else {
            return (None, Err(Failure::Refused("the kept tokens cannot be read".into())));
        };
        let Ok(asked) = tokio::time::timeout(ASK_TIMEOUT, crate::login::ask(&self.login, p, method, tokens)).await
        else {
            return (None, Err(Failure::Unknown("the provider did not answer in time".into())));
        };
        let answer = asked.answer.and_then(|v| {
            let same = v.email_verified && crate::ops::normalise_email(&v.email).is_ok_and(|e| e == user.email);
            if !same {
                Err(Failure::Refused("the provider no longer gives the user's address as verified".into()))
            } else if user.signed_up && !crate::login::passes(&self.config, method, &user.email, &v) {
                Err(Failure::Refused("signup.mode no longer admits the user".into()))
            } else {
                Ok(v)
            }
        });
        (asked.rotated, answer)
    }
}

/// Writes what the providers said to a user's record, and returns the record as written.
///
/// A refusal is not written to a link whose tokens are no longer the ones that were refused: another instance
/// has replaced them, which is why the provider refused the old ones.
async fn apply(ops: &Ops, user_id: &str, changes: Vec<Change>) -> Result<User, OpError> {
    let at = now();
    let mut tries = 0;
    loop {
        let changes = changes.clone();
        let done = ops
            .update_user(user_id, move |u| {
                for change in changes {
                    let Some(link) = u.providers.get_mut(change.slug) else { continue };
                    if link.sealed != change.read {
                        continue;
                    }
                    if let Some(sealed) = change.sealed {
                        link.sealed = sealed;
                    }
                    if change.confirmed {
                        link.checked = at;
                        if change.github_orgs.is_some() {
                            u.github_orgs = change.github_orgs;
                        }
                    }
                    link.refused |= change.refused;
                }
                Ok(())
            })
            .await;
        tries += 1;
        match done {
            Err(OpError::Conflict(_)) if tries < 3 => {}
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(of: &[(i64, bool)]) -> BTreeMap<String, ProviderLink> {
        of.iter()
            .enumerate()
            .map(|(i, (checked, refused))| {
                (i.to_string(), ProviderLink { sealed: String::new(), checked: *checked, refused: *refused })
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
}
