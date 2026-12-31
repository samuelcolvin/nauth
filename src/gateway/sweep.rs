//! The daily sweep: deletes expired tokens, invitations and OAuth grants, the records of apps unused for 24 hours or
//! idle for 30 days, signing keys whose retirement time has passed, index markers that name nothing, and what earlier
//! versions of nauth left in the store.
//!
//! It only frees space: an expired credential is refused whether or not its record is there. So one `nauth serve`
//! instance does it once a day, the one whose conditional write to [`CLAIM`] succeeds, and it reads only the records
//! that nobody wrote in the last day. A sweep that fails part way is logged, and the next one starts from the
//! beginning.

use std::collections::HashSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::clock::now;
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::model::{APPS, App, GRANT_KIND, Grant, INVITATIONS, Invitation, TOKEN_KIND, TOKENS, Token};
use crate::store::StoreError;

/// How often the store is swept.
pub const EVERY: Duration = Duration::from_hours(24);
/// The record that says when the last sweep began.
pub const CLAIM: &str = "sweep.json";
/// A registration that never got a token is removed after this.
pub const UNUSED_APP: i64 = 24 * 3600;
/// A registration is removed this long after its last token expired.
pub const IDLE_APP: i64 = 30 * 24 * 3600;

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Swept {
    pub keys: usize,
    pub invitations: usize,
    pub apps: usize,
    pub signing_keys: usize,
}

/// The record at [`CLAIM`].
#[derive(Debug, Serialize, Deserialize)]
struct Claim {
    at: i64,
}

/// Whether `path` is one that only earlier versions of nauth wrote: credentials in a directory for each kind, with
/// their index, clients of every kind in one directory, one record for each signing key, and an index of the users'
/// email addresses.
fn leftover(path: &str) -> bool {
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("cred" | "clients" | "keys" | "emails"), Some(_), _) => true,
        (Some("index"), Some(_), Some(kind)) => kind != TOKEN_KIND && kind != GRANT_KIND,
        _ => false,
    }
}

/// The path of the record that an index marker names. `None` for another path.
fn indexed(path: &str) -> Option<String> {
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("index"), Some(_), Some(TOKEN_KIND), Some(id)) => Some(Token::path(id)),
        (Some("index"), Some(_), Some(GRANT_KIND), Some(id)) => Some(Grant::path(id)),
        _ => None,
    }
}

/// Runs one sweep as of `at` (Unix seconds) and returns how many records of each kind it deleted. A record that is not
/// valid JSON is logged and skipped. An error from the store ends the sweep.
///
/// # Arguments
/// * `idle` - skip the records written in this many seconds before `at`
pub async fn sweep(ops: &Ops, at: i64, idle: i64) -> Result<Swept, OpError> {
    let mut out = Swept::default();
    let objects = ops.store.list_times().await?;
    let paths: HashSet<&str> = objects.iter().map(|(path, _)| path.as_str()).collect();
    let is_idle = |written: i64| at.saturating_sub(written) >= idle;
    // A marker is written after its record, so one written a day ago whose record is not listed names nothing. It is
    // left when a deletion stops half way.
    let dangling = |path: &str| indexed(path).is_some_and(|record| !paths.contains(record.as_str()));
    let old = objects.iter().filter(|(path, written)| leftover(path) || (is_idle(*written) && dangling(path)));
    ops.store.delete_all(&old.map(|(path, _)| path.clone()).collect::<Vec<_>>()).await?;
    for (path, _) in objects.iter().filter(|(path, written)| !leftover(path) && is_idle(*written)) {
        let swept = match path.split('/').next() {
            Some(TOKENS) => sweep_token(ops, path, at).await.map(|n| out.keys += n),
            Some("grants") => sweep_grant(ops, path, at).await.map(|n| out.keys += n),
            Some(INVITATIONS) => sweep_invitation(ops, path, at).await.map(|n| out.invitations += n),
            Some(APPS) => sweep_app(ops, path, at).await.map(|n| out.apps += n),
            _ => Ok(()),
        };
        match swept {
            Err(OpError::Store(e @ StoreError::Json { .. })) => {
                tracing::warn!(path = %path, error = %e, "skipping a record the sweep cannot read");
            }
            other => other?,
        }
    }
    out.signing_keys = crate::gateway::identity::remove_retired(&ops.store).await?;
    Ok(out)
}

/// Deletes the token or link at `path` if it has expired or its user's record has ended it ([`Ops::is_left_over`]),
/// and returns how many that is.
async fn sweep_token(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let id = path.rsplit('/').next().and_then(|file| file.strip_suffix(".json")).unwrap_or_default();
    let Some((token, _)) = ops.store.get_fresh::<Token>(path).await? else { return Ok(0) };
    let useless = token.expired(at) || ops.is_left_over(&token.user_id, &token.user_record).await?;
    Ok(usize::from(useless && ops.revoke_token(id).await?))
}

/// Deletes the invitation at `path` if it has expired, and returns how many that is.
async fn sweep_invitation(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let expired = ops.store.get_fresh::<Invitation>(path).await?.is_some_and(|(invitation, _)| invitation.expired(at));
    if expired {
        ops.store.delete(path).await?;
    }
    Ok(usize::from(expired))
}

/// Deletes the grant at `path` if every key in it is used or expired, or its user's record has ended it
/// ([`Ops::is_left_over`]).
async fn sweep_grant(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let Some((grant, _)) = ops.store.get_fresh::<Grant>(path).await? else { return Ok(0) };
    let useless = grant.expired(at) || ops.is_left_over(&grant.user_id, &grant.user_record).await?;
    if useless {
        ops.delete_grant(&grant).await?;
    }
    Ok(usize::from(useless))
}

/// Deletes the app at `path` if it has been unused for too long.
async fn sweep_app(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let Some((app, _)) = ops.store.get_fresh::<App>(path).await? else { return Ok(0) };
    let stale = match app.last_token_expires {
        None => app.created + UNUSED_APP < at,
        Some(e) => e + IDLE_APP < at,
    };
    if stale {
        // its grants expired before this, or never held a token
        ops.store.delete(path).await?;
    }
    Ok(usize::from(stale))
}

/// Whether this instance is the one to sweep now: no sweep began in the last [`EVERY`], less an hour, and this one's
/// claim is the first.
async fn claim(ops: &Ops, at: i64) -> Result<bool, StoreError> {
    let written = match ops.store.get_fresh::<Claim>(CLAIM).await? {
        Some((last, _)) if at.saturating_sub(last.at) < crate::clock::secs(EVERY) - 3600 => return Ok(false),
        Some((_, version)) => ops.store.update(CLAIM, &Claim { at }, version).await,
        None => ops.store.create(CLAIM, &Claim { at }).await,
    };
    match written {
        Ok(()) => Ok(true),
        Err(StoreError::Precondition | StoreError::AlreadyExists) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Sweeps the store if it is this instance's turn.
async fn sweep_in_turn(ops: &Ops) -> Result<Swept, OpError> {
    let at = now();
    if claim(ops, at).await? { sweep(ops, at, crate::clock::secs(EVERY)).await } else { Ok(Swept::default()) }
}

/// Asks every [`EVERY`] whether to sweep, the first time a few minutes after the start, until `stop`.
pub async fn run(ops: Ops, stop: tokio_util::sync::CancellationToken) {
    // instances started together should not all ask at the same moment
    let jitter = u64::from(crate::crypto::random_bytes::<1>().map_or(0, |b| b[0]));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(60 + jitter), EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => match sweep_in_turn(&ops).await {
                Ok(s) if s != Swept::default() => {
                    let Swept { keys, invitations, apps, signing_keys } = s;
                    tracing::info!(keys, invitations, apps, signing_keys, "swept");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "the sweep failed"),
            },
            () = stop.cancelled() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// One instance sweeps, and the next sweep may begin 23 hours after it began, and not a second sooner.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn a_sweep_is_claimed_once_a_day() {
        let secrets = Arc::new(crate::crypto::Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let ops = Ops::new(crate::store::Store::memory(), secrets);
        let (start, hour) = (1_000_000, 3600);
        for (at, claimed) in [(0, true), (0, false), (23 * hour - 1, false), (23 * hour, true), (24 * hour, false)] {
            assert_eq!(claim(&ops, start + at).await.unwrap(), claimed, "{at} seconds after the first");
        }
    }
}
