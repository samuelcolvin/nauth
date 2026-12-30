//! The daily sweep: deletes expired credentials, dynamic client registrations unused for 24 hours or idle for 30
//! days, signing keys whose retirement time has passed, and what earlier versions of nauth left in the store.
//!
//! It only frees space: an expired credential is refused whether or not its record is there. So one `nauth serve`
//! instance does it once a day, the one whose conditional write to [`CLAIM`] succeeds, and it reads only the records
//! that nobody wrote in the last day. A sweep that fails part way is logged, and the next one starts from the
//! beginning.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::gateway::keys::Kind;
use crate::gateway::manage::{OpError, Ops};
use crate::gateway::model::{Client, ClientKind, Cred, Grant, now};
use crate::store::StoreError;

/// How often the store is swept.
pub const EVERY: Duration = Duration::from_hours(24);
/// The record that says when the last sweep began.
pub const CLAIM: &str = "sweep.json";
/// A registration that never got a token is removed after this.
pub const UNUSED_CLIENT: i64 = 24 * 3600;
/// A registration is removed this long after its last token expired.
pub const IDLE_CLIENT: i64 = 30 * 24 * 3600;

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Swept {
    pub keys: usize,
    pub clients: usize,
    pub signing_keys: usize,
}

/// The record at [`CLAIM`].
#[derive(Debug, Serialize, Deserialize)]
struct Claim {
    at: i64,
}

/// Whether `path` is one that only earlier versions of nauth wrote: sessions and OAuth keys with records of their
/// own, their index, and one record for each signing key.
fn leftover(path: &str) -> bool {
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("cred"), Some(kind), Some(_)) | (Some("index"), Some(_), Some(kind)) => {
            matches!(kind, "session" | "access" | "refresh" | "code") || path.rsplit('.').next() == Some("used")
        }
        (Some("keys"), Some(_), None) => true,
        _ => false,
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
    let (old, objects): (Vec<_>, Vec<_>) = objects.into_iter().partition(|(path, _)| leftover(path));
    let old: Vec<String> = old.into_iter().map(|(path, _)| path).collect();
    ops.store.delete_all(&old).await?;
    for (path, _) in objects.iter().filter(|(_, written)| at.saturating_sub(*written) >= idle) {
        let swept = match path.split('/').next() {
            Some("cred") => sweep_key(ops, path, at).await.map(|n| out.keys += n),
            Some("grants") => sweep_grant(ops, path, at).await.map(|n| out.keys += n),
            Some("clients") => sweep_client(ops, path, at).await.map(|n| out.clients += n),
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

/// Deletes the token or link at `path` if it has expired, and returns how many keys that is.
async fn sweep_key(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let mut parts = path.rsplit('/');
    let id = parts.next().and_then(|file| file.strip_suffix(".json"));
    let (Some(id), Some(kind)) = (id, parts.next().and_then(Kind::parse)) else { return Ok(0) };
    let expired = ops.store.get_fresh::<Cred>(path).await?.is_some_and(|(cred, _)| cred.expired(at));
    Ok(usize::from(expired && ops.revoke(kind, id).await?))
}

/// Deletes the grant at `path` if every key in it is used or expired.
async fn sweep_grant(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    match ops.store.get_fresh::<Grant>(path).await? {
        Some((grant, _)) if grant.expired(at) => ops.delete_grant(&grant).await.map(|()| 1),
        _ => Ok(0),
    }
}

/// Deletes the registration at `path` if it is a dynamic one that has been unused for too long.
async fn sweep_client(ops: &Ops, path: &str, at: i64) -> Result<usize, OpError> {
    let Some((client, _)) = ops.store.get_fresh::<Client>(path).await? else { return Ok(0) };
    let stale = match client.last_token_expires {
        None => client.created + UNUSED_CLIENT < at,
        Some(e) => e + IDLE_CLIENT < at,
    };
    if client.kind == ClientKind::Dynamic && stale {
        ops.delete_client(&client.client_id).await.map(|()| 1)
    } else {
        Ok(0)
    }
}

/// Whether this instance is the one to sweep now: no sweep began in the last [`EVERY`], less an hour, and this one's
/// claim is the first.
async fn claim(ops: &Ops, at: i64) -> Result<bool, StoreError> {
    let written = match ops.store.get_fresh::<Claim>(CLAIM).await? {
        // mutants-equivalent: `< with <=` differs only for a sweep that began exactly 23 hours ago
        Some((last, _)) if at.saturating_sub(last.at) < crate::gateway::model::secs(EVERY) - 3600 => return Ok(false),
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
    if claim(ops, at).await? { sweep(ops, at, crate::gateway::model::secs(EVERY)).await } else { Ok(Swept::default()) }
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
                    tracing::info!(keys = s.keys, clients = s.clients, signing_keys = s.signing_keys, "swept");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "the sweep failed"),
            },
            () = stop.cancelled() => return,
        }
    }
}
