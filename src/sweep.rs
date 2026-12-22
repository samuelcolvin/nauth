//! The periodic sweep: deletes expired credentials, dynamic client registrations unused for 24 hours or idle
//! for 30 days, and signing keys whose retirement time has passed.
//!
//! Every `nauth serve` instance runs it every 10 minutes with no coordination between instances. Revoking a
//! credential or deleting a signing key that another instance already deleted is not an error. A sweep that
//! fails part way is logged, and the next one starts from the beginning.

use std::time::Duration;

use serde::Serialize;

use crate::keys::Kind;
use crate::model::{Client, ClientKind, Cred, now};
use crate::ops::{OpError, Ops};

/// How often `nauth serve` sweeps.
pub const EVERY: Duration = Duration::from_secs(600);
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

/// Runs one sweep as of `at` (Unix seconds) and returns how many records of each kind it deleted.
/// A credential record that cannot be read is logged and skipped.
pub async fn sweep(ops: &Ops, at: i64) -> Result<Swept, OpError> {
    let mut out = Swept::default();
    for kind in Kind::ALL {
        for p in ops.store.list(&format!("cred/{}", kind.as_str())).await? {
            let Some(id) = p.rsplit('/').next().and_then(|f| f.strip_suffix(".json")) else {
                // a directory store's `.used` marker whose record is gone, left by a claim that lost to a
                // revocation
                if let Some(record) = p.strip_suffix(".used")
                    && matches!(ops.store.get_fresh::<Cred>(record).await, Ok(None))
                {
                    ops.store.delete(&p).await?;
                }
                continue;
            };
            // read from the store itself: an expired record is still in the cache of whoever made it
            match ops.store.get_fresh::<Cred>(&p).await {
                Ok(Some((c, _))) if c.expired(at) => {
                    if ops.revoke(kind, id).await? {
                        out.keys += 1;
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(path = %p, error = %e, "skipping a record the sweep cannot read"),
            }
        }
    }
    for c in ops.store.list_records::<Client>("clients").await? {
        if c.kind != ClientKind::Dynamic {
            continue;
        }
        let stale = match c.last_token_expires {
            None => c.created + UNUSED_CLIENT < at,
            Some(e) => e + IDLE_CLIENT < at,
        };
        if stale {
            ops.delete_client(&c.client_id).await?;
            out.clients += 1;
        }
    }
    out.signing_keys = crate::identity::remove_retired(&ops.store).await?;
    Ok(out)
}

/// Sweeps every [`EVERY`] until `stop`.
pub async fn run(ops: Ops, stop: tokio_util::sync::CancellationToken) {
    // instances started together should not all sweep at the same moment
    let jitter = u64::from(crate::crypto::random_bytes::<1>().map_or(0, |b| b[0]));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(60 + jitter), EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => match sweep(&ops, now()).await {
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
