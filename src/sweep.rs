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
            let Some(id) = p.rsplit('/').next().and_then(|f| f.strip_suffix(".json")) else { continue };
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
                Ok(s) if s != Swept::default() => tracing::info!(keys = s.keys, clients = s.clients, signing_keys = s.signing_keys, "swept"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "the sweep failed"),
            },
            () = stop.cancelled() => return,
        }
    }
}

// miri cannot call aws-lc, which is C, or open a socket
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::crypto::Secrets;
    use crate::model::index_prefix;
    use crate::store::Store;

    #[tokio::test]
    async fn removes_only_what_has_expired() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap()));
        let u = ops
            .create_user(crate::ops::NewUser { email: "a@b.com".into(), active: true, ..Default::default() })
            .await
            .unwrap();
        let short = Cred { user_id: Some(u.id.clone()), ..Cred::default() };
        ops.issue(Kind::Session, short.clone(), Some(Duration::from_secs(10))).await.unwrap();
        let forever = ops.issue(Kind::Token, short, None).await.unwrap();
        assert_eq!(sweep(&ops, now()).await.unwrap(), Swept::default());
        let s = sweep(&ops, now() + 11).await.unwrap();
        assert_eq!(s.keys, 1);
        assert!(ops.store.get::<Cred>(&forever.path()).await.unwrap().is_some());
        // the index markers went with the record
        assert_eq!(ops.store.list(&index_prefix(&u.id)).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn removes_stale_registrations() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap()));
        let t = now();
        let mk = |id: &str, last: Option<i64>| Client {
            client_id: format!("{}{id}", crate::model::CLIENT_PREFIX),
            kind: ClientKind::Dynamic,
            name: "x".into(),
            redirect_uris: vec![],
            scopes: vec![],
            secret_hash: None,
            created: t,
            last_token_expires: last,
        };
        let ids = [
            ops.secrets.new_id(crate::model::CLIENT_KIND).unwrap(),
            ops.secrets.new_id(crate::model::CLIENT_KIND).unwrap(),
        ];
        let never = mk(&ids[0], None);
        let used = mk(&ids[1], Some(t + 3600));
        ops.store.create(&Client::path(&never.client_id), &never).await.unwrap();
        ops.store.create(&Client::path(&used.client_id), &used).await.unwrap();
        let admin = ops.create_client(ClientKind::Admin, "ops", vec![]).await.unwrap();
        assert_eq!(sweep(&ops, t + UNUSED_CLIENT - 1).await.unwrap().clients, 0);
        assert_eq!(sweep(&ops, t + UNUSED_CLIENT + 1).await.unwrap().clients, 1);
        assert_eq!(sweep(&ops, t + 3600 + IDLE_CLIENT - 1).await.unwrap().clients, 0);
        assert_eq!(sweep(&ops, t + 3600 + IDLE_CLIENT + 1).await.unwrap().clients, 1);
        assert!(ops.client(&admin.record.client_id).await.unwrap().is_some(), "only registered clients");
    }
}
