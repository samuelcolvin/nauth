//! The object store, the operations on users and what they hold, admins, `reset-secret` and the sweep, with no nauth
//! running.
//!
//! They are here and not in the modules they test because they call aws-lc and need a tokio runtime, neither of
//! which miri can run, and `make miri` runs only the tests in `src`.

/// `nauth::store`: conditional writes and the read cache.
mod records {
    use std::time::Duration;

    use nauth::store::*;

    /// A record.
    #[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
    struct Cred {
        kind: String,
    }

    fn cred(kind: &str) -> Cred {
        Cred { kind: kind.into() }
    }

    /// Two handles on one directory, as two processes have. The first caches records for `cache`, the second not.
    fn two(dir: &tempfile::TempDir, cache: Duration) -> (Store, Store) {
        let url = format!("file://{}", dir.path().display());
        (Store::open(&url, &[], cache).unwrap(), Store::open(&url, &[], Duration::ZERO).unwrap())
    }

    /// Two handles on one store in memory, as two instances have on a cloud store. The first caches records for
    /// `cache`, the second not. A cloud store's listing gives the version of each record, and a directory's does not.
    fn two_in_memory(cache: Duration) -> (Store, Store) {
        let inner = std::sync::Arc::new(object_store::memory::InMemory::new());
        (Store::on(inner.clone(), cache), Store::on(inner, Duration::ZERO))
    }

    /// Of many updates from one version, made through both handles, one succeeds.
    async fn race(a: Store, b: Store) {
        a.create("a.json", &cred("first")).await.unwrap();
        let (_, version) = a.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        let mut tasks = Vec::new();
        for i in 0..16 {
            let (s, version) = (if i % 2 == 0 { a.clone() } else { b.clone() }, version.clone());
            tasks.push(tokio::spawn(async move {
                match s.update("a.json", &cred(&i.to_string()), version).await {
                    Ok(()) => Some(i.to_string()),
                    Err(StoreError::Precondition) => None,
                    Err(e) => panic!("{e}"),
                }
            }));
        }
        let mut won = Vec::new();
        for t in tasks {
            won.extend(t.await.unwrap());
        }
        let (now, _) = b.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        assert_eq!(won, [now.kind]);
    }

    /// An overwrite needs no version, replaces what is there or creates it, and is what a later read gives. An update
    /// from a version that was read before it is refused.
    #[tokio::test]
    async fn an_overwrite_has_no_condition() {
        let dir = tempfile::tempdir().unwrap();
        let (file, _) = two(&dir, Duration::from_secs(30));
        // `memory://` is opened as the cloud stores are
        let opened = Store::open("memory://", &[], Duration::from_secs(30)).unwrap();
        for s in [Store::memory(), opened, file] {
            s.create("a.json", &cred("first")).await.unwrap();
            let (_, version) = s.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
            s.update("a.json", &cred("second"), version).await.unwrap();
            // the current version, so that only the overwrite can make it an old one
            let (_, version) = s.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
            let puts = s.puts();
            s.overwrite("a.json", &cred("third")).await.unwrap();
            assert_eq!(s.puts(), puts + 1);
            assert_eq!(s.get::<Cred>("a.json").await.unwrap().unwrap().kind, "third");
            assert!(matches!(s.update("a.json", &cred("late"), version).await, Err(StoreError::Precondition)));
            assert_eq!(s.get_fresh::<Cred>("a.json").await.unwrap().unwrap().0.kind, "third");
            s.overwrite("b.json", &cred("new")).await.unwrap();
            assert_eq!(s.get_fresh::<Cred>("b.json").await.unwrap().unwrap().0.kind, "new");
        }
    }

    /// In a directory an update reads the record, compares it and writes, and holds the lock on `.lock` meanwhile. An
    /// overwrite waits for the lock: between the read and the write of the update, it would be written over.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_overwrite_waits_for_an_update_in_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = two(&dir, Duration::ZERO);
        s.create("a.json", &cred("first")).await.unwrap();
        // as another process holds it during an update
        let lock = std::fs::OpenOptions::new().create(true).append(true).open(dir.path().join(".lock")).unwrap();
        lock.lock().unwrap();
        let overwriting = {
            let s = s.clone();
            tokio::spawn(async move { s.overwrite("a.json", &cred("overwritten")).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!overwriting.is_finished());
        assert_eq!(s.get_fresh::<Cred>("a.json").await.unwrap().unwrap().0.kind, "first");
        drop(lock);
        overwriting.await.unwrap().unwrap();
        assert_eq!(s.get_fresh::<Cred>("a.json").await.unwrap().unwrap().0.kind, "overwritten");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_update_wins_in_memory() {
        let s = Store::memory();
        race(s.clone(), s).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_update_wins_in_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = two(&dir, Duration::from_secs(30));
        race(a, b).await;
    }

    /// The records hold email addresses, the hashes of keys and the encrypted signing key.
    #[test]
    fn directory_created_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let store = dir.path().join("a/store");
        Store::open(&format!("file://{}", store.display()), &[], Duration::ZERO).unwrap();
        assert_eq!(mode(&store), 0o700);
        assert_eq!(mode(&dir.path().join("a")), 0o700);
        // a directory that exists is left as it is
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o750)).unwrap();
        Store::open(&format!("file://{}", shared.display()), &[], Duration::ZERO).unwrap();
        assert_eq!(mode(&shared), 0o750);
    }

    /// An update of a record that was deleted meanwhile, as a revocation does, does not write it back.
    #[tokio::test]
    async fn deleted_record_is_not_written_back() {
        let dir = tempfile::tempdir().unwrap();
        for store in [Store::memory(), two(&dir, Duration::from_secs(30)).0] {
            store.create("a.json", &cred("one")).await.unwrap();
            let (_, version) = store.get_versioned::<Cred>("a.json").await.unwrap().unwrap();
            store.delete("a.json").await.unwrap();
            assert!(matches!(store.update("a.json", &cred("two"), version).await, Err(StoreError::Precondition)));
            assert!(store.get_fresh::<Cred>("a.json").await.unwrap().is_none());
        }
    }

    /// Once the cache is old, one listing says for all the records in use whether they are current: those that are need
    /// no read of their own, and one that another process changed or deleted is not served any longer.
    #[tokio::test]
    async fn one_listing_revalidates_the_cache() {
        let ttl = Duration::from_millis(500);
        let (cached, other) = two_in_memory(ttl);
        let paths = ["a.json", "b.json", "c.json", "d.json"];
        for path in paths {
            other.create(path, &cred("one")).await.unwrap();
        }
        let kind = async |path: &str| cached.get::<Cred>(path).await.unwrap().map(|c| c.kind);
        for path in paths {
            assert_eq!(kind(path).await.as_deref(), Some("one"));
        }
        assert_eq!(cached.reads(), 4);
        tokio::time::sleep(ttl).await;
        for path in paths {
            assert_eq!(kind(path).await.as_deref(), Some("one"));
        }
        assert_eq!(cached.reads(), 5, "one listing");

        let (_, version) = other.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        other.update("a.json", &cred("two"), version).await.unwrap();
        other.delete("b.json").await.unwrap();
        tokio::time::sleep(ttl).await;
        assert_eq!(kind("a.json").await.as_deref(), Some("two"));
        assert_eq!(kind("b.json").await, None);
        assert_eq!((kind("c.json").await.as_deref(), kind("d.json").await.as_deref()), (Some("one"), Some("one")));
        assert_eq!(cached.reads(), 8, "a listing, and a read of each of the two");

        // with one record in use, reading it costs no more than a listing would
        tokio::time::sleep(2 * ttl).await;
        assert_eq!(kind("c.json").await.as_deref(), Some("one"));
        let (_, version) = other.get_fresh::<Cred>("c.json").await.unwrap().unwrap();
        other.update("c.json", &cred("two"), version).await.unwrap();
        assert_eq!(cached.reads(), 9);
        tokio::time::sleep(2 * ttl).await;
        assert_eq!(kind("c.json").await.as_deref(), Some("two"));
        assert_eq!(cached.reads(), 10);
    }

    /// A listing that would take more requests than it saves stops early, and is not tried again for as many records.
    #[tokio::test]
    async fn a_large_store_is_not_listed_for_a_few_records() {
        let ttl = Duration::from_millis(700);
        let (cached, other) = two_in_memory(ttl);
        for i in 0..1100 {
            other.create_marker(&format!("{i:04}")).await.unwrap();
        }
        for path in ["a.json", "b.json"] {
            cached.create(path, &cred("one")).await.unwrap();
        }
        // the first time a listing starts, and stops at the second page; then each record is read by itself
        for reads in [3, 5] {
            tokio::time::sleep(ttl).await;
            for path in ["a.json", "b.json"] {
                assert_eq!(cached.get::<Cred>(path).await.unwrap().unwrap().kind, "one");
            }
            assert_eq!(cached.reads(), reads);
        }
    }

    /// A store of exactly 1,000 objects takes one request to list.
    #[tokio::test]
    async fn a_full_page_is_one_request() {
        let ttl = Duration::from_millis(700);
        let (cached, other) = two_in_memory(ttl);
        for path in ["a.json", "b.json"] {
            cached.create(path, &cred("one")).await.unwrap();
        }
        for i in other.list("").await.unwrap().len()..1000 {
            other.create_marker(&format!("{i:04}")).await.unwrap();
        }
        assert_eq!(other.list("").await.unwrap().len(), 1000);
        tokio::time::sleep(ttl).await;
        for path in ["a.json", "b.json"] {
            assert_eq!(cached.get::<Cred>(path).await.unwrap().unwrap().kind, "one");
        }
        assert_eq!(cached.reads(), 1);
    }

    /// A directory is never listed to learn which cached records are current, because its listing gives a file's
    /// inode, time and size and not a version: each record is read again once the cache is old.
    #[tokio::test]
    async fn a_directory_is_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::from_millis(300);
        let (cached, other) = two(&dir, ttl);
        let paths = ["a.json", "b.json", "c.json", "d.json"];
        for path in paths {
            other.create(path, &cred("one")).await.unwrap();
        }
        for reads in [4, 8] {
            for path in paths {
                assert_eq!(cached.get::<Cred>(path).await.unwrap().unwrap().kind, "one");
            }
            assert_eq!(cached.reads(), reads);
            tokio::time::sleep(ttl).await;
        }
        // a version of the same size, from the other process, is served once the cache is old
        let (_, version) = other.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        other.update("a.json", &cred("two"), version).await.unwrap();
        tokio::time::sleep(ttl).await;
        assert_eq!(cached.get::<Cred>("a.json").await.unwrap().unwrap().kind, "two");
    }

    /// Two writes within one tick of the file system's clock can give a record the same inode, time and size, which is
    /// all that its entity tag has. An update from before them is refused all the same.
    #[tokio::test]
    async fn an_update_compares_what_a_file_holds() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = two(&dir, Duration::from_secs(30));
        store.create("a.json", &cred("one")).await.unwrap();
        let (_, version) = store.get_versioned::<Cred>("a.json").await.unwrap().unwrap();
        assert_eq!(store.reads(), 0);
        let path = dir.path().join("a.json");
        let before = std::fs::metadata(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap().replace("one", "two");
        std::fs::write(&path, &text).unwrap();
        let file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        assert_eq!(file.metadata().unwrap().len(), before.len());
        assert!(matches!(store.update("a.json", &cred("six"), version).await, Err(StoreError::Precondition)));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(store.reads(), 1, "the comparison is a read");
    }

    /// A write in a directory goes on when the request that made it is canceled, and the cache then has what it
    /// wrote, though the record was read in between.
    #[tokio::test]
    async fn a_canceled_write_leaves_no_old_record_in_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (cached, other) = two(&dir, Duration::from_secs(30));
        for path in ["a.json", "b.json"] {
            cached.create(path, &cred("one")).await.unwrap();
        }
        let (_, version) = cached.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        // as another process that is writing
        let lock = std::fs::OpenOptions::new().create(true).append(true).open(dir.path().join(".lock")).unwrap();
        lock.lock().unwrap();
        let (s, t) = (cached.clone(), cached.clone());
        let update = tokio::spawn(async move { s.update("a.json", &cred("two"), version).await });
        let delete = tokio::spawn(async move { t.delete("b.json").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        update.abort();
        delete.abort();
        assert!(update.await.unwrap_err().is_cancelled() && delete.await.unwrap_err().is_cancelled());
        for path in ["a.json", "b.json"] {
            assert_eq!(cached.get::<Cred>(path).await.unwrap().unwrap().kind, "one", "not written yet");
        }
        lock.unlock().unwrap();
        for _ in 0..200 {
            if other.get::<Cred>("b.json").await.unwrap().is_none()
                && other.get::<Cred>("a.json").await.unwrap().unwrap().kind == "two"
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(cached.get::<Cred>("a.json").await.unwrap().unwrap().kind, "two");
        assert!(cached.get::<Cred>("b.json").await.unwrap().is_none());
    }

    /// A key that another process added to a cached record is found at once, and one that is not there is looked for
    /// in the store once in 5 seconds.
    #[tokio::test]
    async fn a_key_added_elsewhere_is_found_in_a_cached_record() {
        let dir = tempfile::tempdir().unwrap();
        let (cached, other) = two(&dir, Duration::from_secs(30));
        other.create("a.json", &cred("one")).await.unwrap();
        let holds =
            async |kind: &str| cached.get_holding::<Cred>("a.json", kind, |c| c.kind == kind).await.unwrap().is_some();
        assert!(holds("one").await);
        let (_, version) = other.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        other.update("a.json", &cred("two"), version).await.unwrap();
        assert!(holds("two").await);
        assert_eq!(cached.reads(), 2);
        assert!(!holds("three").await);
        assert!(!holds("three").await);
        assert_eq!(cached.reads(), 3);
        // without a cache each look reads the store once
        let before = other.reads();
        assert!(other.get_holding::<Cred>("a.json", "x", |c| c.kind == "x").await.unwrap().is_none());
        assert_eq!(other.reads(), before + 1);
    }

    #[tokio::test]
    async fn probe_passes_on_real_stores() {
        Store::memory().probe().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}/sub", dir.path().display());
        Store::open(&url, &[], Duration::from_secs(30)).unwrap().probe().await.unwrap();
    }

    /// The probe fails on a store that cannot be written: here a file is in the place of its directory.
    #[tokio::test]
    async fn probe_fails_on_a_store_that_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        let s = Store::open(&format!("file://{}", sub.display()), &[], Duration::ZERO).unwrap();
        std::fs::remove_dir_all(&sub).unwrap();
        std::fs::write(&sub, "").unwrap();
        s.probe().await.unwrap_err();
    }

    /// The reads of one check take at most the limit together, and a write that follows them has no limit.
    #[tokio::test]
    async fn reads_within_a_limit() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        // nothing is there, which the store says at once, late or never, and a write is accepted
        let slow = axum::Router::new().fallback(|method: axum::http::Method, uri: axum::http::Uri| async move {
            let wait = match uri.path() {
                "/bucket/late" => 1500,
                "/bucket/never" => 3_600_000,
                _ => 0,
            };
            tokio::time::sleep(Duration::from_millis(wait)).await;
            let found = if method == "PUT" { 200 } else { 404 };
            (axum::http::StatusCode::from_u16(found).unwrap(), [("etag", "\"1\"")])
        });
        tokio::spawn(async move { axum::serve(l, slow).await.unwrap() });
        let options = [
            ("endpoint", format!("http://{addr}")),
            ("allow_http", "true".into()),
            ("region", "us-east-1".into()),
            ("access_key_id", "id".into()),
            ("secret_access_key", "secret".into()),
        ];
        let options = options.map(|(name, value)| (name.to_string(), value));
        let s = Store::open("s3://bucket", &options, Duration::ZERO).unwrap();
        let limit = Duration::from_secs(4);
        let limited = s.reads_within(limit);
        assert!(limited.get_fresh::<Cred>("late").await.unwrap().is_none());
        let began = std::time::Instant::now();
        assert!(matches!(limited.get::<Cred>("never").await, Err(StoreError::TimedOut(l)) if l == limit));
        let took = began.elapsed().as_millis();
        assert!((1000..3500).contains(&took), "the first read's time is not taken off: {took} ms");
        assert!(matches!(limited.get_fresh::<Cred>("never").await, Err(StoreError::TimedOut(_))));
        assert!(began.elapsed().as_millis() - took < 1000, "nothing is left for a third read");
        limited.create("late", &Cred::default()).await.unwrap();
        // the next check has the whole limit again
        assert!(s.reads_within(limit).get::<Cred>("late").await.unwrap().is_none());
        assert!(limited.unlimited().get::<Cred>("late").await.unwrap().is_none());
    }

    /// A directory store gets a `.gitignore` that ignores everything in it. It is not a record, and one that is
    /// already there is kept.
    #[tokio::test]
    async fn directory_store_is_ignored_by_git() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}/sub", dir.path().display());
        let ignore = dir.path().join("sub/.gitignore");
        let s = Store::open(&url, &[], Duration::ZERO).unwrap();
        let text = std::fs::read_to_string(&ignore).unwrap();
        assert!(text.lines().any(|l| l == "*"), "{text:?}");
        s.probe().await.unwrap();
        s.create("cred/token/a.json", &Cred::default()).await.unwrap();
        // records are listed by their directory, and the .gitignore is in none of them
        assert_eq!(s.list("cred").await.unwrap().len(), 1);

        std::fs::write(&ignore, "keys/\n").unwrap();
        Store::open(&url, &[], Duration::ZERO).unwrap();
        assert_eq!(std::fs::read_to_string(&ignore).unwrap(), "keys/\n");
    }

    /// A record that this instance wrote is read from the cache, with the version that an update needs. An update
    /// that is refused empties the cache, so the next read gives the record as it is.
    #[tokio::test]
    async fn own_write_is_cached_with_its_version() {
        let s = Store::memory();
        s.create("a.json", &cred("one")).await.unwrap();
        let (first, old) = s.get_versioned::<Cred>("a.json").await.unwrap().unwrap();
        assert_eq!((first.kind.as_str(), s.reads()), ("one", 0));
        s.update("a.json", &cred("two"), old.clone()).await.unwrap();
        assert_eq!((s.get::<Cred>("a.json").await.unwrap().unwrap().kind.as_str(), s.reads()), ("two", 0));
        assert!(matches!(s.update("a.json", &cred("three"), old).await, Err(StoreError::Precondition)));
        assert_eq!((s.get::<Cred>("a.json").await.unwrap().unwrap().kind.as_str(), s.reads()), ("two", 1));
        s.delete("a.json").await.unwrap();
        assert!(s.get::<Cred>("a.json").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cache_and_invalidation() {
        let s = Store::memory();
        assert!(s.get::<Cred>("a.json").await.unwrap().is_none());
        s.create("a.json", &cred("x")).await.unwrap();
        assert_eq!(s.get::<Cred>("a.json").await.unwrap().unwrap().kind, "x", "own write clears the missing entry");
        assert!(matches!(s.create("a.json", &Cred::default()).await, Err(StoreError::AlreadyExists)));
        s.delete("a.json").await.unwrap();
        assert!(s.get::<Cred>("a.json").await.unwrap().is_none());
        s.delete("a.json").await.unwrap();
    }

    #[tokio::test]
    async fn cache_serves_until_ttl() {
        // like two instances, or the CLI and a server
        let dir = tempfile::tempdir().unwrap();
        let (cached, other) = two(&dir, Duration::from_millis(300));
        other.create("a.json", &cred("one")).await.unwrap();
        assert_eq!(cached.get::<Cred>("a.json").await.unwrap().unwrap().kind, "one");
        let (_, version) = other.get_fresh::<Cred>("a.json").await.unwrap().unwrap();
        other.update("a.json", &cred("two"), version).await.unwrap();
        assert_eq!(cached.get::<Cred>("a.json").await.unwrap().unwrap().kind, "one", "served from the cache");
        assert_eq!(other.get::<Cred>("a.json").await.unwrap().unwrap().kind, "two", "no cache at 0s");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(cached.get::<Cred>("a.json").await.unwrap().unwrap().kind, "two");
    }

    #[tokio::test]
    async fn stale_update_refused() {
        let s = Store::memory();
        s.create("u.json", &Cred::default()).await.unwrap();
        let (_, v) = s.get_fresh::<Cred>("u.json").await.unwrap().unwrap();
        s.update("u.json", &cred("a"), v.clone()).await.unwrap();
        assert!(matches!(s.update("u.json", &Cred::default(), v).await, Err(StoreError::Precondition)));
    }

    #[tokio::test]
    async fn list() {
        let s = Store::memory();
        s.create_marker("index/u1/token/a").await.unwrap();
        s.create_marker("index/u1/session/b").await.unwrap();
        s.create_marker("index/u2/token/c").await.unwrap();
        assert_eq!(s.list("index/u1").await.unwrap(), vec!["index/u1/session/b", "index/u1/token/a"]);
    }
}

/// `nauth::gateway::manage`: users, tokens and sessions, and `nauth::reset`.
mod ops {
    use std::sync::Arc;
    use std::time::Duration;

    use nauth::admin::admins::{Access, Admin, ID_KIND};
    use nauth::admin::signing::PrivateKey;
    use nauth::crypto::Secrets;
    use nauth::gateway::credentials;
    use nauth::gateway::keys::Kind;
    use nauth::gateway::manage::*;
    use nauth::gateway::model::{GRANT_KIND, TOKEN_KIND, TOKENS, Token, index_path};
    use nauth::reset::{SecretReset, reset_secret};
    use nauth::store::Store;

    use crate::common::{
        admins, id_of, issue, limits, new_app, new_invitation, new_link, new_token, new_user, tokens_of,
    };

    fn ops() -> Ops {
        Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()))
    }

    /// A rotation with a `lifetimes.cache` longer than the time can count keeps the old key for ever. The sum of the
    /// times was not checked, and gave a time in the past in a release build.
    #[tokio::test]
    async fn a_rotation_with_an_endless_cache_keeps_the_old_key() {
        let o = ops();
        let first = o.rotate_signing_keys(Duration::from_secs(60), Duration::MAX).await.unwrap();
        let second = o.rotate_signing_keys(Duration::from_secs(60), Duration::MAX).await.unwrap();
        let keys =
            o.store.get_fresh::<nauth::gateway::model::SigningKeys>("signing-keys.json").await.unwrap().unwrap().0;
        let retire = |kid: &str| keys.keys.iter().find(|k| k.kid == kid).unwrap().retire_after;
        assert_eq!((retire(&first), retire(&second)), (Some(i64::MAX), None));
    }

    /// A user has at most `MAX_GRANTS` grants. A consent that would make one more first deletes a marker whose grant is
    /// gone, then a grant that no longer works for the user, then the oldest, and deletes nothing below the limit.
    #[tokio::test]
    async fn a_user_has_at_most_a_hundred_grants() {
        use nauth::gateway::model::{Grant, Held, MAX_GRANTS};
        let o = ops();
        let user = o.create_user(new_user("ada@example.com")).await.unwrap();
        let app = new_app(&o, "app").await.client_id;
        let at = nauth::clock::now();
        // a grant with one refresh token: `works` says whether that has expired, and `created` orders the grants
        let put = async |created: i64, revocations: u64, works: bool| {
            let id = o.secrets.new_id(GRANT_KIND).unwrap();
            let expires = Some(if works { at + 3600 } else { at - 1 });
            let refresh = Held { hash: "x".into(), created, expires, sign_in: None };
            let grant = Grant {
                id: id.clone(),
                client_id: app.clone(),
                user_id: user.id.clone(),
                user_record: user.record.clone(),
                revocations,
                created,
                refresh: Some(("r".into(), refresh)),
                ..Grant::default()
            };
            o.store.create(&Grant::path(&id), &grant).await.unwrap();
            o.store.create_marker(&index_path(&user.id, GRANT_KIND, &id)).await.unwrap();
            id
        };
        let consent = || credentials::Consent {
            user_id: user.id.clone(),
            user_record: user.record.clone(),
            revocations: user.revocations,
            client_id: app.clone(),
            redirect_uri: "https://app.example/cb".into(),
            code_challenge: "c".into(),
            resource: None,
        };
        let grant = async || {
            credentials::start_grant(&o, consent(), Duration::from_secs(60)).await.unwrap();
        };
        let has = async |id: &str| o.store.get_fresh::<Grant>(&Grant::path(id)).await.unwrap().is_some();
        let markers = async || o.store.list(index_path(&user.id, GRANT_KIND, "").trim_end_matches('/')).await;

        let oldest = put(10, user.revocations, true).await;
        let second = put(11, user.revocations, true).await;
        // older than `oldest`, which does not save them
        let expired = put(5, user.revocations, false).await;
        let ended = put(4, user.revocations + 1, true).await;
        let gone = index_path(&user.id, GRANT_KIND, &o.secrets.new_id(GRANT_KIND).unwrap());
        o.store.create_marker(&gone).await.unwrap();
        for i in 0..MAX_GRANTS - 6 {
            put(100 + i64::try_from(i).unwrap(), user.revocations, true).await;
        }
        assert_eq!(markers().await.unwrap().len(), MAX_GRANTS - 1);

        grant().await;
        assert_eq!(markers().await.unwrap().len(), MAX_GRANTS, "room for one more, so nothing is deleted");
        assert!(markers().await.unwrap().contains(&gone));
        grant().await;
        assert!(!markers().await.unwrap().contains(&gone), "the marker of no grant goes first");
        assert!(has(&ended).await && has(&expired).await);
        grant().await;
        assert!(!has(&ended).await && has(&expired).await, "then the older of the two that do not work");
        grant().await;
        assert!(!has(&expired).await && has(&oldest).await);
        grant().await;
        assert!(!has(&oldest).await && has(&second).await, "then the oldest that works");
        assert_eq!(markers().await.unwrap().len(), MAX_GRANTS);
    }

    /// After `NAUTH_SECRET` is lost, `reset_secret` under a new one deletes every admin, app, credential and signing
    /// key and keeps the users, who have the same ids under either secret. It changes nothing without
    /// `confirm`, and refuses under the secret that wrote the store.
    #[tokio::test]
    async fn reset_secret_keeps_the_users() {
        let old = ops();
        let ada = old.create_user(new_user("ada@example.com")).await.unwrap();
        let off = old.create_user(new_user("off@example.com")).await.unwrap();
        let off = old.set_active(&off.id, false).await.unwrap();
        let invitation = new_invitation(&old, 1).await;
        let session = issue(&old, Kind::Session, &ada.id, "", Some(Duration::from_secs(60))).await;
        new_token(&old, &id_of("ada@example.com")).await;
        new_app(&old, "app").await;
        admins(&old).add("root", Access::ReadWrite, PrivateKey::generate().unwrap().public()).await.unwrap();
        let minute = Duration::from_secs(60);
        nauth::gateway::identity::rotate(&old.store, &old.secrets, minute, minute).await.unwrap();
        // tokens of a sign-in, which only the old secret opens
        let link =
            nauth::gateway::model::ProviderLink { sealed: "sealed".into(), checked: 1, refused: false, rotating: None };
        let linked = link.clone();
        old.update_user(&ada.id, move |u| {
            u.link = Some(linked);
            u.github_orgs = Some(vec!["acme".into()]);
            Ok(())
        })
        .await
        .unwrap();
        let before = old.store.list("").await.unwrap();

        // under the secret that wrote the store there is nothing to reset, with or without `confirm`
        for confirm in [false, true] {
            let e = reset_secret(&old, confirm).await.unwrap_err();
            assert!(matches!(&e, OpError::Conflict(m) if m.ends_with("there is nothing to reset")), "{e}");
        }
        assert_eq!(old.store.list("").await.unwrap(), before);

        let secret = format!("{}-another", nauth::cli::TEST_SECRET);
        let o = Ops::new(old.store.clone(), Arc::new(Secrets::new(&secret).unwrap()));
        // the path of a user's record has no key in it
        assert_eq!(o.current_user(&id_of("ada@example.com")).await.unwrap().id, ada.id);
        let want = SecretReset { done: false, users: 2, credentials: 3, admins: 1, apps: 1, signing_keys: 1 };
        assert_eq!(reset_secret(&o, false).await.unwrap(), want);
        assert_eq!(o.store.list("").await.unwrap(), before);
        assert_eq!(o.current_user(&ada.id).await.unwrap().link, Some(link));

        assert_eq!(reset_secret(&o, true).await.unwrap(), SecretReset { done: true, ..want });
        for prefix in ["tokens", "index", "apps", "admins", "grants", "invitations"] {
            assert_eq!(o.store.list(prefix).await.unwrap(), Vec::<String>::new(), "{prefix}");
        }
        assert!(o.store.get_fresh::<nauth::gateway::model::SigningKeys>("signing-keys.json").await.unwrap().is_none());
        assert!(o.current_user(&ada.id).await.unwrap().sessions.is_empty());
        assert!(credentials::session(&old, &session, true).await.unwrap().is_none());
        let key = nauth::gateway::keys::Key::parse(&invitation.key).unwrap();
        assert!(!credentials::is_open_invitation(&o, &key).await.unwrap());
        // the users are as they were
        let found = o.current_user(&id_of("ada@example.com")).await.unwrap();
        assert_eq!((found.id.as_str(), found.active), (ada.id.as_str(), true));
        // apart from the provider's tokens: ada counts as someone who has not signed in
        assert_eq!((found.link, found.github_orgs), (None, None));
        let found = o.current_user(&id_of("off@example.com")).await.unwrap();
        assert_eq!((found.id.as_str(), found.active), (off.id.as_str(), false));

        // a second run has nothing to delete; once the new secret has made something, a run is refused
        let again = SecretReset { done: true, users: 2, ..SecretReset::default() };
        assert_eq!(reset_secret(&o, true).await.unwrap(), again);
        new_token(&o, &id_of("ada@example.com")).await;
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(o.store.list("tokens").await.unwrap().len(), 1);
    }

    /// `update_user_retrying` makes its change again on the record another writer left, and gives up with the
    /// conflict after three tries.
    #[tokio::test(flavor = "multi_thread")]
    async fn update_user_retrying_makes_the_change_on_the_newer_record() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let o = ops();
        let ada = o.create_user(new_user("ada@example.com")).await.unwrap();
        // another writer changes the record between this one's read and its write, `times` times
        let interfere = |times: usize, calls: &AtomicUsize| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            if call < times {
                let (other, id) = (o.clone(), ada.id.clone());
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(other.update_user(&id, move |u| {
                        u.name = Some(format!("other {call}"));
                        Ok(())
                    }))
                })
                .unwrap();
            }
        };
        let calls = AtomicUsize::new(0);
        let done = o
            .update_user_retrying(&ada.id, |u| {
                interfere(2, &calls);
                u.picture = Some("mine".into());
            })
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!((done.name.as_deref(), done.picture.as_deref()), (Some("other 1"), Some("mine")));

        let calls = AtomicUsize::new(0);
        let lost = o
            .update_user_retrying(&ada.id, |u| {
                interfere(usize::MAX, &calls);
                u.picture = Some("never".into());
            })
            .await;
        assert!(matches!(lost, Err(OpError::Conflict(_))), "{lost:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        assert_eq!(o.current_user(&ada.id).await.unwrap().picture.as_deref(), Some("mine"));
    }

    /// Each kind of record made under this secret is enough for `reset_secret` to refuse.
    #[tokio::test]
    async fn reset_secret_refuses_each_kind_of_record() {
        let minute = Duration::from_secs(60);
        let other = |o: &Ops| {
            let secret = format!("{}-another", nauth::cli::TEST_SECRET);
            Ops::new(o.store.clone(), Arc::new(Secrets::new(&secret).unwrap()))
        };
        let o = ops();
        new_app(&o, "app").await;
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), false).await.unwrap().apps, 1);
        let o = ops();
        admins(&o).add("root", Access::ReadOnly, PrivateKey::generate().unwrap().public()).await.unwrap();
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), false).await.unwrap().admins, 1);
        let o = ops();
        nauth::gateway::identity::rotate(&o.store, &o.secrets, minute, minute).await.unwrap();
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), false).await.unwrap().signing_keys, 1);

        let o = ops();
        new_invitation(&o, 1).await;
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), false).await.unwrap().credentials, 1);
        for kind in [Kind::Token, Kind::Link] {
            let o = ops();
            issue(&o, kind, "u", "", None).await;
            assert!(reset_secret(&o, true).await.is_err());
            assert_eq!(reset_secret(&other(&o), false).await.unwrap().credentials, 1);
        }
        // a session is in its user's record
        let o = ops();
        let id = o.create_user(new_user("ada@example.com")).await.unwrap().id;
        issue(&o, Kind::Session, &id, "", None).await;
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), true).await.unwrap().credentials, 1);
        assert!(o.current_user(&id).await.unwrap().sessions.is_empty(), "though the user has no provider");
        // nor are a provider's tokens kept for a user with no session
        let o = ops();
        let id = o.create_user(new_user("ada@example.com")).await.unwrap().id;
        o.update_user_retrying(&id, |u| {
            u.link = Some(nauth::gateway::model::ProviderLink::default());
        })
        .await
        .unwrap();
        assert!(reset_secret(&other(&o), true).await.unwrap().done);
        assert!(o.current_user(&id).await.unwrap().link.is_none());
        // an OAuth grant has a record of its own
        let o = ops();
        issue(&o, Kind::Code, "u", "", None).await;
        assert!(reset_secret(&o, true).await.is_err());
        assert_eq!(reset_secret(&other(&o), false).await.unwrap().credentials, 1);
        // an empty store has nothing to refuse for
        assert_eq!(reset_secret(&ops(), true).await.unwrap(), SecretReset { done: true, ..SecretReset::default() });
    }

    /// A user is created with a provider's id and with nothing else, once.
    #[tokio::test]
    async fn ids_of_new_users() {
        let o = ops();
        let u = o.create_user(new_user("ada@example.com")).await.unwrap();
        assert_eq!((u.id.as_str(), u.email.as_str()), ("google:ada.example.com", "ada@example.com"));
        assert!(matches!(o.create_user(new_user("ada@example.com")).await, Err(OpError::Conflict(_))));
        // two users can have one address: an address is only information
        let github = NewUser { id: "github:1".into(), ..new_user("ada@example.com") };
        assert_eq!(o.create_user(github).await.unwrap().email, u.email);
        for bad in
            ["", "ada", "ada@example.com", "github:ada", "github:01", "google:", "0192f0c1-2d3e-7a4b-8c5d-6e7f8091a2b3"]
        {
            let made = o.create_user(NewUser { id: bad.into(), ..new_user("x@example.com") }).await;
            assert!(matches!(made, Err(OpError::Invalid(_))), "{bad}");
            assert!(matches!(o.current_user(bad).await, Err(OpError::Invalid(_))), "{bad}");
        }
        assert!(matches!(o.current_user("github:2").await, Err(OpError::NotFound(_))));
        assert_eq!(o.list_users().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn concurrent_creation_one_wins() {
        let o = ops();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let o = o.clone();
                tokio::spawn(async move { o.create_user(new_user("race@example.com")).await.is_ok() })
            })
            .collect();
        let mut wins = 0;
        for t in tasks {
            wins += usize::from(t.await.unwrap());
        }
        assert_eq!(wins, 1);
    }

    /// An address has one form whatever its case. Only an ASCII letter has another case here: Unicode has pairs that
    /// are different addresses.
    #[test]
    fn addresses() {
        assert_eq!(normalize_email(" Ada@Example.com ").unwrap(), "ada@example.com");
        for bad in ["", "ada", "@x.com", "a@b", "a b@c.com", "a@@b.com", "a@.com", "github:1"] {
            assert!(matches!(normalize_email(bad), Err(OpError::Invalid(_))), "{bad}");
        }
        assert_ne!(normalize_email("\u{e9}ric@x.com").unwrap(), normalize_email("\u{c9}ric@x.com").unwrap());
        assert_ne!(normalize_email("kate@y.com").unwrap(), normalize_email("\u{212a}ate@y.com").unwrap());
    }

    /// A store with users of an earlier version is refused, by `reset_secret` too, and nothing in it is changed.
    #[tokio::test]
    async fn users_of_an_earlier_version_are_refused() {
        let o = ops();
        o.create_user(new_user("ada@example.com")).await.unwrap();
        o.check_users().await.unwrap();
        let old = serde_json::json!({"id": "0192f0c1-2d3e-7a4b-8c5d-6e7f8091a2b3", "email": "bob@example.com",
            "active": true, "revocations": 0, "created": 0, "updated": 0});
        o.store.create("users/0192f0c1-2d3e-7a4b-8c5d-6e7f8091a2b3.json", &old).await.unwrap();
        let before = o.store.list("").await.unwrap();
        for refused in [o.check_users().await.err(), reset_secret(&o, true).await.err()] {
            let Some(OpError::Conflict(why)) = refused else { panic!("{refused:?}") };
            assert!(why.starts_with("the store has 1 users that an earlier version of nauth made"), "{why}");
        }
        assert_eq!(o.store.list("").await.unwrap(), before);
    }

    #[tokio::test]
    async fn revoking_sessions_takes_codes_and_leaves_tokens_and_links() {
        let o = ops();
        let u = o.create_user(new_user("ada@example.com")).await.unwrap();
        let app = new_app(&o, "app").await.client_id;
        let hour = Some(Duration::from_hours(1));
        let session = issue(&o, Kind::Session, &u.id, "", hour).await;
        let mut grants = Vec::new();
        for kind in [Kind::Access, Kind::Refresh, Kind::Code] {
            grants.push(issue(&o, kind, &u.id, &app, hour).await);
        }
        let kept = [new_token(&o, &u.id).await.token.id, new_link(&o, &u.id, "/x").await.token.id];
        assert_eq!(o.revoke_sessions(&id_of("ada@example.com")).await.unwrap(), 4);
        assert_eq!(o.store.list("grants").await.unwrap(), Vec::<String>::new());
        assert!(credentials::session(&o, &session, false).await.unwrap().is_none());
        assert!(credentials::access(&o, &grants[0], false).await.unwrap().is_none());
        let session = issue(&o, Kind::Session, &u.id, "", hour).await;
        assert_eq!(credentials::session(&o, &session, false).await.unwrap().unwrap().0.id, u.id);
        assert_eq!(o.revoke_sessions(&u.id).await.unwrap(), 1);
        assert!(credentials::session(&o, &session, false).await.unwrap().is_none());
        for id in &kept {
            assert!(o.store.get_fresh::<Token>(&Token::path(id)).await.unwrap().is_some());
        }
        assert_eq!(o.revoke_sessions(&u.id).await.unwrap(), 0);
        assert!(matches!(o.revoke_sessions(&id_of("nobody@example.com")).await, Err(OpError::NotFound(_))));
    }

    /// The list of a user's sessions and grants says whose each is and when it was made and expires. It leaves out a
    /// grant that has expired, and one that was ended but whose record is still there.
    #[tokio::test]
    async fn sessions_are_listed_with_their_times() {
        let o = ops();
        let u = o.create_user(new_user("ada@example.com")).await.unwrap();
        let app = new_app(&o, "app").await.client_id;
        let hour = Some(Duration::from_hours(1));
        let start = nauth::clock::now();
        // a grant issued after others were ended has the user's present number, so it works
        issue(&o, Kind::Refresh, &u.id, &app, hour).await;
        o.update_user_retrying(&u.id, nauth::gateway::model::User::end_sessions).await.unwrap();
        assert!(o.sessions(&u.id).await.unwrap().is_empty(), "ended");
        issue(&o, Kind::Refresh, &u.id, &app, Some(Duration::ZERO)).await;
        assert!(o.sessions(&u.id).await.unwrap().is_empty(), "expired");
        issue(&o, Kind::Session, &u.id, &app, hour).await;
        issue(&o, Kind::Refresh, &u.id, &app, hour).await;
        let listed = o.sessions(&u.id).await.unwrap();
        let end = nauth::clock::now();
        let mut kinds: Vec<&str> = listed.iter().map(|c| c.kind).collect();
        kinds.sort_unstable();
        assert_eq!(kinds, ["grant", "session"]);
        for c in listed {
            assert_eq!(&c.user_id, &u.id, "{}", c.kind);
            assert!((start..=end).contains(&c.created), "{}", c.kind);
            assert!((start + 3600..=end + 3600).contains(&c.expires.unwrap()), "{}", c.kind);
        }
    }

    /// A key that never expires, and one whose lifetime overflows, are both valid for ever.
    #[tokio::test]
    async fn a_huge_lifetime_does_not_wrap_to_the_past() {
        let o = ops();
        let k = issue(&o, Kind::Token, "u", "", Some(Duration::from_secs(u64::MAX))).await;
        let rec = o.store.get_fresh::<Token>(&k.path()).await.unwrap().unwrap().0;
        assert_eq!(rec.expires, Some(i64::MAX));
        assert!(!rec.expired(nauth::clock::now()));
    }

    /// A link created with no lifetime works for an hour, or for `lifetimes.link_max` when that is shorter.
    #[tokio::test]
    async fn default_link_lifetime() {
        let o = ops();
        o.create_user(new_user("a@b.com")).await.unwrap();
        for (max, secs) in [(Duration::from_hours(24), 3600), (Duration::from_mins(30), 1800)] {
            let link = NewToken { link: Some("/doc"), ..NewToken::default() };
            let limits = TokenLimits { link_max: max, ..limits() };
            let made = o.create_token(&id_of("a@b.com"), link, &limits).await.unwrap().token;
            assert_eq!(made.expires, Some(made.created + secs));
        }
    }

    /// The parts of a listing, by number and by the id they start after. A part reads only its own records.
    #[tokio::test]
    async fn listings_in_parts() {
        // without a cache, so that each record is a read of the store
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&format!("file://{}", dir.path().display()), &[], Duration::ZERO).unwrap();
        let o = Ops::new(store, Arc::new(Secrets::new(&"s".repeat(40)).unwrap()));
        let mut emails = Vec::new();
        for i in 0..7 {
            emails.push(format!("u{i}@b.com"));
            o.create_user(new_user(&emails[i])).await.unwrap();
        }
        // the records are in the order of the hashes that name them
        let key = |email: &String| nauth::gateway::user_id::store_key(&id_of(email));
        emails.sort_by_key(key);
        let page = |limit, page| Listing { limit, start: Start::Page(page) };
        let of = |p: &Page<nauth::gateway::model::User>| p.items.iter().map(|u| u.email.clone()).collect::<Vec<_>>();
        for (number, from, to, more) in [(1, 0, 3, true), (2, 3, 6, true), (3, 6, 7, false), (4, 7, 7, false)] {
            let before = o.store.reads();
            let p = o.page_of_users(&page(3, number)).await.unwrap();
            assert_eq!((of(&p), p.page, p.pages), (emails[from..to].to_vec(), Some(number), Some(3)), "{number}");
            assert_eq!(p.next, more.then(|| key(&p.items.last().unwrap().email)), "{number}");
            assert_eq!(o.store.reads() - before, 1 + (to - from) as u64, "one listing and the records of the page");
        }
        // exactly full, and nothing at all
        let p = o.page_of_users(&page(7, 1)).await.unwrap();
        assert_eq!((p.items.len(), p.pages, p.next), (7, Some(1), None));
        let p = o.list_tokens(None, &Listing::default()).await.unwrap();
        assert_eq!((p.items.len(), p.page, p.pages, p.next), (0, Some(1), Some(1), None));

        // a record that is deleted between two parts makes neither it nor another one come up twice or be left out
        let after = |id: &str| Listing { limit: 3, start: Start::After(id.to_string()) };
        let first = o.page_of_users(&after("")).await.unwrap();
        assert_eq!((of(&first), first.page, first.pages), (emails[..3].to_vec(), None, None));
        o.delete_user(&first.items[0].id).await.unwrap();
        o.delete_user(&first.items[2].id).await.unwrap();
        let second = o.page_of_users(&after(&first.next.unwrap())).await.unwrap();
        assert_eq!(of(&second), emails[3..6]);
        let last = o.page_of_users(&after(&second.next.unwrap())).await.unwrap();
        assert_eq!((of(&last), last.next), (emails[6..].to_vec(), None));
    }

    /// A listing leaves out a token whose record is gone, and writes nothing. The sweep deletes the marker.
    #[tokio::test]
    async fn a_listing_writes_nothing() {
        let o = ops();
        let u = o.create_user(new_user("a@b.com")).await.unwrap();
        let (gone, kept) = (new_token(&o, &u.id).await.token.id, new_token(&o, &u.id).await.token.id);
        o.store.delete(&Token::path(&gone)).await.unwrap();
        let code = issue(&o, Kind::Code, &u.id, "", None).await;
        let of_grant = index_path(&u.id, GRANT_KIND, code.owner());
        let ids = tokens_of(&o, Some(&u.id)).await.into_iter().map(|t| t.id).collect::<Vec<_>>();
        assert_eq!(ids, std::slice::from_ref(&kept));
        assert_eq!(o.store.list("index").await.unwrap().len(), 3);
        // not a marker written today, whose record may be one that this listing did not see
        nauth::gateway::sweep::sweep(&o, nauth::clock::now(), 86400).await.unwrap();
        assert_eq!(o.store.list("index").await.unwrap().len(), 3);
        nauth::gateway::sweep::sweep(&o, nauth::clock::now(), 0).await.unwrap();
        let kept = index_path(&u.id, TOKEN_KIND, &kept);
        assert_eq!(o.store.list("index").await.unwrap(), [of_grant, kept.clone()]);
        // and that of a grant
        o.store.delete(&code.path()).await.unwrap();
        nauth::gateway::sweep::sweep(&o, nauth::clock::now(), 0).await.unwrap();
        assert_eq!(o.store.list("index").await.unwrap(), [kept]);
    }

    /// Creates, finds and removes admins, whose records are apart from everything of the gateway side.
    #[tokio::test]
    async fn admins_by_name_or_id() {
        let o = ops();
        let (all, key) = (admins(&o), PrivateKey::generate().unwrap());
        let ops_admin = all.add(" ops ", Access::ReadWrite, key.public()).await.unwrap();
        assert_eq!(ops_admin.name, "ops");
        assert!(matches!(all.add("ops", Access::ReadOnly, key.public()).await, Err(OpError::Conflict(_))));
        assert!(matches!(all.add(" ", Access::ReadOnly, key.public()).await, Err(OpError::Invalid(_))));
        let other = all.add("other", Access::ReadOnly, key.public()).await.unwrap();
        assert_eq!(all.list().await.unwrap().iter().map(|a| a.access).collect::<Vec<_>>().len(), 2);
        assert_eq!(all.remove("ops").await.unwrap().id, ops_admin.id);
        assert!(matches!(all.remove("ops").await, Err(OpError::NotFound(_))));
        assert_eq!(all.remove(&other.id).await.unwrap().name, "other");
        // two that were added at the same time: the name does not say which, and the id does
        let twin = all.add("twin", Access::ReadOnly, key.public()).await.unwrap();
        let id = o.secrets.new_id(ID_KIND).unwrap();
        o.store.create(&Admin::path(&id), &Admin { id: id.clone(), ..twin.clone() }).await.unwrap();
        let e = all.remove("twin").await.unwrap_err();
        assert!(matches!(&e, OpError::Conflict(why) if why.contains(&id) && why.contains(&twin.id)), "{e:?}");
        assert_eq!(all.list().await.unwrap().len(), 2);
        assert_eq!(all.remove(&id).await.unwrap().id, id);
        assert_eq!(all.remove("twin").await.unwrap().id, twin.id);
        assert_eq!(o.store.list("").await.unwrap(), Vec::<String>::new());
    }

    /// Deactivating a user gives the record a new `record` and deletes their tokens. A token whose record is left does
    /// not work when the user is active again, and no list shows it. A second deactivation, and the activation, leave
    /// `record` as it is.
    #[tokio::test]
    async fn a_deactivation_ends_the_tokens_for_good() {
        let o = ops();
        let u = o.create_user(new_user("a@b.com")).await.unwrap();
        let left = issue(&o, Kind::Token, &u.id, "", None).await;
        let kept = o.store.get_fresh::<Token>(&left.path()).await.unwrap().unwrap().0;
        assert_eq!(tokens_of(&o, None).await.len(), 1);
        // the record in the cache says that the token works, and the store is not asked
        let reads = o.store.reads();
        assert!(!o.is_left_over(&u.id, &u.record).await.unwrap() && o.store.reads() == reads);

        let off = o.set_active(&id_of("a@b.com"), false).await.unwrap();
        assert!(!off.active && off.record != u.record);
        assert_eq!(o.store.list(TOKENS).await.unwrap(), Vec::<String>::new());
        assert_eq!(o.store.list("index").await.unwrap(), Vec::<String>::new());
        // as if the deletion had failed
        o.store.create(&left.path(), &kept).await.unwrap();
        o.store.create_marker(&index_path(&u.id, TOKEN_KIND, &left.id)).await.unwrap();

        assert_eq!(o.set_active(&u.id, false).await.unwrap().record, off.record);
        let on = o.set_active(&u.id, true).await.unwrap();
        assert!(on.active && on.record == off.record);
        assert_eq!(o.set_active(&u.id, true).await.unwrap().record, off.record);
        assert_eq!(o.store.list(TOKENS).await.unwrap().len(), 1, "only a deactivation deletes tokens");
        // the record in the cache says that it does not, which the store has to confirm
        let reads = o.store.reads();
        assert!(o.is_left_over(&u.id, &u.record).await.unwrap() && o.store.reads() == reads + 1);
        assert_eq!((tokens_of(&o, None).await.len(), tokens_of(&o, Some(&u.id)).await.len()), (0, 0));
        let new = new_token(&o, &u.id).await.token.id;
        let listed = |tokens: Vec<TokenInfo>| tokens.into_iter().map(|t| t.id).collect::<Vec<_>>();
        assert_eq!(listed(tokens_of(&o, None).await), std::slice::from_ref(&new));
        assert_eq!(listed(tokens_of(&o, Some(&u.id)).await), [new]);
        assert!(matches!(o.set_active(&id_of("b@b.com"), true).await, Err(OpError::NotFound(_))));
        assert!(matches!(o.set_active("a@b.com", false).await, Err(OpError::Invalid(_))));
    }

    /// An instance whose cache still has a user who was deleted elsewhere changes nothing for that user, and creates no
    /// token. The same goes for one who was deactivated elsewhere.
    #[tokio::test]
    async fn a_user_in_the_cache_is_read_again_before_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let open = |ttl| {
            let store = Store::open(&format!("file://{}", dir.path().display()), &[], ttl).unwrap();
            Ops::new(store, Arc::new(Secrets::new(&"s".repeat(40)).unwrap()))
        };
        let (server, other) = (open(Duration::from_hours(1)), open(Duration::ZERO));
        let token = || NewToken { name: Some("ci"), ..NewToken::default() };
        let cached = async |id: &str| server.store.get::<User>(&User::path(id)).await.unwrap();
        let u = server.create_user(new_user("a@b.com")).await.unwrap();
        assert!(cached(&u.id).await.unwrap().active);
        other.set_active(&u.id, false).await.unwrap();
        assert!(cached(&u.id).await.unwrap().active, "the cache has the old record");
        assert!(matches!(server.create_token(&id_of("a@b.com"), token(), &limits()).await, Err(OpError::Invalid(_))));

        let u = server.create_user(new_user("b@b.com")).await.unwrap();
        assert!(cached(&u.id).await.is_some());
        other.delete_user(&u.id).await.unwrap();
        assert!(cached(&u.id).await.is_some(), "the cache has the old record");
        assert!(matches!(server.current_user(&id_of("b@b.com")).await, Err(OpError::NotFound(_))));
        assert!(matches!(server.set_active(&id_of("b@b.com"), false).await, Err(OpError::NotFound(_))));
        assert!(matches!(server.create_token(&id_of("b@b.com"), token(), &limits()).await, Err(OpError::NotFound(_))));
        assert_eq!(other.list_users().await.unwrap().len(), 1);
    }

    /// No change of a user changes the id, or the value that says which record of that id it is.
    #[tokio::test]
    async fn an_id_cannot_be_changed() {
        let o = ops();
        let a = o.create_user(new_user("a@example.com")).await.unwrap();
        let changed = o.update_user(&a.id, |u| {
            u.id = "github:1".into();
            u.record = "another".into();
            u.email = "b@example.com".into();
            Ok(())
        });
        let changed = changed.await.unwrap();
        assert_eq!((&changed.id, &changed.record), (&a.id, &a.record));
        assert_eq!(changed.email, "b@example.com");
        assert_eq!(o.current_user(&a.id).await.unwrap(), changed);
        assert_eq!(o.store.list("users").await.unwrap().len(), 1);
    }

    /// Tokens and links are made, listed and revoked by the same functions.
    #[tokio::test]
    async fn tokens_and_links() {
        let o = ops();
        let u = o.create_user(new_user("a@b.com")).await.unwrap();
        let (token, link) = (new_token(&o, &id_of("a@b.com")).await, new_link(&o, &id_of("a@b.com"), "/doc").await);
        assert!(token.key.starts_with("nauth_token_") && link.key.starts_with("nauth_link_"));
        assert_eq!((token.token.expires, token.token.paths.as_slice()), (None, &["/*".to_string()][..]));
        assert_eq!(link.token.paths, ["/doc"]);
        for user in [None, Some(u.id.as_str())] {
            let mut ids: Vec<String> = tokens_of(&o, user).await.into_iter().map(|t| t.id).collect();
            ids.sort();
            let mut want = vec![token.token.id.clone(), link.token.id.clone()];
            want.sort();
            assert_eq!(ids, want, "{user:?}");
        }
        o.create_user(new_user("c@b.com")).await.unwrap();
        assert!(tokens_of(&o, Some(&id_of("c@b.com"))).await.is_empty());
        for id in [&token.token.id, &link.token.id] {
            assert_eq!((o.revoke_token(id).await.unwrap(), o.revoke_token(id).await.unwrap()), (true, false));
        }
        assert_eq!([o.store.list("tokens").await.unwrap(), o.store.list("index").await.unwrap()].concat().len(), 0);
        // the id of a session or a grant is no token's
        let session = issue(&o, Kind::Session, &u.id, "", None).await;
        let access = issue(&o, Kind::Access, &u.id, "", None).await;
        assert!(!o.revoke_token(&session.id).await.unwrap() && !o.revoke_token(access.owner()).await.unwrap());
        o.set_active(&u.id, false).await.unwrap();
        for new in [
            NewToken { name: Some("ci"), ..NewToken::default() },
            NewToken { link: Some("/doc"), ..NewToken::default() },
        ] {
            let made = o.create_token(&id_of("a@b.com"), new, &limits()).await;
            assert!(matches!(made, Err(OpError::Invalid(_))), "the user is not active");
        }
    }

    /// The rules for a new token: its name, its paths, the page of a link, its lifetime and its data.
    #[tokio::test]
    async fn token_rules() {
        let o = ops();
        o.create_user(new_user("a@b.com")).await.unwrap();
        let paths = |paths: &[&str]| Some(paths.iter().map(ToString::to_string).collect::<Vec<_>>());
        let token = || NewToken { name: Some("ci"), ..NewToken::default() };
        let link = |page| NewToken { link: Some(page), ..NewToken::default() };
        let json = |length: usize| Some(serde_json::Value::String("x".repeat(length - 2)));
        let day = Duration::from_hours(24);
        let long = format!("/{}", "x".repeat(4096 - 5));
        for (what, new) in [
            ("a name, trimmed", NewToken { name: Some(" ci "), ..token() }),
            ("some paths", NewToken { paths: paths(&["/a", "/b/*"]), ..token() }),
            ("every path", NewToken { paths: paths(&["/*"]), ..token() }),
            ("4 KiB of paths", NewToken { paths: paths(&[&long]), ..token() }),
            ("no end", NewToken { ttl: Some(day * 1000), ..token() }),
            ("a page", link("/doc")),
            ("the site", link("/")),
            ("a page and more", NewToken { paths: paths(&["/doc", "/img/*"]), ..link("/doc") }),
            ("a directory with its page", NewToken { paths: paths(&["/docs/*"]), ..link("/docs/a") }),
            ("a page with a *", NewToken { paths: paths(&["/docs/*"]), ..link("/docs/*") }),
            ("the longest lifetime", NewToken { ttl: Some(day), ..link("/doc") }),
            ("4 KiB of data", NewToken { data: json(4096), ..link("/doc") }),
        ] {
            let made = o.create_token(&id_of("a@b.com"), new, &limits()).await;
            assert!(made.is_ok(), "{what}: {made:?}");
        }
        let longer = format!("{long}x");
        for (what, new) in [
            ("no name", NewToken { name: None, ..token() }),
            ("a blank name", NewToken { name: Some(" "), ..token() }),
            ("data", NewToken { data: json(4), ..token() }),
            ("no paths", NewToken { paths: paths(&[]), ..token() }),
            ("no paths of a link", NewToken { paths: paths(&[]), ..link("/doc") }),
            ("no slash", NewToken { paths: paths(&["a"]), ..token() }),
            ("a * in the middle", NewToken { paths: paths(&["/a*/b"]), ..token() }),
            ("one bad of two", NewToken { paths: paths(&["/a", "/../b"]), ..token() }),
            ("nauth's sign-in", NewToken { paths: paths(&["/auth/login"]), ..token() }),
            ("all of nauth's", NewToken { paths: paths(&["/auth/*"]), ..token() }),
            ("nauth's admin API", NewToken { paths: paths(&["/x", "/auth/admin/*"]), ..token() }),
            ("the JWKS", NewToken { paths: paths(&["/.well-known/jwks.json"]), ..token() }),
            ("too many paths", NewToken { paths: paths(&[&longer]), ..token() }),
            ("nauth's page", link("/auth/login")),
            ("a page that is not its path", NewToken { paths: paths(&["/a", "/doc/*"]), ..link("/b") }),
            ("a page that needs decoding", NewToken { paths: paths(&["/a b"]), ..link("/a%20b") }),
            ("a page with a * alone", link("/docs/*")),
            ("a query", link("/doc?x=1")),
            ("a fragment", link("/doc#top")),
            ("an empty query", link("/doc?")),
            ("dots", link("/a/../b")),
            ("a second too long", NewToken { ttl: Some(day + Duration::from_secs(1)), ..link("/doc") }),
            ("no time at all", NewToken { ttl: Some(Duration::ZERO), ..link("/doc") }),
            ("too much data", NewToken { data: json(4097), ..link("/doc") }),
        ] {
            let made = o.create_token(&id_of("a@b.com"), new, &limits()).await;
            assert!(matches!(made, Err(OpError::Invalid(_))), "{what}: {made:?}");
        }
        assert_eq!(tokens_of(&o, None).await.len(), 12);
    }

    /// What nauth does most often costs few requests to the store, each of which is paid for.
    #[tokio::test]
    async fn requests_to_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let open = |ttl| {
            let store = Store::open(&format!("file://{}", dir.path().display()), &[], ttl).unwrap();
            Ops::new(store, Arc::new(Secrets::new(&"s".repeat(40)).unwrap()))
        };
        let (server, other) = (open(Duration::from_hours(1)), open(Duration::ZERO));
        let app = new_app(&other, "app").await.client_id;
        let mut sessions = Vec::new();
        for i in 0..3 {
            let id = other.create_user(new_user(&format!("u{i}@b.com"))).await.unwrap().id;
            sessions.push(issue(&other, Kind::Session, &id, "", None).await);
            issue(&other, Kind::Access, &id, &app, None).await;
        }
        let token = new_token(&other, &id_of("u0@b.com")).await;
        let key = nauth::gateway::keys::Key::parse(&token.key).unwrap();
        // a session is one record, and a token two: its own and the user's. The next requests read nothing.
        for first in [1, 0] {
            let before = server.store.reads();
            assert!(credentials::session(&server, &sessions[0], false).await.unwrap().is_some());
            assert_eq!(server.store.reads() - before, first);
            let before = server.store.reads();
            assert!(credentials::token(&server, &key, false).await.unwrap().is_some());
            assert_eq!(server.store.reads() - before, first);
        }
        // a page of everyone's sessions: two listings, the page's users and grants, and each app once
        let before = server.store.reads();
        let page = server.all_sessions(&Listing { limit: 2, ..Listing::default() }).await.unwrap();
        assert_eq!((page.items.len(), page.pages), (4, Some(2)));
        assert_eq!(server.store.reads() - before, 2 + 2 + 2 + 1);
    }

    #[tokio::test]
    async fn deactivating_revokes_tokens() {
        let o = ops();
        let u = o.create_user(new_user("a@example.com")).await.unwrap();
        new_token(&o, &u.id).await;
        new_link(&o, &u.id, "/x").await;
        assert_eq!(tokens_of(&o, Some(&u.id)).await.len(), 2);
        issue(&o, Kind::Refresh, &u.id, "", None).await;
        assert_eq!(o.store.list("grants").await.unwrap().len(), 1);
        o.update_user(&u.id, |u| {
            u.active = false;
            Ok(())
        })
        .await
        .unwrap();
        assert!(tokens_of(&o, Some(&u.id)).await.is_empty());
        assert!(tokens_of(&o, None).await.is_empty());
        assert_eq!(o.store.list("grants").await.unwrap(), Vec::<String>::new());
    }

    /// A user who is created again has the same id and another record. Keys that were made while the first was being
    /// deleted are not listed as theirs, and the sweep deletes them and nothing else.
    #[tokio::test]
    async fn a_user_who_is_created_again_has_nothing_of_the_first() {
        let o = ops();
        let first = o.create_user(new_user("a@example.com")).await.unwrap();
        new_token(&o, &first.id).await;
        o.delete_user(&first.id).await.unwrap();
        let path = nauth::gateway::model::User::path(&first.id);
        assert_eq!(o.store.list("").await.unwrap(), [path.as_str()]);
        // a token and a grant that were made while the user was being deleted
        issue(&o, Kind::Token, &first.id, "", None).await;
        issue(&o, Kind::Refresh, &first.id, "", None).await;
        let again = crate::common::create_again(&o, new_user("a@example.com")).await;
        assert_eq!(again.id, first.id);
        assert_ne!(again.record, first.record);
        assert_eq!(tokens_of(&o, Some(&again.id)).await.len(), 0);
        let app = new_app(&o, "app").await.client_id;
        let token = new_token(&o, &again.id).await.token.id;
        issue(&o, Kind::Refresh, &again.id, &app, None).await;
        let sweep = async || nauth::gateway::sweep::sweep(&o, nauth::clock::now(), 0).await.unwrap().keys;
        assert_eq!((sweep().await, sweep().await), (2, 0));
        let left: Vec<_> = tokens_of(&o, None).await.into_iter().map(|t| t.id).collect();
        assert_eq!((left, o.sessions(&again.id).await.unwrap().len()), (vec![token], 1));
        // those of a user who is deleted and does not come back go too
        o.delete_user(&again.id).await.unwrap();
        issue(&o, Kind::Token, &first.id, "", None).await;
        assert_eq!((sweep().await, tokens_of(&o, None).await.len()), (1, 0));
    }

    #[tokio::test]
    async fn user_changes_and_their_keys() {
        let o = ops();
        let u = o.create_user(new_user("a@b.com")).await.unwrap();
        let laptop = NewToken { name: Some(" laptop "), ..NewToken::default() };
        o.create_token(&id_of("a@b.com"), laptop, &limits()).await.unwrap();
        assert_eq!(tokens_of(&o, Some(&id_of("a@b.com"))).await[0].name.as_deref(), Some("laptop"));
        // an edit that leaves the user active revokes nothing
        o.update_user(&u.id, |u| {
            u.name = Some("A".into());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(tokens_of(&o, Some(&id_of("a@b.com"))).await.len(), 1);
        issue(&o, Kind::Session, &u.id, "", None).await;
        // the session is in the user's record, and the token has one of its own
        assert_eq!(o.current_user(&u.id).await.unwrap().sessions.len(), 1);
        // deactivating deletes the token, and its marker
        o.set_active(&u.id, false).await.unwrap();
        assert_eq!(o.store.list("index").await.unwrap(), Vec::<String>::new());
        assert_eq!(o.store.list(nauth::gateway::model::TOKENS).await.unwrap(), Vec::<String>::new());
        // the person can be a user again
        o.delete_user(&u.id).await.unwrap();
        crate::common::create_again(&o, new_user("a@b.com")).await;
    }

    /// What is left of a deleted user says nothing about the person, is no user anywhere, and is what a sign-in must
    /// have read to create the user again.
    #[tokio::test]
    async fn what_is_left_of_a_deleted_user() {
        let o = ops();
        let new = || new_user("ada@example.com");
        let ada = o.create_user(new()).await.unwrap();
        issue(&o, Kind::Session, &ada.id, "", None).await;
        o.delete_user(&ada.id).await.unwrap();
        let path = nauth::gateway::model::User::path(&ada.id);
        let read = async || o.store.get_fresh::<nauth::gateway::model::User>(&path).await.unwrap().unwrap();
        let (left, version) = read().await;
        let text = serde_json::to_string(&left).unwrap();
        assert!(left.deleted && !left.active && !text.contains("ada") && !text.contains("google"), "{text}");

        assert!(matches!(o.current_user(&ada.id).await, Err(OpError::NotFound(_))));
        assert!(matches!(o.update_user(&ada.id, |_| Ok(())).await, Err(OpError::NotFound(_))));
        assert!(matches!(o.set_active(&ada.id, true).await, Err(OpError::NotFound(_))));
        assert!(matches!(o.delete_user(&ada.id).await, Err(OpError::NotFound(_))));
        assert_eq!(o.list_users().await.unwrap(), vec![]);
        assert_eq!(o.page_of_users(&Listing::default()).await.unwrap().items, vec![]);
        assert_eq!(o.all_sessions(&Listing::default()).await.unwrap().items.len(), 0);

        // a sign-in that saw no user before the first was created
        assert!(matches!(o.create_user(new()).await, Err(OpError::Conflict(_))));
        let again = crate::common::create_again(&o, new()).await;
        o.delete_user(&ada.id).await.unwrap();
        // one that saw the first deletion, and not the second
        let late = nauth::gateway::manage::NewUser { replaces: Some(version.clone()), ..new() };
        assert!(matches!(o.create_user(late).await, Err(OpError::Conflict(_))));
        assert_ne!(read().await.1, version);
        assert_ne!(again.record, ada.record);
    }
}

/// `nauth::gateway::sweep`: the periodic sweep.
mod sweep {
    use std::time::Duration;

    use nauth::clock::now;
    use nauth::gateway::keys::Kind;
    use nauth::gateway::manage::Ops;
    use std::sync::Arc;

    use nauth::crypto::Secrets;
    use nauth::gateway::model::{APP_KIND, APP_PREFIX, App, SigningKeys, Token, index_prefix};
    use nauth::gateway::sweep::*;
    use nauth::store::Store;

    use crate::common::issue;

    #[tokio::test]
    async fn removes_only_what_has_expired() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let u = ops.create_user(crate::common::new_user("a@b.com")).await.unwrap();
        issue(&ops, Kind::Link, &u.id, "", Some(Duration::from_secs(10))).await;
        // a grant goes when each of its keys is used or expired
        issue(&ops, Kind::Code, &u.id, "", Some(Duration::from_secs(10))).await;
        issue(&ops, Kind::Refresh, &u.id, "", Some(Duration::from_secs(60))).await;
        let forever = issue(&ops, Kind::Token, &u.id, "", None).await;
        assert_eq!(sweep(&ops, now(), 0).await.unwrap(), Swept::default());
        let s = sweep(&ops, now() + 11, 0).await.unwrap();
        assert_eq!(s.keys, 2);
        // a record written in the last day is left for the next sweep
        assert_eq!(sweep(&ops, now() + 61, 86400).await.unwrap(), Swept::default());
        assert_eq!(ops.store.list("grants").await.unwrap().len(), 1);
        assert!(ops.store.get::<Token>(&forever.path()).await.unwrap().is_some());
        // the index markers went with the record
        assert_eq!(ops.store.list(&index_prefix(&nauth::gateway::user_id::store_key(&u.id))).await.unwrap().len(), 2);
    }

    /// The store may be in a bucket or a directory that something else writes to also. Of these, only a marker of
    /// nauth's own kinds that names nothing is deleted.
    #[tokio::test]
    async fn keeps_what_nauth_did_not_write() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let foreign = ["clients/acme.csv", "cred/db.txt", "index/a/page", "index/u/session/d", "keys/app.pem", "x"];
        for path in foreign.iter().chain(&["index/u/grant/gone", "index/u/token/gone"]) {
            ops.store.create(path, &"not a record").await.unwrap();
        }
        sweep(&ops, now(), 0).await.unwrap();
        assert_eq!(ops.store.list("").await.unwrap(), foreign);
    }

    #[tokio::test]
    async fn removes_stale_registrations() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let t = now();
        let mk = |last: Option<i64>| App {
            client_id: format!("{APP_PREFIX}{}", ops.secrets.new_id(APP_KIND).unwrap()),
            name: "x".into(),
            redirect_uris: vec![],
            created: t,
            last_token_expires: last,
        };
        for app in [mk(None), mk(Some(t + 3600))] {
            ops.store.create(&App::path(&app.client_id).unwrap(), &app).await.unwrap();
        }
        // a day unused, and 30 days after the last token expired
        let (unused, idle) = (86_400, 2_592_000);
        assert_eq!(sweep(&ops, t + unused, 0).await.unwrap().apps, 0);
        assert_eq!(sweep(&ops, t + unused + 1, 0).await.unwrap().apps, 1);
        assert_eq!(sweep(&ops, t + 3600 + idle, 0).await.unwrap().apps, 0);
        assert_eq!(sweep(&ops, t + 3600 + idle + 1, 0).await.unwrap().apps, 1);
    }

    /// `run` first sweeps between 60 and 315 seconds after it starts, and returns when `stop` is canceled. Of several
    /// instances one sweeps, and none again on the same day. The clock is paused, so the sleeps take no real time.
    #[tokio::test(start_paused = true)]
    async fn run_sweeps_once_a_day_until_stopped() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        // a signing key whose time has passed, which each sweep removes
        let old =
            serde_json::json!({"kid": "k", "created": 1, "private_sealed": "", "n": "", "e": "", "retire_after": 2});
        let old = serde_json::json!({"keys": [old]});
        ops.store.create(SigningKeys::PATH, &old).await.unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let first = tokio::spawn(run(ops.clone(), stop.clone()));
        let read = async || ops.store.get_fresh::<SigningKeys>(SigningKeys::PATH).await.unwrap().unwrap();
        let there = async || !read().await.0.keys.is_empty();
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert!(there().await, "swept before the first minute");
        tokio::time::sleep(Duration::from_secs(257)).await;
        assert!(!there().await, "not swept");

        ops.store.update(SigningKeys::PATH, &old, read().await.1).await.unwrap();
        // the claim tells the time of the last sweep
        let swept = async |ago: i64| {
            let (_, version) = ops.store.get_fresh::<serde_json::Value>(CLAIM).await.unwrap().unwrap();
            ops.store.update(CLAIM, &serde_json::json!({"at": now() - ago}), version).await.unwrap();
        };
        swept(22 * 3600).await;
        let second = tokio::spawn(run(ops.clone(), stop.clone()));
        tokio::time::sleep(Duration::from_secs(400)).await;
        assert!(there().await, "swept twice in a day");
        swept(86400).await;
        tokio::time::sleep(Duration::from_hours(24)).await;
        assert!(!there().await, "not swept on the next day");
        stop.cancel();
        first.await.unwrap();
        second.await.unwrap();
    }
}
