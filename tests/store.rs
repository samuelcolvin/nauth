//! The object store, the operations on users, credentials and clients, and the sweep, with no nauth running.
//!
//! They are here and not in the modules they test because they call aws-lc and need a tokio runtime, neither of
//! which miri can run, and `make miri` runs only the tests in `src`.

/// The public half of a new key, for a client that has one.
fn public_key() -> nauth::gateway::model::PublicKey {
    nauth::admin::assertion::PrivateKey::generate().unwrap().public()
}

/// `nauth::store`: conditional writes and the read cache.
mod store {
    use std::time::Duration;

    use nauth::gateway::model::Cred;
    use nauth::store::*;

    fn cred(kind: &str) -> Cred {
        Cred { kind: kind.into(), ..Cred::default() }
    }

    /// Two handles on one directory, as two processes have. The first caches records for `cache`, the second not.
    fn two(dir: &tempfile::TempDir, cache: Duration) -> (Store, Store) {
        let url = format!("file://{}", dir.path().display());
        (Store::open(&url, &[], cache).unwrap(), Store::open(&url, &[], Duration::ZERO).unwrap())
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
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::from_millis(500);
        let (cached, other) = two(&dir, ttl);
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
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::from_millis(700);
        let (cached, _) = two(&dir, ttl);
        for i in 0..1100 {
            std::fs::write(dir.path().join(format!("{i:04}")), "").unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        let ttl = Duration::from_millis(700);
        let (cached, other) = two(&dir, ttl);
        for path in ["a.json", "b.json"] {
            cached.create(path, &cred("one")).await.unwrap();
        }
        for i in other.list("").await.unwrap().len()..1000 {
            std::fs::write(dir.path().join(format!("{i:04}")), "").unwrap();
        }
        assert_eq!(other.list("").await.unwrap().len(), 1000);
        tokio::time::sleep(ttl).await;
        for path in ["a.json", "b.json"] {
            assert_eq!(cached.get::<Cred>(path).await.unwrap().unwrap().kind, "one");
        }
        assert_eq!(cached.reads(), 1);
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
        s.create("a.json", &Cred { kind: "x".into(), ..Cred::default() }).await.unwrap();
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
        s.update("u.json", &Cred { kind: "a".into(), ..Cred::default() }, v.clone()).await.unwrap();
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

/// `nauth::gateway::manage`: users, credentials and clients.
mod ops {
    use std::sync::Arc;
    use std::time::Duration;

    use nauth::crypto::Secrets;
    use nauth::gateway::keys::{Key, Kind};
    use nauth::gateway::manage::*;
    use nauth::gateway::model::{ClientKind, Cred};
    use nauth::store::Store;

    fn ops() -> Ops {
        Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()))
    }

    fn new(email: &str) -> NewUser {
        NewUser { email: email.into(), active: true, ..NewUser::default() }
    }

    /// After `NAUTH_SECRET` is lost, `reset_secret` under a new one deletes every credential, client and signing
    /// key and keeps the users, who are found by email under either secret. It changes nothing without
    /// `confirm`, and refuses under the secret that wrote the store.
    #[tokio::test]
    async fn reset_secret_keeps_the_users() {
        let old = ops();
        let ada = old.create_user(new("ada@example.com")).await.unwrap();
        let off = old.create_user(NewUser { email: "off@example.com".into(), ..NewUser::default() }).await.unwrap();
        let cred = Cred { user_id: Some(ada.id.clone()), ..Cred::default() };
        let session = old.issue(Kind::Session, cred, Some(Duration::from_secs(60))).await.unwrap();
        old.create_cred("ada@example.com", NewCred::Token { name: "ci", ttl: None }).await.unwrap();
        old.create_key_client(ClientKind::Admin, "root", vec![], crate::public_key()).await.unwrap();
        let minute = Duration::from_secs(60);
        nauth::gateway::identity::rotate(&old.store, &old.secrets, minute, minute).await.unwrap();
        // tokens of a sign-in, which only the old secret opens
        let link =
            nauth::gateway::model::ProviderLink { sealed: "sealed".into(), checked: 1, refused: true, rotating: None };
        let linked = link.clone();
        old.update_user(&ada.id, move |u| {
            u.providers.insert("google".into(), linked);
            Ok(())
        })
        .await
        .unwrap();
        let before = old.store.list("").await.unwrap();

        // under the secret that wrote the store there is nothing to reset, with or without `confirm`
        for confirm in [false, true] {
            let e = old.reset_secret(confirm).await.unwrap_err();
            assert!(matches!(&e, OpError::Conflict(m) if m.ends_with("there is nothing to reset")), "{e}");
        }
        assert_eq!(old.store.list("").await.unwrap(), before);

        let secret = format!("{}-another", nauth::cli::TEST_SECRET);
        let o = Ops::new(old.store.clone(), Arc::new(Secrets::new(&secret).unwrap()));
        // the email index has no key in it
        assert_eq!(o.user_by_email("ada@example.com").await.unwrap().unwrap().id, ada.id);
        let want = SecretReset { done: false, users: 2, credentials: 2, clients: 1, signing_keys: 1 };
        assert_eq!(o.reset_secret(false).await.unwrap(), want);
        assert_eq!(o.store.list("").await.unwrap(), before);
        assert_eq!(o.user(&ada.id).await.unwrap().unwrap().providers["google"], link);

        assert_eq!(o.reset_secret(true).await.unwrap(), SecretReset { done: true, ..want });
        for prefix in ["cred", "index", "clients", "grants"] {
            assert_eq!(o.store.list(prefix).await.unwrap(), Vec::<String>::new(), "{prefix}");
        }
        assert_eq!(o.store.list("emails").await.unwrap().len(), 2);
        assert!(o.store.get_fresh::<nauth::gateway::model::SigningKeys>("signing-keys.json").await.unwrap().is_none());
        assert!(o.user(&ada.id).await.unwrap().unwrap().sessions.is_empty());
        assert!(old.presented(&session, true).await.unwrap().is_none());
        // the users are as they were
        let found = o.user_by_email("ada@example.com").await.unwrap().unwrap();
        assert_eq!((found.id.as_str(), found.active), (ada.id.as_str(), true));
        // apart from the provider's tokens: ada counts as someone who has not signed in
        assert!(found.providers.is_empty());
        let found = o.user_by_email("off@example.com").await.unwrap().unwrap();
        assert_eq!((found.id.as_str(), found.active), (off.id.as_str(), false));

        // a second run has nothing to delete; once the new secret has made something, a run is refused
        let again = SecretReset { done: true, users: 2, credentials: 0, clients: 0, signing_keys: 0 };
        assert_eq!(o.reset_secret(true).await.unwrap(), again);
        o.create_cred("ada@example.com", NewCred::Token { name: "ci", ttl: None }).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(o.store.list("cred").await.unwrap().len(), 1);
    }

    /// `update_user_retrying` makes its change again on the record another writer left, and gives up with the
    /// conflict after three tries.
    #[tokio::test(flavor = "multi_thread")]
    async fn update_user_retrying_makes_the_change_on_the_newer_record() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let o = ops();
        let ada = o.create_user(new("ada@example.com")).await.unwrap();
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
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(o.user(&ada.id).await.unwrap().unwrap().picture.as_deref(), Some("mine"));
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
        o.create_client("svc", vec![]).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(other(&o).reset_secret(false).await.unwrap().clients, 1);
        let o = ops();
        nauth::gateway::identity::rotate(&o.store, &o.secrets, minute, minute).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(other(&o).reset_secret(false).await.unwrap().signing_keys, 1);
        let o = ops();
        o.issue(Kind::Link, Cred::default(), None).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(other(&o).reset_secret(false).await.unwrap().credentials, 1);
        // a session is in its user's record
        let o = ops();
        let id = o.create_user(new("ada@example.com")).await.unwrap().id;
        o.issue(Kind::Session, Cred { user_id: Some(id.clone()), ..Cred::default() }, None).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(other(&o).reset_secret(true).await.unwrap().credentials, 1);
        assert!(o.user(&id).await.unwrap().unwrap().sessions.is_empty(), "though the user has no provider");
        // nor are a provider's tokens kept for a user with no session
        let o = ops();
        let id = o.create_user(new("ada@example.com")).await.unwrap().id;
        o.update_user_retrying(&id, |u| {
            u.providers.insert("google".into(), nauth::gateway::model::ProviderLink::default());
        })
        .await
        .unwrap();
        assert!(other(&o).reset_secret(true).await.unwrap().done);
        assert!(o.user(&id).await.unwrap().unwrap().providers.is_empty());
        // an OAuth grant has a record of its own
        let o = ops();
        o.issue(Kind::Code, Cred::default(), None).await.unwrap();
        assert!(o.reset_secret(true).await.is_err());
        assert_eq!(other(&o).reset_secret(false).await.unwrap().credentials, 1);
        // an empty store has nothing to refuse for
        assert_eq!(ops().reset_secret(true).await.unwrap(), SecretReset { done: true, ..SecretReset::default() });
    }

    #[tokio::test]
    async fn email_unique_and_normalized() {
        let o = ops();
        let u = o.create_user(new(" Ada@Example.com ")).await.unwrap();
        assert_eq!(u.email, "ada@example.com");
        assert!(matches!(o.create_user(new("ada@example.com")).await, Err(OpError::Conflict(_))));
        assert_eq!(o.find_user("ADA@example.com").await.unwrap().id, u.id);
        assert_eq!(o.find_user(&u.id).await.unwrap().email, u.email);
        for bad in ["", "ada", "@x.com", "a@b", "a b@c.com", "a@@b.com", "a@.com"] {
            assert!(o.create_user(new(bad)).await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn concurrent_creation_one_wins() {
        let o = ops();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let o = o.clone();
                tokio::spawn(async move { o.create_user(new("race@example.com")).await.is_ok() })
            })
            .collect();
        let mut wins = 0;
        for t in tasks {
            wins += usize::from(t.await.unwrap());
        }
        assert_eq!(wins, 1);
    }

    /// Each caller writes its user record and then tries for the index entry. The losers delete their records.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_creation_leaves_one_user() {
        for _ in 0..20 {
            let o = ops();
            let tasks: Vec<_> = (0..8)
                .map(|_| {
                    let o = o.clone();
                    tokio::spawn(async move { o.create_user(new("race@example.com")).await.ok() })
                })
                .collect();
            let mut made = Vec::new();
            for t in tasks {
                made.extend(t.await.unwrap());
            }
            assert_eq!(made.len(), 1);
            assert_eq!(o.list_users().await.unwrap().len(), 1, "a loser's record was left behind");
            assert_eq!(o.find_user("race@example.com").await.unwrap().id, made[0].id);
        }
    }

    /// The email index hashes the normalized address. Lowercasing it again by Unicode rules gave these pairs one
    /// index entry, and the second user took it from the first.
    #[tokio::test]
    async fn addresses_that_differ_outside_ascii_are_separate_users() {
        let o = ops();
        for (a, b) in [("\u{e9}ric@x.com", "\u{c9}ric@x.com"), ("kate@y.com", "\u{212a}ate@y.com")] {
            let first = o.create_user(new(a)).await.unwrap();
            let second = o.create_user(new(b)).await.unwrap();
            assert_ne!(first.id, second.id);
            assert_eq!(o.find_user(a).await.unwrap().id, first.id);
            assert_eq!(o.find_user(b).await.unwrap().id, second.id);
            assert!(matches!(o.create_user(new(a)).await, Err(OpError::Conflict(_))));
        }
    }

    #[tokio::test]
    async fn index_entry_of_a_missing_user_is_taken_over() {
        let o = ops();
        let gone = o.create_user(new("ada@example.com")).await.unwrap();
        // a deletion that stopped after the record: the index entry is left
        o.store.delete(&nauth::gateway::model::User::path(&gone.id)).await.unwrap();
        assert!(o.user_by_email("ada@example.com").await.unwrap().is_none());
        let again = o.create_user(new("ada@example.com")).await.unwrap();
        assert_ne!(again.id, gone.id);
        assert_eq!(o.find_user("ada@example.com").await.unwrap().id, again.id);
    }

    /// `update_user` writes the new address's index entry before the user record. Until the record is written the
    /// entry names a user with another address, and it is still that user's.
    #[tokio::test]
    async fn index_entry_of_a_user_changing_address_is_kept() {
        let o = ops();
        let ada = o.create_user(new("ada@example.com")).await.unwrap();
        let entry = nauth::gateway::model::EmailIndex { user_id: ada.id.clone() };
        let index = nauth::gateway::model::EmailIndex::path(&nauth::crypto::email_index("new@example.com"));
        o.store.create(&index, &entry).await.unwrap();
        assert!(matches!(o.create_user(new("new@example.com")).await, Err(OpError::Conflict(_))));
        assert_eq!(o.list_users().await.unwrap().len(), 1, "the refused user's record was removed");
        let kept = o.store.get_fresh::<nauth::gateway::model::EmailIndex>(&index).await.unwrap().unwrap().0;
        assert_eq!(kept.user_id, ada.id);
    }

    #[tokio::test]
    async fn revoking_sessions_takes_codes_and_leaves_tokens_and_links() {
        let o = ops();
        let u = o.create_user(new("ada@example.com")).await.unwrap();
        let client = o.create_client("svc", vec![]).await.unwrap().record.client_id;
        let cred = || Cred { user_id: Some(u.id.clone()), client_id: Some(client.clone()), ..Cred::default() };
        let hour = Some(Duration::from_hours(1));
        let mut gone = Vec::new();
        for kind in [Kind::Session, Kind::Access, Kind::Refresh, Kind::Code] {
            gone.push(o.issue(kind, cred(), hour).await.unwrap());
        }
        let kept =
            [o.issue(Kind::Token, cred(), None).await.unwrap(), o.issue(Kind::Link, cred(), hour).await.unwrap()];
        assert_eq!(o.revoke_sessions("ada@example.com").await.unwrap(), 4);
        assert_eq!(o.store.list("grants").await.unwrap(), Vec::<String>::new());
        let session = o.issue(Kind::Session, cred(), hour).await.unwrap();
        assert_eq!(o.presented(&session, false).await.unwrap().unwrap().cred.user_id.as_deref(), Some(u.id.as_str()));
        assert_eq!(o.revoke_sessions(&u.id).await.unwrap(), 1);
        for k in &gone {
            assert!(o.presented(k, false).await.unwrap().is_none(), "{}", k.kind);
        }
        for k in &kept {
            assert!(o.store.get_fresh::<Cred>(&k.path()).await.unwrap().is_some(), "{}", k.kind);
        }
        assert_eq!(o.revoke_sessions(&u.id).await.unwrap(), 0);
        assert!(matches!(o.revoke_sessions("nobody@example.com").await, Err(OpError::NotFound(_))));
    }

    /// The list of a user's sessions and grants says whose each is and when it was made and expires. It leaves out a
    /// grant that has expired, and one that was ended but whose record is still there.
    #[tokio::test]
    async fn sessions_are_listed_with_their_times() {
        let o = ops();
        let u = o.create_user(new("ada@example.com")).await.unwrap();
        let client = o.create_client("svc", vec![]).await.unwrap().record.client_id;
        let cred = || Cred { user_id: Some(u.id.clone()), client_id: Some(client.clone()), ..Cred::default() };
        let hour = Some(Duration::from_hours(1));
        let start = nauth::gateway::model::now();
        // a grant issued after others were ended has the user's present number, so it works
        o.issue(Kind::Refresh, cred(), hour).await.unwrap();
        o.update_user_retrying(&u.id, nauth::gateway::model::User::end_sessions).await.unwrap();
        assert!(o.sessions(&u.id).await.unwrap().is_empty(), "ended");
        o.issue(Kind::Refresh, cred(), Some(Duration::ZERO)).await.unwrap();
        assert!(o.sessions(&u.id).await.unwrap().is_empty(), "expired");
        o.issue(Kind::Session, cred(), hour).await.unwrap();
        o.issue(Kind::Refresh, cred(), hour).await.unwrap();
        let listed = o.sessions(&u.id).await.unwrap();
        let end = nauth::gateway::model::now();
        let mut kinds: Vec<&str> = listed.iter().map(|c| c.kind.as_str()).collect();
        kinds.sort_unstable();
        assert_eq!(kinds, ["grant", "session"]);
        for c in listed {
            assert_eq!(c.user_id.as_deref(), Some(u.id.as_str()), "{}", c.kind);
            assert!((start..=end).contains(&c.created), "{}", c.kind);
            assert!((start + 3600..=end + 3600).contains(&c.expires.unwrap()), "{}", c.kind);
        }
    }

    /// A key that never expires, and one whose lifetime overflows, are both valid for ever.
    #[tokio::test]
    async fn a_huge_lifetime_does_not_wrap_to_the_past() {
        let o = ops();
        let k = o.issue(Kind::Token, Cred::default(), Some(Duration::from_secs(u64::MAX))).await.unwrap();
        let rec = o.store.get_fresh::<Cred>(&k.path()).await.unwrap().unwrap().0;
        assert_eq!(rec.expires, Some(i64::MAX));
        assert!(!rec.expired(nauth::gateway::model::now()));
    }

    /// A link created with no lifetime works for an hour, or for `lifetimes.link_max` when that is shorter.
    #[tokio::test]
    async fn default_link_lifetime() {
        let o = ops();
        o.create_user(new("a@b.com")).await.unwrap();
        let paths = nauth::config::Paths::default();
        for (max, secs) in [(Duration::from_hours(24), 3600), (Duration::from_mins(30), 1800)] {
            let link =
                NewLink { path: "/doc", prefix: false, methods: vec![], data: None, ttl: None, max, paths: &paths };
            let made = o.create_cred("a@b.com", NewCred::Link(link)).await.unwrap().record;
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
            o.create_user(new(&emails[i])).await.unwrap();
        }
        let page = |limit, page| Listing { limit, start: Start::Page(page) };
        let of = |p: &Page<nauth::gateway::model::User>| p.items.iter().map(|u| u.email.clone()).collect::<Vec<_>>();
        for (number, from, to, more) in [(1, 0, 3, true), (2, 3, 6, true), (3, 6, 7, false), (4, 7, 7, false)] {
            let before = o.store.reads();
            let p = o.page_of_users(&page(3, number)).await.unwrap();
            assert_eq!((of(&p), p.page, p.pages), (emails[from..to].to_vec(), Some(number), Some(3)), "{number}");
            assert_eq!(p.next, more.then(|| p.items.last().unwrap().id.clone()), "{number}");
            assert_eq!(o.store.reads() - before, 1 + (to - from) as u64, "one listing and the records of the page");
        }
        // exactly full, and nothing at all
        let p = o.page_of_users(&page(7, 1)).await.unwrap();
        assert_eq!((p.items.len(), p.pages, p.next), (7, Some(1), None));
        let p = o.page_of_clients(&Listing::default()).await.unwrap();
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

    /// The marker of a token whose record is gone is deleted when the user's tokens are listed.
    #[tokio::test]
    async fn a_listing_tidies_the_index() {
        let o = ops();
        let u = o.create_user(new("a@b.com")).await.unwrap();
        let mut ids = Vec::new();
        for name in ["gone", "kept"] {
            ids.push(o.create_cred("a@b.com", NewCred::Token { name, ttl: None }).await.unwrap().record.id);
        }
        o.store.delete(&nauth::gateway::keys::record_path(Kind::Token, &ids[0])).await.unwrap();
        let listed = o.list_creds(Kind::Token, Some(&u.id), &Listing::default()).await.unwrap().items;
        assert_eq!(listed.iter().map(|c| &c.id).collect::<Vec<_>>(), [&ids[1]]);
        let kept = nauth::gateway::model::index_path(&u.id, Kind::Token, &ids[1]);
        assert_eq!(o.store.list("index").await.unwrap(), [kept]);
    }

    /// Admins are not among the clients, and a record that cannot be read fails the listing.
    #[tokio::test]
    async fn listing_of_clients() {
        let o = ops();
        o.create_key_client(ClientKind::Admin, "ops", vec![], crate::public_key()).await.unwrap();
        let svc = o.create_client("svc", vec![]).await.unwrap().record.client_id;
        let ids = |p: Page<nauth::gateway::model::Client>| p.items.into_iter().map(|c| c.client_id).collect::<Vec<_>>();
        assert_eq!(ids(o.page_of_clients(&Listing::default()).await.unwrap()), [svc]);
        o.store.create("clients/x.json", &"not a client").await.unwrap();
        assert!(o.page_of_clients(&Listing::default()).await.is_err());
    }

    /// A deactivation that stopped after it wrote the user's record leaves their tokens, which must not work again:
    /// deactivating again deletes them, and so does activating.
    #[tokio::test]
    async fn tokens_left_by_a_deactivation_are_deleted() {
        let o = ops();
        let u = o.create_user(new("a@b.com")).await.unwrap();
        let count = async || o.list_creds(Kind::Token, None, &Listing::default()).await.unwrap().items.len();
        // a token as such a deactivation leaves it, which `create_cred` refuses to make for an inactive user
        let leave_token = async || {
            let cred = Cred { user_id: Some(u.id.clone()), name: Some("ci".into()), ..Cred::default() };
            o.issue(Kind::Token, cred, None).await.unwrap();
            assert_eq!(count().await, 1);
        };
        assert!(!o.set_active("a@b.com", false).await.unwrap().active);
        leave_token().await;
        o.set_active(&u.id, false).await.unwrap();
        assert_eq!(count().await, 0);
        leave_token().await;
        assert!(o.set_active(&u.id, true).await.unwrap().active);
        assert_eq!(count().await, 0);
        leave_token().await;
        assert!(o.set_active(&u.id, true).await.unwrap().active);
        assert_eq!(count().await, 1, "a user who is active already keeps their tokens");
        assert!(matches!(o.set_active("b@b.com", true).await, Err(OpError::NotFound(_))));
    }

    /// An instance whose cache still has a user's old address does not delete or deactivate them, or create a token, by it.
    #[tokio::test]
    async fn an_old_address_in_the_cache_names_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let open = |ttl| {
            let store = Store::open(&format!("file://{}", dir.path().display()), &[], ttl).unwrap();
            Ops::new(store, Arc::new(Secrets::new(&"s".repeat(40)).unwrap()))
        };
        let (server, other) = (open(Duration::from_hours(1)), open(Duration::ZERO));
        let u = server.create_user(new("old@b.com")).await.unwrap();
        server.find_user("old@b.com").await.unwrap();
        other
            .update_user(&u.id, |u| {
                u.email = "new@b.com".into();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(server.find_user("old@b.com").await.unwrap().email, "old@b.com", "the cache has the old record");
        assert!(matches!(server.current_user("old@b.com").await, Err(OpError::NotFound(_))));
        assert!(matches!(server.set_active("old@b.com", false).await, Err(OpError::NotFound(_))));
        let token = || NewCred::Token { name: "ci", ttl: None };
        assert!(matches!(server.create_cred("old@b.com", token()).await, Err(OpError::NotFound(_))));
        assert_eq!(server.current_user(&u.id).await.unwrap().email, "new@b.com");
        // nor does it create a token for a user whom another instance has deactivated
        other.set_active(&u.id, false).await.unwrap();
        assert!(matches!(server.create_cred(&u.id, token()).await, Err(OpError::Invalid(_))));
        // by id it deletes the address the user has now
        server.delete_user(&u.id).await.unwrap();
        other.create_user(new("new@b.com")).await.unwrap();
        assert_eq!(other.list_users().await.unwrap().len(), 1);
    }

    /// Tokens and links are created and listed by the same functions, and a listing holds one kind only.
    #[tokio::test]
    async fn listings_hold_one_kind() {
        let o = ops();
        let u = o.create_user(new("a@b.com")).await.unwrap();
        let (max, paths) = (Duration::from_hours(24), nauth::config::Paths::default());
        let link = || {
            let ttl = None;
            NewCred::Link(NewLink { path: "/doc", prefix: false, methods: vec![], data: None, ttl, max, paths: &paths })
        };
        let token = o.create_cred("a@b.com", NewCred::Token { name: "ci", ttl: None }).await.unwrap().record;
        assert_eq!(token.expires, None);
        let made = o.create_cred("a@b.com", link()).await.unwrap().record;
        for (kind, id) in [(Kind::Token, &token.id), (Kind::Link, &made.id)] {
            for user in [None, Some("a@b.com")] {
                let ids: Vec<String> = o
                    .list_creds(kind, user, &Listing::default())
                    .await
                    .unwrap()
                    .items
                    .into_iter()
                    .map(|c| c.id)
                    .collect();
                assert_eq!(ids, std::slice::from_ref(id), "{kind} {user:?}");
            }
        }
        let unnamed = o.create_cred("a@b.com", NewCred::Token { name: " ", ttl: None }).await;
        assert!(matches!(unnamed, Err(OpError::Invalid(_))));
        o.update_user(&u.id, |u| {
            u.active = false;
            Ok(())
        })
        .await
        .unwrap();
        assert!(matches!(o.create_cred("a@b.com", link()).await, Err(OpError::Invalid(_))), "the user is not active");
        let token = o.create_cred("a@b.com", NewCred::Token { name: "ci", ttl: None }).await;
        assert!(matches!(token, Err(OpError::Invalid(_))), "the user is not active");
    }

    /// A request path never holds `?` or `#`, so such a link would match nothing.
    #[tokio::test]
    async fn link_path_has_no_query_or_fragment() {
        let o = ops();
        o.create_user(new("a@b.com")).await.unwrap();
        let (max, paths) = (Duration::from_mins(1), nauth::config::Paths::default());
        let link = |path| {
            NewCred::Link(NewLink { path, prefix: false, methods: vec![], data: None, ttl: None, max, paths: &paths })
        };
        for path in ["/doc?x=1", "/doc#top", "/doc?"] {
            let made = o.create_cred("a@b.com", link(path)).await;
            assert!(matches!(made, Err(OpError::Invalid(_))), "{path}");
        }
        assert!(o.create_cred("a@b.com", link("/doc")).await.is_ok());
    }

    #[tokio::test]
    async fn email_change_moves_index() {
        let o = ops();
        let a = o.create_user(new("a@example.com")).await.unwrap();
        o.create_user(new("b@example.com")).await.unwrap();
        assert!(matches!(
            o.update_user(&a.id, |u| {
                u.email = "b@example.com".into();
                Ok(())
            })
            .await,
            Err(OpError::Conflict(_))
        ));
        o.update_user(&a.id, |u| {
            u.email = "c@example.com".into();
            Ok(())
        })
        .await
        .unwrap();
        assert!(o.user_by_email("a@example.com").await.unwrap().is_none());
        assert_eq!(o.user_by_email("c@example.com").await.unwrap().unwrap().id, a.id);
        // the old address is free again
        o.create_user(new("a@example.com")).await.unwrap();
    }

    /// A change of address that loses to another change of the same user releases the index entry it made for the
    /// new address. Left as it was, the entry would name a user with another address, and nobody could take the
    /// address: not another user, and not the same user trying again.
    #[tokio::test(flavor = "multi_thread")]
    async fn index_entry_of_a_refused_address_change_is_released() {
        let o = ops();
        let a = o.create_user(new("a@example.com")).await.unwrap();
        let (other, id) = (o.clone(), a.id.clone());
        let lost = o
            .update_user(&a.id, move |u| {
                // `change` runs between the read and the write, which is where another caller's change must come
                let rename = other.update_user(&id, |u| {
                    u.name = Some("A".into());
                    Ok(())
                });
                tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(rename))?;
                u.email = "b@example.com".into();
                Ok(())
            })
            .await;
        assert!(matches!(lost, Err(OpError::Conflict(_))), "{lost:?}");
        assert_eq!(o.find_user("a@example.com").await.unwrap().name.as_deref(), Some("A"));
        assert!(o.user_by_email("b@example.com").await.unwrap().is_none());
        // the same user, trying again
        let moved = o.update_user(&a.id, |u| {
            u.email = "b@example.com".into();
            Ok(())
        });
        assert_eq!(moved.await.unwrap().email, "b@example.com");
        assert_eq!(o.find_user("b@example.com").await.unwrap().id, a.id);
        // and another user, after another refused change
        let (other, id) = (o.clone(), a.id.clone());
        let lost = o
            .update_user(&a.id, move |u| {
                let rename = other.update_user(&id, |u| {
                    u.name = Some("B".into());
                    Ok(())
                });
                tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(rename))?;
                u.email = "c@example.com".into();
                Ok(())
            })
            .await;
        assert!(matches!(lost, Err(OpError::Conflict(_))), "{lost:?}");
        let c = o.create_user(new("c@example.com")).await.unwrap();
        assert_eq!(o.find_user("c@example.com").await.unwrap().id, c.id);
        // an address that a user holds is still refused
        let taken = o.update_user(&a.id, |u| {
            u.email = "c@example.com".into();
            Ok(())
        });
        assert!(matches!(taken.await, Err(OpError::Conflict(_))));
    }

    #[tokio::test]
    async fn deactivating_revokes_tokens() {
        let o = ops();
        let u = o.create_user(new("a@example.com")).await.unwrap();
        let t = o.create_cred(&u.email, NewCred::Token { name: "ci", ttl: None }).await.unwrap();
        assert!(t.key.starts_with("nauth_token_"));
        assert_eq!(o.list_creds(Kind::Token, Some(&u.id), &Listing::default()).await.unwrap().items.len(), 1);
        o.issue(Kind::Refresh, Cred { user_id: Some(u.id.clone()), ..Cred::default() }, None).await.unwrap();
        assert_eq!(o.store.list("grants").await.unwrap().len(), 1);
        o.update_user(&u.id, |u| {
            u.active = false;
            Ok(())
        })
        .await
        .unwrap();
        assert!(o.list_creds(Kind::Token, Some(&u.id), &Listing::default()).await.unwrap().items.is_empty());
        assert!(o.list_creds(Kind::Token, None, &Listing::default()).await.unwrap().items.is_empty());
        assert_eq!(o.store.list("grants").await.unwrap(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn delete_frees_email() {
        let o = ops();
        let u = o.create_user(new("a@example.com")).await.unwrap();
        o.create_cred(&u.id, NewCred::Token { name: "x", ttl: None }).await.unwrap();
        o.delete_user(&u.id).await.unwrap();
        assert!(o.list_creds(Kind::Token, None, &Listing::default()).await.unwrap().items.is_empty());
        o.create_user(new("a@example.com")).await.unwrap();
    }

    #[tokio::test]
    async fn clients() {
        let o = ops();
        let c = o.create_key_client(ClientKind::Admin, "ops", vec![], crate::public_key()).await.unwrap();
        assert!(c.secret_hash.is_none() && !o.client_secret_ok(&c, "nauth_secret_x.y"));
        let svc = o.create_client("ops", vec![]).await.unwrap();
        assert!(svc.key.starts_with("nauth_secret_"));
        assert!(o.client_secret_ok(&svc.record, &svc.key));
        assert!(!o.client_secret_ok(&svc.record, "nauth_secret_x.y"));
        let weak = nauth::gateway::model::PublicKey { e: "AQ".into(), ..crate::public_key() };
        assert!(matches!(o.create_key_client(ClientKind::Service, "x", vec![], weak).await, Err(OpError::Invalid(_))));
        assert!(matches!(
            o.create_key_client(ClientKind::Admin, "ops", vec![], crate::public_key()).await,
            Err(OpError::Conflict(_))
        ));
        for scope in ["openid", "nauth:admin"] {
            assert!(o.create_client("x", vec![scope.into()]).await.is_err(), "{scope}");
        }
        assert_eq!(o.find_admin("ops").await.unwrap().client_id, c.client_id);
        o.delete_client(&c.client_id).await.unwrap();
        assert!(o.find_admin("ops").await.is_err());
    }

    #[tokio::test]
    async fn user_changes_and_their_keys() {
        let o = ops();
        let u = o.create_user(new("a@b.com")).await.unwrap();
        let t = o.create_cred("a@b.com", NewCred::Token { name: " laptop ", ttl: None }).await.unwrap();
        assert_eq!(t.record.name.as_deref(), Some("laptop"));
        assert_eq!(
            o.list_creds(Kind::Token, Some("a@b.com"), &Listing::default()).await.unwrap().items[0].name.as_deref(),
            Some("laptop")
        );
        // an edit that leaves the user active revokes nothing
        o.update_user(&u.id, |u| {
            u.name = Some("A".into());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(o.list_creds(Kind::Token, Some("a@b.com"), &Listing::default()).await.unwrap().items.len(), 1);
        let cred = Cred { user_id: Some(u.id.clone()), ..Cred::default() };
        o.issue(Kind::Session, cred, None).await.unwrap();
        // the session is in the user's record, and the token has one of its own
        assert_eq!(o.user(&u.id).await.unwrap().unwrap().sessions.len(), 1);
        assert_eq!(o.delete_keys(&u.id).await.unwrap(), 1);
        assert_eq!(o.store.list("index").await.unwrap(), Vec::<String>::new());
        // deleting the user frees the email address
        o.delete_user(&u.id).await.unwrap();
        o.create_user(new("a@b.com")).await.unwrap();
    }

    #[tokio::test]
    async fn link_rules() {
        let o = ops();
        o.create_user(new("a@b.com")).await.unwrap();
        let day = Duration::from_hours(24);
        let link = |methods: Vec<&str>, ttl: Duration, data: Option<serde_json::Value>| {
            let o = o.clone();
            let methods = methods.into_iter().map(String::from).collect();
            async move {
                let paths = nauth::config::Paths::default();
                let link =
                    NewLink { path: "/doc", prefix: true, methods, data, ttl: Some(ttl), max: day, paths: &paths };
                o.create_cred("a@b.com", NewCred::Link(link)).await
            }
        };
        // a lifetime of exactly the maximum, and 4 KiB of data, are allowed
        let data = serde_json::Value::String("x".repeat(4094));
        let made = link(vec!["get", "Post"], day, Some(data.clone())).await.unwrap();
        let key = Key::parse(&made.key).unwrap();
        let rec = o.store.get::<Cred>(&key.path()).await.unwrap().unwrap();
        assert!(rec.prefix);
        assert_eq!(rec.methods, ["GET", "POST"]);
        assert_eq!(rec.data, Some(data));
        assert!(link(vec![], day + Duration::from_secs(1), None).await.is_err());
        for bad in [vec![""], vec!["G3T"]] {
            assert!(link(bad.clone(), day, None).await.is_err(), "{bad:?}");
        }
        let too_big = serde_json::Value::String("x".repeat(4095));
        assert!(link(vec![], day, Some(too_big)).await.is_err());
        assert_eq!(o.list_creds(Kind::Link, None, &Listing::default()).await.unwrap().items.len(), 1);
        assert_eq!(o.list_creds(Kind::Link, Some("a@b.com"), &Listing::default()).await.unwrap().items.len(), 1);
    }

    #[tokio::test]
    async fn admin_found_by_name_or_id() {
        let o = ops();
        let c = o.create_key_client(ClientKind::Admin, "ops", vec![], crate::public_key()).await.unwrap();
        assert_eq!(o.find_admin(&c.client_id).await.unwrap().name, "ops");
        // a service client of the same name is not an admin
        o.delete_client(&c.client_id).await.unwrap();
        o.create_client("ops", vec![]).await.unwrap();
        o.create_key_client(ClientKind::Admin, "other", vec![], crate::public_key()).await.unwrap();
        assert!(o.find_admin("ops").await.is_err());
    }
}

/// `nauth::gateway::sweep`: the periodic sweep.
mod sweep {
    use std::time::Duration;

    use nauth::gateway::keys::Kind;
    use nauth::gateway::manage::Ops;
    use nauth::gateway::model::{Client, ClientKind, Cred, now};
    use std::sync::Arc;

    use nauth::crypto::Secrets;
    use nauth::gateway::model::index_prefix;
    use nauth::gateway::sweep::*;
    use nauth::store::Store;

    #[tokio::test]
    async fn removes_only_what_has_expired() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let u = ops
            .create_user(nauth::gateway::manage::NewUser {
                email: "a@b.com".into(),
                active: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let short = Cred { user_id: Some(u.id.clone()), ..Cred::default() };
        ops.issue(Kind::Link, short.clone(), Some(Duration::from_secs(10))).await.unwrap();
        // a grant goes when each of its keys is used or expired
        ops.issue(Kind::Code, short.clone(), Some(Duration::from_secs(10))).await.unwrap();
        ops.issue(Kind::Refresh, short.clone(), Some(Duration::from_secs(60))).await.unwrap();
        let forever = ops.issue(Kind::Token, short, None).await.unwrap();
        assert_eq!(sweep(&ops, now(), 0).await.unwrap(), Swept::default());
        let s = sweep(&ops, now() + 11, 0).await.unwrap();
        assert_eq!(s.keys, 2);
        // a record written in the last day is left for the next sweep
        assert_eq!(sweep(&ops, now() + 61, 86400).await.unwrap(), Swept::default());
        assert_eq!(ops.store.list("grants").await.unwrap().len(), 1);
        assert!(ops.store.get::<Cred>(&forever.path()).await.unwrap().is_some());
        // the index markers went with the record
        assert_eq!(ops.store.list(&index_prefix(&u.id)).await.unwrap().len(), 2);
    }

    /// Earlier versions of nauth gave sessions, OAuth keys and signing keys records of their own.
    #[tokio::test]
    async fn removes_what_earlier_versions_left() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let kept = ["cred/link/b.json", "cred/token/a.json", "emails/e", "index/u/grant/g", "index/u/token/a"];
        let old = [
            "cred/access/a.json",
            "cred/code/b.json",
            "cred/refresh/c.json",
            "cred/refresh/c.json.used",
            "cred/session/d.json",
            "index/u/access/a",
            "index/u/session/d",
            "keys/k.json",
        ];
        for path in kept.iter().chain(&old) {
            ops.store.create(path, &Cred::default()).await.unwrap();
        }
        sweep(&ops, now(), 86400).await.unwrap();
        assert_eq!(ops.store.list("").await.unwrap(), kept);
    }

    #[tokio::test]
    async fn removes_stale_registrations() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let t = now();
        let mk = |id: &str, last: Option<i64>| Client {
            client_id: format!("{}{id}", nauth::gateway::model::CLIENT_PREFIX),
            kind: ClientKind::Dynamic,
            name: "x".into(),
            redirect_uris: vec![],
            scopes: vec![],
            secret_hash: None,
            public_key: None,
            created: t,
            last_token_expires: last,
        };
        let ids = [
            ops.secrets.new_id(nauth::gateway::model::CLIENT_KIND).unwrap(),
            ops.secrets.new_id(nauth::gateway::model::CLIENT_KIND).unwrap(),
        ];
        let never = mk(&ids[0], None);
        let used = mk(&ids[1], Some(t + 3600));
        ops.store.create(&Client::path(&never.client_id), &never).await.unwrap();
        ops.store.create(&Client::path(&used.client_id), &used).await.unwrap();
        let admin = ops.create_key_client(ClientKind::Admin, "ops", vec![], crate::public_key()).await.unwrap();
        assert_eq!(sweep(&ops, t + UNUSED_CLIENT, 0).await.unwrap().clients, 0);
        assert_eq!(sweep(&ops, t + UNUSED_CLIENT + 1, 0).await.unwrap().clients, 1);
        assert_eq!(sweep(&ops, t + 3600 + IDLE_CLIENT, 0).await.unwrap().clients, 0);
        assert_eq!(sweep(&ops, t + 3600 + IDLE_CLIENT + 1, 0).await.unwrap().clients, 1);
        assert!(ops.client(&admin.client_id).await.unwrap().is_some(), "only registered clients");
    }

    /// `run` first sweeps between 60 and 315 seconds after it starts, and returns when `stop` is canceled. Of several
    /// instances one sweeps, and none again on the same day. The clock is paused, so the sleeps take no real time.
    #[tokio::test(start_paused = true)]
    async fn run_sweeps_once_a_day_until_stopped() {
        let ops = Ops::new(Store::memory(), Arc::new(Secrets::new(nauth::cli::TEST_SECRET).unwrap()));
        let old = "keys/old.json";
        ops.store.create_marker(old).await.unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let first = tokio::spawn(run(ops.clone(), stop.clone()));
        let there = async || ops.store.list("keys").await.unwrap() == [old];
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert!(there().await, "swept before the first minute");
        tokio::time::sleep(Duration::from_secs(257)).await;
        assert!(!there().await, "not swept");

        ops.store.create_marker(old).await.unwrap();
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
