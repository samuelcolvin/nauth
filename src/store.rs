//! Reads and writes JSON records in the object store: a local directory, memory, S3, GCS or Azure, through the
//! `object_store` crate.
//!
//! [`Store::get`] caches a record for `cache_ttl` and remembers a missing path for 5 seconds.
//! Writes can be conditional: [`Store::create`] writes only if nothing is at the path, and [`Store::update`]
//! only if the record is unchanged since it was read. [`Store::consume`] uses those to make a record single use,
//! and [`Store::probe`] checks at start that the backend enforces them.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::TryStreamExt;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("already exists")]
    AlreadyExists,
    #[error("changed since it was read")]
    Precondition,
    #[error("object store: {0}")]
    Backend(#[from] object_store::Error),
    #[error("bad record at {path}: {error}")]
    Json { path: String, error: serde_json::Error },
    #[error("store configuration: {0}")]
    Config(String),
    #[error("{0}")]
    Unsafe(String),
    #[error("no answer within {0:?}")]
    TimedOut(Duration),
}

/// Converts an `object_store` error, giving `AlreadyExists` and `Precondition` their own variants.
fn map(e: object_store::Error) -> StoreError {
    match e {
        object_store::Error::AlreadyExists { .. } => StoreError::AlreadyExists,
        object_store::Error::Precondition { .. } => StoreError::Precondition,
        e => StoreError::Backend(e),
    }
}

/// Opens the cloud store at `url`, and returns it with the path in the URL. This is `object_store::parse_url_opts`,
/// which has no way to set the client, with one that sends each request in a span. An option that the kind of store
/// does not read is ignored, as there.
fn cloud(
    url: &url::Url,
    options: &[(String, String)],
    record_http_bodies: bool,
) -> object_store::Result<(Arc<dyn ObjectStore>, Path)> {
    use object_store::ObjectStoreScheme;
    macro_rules! build {
        ($builder:ty) => {{
            let builder = <$builder>::new()
                .with_url(url.to_string())
                .with_http_connector(crate::outbound::Connector { record_http_bodies });
            let builder = options.iter().fold(builder, |b, (key, value)| match key.to_ascii_lowercase().parse() {
                Ok(key) => b.with_config(key, value),
                Err(_) => b,
            });
            Arc::new(builder.build()?)
        }};
    }
    let (scheme, path) = ObjectStoreScheme::parse(url)?;
    let store: Arc<dyn ObjectStore> = match scheme {
        ObjectStoreScheme::AmazonS3 => build!(object_store::aws::AmazonS3Builder),
        ObjectStoreScheme::GoogleCloudStorage => build!(object_store::gcp::GoogleCloudStorageBuilder),
        ObjectStoreScheme::MicrosoftAzure => build!(object_store::azure::MicrosoftAzureBuilder),
        // no kind of store that sends HTTP requests, or one that this build does not have
        _ => Arc::from(object_store::parse_url_opts(url, options.iter().cloned())?.0),
    };
    Ok((store, path))
}

/// How long an unknown path is remembered as missing.
const MISSING_TTL: Duration = Duration::from_secs(5);

/// How many records each cache holds.
const CACHE_ENTRIES: usize = 100_000;

/// Values kept for a fixed time. When full it drops what has expired, and everything if that is not enough:
/// that costs only reads from the store.
#[derive(Clone)]
struct Cache<V> {
    ttl: Duration,
    cap: usize,
    map: Arc<std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, V)>>>,
}

impl<V: Clone> Cache<V> {
    /// An empty cache that keeps each entry for `ttl` and holds at most `cap` entries.
    fn new(ttl: Duration, cap: usize) -> Self {
        Self { ttl, cap, map: Arc::default() }
    }

    /// Locks the map. A lock poisoned by a panic in another thread is used anyway.
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, (std::time::Instant, V)>> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The value for `key`, if it has not expired. An expired entry is removed.
    fn get(&self, key: &str) -> Option<V> {
        let mut m = self.lock();
        match m.get(key) {
            Some((until, v)) if *until > std::time::Instant::now() => Some(v.clone()),
            Some(_) => {
                m.remove(key);
                None
            }
            None => None,
        }
    }

    /// Stores `value` for `ttl`. When the cache is full it first drops expired entries, then every entry.
    fn insert(&self, key: &str, value: V) {
        let now = std::time::Instant::now();
        let mut m = self.lock();
        if m.len() >= self.cap && !m.contains_key(key) {
            m.retain(|_, (until, _)| *until > now);
            if m.len() >= self.cap {
                m.clear();
            }
        }
        m.insert(key.to_string(), (now + self.ttl, value));
    }

    /// Removes the entry for `key`, if there is one.
    fn remove(&self, key: &str) {
        self.lock().remove(key);
    }
}

/// A version to update against.
#[derive(Debug, Clone)]
pub struct Version(UpdateVersion);

#[derive(Clone)]
pub struct Store {
    inner: Arc<dyn ObjectStore>,
    /// the local directory store has no update-if-unchanged
    local: bool,
    found: Cache<(Bytes, Version)>,
    missing: Cache<()>,
    cache: bool,
    /// how many writes and deletes have finished, for [`Store::wrote`]
    writes: Arc<std::sync::Mutex<u64>>,
    /// requests that read the object store (GET and LIST), for tests and diagnostics
    reads: Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("inner", &self.inner.to_string())
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

/// Writes a `.gitignore` that ignores everything, itself included, into a directory store, so that a store inside
/// a repository is not committed. A `.gitignore` that is already there is left as it is. A failure is not
/// reported: a directory that cannot be written fails the first write to the store, which says so.
fn ignore_in_git(dir: &std::path::Path) {
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(dir.join(".gitignore")) {
        let _ = f.write_all(b"# written by nauth: the store is not for a repository\n*\n");
    }
}

impl Store {
    /// Opens the store named by `url`.
    ///
    /// # Arguments
    /// * `url` - `file:///dir`, `memory://`, `s3://bucket/prefix`, `gs://...` or `az://...`
    /// * `options` - the backend's settings (`NAUTH_STORE_*` with the prefix removed)
    /// * `cache_ttl` - how long [`Store::get`] may return a cached record; zero turns the cache off
    pub fn open(url: &str, options: &[(String, String)], cache_ttl: Duration) -> Result<Self, StoreError> {
        Self::open_recording(url, options, cache_ttl, false)
    }

    /// [`Store::open`], with `otel.record_http_bodies` for the spans of a cloud store's requests.
    pub fn open_recording(
        url: &str,
        options: &[(String, String)],
        cache_ttl: Duration,
        record_http_bodies: bool,
    ) -> Result<Self, StoreError> {
        let parsed = url::Url::parse(url).map_err(|e| StoreError::Config(format!("{url}: {e}")))?;
        let (inner, local): (Arc<dyn ObjectStore>, bool) = match parsed.scheme() {
            "memory" => (Arc::new(object_store::memory::InMemory::new()), false),
            "file" => {
                let dir = parsed.to_file_path().map_err(|()| StoreError::Config(format!("{url}: not a path")))?;
                // a directory nauth creates is for its user only: the records hold email addresses, the hashes of
                // keys and the encrypted signing key
                std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
                    .create(&dir)
                    .map_err(|e| StoreError::Config(format!("cannot create {}: {e}", dir.display())))?;
                ignore_in_git(&dir);
                let fs = object_store::local::LocalFileSystem::new_with_prefix(&dir).map_err(map)?;
                (Arc::new(fs), true)
            }
            _ => {
                let (store, prefix) = cloud(&parsed, options, record_http_bodies).map_err(map)?;
                let store: Arc<dyn ObjectStore> = if prefix.as_ref().is_empty() {
                    store
                } else {
                    Arc::new(object_store::prefix::PrefixStore::new(store, prefix))
                };
                (store, false)
            }
        };
        Ok(Self::from_parts(inner, local, cache_ttl))
    }

    /// An in-memory store with a 30 second cache.
    pub fn memory() -> Self {
        Self::from_parts(Arc::new(object_store::memory::InMemory::new()), false, Duration::from_secs(30))
    }

    /// Wraps a backend. `local` marks a directory store, which cannot update a record only if it is unchanged.
    fn from_parts(inner: Arc<dyn ObjectStore>, local: bool, cache_ttl: Duration) -> Self {
        let cache = !cache_ttl.is_zero();
        Self {
            inner,
            local,
            found: Cache::new(cache_ttl, CACHE_ENTRIES),
            missing: Cache::new(MISSING_TTL, CACHE_ENTRIES),
            cache,
            writes: Arc::default(),
            reads: Arc::default(),
        }
    }

    /// How many writes and deletes have finished. Read before a write begins, for [`Store::wrote`].
    fn finished(&self) -> u64 {
        *self.writes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Called after every write and delete of `path`: the cache then holds `record`, or nothing for the path.
    ///
    /// The record is not kept when another write finished since this one began, at `began` finished writes. The
    /// other may have been to the same path and later, such as one that made the user inactive.
    fn wrote(&self, path: &str, began: u64, record: Option<(Bytes, Version)>) {
        // held to the end, so that the caches change in the order the writes are counted
        let mut finished = self.writes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let alone = *finished == began;
        *finished += 1;
        self.missing.remove(path);
        match record.filter(|_| alone && self.cache) {
            Some(record) => self.found.insert(path, record),
            None => self.found.remove(path),
        }
    }

    /// How many requests have read the object store (GET and LIST) through this store and its clones.
    pub fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Counts one GET or LIST sent to the backend.
    fn count_read(&self) {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Reads the bytes and version at `path` from the backend, never from the cache. `None` when nothing is there.
    async fn fetch(&self, path: &str) -> Result<Option<(Bytes, Version)>, StoreError> {
        self.count_read();
        match self.inner.get(&Path::from(path)).await {
            Ok(r) => {
                let version = Version(UpdateVersion { e_tag: r.meta.e_tag.clone(), version: r.meta.version.clone() });
                Ok(Some((r.bytes().await.map_err(map)?, version)))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(map(e)),
        }
    }

    /// Parses a record's JSON. The error names `path`.
    fn decode<T: DeserializeOwned>(path: &str, bytes: &[u8]) -> Result<T, StoreError> {
        serde_json::from_slice(bytes).map_err(|error| StoreError::Json { path: path.to_string(), error })
    }

    /// Reads a record, through the cache. The record may be up to `cache_ttl` old, and a path found missing is
    /// reported missing for the next 5 seconds.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>, StoreError> {
        Ok(self.get_versioned(path).await?.map(|(value, _)| value))
    }

    /// [`Store::get`], with the version to update against. An update of a record that has changed since it was cached
    /// fails with [`StoreError::Precondition`], except on a local directory ([`Store::checks_versions`]).
    pub async fn get_versioned<T: DeserializeOwned>(&self, path: &str) -> Result<Option<(T, Version)>, StoreError> {
        if self.cache
            && let Some((b, v)) = self.found.get(path)
        {
            Ok(Some((Self::decode(path, &b)?, v)))
        } else if self.cache && self.missing.get(path).is_some() {
            Ok(None)
        } else {
            match self.fetch(path).await? {
                Some((b, v)) => {
                    if self.cache {
                        self.found.insert(path, (b.clone(), v.clone()));
                    }
                    Ok(Some((Self::decode(path, &b)?, v)))
                }
                None => {
                    if self.cache {
                        self.missing.insert(path, ());
                    }
                    Ok(None)
                }
            }
        }
    }

    /// Whether [`Store::update`] refuses a record that has changed since it was read. A local directory cannot.
    pub fn checks_versions(&self) -> bool {
        !self.local
    }

    /// Reads a record from the store itself, with the version to update against.
    pub async fn get_fresh<T: DeserializeOwned>(&self, path: &str) -> Result<Option<(T, Version)>, StoreError> {
        match self.fetch(path).await? {
            Some((b, v)) => Ok(Some((Self::decode(path, &b)?, v))),
            None => Ok(None),
        }
    }

    /// Serialises a record as JSON.
    fn encode<T: Serialize>(value: &T) -> Bytes {
        // serialising these plain structs cannot fail
        Bytes::from(serde_json::to_vec(value).unwrap_or_default())
    }

    /// Writes `bytes` under the condition `mode`. The cache then holds them, or nothing for `path` when the write
    /// failed, `bytes` is an empty marker, or the store gave no version to update against.
    async fn put_mode(&self, path: &str, bytes: Bytes, mode: PutMode) -> Result<(), StoreError> {
        let began = self.finished();
        let payload = PutPayload::from(bytes.clone());
        let r = self.inner.put_opts(&Path::from(path), payload, PutOptions::from(mode)).await;
        // mutants-equivalent: `&& with ||` also caches markers, which nothing reads
        let version = r.as_ref().ok().filter(|r| !bytes.is_empty() && (r.e_tag.is_some() || r.version.is_some()));
        let version = version.map(|r| Version(UpdateVersion { e_tag: r.e_tag.clone(), version: r.version.clone() }));
        self.wrote(path, began, version.map(|v| (bytes, v)));
        r.map(|_| ()).map_err(map)
    }

    /// Writes a record only if nothing is at `path`.
    pub async fn create<T: Serialize>(&self, path: &str, value: &T) -> Result<(), StoreError> {
        self.put_mode(path, Self::encode(value), PutMode::Create).await
    }

    /// An empty object, created only if absent.
    pub async fn create_marker(&self, path: &str) -> Result<(), StoreError> {
        self.put_mode(path, Bytes::new(), PutMode::Create).await
    }

    /// Writes a record unconditionally.
    pub async fn put<T: Serialize>(&self, path: &str, value: &T) -> Result<(), StoreError> {
        self.put_mode(path, Self::encode(value), PutMode::Overwrite).await
    }

    /// Writes a record only if it has not changed since `version` was read. On a local directory, where the
    /// store cannot check, this is last write wins.
    pub async fn update<T: Serialize>(&self, path: &str, value: &T, version: Version) -> Result<(), StoreError> {
        let mode = if self.local { PutMode::Overwrite } else { PutMode::Update(version.0) };
        self.put_mode(path, Self::encode(value), mode).await
    }

    /// Deletes the object at `path`. Deleting a path that holds nothing is not an error.
    pub async fn delete(&self, path: &str) -> Result<(), StoreError> {
        let began = self.finished();
        let r = self.inner.delete(&Path::from(path)).await;
        self.wrote(path, began, None);
        match r {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(map(e)),
        }
    }

    /// Deletes a record that [`Store::consume`] may have claimed, then the marker that a claim makes on a local
    /// directory. No other store has the marker.
    pub async fn delete_consumed(&self, path: &str) -> Result<(), StoreError> {
        self.delete(path).await?;
        if self.local {
            let _ = self.delete(&format!("{path}.used")).await;
        }
        Ok(())
    }

    /// Every path under `prefix`, relative to the store.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.count_read();
        let p = Path::from(prefix);
        let items: Vec<_> = self.inner.list(Some(&p)).try_collect().await.map_err(map)?;
        let mut paths: Vec<String> = items.into_iter().map(|m| m.location.to_string()).collect();
        paths.sort();
        Ok(paths)
    }

    /// Every record under `prefix` ending in `.json`, read through the cache.
    pub async fn list_records<T: DeserializeOwned>(&self, prefix: &str) -> Result<Vec<T>, StoreError> {
        let mut out = Vec::new();
        for p in self.list(prefix).await? {
            // nauth names every record itself, always with this exact suffix
            #[allow(clippy::case_sensitive_file_extension_comparisons)]
            let is_record = p.ends_with(".json");
            if is_record && let Some(v) = self.get(&p).await? {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Claims a single-use record. Of any number of concurrent callers, exactly one gets `Some`; once the record is
    /// used, every later call gets `None`.
    ///
    /// # Arguments
    /// * `path` - the record to claim
    /// * `mark` - sets the record's used field and returns true, or returns false if the field was already set
    pub async fn consume<T, F>(&self, path: &str, mark: F) -> Result<Option<T>, StoreError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce(&mut T) -> bool,
    {
        let Some((mut value, version)) = self.get_fresh::<T>(path).await? else { return Ok(None) };
        // `mark` says false when the record was already used
        if !mark(&mut value) {
            return Ok(None);
        }
        if self.local {
            // no update-if-unchanged here: a marker created only if absent decides the race
            match self.create_marker(&format!("{path}.used")).await {
                Ok(()) => {}
                Err(StoreError::AlreadyExists) => return Ok(None),
                Err(e) => return Err(e),
            }
            // A revocation deletes the record and then the marker. A caller that read the record before that and
            // made the marker after it must not claim a record that is gone.
            if self.fetch(path).await?.is_none() {
                return Ok(None);
            }
            self.put(path, &value).await?;
        } else {
            match self.put_mode(path, Self::encode(&value), PutMode::Update(version.0)).await {
                Ok(()) => {}
                Err(StoreError::Precondition | StoreError::AlreadyExists) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(value))
    }

    /// Checks that the store enforces conditional writes, which single use and unique emails depend on.
    /// GCS through its S3 API, for one, accepts the headers and ignores them.
    pub async fn probe(&self) -> Result<(), StoreError> {
        self.probe_at(&Self::probe_path()?).await
    }

    /// [`Store::probe`], stopped after `limit` with [`StoreError::TimedOut`]. It then deletes the object that the
    /// probe may have written, and waits at most 5 seconds for that.
    pub async fn probe_within(&self, limit: Duration) -> Result<(), StoreError> {
        let path = Self::probe_path()?;
        if let Ok(result) = tokio::time::timeout(limit, self.probe_at(&path)).await {
            result
        } else {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.delete(&path)).await;
            Err(StoreError::TimedOut(limit))
        }
    }

    /// A new path for the object that a probe writes.
    fn probe_path() -> Result<String, StoreError> {
        let id = crate::keys::random_id().map_err(|e| StoreError::Config(e.to_string()))?;
        Ok(format!("probe/{id}"))
    }

    /// Does what [`Store::probe`] says with an object at `path`, and deletes it.
    async fn probe_at(&self, path: &str) -> Result<(), StoreError> {
        let unsafe_store = |what: &str| {
            StoreError::Unsafe(format!(
                "the object store does not enforce conditional writes ({what}), so nauth cannot keep codes and \
                 refresh tokens single use; for GCS use a gs:// URL, not its S3-compatible API"
            ))
        };
        self.create_marker(path).await?;
        let result = async {
            match self.create_marker(path).await {
                Err(StoreError::AlreadyExists) => {}
                Ok(()) => return Err(unsafe_store("create-if-absent succeeded twice")),
                Err(e) => return Err(e),
            }
            if self.local {
                return Ok(());
            }
            let Some((_, v1)) = self.fetch(path).await? else { return Err(unsafe_store("the probe vanished")) };
            self.put_mode(path, Bytes::from_static(b"1"), PutMode::Update(v1.0.clone())).await?;
            match self.put_mode(path, Bytes::from_static(b"2"), PutMode::Update(v1.0)).await {
                Err(StoreError::Precondition) => Ok(()),
                Ok(()) => Err(unsafe_store("an update with a stale version succeeded")),
                Err(e) => Err(e),
            }
        }
        .await;
        let _ = self.delete(path).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn memory_url() {
        let s = Store::open("memory://", &[], Duration::from_secs(1)).unwrap();
        s.probe().await.unwrap();
        assert!(!s.local);
    }

    /// A probe that runs out of time deletes the object it wrote.
    #[tokio::test(start_paused = true)]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_probe_that_times_out_leaves_nothing() {
        use object_store::throttle::{ThrottleConfig, ThrottledStore};
        let slow = ThrottleConfig { wait_get_per_call: Duration::from_secs(60), ..ThrottleConfig::default() };
        let inner = ThrottledStore::new(object_store::memory::InMemory::new(), slow);
        let s = Store::from_parts(Arc::new(inner), false, Duration::ZERO);
        let limit = Duration::from_secs(30);
        assert!(matches!(s.probe_within(limit).await, Err(StoreError::TimedOut(l)) if l == limit));
        assert_eq!(s.list("probe").await.unwrap(), Vec::<String>::new());
        // two instances that probe at once each have an object of their own
        let long = Duration::from_secs(90);
        let (a, b) = tokio::join!(s.probe_within(long), s.probe_within(long));
        a.and(b).unwrap();
    }

    /// A write is kept in the cache unless another finished while it was under way: that one may be the later of two
    /// to one path, and the cache must not go back to the earlier.
    #[test]
    fn only_a_write_with_no_other_beside_it_is_cached() {
        let s = Store::memory();
        let version = || Version(UpdateVersion { e_tag: Some("1".into()), version: None });
        let record = |text: &'static str| Some((Bytes::from_static(text.as_bytes()), version()));
        let cached = || s.found.get("a").map(|(bytes, _)| bytes);
        let first = s.finished();
        s.wrote("a", first, record("one"));
        assert_eq!(cached().as_deref(), Some(&b"one"[..]));
        // both begin, the later to reach the store finishes first
        let (early, late) = (s.finished(), s.finished());
        s.wrote("a", late, record("late"));
        s.wrote("a", early, record("early"));
        assert_eq!(cached(), None);
        let (write, delete) = (s.finished(), s.finished());
        s.wrote("a", delete, None);
        s.wrote("a", write, record("deleted"));
        assert_eq!(cached(), None);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn cache_expires_and_stays_bounded() {
        let c = Cache::new(Duration::from_millis(50), 3);
        c.insert("a", 1);
        assert_eq!(c.get("a"), Some(1));
        c.remove("a");
        assert_eq!(c.get("a"), None);
        c.insert("a", 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(c.get("a"), None, "expired");
        for k in ["a", "b", "c"] {
            c.insert(k, 1);
        }
        c.insert("c", 2);
        assert_eq!(c.lock().len(), 3, "replacing a key does not evict");
        c.insert("d", 1);
        assert!(c.lock().len() <= 3);
        assert_eq!(c.get("d"), Some(1));
    }
}
