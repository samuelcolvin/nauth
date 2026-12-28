//! Reads and writes JSON records in the object store: a local directory, memory, S3, GCS or Azure, through the
//! `object_store` crate.
//!
//! [`Store::get`] caches a record for `cache_ttl` and remembers a missing path for 5 seconds.
//! Writes can be conditional: [`Store::create`] writes only if nothing is at the path, and [`Store::update`]
//! only if the record is unchanged since it was read. [`Store::consume`] uses those to make a record single use,
//! and [`Store::probe`] checks at start that the backend enforces them.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt};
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
    /// the paths that this instance is writing or deleting now
    writes: Arc<std::sync::Mutex<HashMap<String, Writers>>>,
    /// requests that read the object store (GET and LIST), for tests and diagnostics
    reads: Arc<std::sync::atomic::AtomicU64>,
}

/// The writes and deletes of one path that are under way.
#[derive(Default)]
struct Writers {
    running: usize,
    /// two of them ran at the same time, so which one the store has last is not known
    overlap: bool,
}

/// A write or delete under way. When it is dropped, also because the request that made it was cancelled, the cache
/// holds `record`, or nothing for the path.
struct Writing<'a> {
    store: &'a Store,
    path: &'a str,
    /// what the store now has at the path; not kept when another write of the path overlapped this one
    record: Option<(Bytes, Version)>,
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        // held to the end, so that a write that begins after this one changes the caches after it
        let mut writes = self.store.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut overlap = false;
        if let Some(here) = writes.get_mut(self.path) {
            overlap = here.overlap;
            here.running -= 1;
            if here.running == 0 {
                writes.remove(self.path);
            }
        }
        self.store.missing.remove(self.path);
        match self.record.take().filter(|_| !overlap && self.store.cache) {
            Some(record) => self.store.found.insert(self.path, record),
            None => self.store.found.remove(self.path),
        }
    }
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

    /// Called before every write and delete of `path`. The caches change when the result is dropped.
    fn begin<'a>(&'a self, path: &'a str) -> Writing<'a> {
        let mut writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let here = writes.entry(path.to_string()).or_default();
        here.overlap |= here.running > 0;
        here.running += 1;
        Writing { store: self, path, record: None }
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
        let mut writing = self.begin(path);
        let payload = PutPayload::from(bytes.clone());
        let r = self.inner.put_opts(&Path::from(path), payload, PutOptions::from(mode)).await;
        // mutants-equivalent: `&& with ||` also caches markers, which nothing reads
        let version = r.as_ref().ok().filter(|r| !bytes.is_empty() && (r.e_tag.is_some() || r.version.is_some()));
        let version = version.map(|r| Version(UpdateVersion { e_tag: r.e_tag.clone(), version: r.version.clone() }));
        writing.record = version.map(|v| (bytes, v));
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
        let _writing = self.begin(path);
        match self.inner.delete(&Path::from(path)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(map(e)),
        }
    }

    /// Deletes a key's record and the `markers` that index it, in one request where the store has one for that.
    ///
    /// A request for several objects can delete some of them only. When the record is left, its markers are written
    /// again, because revoking all of a user's keys finds them by the markers.
    pub async fn delete_indexed(&self, path: &str, markers: &[String]) -> Result<(), StoreError> {
        if self.local {
            self.delete(path).await?;
            // the marker that a claim makes ([`Store::consume`]), on a local directory only
            let _ = self.delete(&format!("{path}.used")).await;
            for marker in markers {
                self.delete(marker).await?;
            }
            return Ok(());
        }
        let paths = || std::iter::once(path).chain(markers.iter().map(String::as_str));
        let writing: Vec<_> = paths().map(|p| self.begin(p)).collect();
        let locations: Vec<_> = paths().map(|p| Ok(Path::from(p))).collect();
        // the results are in the order of the paths
        let results: Vec<Result<(), StoreError>> = self
            .inner
            .delete_stream(futures_util::stream::iter(locations).boxed())
            .map(|r| match r {
                Ok(_) | Err(object_store::Error::NotFound { .. }) => Ok(()),
                Err(e) => Err(map(e)),
            })
            .collect()
            .await;
        drop(writing);
        if matches!(results.first(), Some(Err(_))) {
            for marker in markers {
                match self.create_marker(marker).await {
                    Ok(()) | Err(StoreError::AlreadyExists) => {}
                    Err(e) => tracing::error!(error = %e, "writing the index of a key that was not deleted failed"),
                }
            }
        }
        results.into_iter().collect()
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
    use futures_util::future::BoxFuture;
    use futures_util::stream::BoxStream;

    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn memory_url() {
        let s = Store::open("memory://", &[], Duration::from_secs(1)).unwrap();
        s.probe().await.unwrap();
        assert!(!s.local);
    }

    /// A store that counts the requests to delete, and refuses to delete a path that contains `keep`.
    #[derive(Debug)]
    struct Keeping {
        inner: Arc<object_store::memory::InMemory>,
        keep: &'static str,
        deletes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl std::fmt::Display for Keeping {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Keeping")
        }
    }

    // what `async_trait` makes of the trait's `async fn`s, which is how it declares them
    impl ObjectStore for Keeping {
        fn put_opts<'a, 'b, 't>(
            &'a self,
            path: &'b Path,
            payload: PutPayload,
            options: PutOptions,
        ) -> BoxFuture<'t, object_store::Result<object_store::PutResult>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            self.inner.put_opts(path, payload, options)
        }

        fn put_multipart_opts<'a, 'b, 't>(
            &'a self,
            path: &'b Path,
            options: object_store::PutMultipartOptions,
        ) -> BoxFuture<'t, object_store::Result<Box<dyn object_store::MultipartUpload>>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            self.inner.put_multipart_opts(path, options)
        }

        fn get_opts<'a, 'b, 't>(
            &'a self,
            path: &'b Path,
            options: object_store::GetOptions,
        ) -> BoxFuture<'t, object_store::Result<object_store::GetResult>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            self.inner.get_opts(path, options)
        }

        fn delete_stream(
            &self,
            paths: BoxStream<'static, object_store::Result<Path>>,
        ) -> BoxStream<'static, object_store::Result<Path>> {
            self.deletes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (inner, keep) = (self.inner.clone(), self.keep);
            paths
                .then(move |path| {
                    let inner = inner.clone();
                    async move {
                        let path = path?;
                        if path.as_ref().contains(keep) {
                            let source = "kept".into();
                            Err(object_store::Error::Generic { store: "Keeping", source })
                        } else {
                            inner.delete(&path).await.map(|()| path)
                        }
                    }
                })
                .boxed()
        }

        fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'a, 'b, 't>(
            &'a self,
            prefix: Option<&'b Path>,
        ) -> BoxFuture<'t, object_store::Result<object_store::ListResult>>
        where
            'a: 't,
            'b: 't,
            Self: 't,
        {
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'a, 'b, 'c, 't>(
            &'a self,
            from: &'b Path,
            to: &'c Path,
            options: object_store::CopyOptions,
        ) -> BoxFuture<'t, object_store::Result<()>>
        where
            'a: 't,
            'b: 't,
            'c: 't,
            Self: 't,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    /// A key's record and markers go in one request. A record that the store does not delete keeps its markers, and
    /// one whose marker is left is gone.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_key_is_deleted_with_its_markers() {
        for (keep, left) in
            [("nothing", vec![]), ("cred", vec!["cred/a", "index/a", "index/b"]), ("index/b", vec!["index/b"])]
        {
            let deletes = Arc::<std::sync::atomic::AtomicUsize>::default();
            let inner = Keeping { inner: Arc::default(), keep, deletes: deletes.clone() };
            let s = Store::from_parts(Arc::new(inner), false, Duration::from_secs(30));
            let markers = ["index/a".to_string(), "index/b".to_string()];
            s.create("cred/a", &"record").await.unwrap();
            for marker in &markers {
                s.create_marker(marker).await.unwrap();
            }
            assert_eq!(s.delete_indexed("cred/a", &markers).await.is_ok(), left.is_empty(), "{keep}");
            assert_eq!(deletes.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!([s.list("cred").await.unwrap(), s.list("index").await.unwrap()].concat(), left, "{keep}");
            assert_eq!(s.get::<String>("cred/a").await.unwrap().is_some(), keep == "cred");
            // what is already gone is not an error
            assert_eq!(s.delete_indexed("cred/a", &markers).await.is_ok(), left.is_empty(), "{keep}");
        }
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

    /// A write is kept in the cache unless another of the same path overlapped it: that one may be the later of the
    /// two, and the cache must not go back to the earlier.
    #[test]
    fn only_a_write_that_no_other_overlaps_is_cached() {
        let s = Store::memory();
        let record = |text: &'static str| {
            let version = Version(UpdateVersion { e_tag: Some("1".into()), version: None });
            Some((Bytes::from_static(text.as_bytes()), version))
        };
        let cached = |path: &str| s.found.get(path).map(|(bytes, _)| bytes);
        let finish = |mut writing: Writing<'_>, text| writing.record = record(text);
        finish(s.begin("a"), "one");
        assert_eq!(cached("a").as_deref(), Some(&b"one"[..]));
        // the later of two to reach the store finishes first, while a third path is written
        let (early, late, other) = (s.begin("a"), s.begin("a"), s.begin("b"));
        finish(late, "late");
        finish(early, "early");
        finish(other, "other");
        assert_eq!((cached("a"), cached("b").as_deref()), (None, Some(&b"other"[..])));
        // a delete, then a write that was cancelled
        finish(s.begin("a"), "two");
        assert!(cached("a").is_some());
        drop(s.begin("a"));
        assert_eq!(cached("a"), None);
        assert!(s.writes.lock().unwrap().is_empty());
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
