//! Reads and writes JSON records in the object store: a local directory, memory, S3, GCS or Azure, through the
//! `object_store` crate.
//!
//! [`Store::get`] caches a record, and remembers a missing path for 5 seconds. A cached record is used for
//! `cache_ttl` after the store last had that version of it. Then one listing of the store, which gives the version
//! of up to 1,000 objects a request, says for every cached record at once whether it is still current.
//!
//! Writes can be conditional: [`Store::create`] writes only if nothing is at the path, and [`Store::update`]
//! only if the record is unchanged since it was read. [`Store::probe`] checks at start that the backend enforces
//! them. A local directory has no such update, so nauth holds a lock on a file in it while it compares and writes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt};
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::clock::within;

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

/// `text` with `***` in place of the password of `url`. `object_store` names the whole URL in its error for a URL
/// that it cannot open.
fn without_password(url: &url::Url, text: &str) -> String {
    match url.password() {
        Some(password) if !password.is_empty() => text.replace(password, "***"),
        _ => text.to_string(),
    }
}

/// Opens the cloud store at `url`, and returns it with the path in the URL. This is `object_store::parse_url_opts`,
/// which has no way to set the client, with one that sends each request in a span. An option that the kind of store
/// does not read is ignored, as there.
///
/// # Arguments
/// * `retries` - false for a store that sends each request once, and returns the error when it gets no answer or a
///   5xx. `object_store` otherwise sends some requests again, among them a write without a condition.
fn cloud(
    url: &url::Url,
    options: &[(String, String)],
    record_http_bodies: bool,
    retries: bool,
) -> object_store::Result<(Arc<dyn ObjectStore>, Path)> {
    use object_store::{ObjectStoreScheme, RetryConfig};
    let retry = if retries { RetryConfig::default() } else { RetryConfig { max_retries: 0, ..RetryConfig::default() } };
    macro_rules! build {
        ($builder:ty) => {{
            let builder = <$builder>::new()
                .with_url(url.to_string())
                .with_retry(retry)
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

/// The error for an update of a record that is not there: it was deleted since it was read.
fn gone_is_changed(e: object_store::Error) -> StoreError {
    match e {
        object_store::Error::NotFound { .. } => StoreError::Precondition,
        e => map(e),
    }
}

/// The result of a write that was a task of its own.
fn finished<T>(task: Result<T, tokio::task::JoinError>) -> Result<T, StoreError> {
    task.map_err(|e| StoreError::Config(format!("a write stopped: {e}")))
}

/// Whether a listing gives the entity tag of `version`. Some stores put quotes around it only in a header. A record
/// without a tag never matches, so it is read again.
fn same_tag(version: &Version, listed: Option<&str>) -> bool {
    let bare = |tag: &str| tag.trim_matches('"').to_string();
    version.0.e_tag.as_deref().zip(listed).is_some_and(|(have, listed)| bare(have) == bare(listed))
}

/// How many records [`Store::get_all`] reads at the same time.
const READS_AT_ONCE: usize = 16;
/// How long an unknown path is remembered as missing.
const MISSING_TTL: Duration = Duration::from_secs(5);

/// How many records each cache holds.
const CACHE_ENTRIES: usize = 100_000;

/// How many objects one request to list a store returns.
const PAGE: usize = 1000;
/// The most requests that one listing may take. With more objects than that, each cached record is read again by
/// itself, because the pages come one after another and the requests that need a record wait for them.
const MAX_PAGES: usize = 5;
/// How long the count of a listing's requests is believed. A store that has become smaller is then listed again: a
/// count above what a listing may take would otherwise stop every later listing, for as long as the process runs.
const PAGES_TTL: Duration = Duration::from_hours(1);

/// How long the time of the last write to a path is kept, which is longer than any read of it takes.
const WRITTEN_TTL: Duration = Duration::from_secs(600);

/// The file in a local directory that is locked for each update, overwrite and delete.
const LOCK_FILE: &str = ".lock";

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
#[derive(Debug, Clone, PartialEq)]
pub struct Version(UpdateVersion);

/// A cached record.
struct Entry {
    bytes: Bytes,
    version: Version,
    /// the store had this version at this time
    as_of: Instant,
    /// when it was last asked for
    used: Instant,
}

/// What the cache has for a path.
enum Cached {
    Fresh(Bytes, Version),
    /// a record that may have changed since it was read
    Stale,
    Nothing,
}

/// What earlier listings of the store showed.
#[derive(Default)]
struct Listing {
    /// how many requests one takes, as far as is known
    pages: usize,
    /// when a listing last counted `pages`, which is believed for [`PAGES_TTL`]
    counted: Option<Instant>,
    failed: Option<Instant>,
}

impl Listing {
    /// `pages`, or 0 when the count is older than `ttl` and the store may hold fewer objects now.
    fn pages_known(&self, ttl: Duration) -> usize {
        if self.counted.is_some_and(|at| within(at, ttl)) { self.pages } else { 0 }
    }
}

/// The lock on a local directory's [`LOCK_FILE`], which every nauth process that uses the directory takes.
struct DirLock {
    path: std::path::PathBuf,
    /// held first, so that one thread at a time waits for the file
    gate: tokio::sync::Mutex<()>,
}

impl DirLock {
    /// Waits for the lock. Closing the file releases it, which also happens when the process ends.
    async fn take(&self) -> Result<(std::fs::File, tokio::sync::MutexGuard<'_, ()>), StoreError> {
        let gate = self.gate.lock().await;
        let path = self.path.clone();
        let locked = tokio::task::spawn_blocking(move || {
            let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
            file.lock()?;
            Ok::<_, std::io::Error>(file)
        });
        let failed = |e: String| StoreError::Config(format!("cannot lock {}: {e}", self.path.display()));
        let file = locked.await.map_err(|e| failed(e.to_string()))?.map_err(|e| failed(e.to_string()))?;
        Ok((file, gate))
    }
}

/// The time that several reads may take together.
struct Allowance {
    limit: Duration,
    left: std::sync::Mutex<Duration>,
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<dyn ObjectStore>,
    /// The same cloud store through a client that sends each request once, for [`Store::overwrite`]. `None` for a
    /// store that sends no HTTP requests, which `inner` writes once too.
    once: Option<Arc<dyn ObjectStore>>,
    /// set for a local directory, which has no update-if-unchanged
    local: Option<Arc<DirLock>>,
    /// how long after `Entry::as_of` a cached record is used; zero turns the cache off
    ttl: Duration,
    found: Arc<std::sync::Mutex<HashMap<String, Entry>>>,
    missing: Cache<()>,
    /// when this instance last wrote or deleted a path
    written: Cache<Instant>,
    /// held while the store is listed, so that concurrent requests wait for one listing
    listing: Arc<tokio::sync::Mutex<Listing>>,
    /// [`PAGES_TTL`], which a test shortens
    pages_ttl: Duration,
    /// the paths that this instance is writing or deleting now
    writes: Arc<std::sync::Mutex<HashMap<String, Writers>>>,
    /// requests that read the object store (GET and LIST), for tests and diagnostics
    reads: Arc<std::sync::atomic::AtomicU64>,
    /// objects written to the object store (PUT), for tests and diagnostics
    puts: Arc<std::sync::atomic::AtomicU64>,
    /// how long the reads of a record may still take, from [`Store::reads_within`]
    allowance: Option<Arc<Allowance>>,
}

/// The writes and deletes of one path that are under way.
#[derive(Default)]
struct Writers {
    running: usize,
    /// two of them ran at the same time, so which one the store has last is not known
    overlap: bool,
}

/// A write or delete under way. When it is dropped, also because the request that made it was canceled, the cache
/// holds `record`, or nothing for the path.
struct Writing<'a> {
    store: &'a Store,
    path: &'a str,
    began: Instant,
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
        self.store.written.insert(self.path, Instant::now());
        match self.record.take().filter(|_| !overlap) {
            Some((bytes, version)) => self.store.keep(self.path, bytes, version, self.began),
            None => self.store.forget(self.path),
        }
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("inner", &self.inner.to_string())
            .field("local", &self.local.is_some())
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
        // the errors do not show the URL, which can hold a password
        let parsed = url::Url::parse(url).map_err(|e| StoreError::Config(format!("the store's URL: {e}")))?;
        let mut once = None;
        let (inner, local): (Arc<dyn ObjectStore>, Option<std::path::PathBuf>) = match parsed.scheme() {
            "file" => {
                let dir =
                    parsed.to_file_path().map_err(|()| StoreError::Config("the store's URL is not a path".into()))?;
                // a directory nauth creates is for its user only: the records hold email addresses, the hashes of
                // keys and the encrypted signing key
                std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
                    .create(&dir)
                    .map_err(|e| StoreError::Config(format!("cannot create {}: {e}", dir.display())))?;
                ignore_in_git(&dir);
                let fs = object_store::local::LocalFileSystem::new_with_prefix(&dir).map_err(map)?;
                (Arc::new(fs), Some(dir.join(LOCK_FILE)))
            }
            _ => {
                let open = |retries| {
                    let opened = cloud(&parsed, options, record_http_bodies, retries);
                    let (store, prefix) =
                        opened.map_err(|e| StoreError::Config(without_password(&parsed, &e.to_string())))?;
                    Ok::<Arc<dyn ObjectStore>, StoreError>(if prefix.as_ref().is_empty() {
                        store
                    } else {
                        Arc::new(object_store::prefix::PrefixStore::new(store, prefix))
                    })
                };
                // each open of `memory://` is another store, which would not have the records of the first
                once = (parsed.scheme() != "memory").then(|| open(false)).transpose()?;
                (open(true)?, None)
            }
        };
        Ok(Self { once, ..Self::from_parts(inner, local, cache_ttl) })
    }

    /// An in-memory store with a 30 second cache.
    pub fn memory() -> Self {
        Self::from_parts(Arc::new(object_store::memory::InMemory::new()), None, Duration::from_secs(30))
    }

    /// A store on `inner`, for tests and the fuzz target, which change what the backend does.
    pub fn on(inner: Arc<dyn ObjectStore>, cache_ttl: Duration) -> Self {
        Self::from_parts(inner, None, cache_ttl)
    }

    /// Wraps a backend. `local` is the file to lock for a directory store, which cannot update a record only if it
    /// is unchanged.
    fn from_parts(inner: Arc<dyn ObjectStore>, local: Option<std::path::PathBuf>, cache_ttl: Duration) -> Self {
        Self {
            inner,
            once: None,
            local: local.map(|path| Arc::new(DirLock { path, gate: tokio::sync::Mutex::default() })),
            ttl: cache_ttl,
            found: Arc::default(),
            missing: Cache::new(MISSING_TTL, CACHE_ENTRIES),
            written: Cache::new(WRITTEN_TTL, CACHE_ENTRIES),
            listing: Arc::default(),
            pages_ttl: PAGES_TTL,
            writes: Arc::default(),
            reads: Arc::default(),
            puts: Arc::default(),
            allowance: None,
        }
    }

    /// This store, for a caller whose reads of records may take `limit` together, the retries and the wait for another
    /// caller's listing included. A read that is not done by then fails with [`StoreError::TimedOut`]. Writes and
    /// listings have no limit, because a write that is given up may still be carried out.
    #[must_use]
    pub fn reads_within(&self, limit: Duration) -> Self {
        Self { allowance: Some(Arc::new(Allowance { limit, left: std::sync::Mutex::new(limit) })), ..self.clone() }
    }

    /// This store with no limit from [`Store::reads_within`].
    #[must_use]
    pub fn unlimited(&self) -> Self {
        Self { allowance: None, ..self.clone() }
    }

    /// What `read` gives, if the allowance lasts that long. The time it took is taken off the allowance.
    async fn in_time<T>(&self, read: impl Future<Output = Result<T, StoreError>> + Send) -> Result<T, StoreError> {
        let Some(allowance) = &self.allowance else { return read.await };
        let left = || allowance.left.lock().unwrap_or_else(PoisonError::into_inner);
        let (began, limit) = (tokio::time::Instant::now(), *left());
        let read = tokio::time::timeout(limit, read).await;
        let took = began.elapsed();
        let mut left = left();
        *left = left.saturating_sub(took);
        read.unwrap_or(Err(StoreError::TimedOut(allowance.limit)))
    }

    /// Locks the cached records. A lock poisoned by a panic in another thread is used anyway.
    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.found.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Caches a record that the store had at `as_of`. A full cache first drops the records that are not fresh, then
    /// every record: that costs only reads from the store.
    fn keep(&self, path: &str, bytes: Bytes, version: Version, as_of: Instant) {
        if self.ttl.is_zero() {
            return;
        }
        let mut found = self.cache();
        if found.len() >= CACHE_ENTRIES && !found.contains_key(path) {
            found.retain(|_, entry| within(entry.as_of, self.ttl));
            if found.len() >= CACHE_ENTRIES {
                found.clear();
            }
        }
        found.insert(path.to_string(), Entry { bytes, version, as_of, used: Instant::now() });
    }

    /// Drops a record from the cache.
    fn forget(&self, path: &str) {
        self.cache().remove(path);
    }

    /// What the cache has for `path`, which is noted as used now.
    fn cached(&self, path: &str) -> Cached {
        match self.cache().get_mut(path) {
            Some(entry) => {
                entry.used = Instant::now();
                if within(entry.as_of, self.ttl) {
                    Cached::Fresh(entry.bytes.clone(), entry.version.clone())
                } else {
                    Cached::Stale
                }
            }
            None => Cached::Nothing,
        }
    }

    /// How many cached records were used lately, which is how many reads one listing can save.
    fn in_use(&self) -> usize {
        self.cache().values().filter(|entry| within(entry.used, 2 * self.ttl)).count()
    }

    /// Lists the store to learn which cached records are still current, drops the others, and returns. It does
    /// nothing when a listing would take as many requests as reading the records in use, or failed just now: the
    /// caller then reads the record it needs.
    async fn revalidate(&self, path: &str) {
        // A directory gives a file's inode, time and size as its entity tag, which two versions of a record can share
        // ([`Store::version`]). A listing would call the older one current for as long as it stays cached.
        if self.local.is_some() {
            return;
        }
        let mut listing = self.listing.lock().await;
        // another request may have listed the store while this one waited
        if matches!(self.cached(path), Cached::Fresh(..)) || listing.failed.is_some_and(|at| within(at, MISSING_TTL)) {
            return;
        }
        let most = self.in_use().saturating_sub(1).min(MAX_PAGES);
        if listing.pages_known(self.pages_ttl).max(1) > most {
            return;
        }
        let began = Instant::now();
        listing.counted = Some(began);
        self.count_read();
        let mut objects = self.inner.list(None);
        let mut current: HashSet<String> = HashSet::new();
        let mut seen: usize = 0;
        loop {
            match objects.try_next().await {
                Ok(Some(object)) => {
                    seen += 1;
                    listing.pages = seen.div_ceil(PAGE);
                    if listing.pages > most {
                        return;
                    }
                    let path = object.location.as_ref();
                    if self.cache().get(path).is_some_and(|entry| same_tag(&entry.version, object.e_tag.as_deref())) {
                        current.insert(path.to_string());
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "listing the store failed; reading each record instead");
                    listing.failed = Some(Instant::now());
                    return;
                }
            }
        }
        // a record read or written since the listing began is newer than the listing
        self.cache().retain(|path, entry| {
            if entry.as_of >= began {
                true
            } else {
                entry.as_of = began;
                current.contains(path)
            }
        });
    }

    /// Called before every write and delete of `path`. The caches change when the result is dropped.
    fn begin<'a>(&'a self, path: &'a str) -> Writing<'a> {
        let mut writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let here = writes.entry(path.to_string()).or_default();
        here.overlap |= here.running > 0;
        here.running += 1;
        Writing { store: self, path, began: Instant::now(), record: None }
    }

    /// How many requests have read the object store (GET and LIST) through this store and its clones.
    pub fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many requests have written to the object store (PUT) through this store and its clones, failed ones
    /// included. Deletes are not counted.
    pub fn puts(&self) -> u64 {
        self.puts.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Counts one PUT sent to the backend.
    fn count_put(&self) {
        self.puts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Counts one GET or LIST sent to the backend.
    fn count_read(&self) {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The version of a record that holds `bytes`. A directory has none of its own, so there it is their SHA-256. The
    /// entity tag is not enough: it is the inode, the time of the write and the size, and two writes within one tick of
    /// the file system's clock can have all three the same.
    fn version(&self, bytes: &Bytes, e_tag: Option<String>, version: Option<String>) -> Version {
        let version = if self.local.is_some() { Some(crate::crypto::sha256_hex(bytes)) } else { version };
        Version(UpdateVersion { e_tag, version })
    }

    /// Reads the bytes and version at `path` from the backend, never from the cache. `None` when nothing is there.
    async fn fetch(&self, path: &str) -> Result<Option<(Bytes, Version)>, StoreError> {
        self.count_read();
        match self.inner.get(&Path::from(path)).await {
            Ok(r) => {
                let (e_tag, version) = (r.meta.e_tag.clone(), r.meta.version.clone());
                let bytes = r.bytes().await.map_err(map)?;
                let version = self.version(&bytes, e_tag, version);
                Ok(Some((bytes, version)))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(map(e)),
        }
    }

    /// Parses a record's JSON. The error names `path`.
    fn decode<T: DeserializeOwned>(path: &str, bytes: &[u8]) -> Result<T, StoreError> {
        serde_json::from_slice(bytes).map_err(|error| StoreError::Json { path: path.to_string(), error })
    }

    /// [`Store::fetch`], which also puts what it read in the cache. When this instance wrote the path meanwhile, the
    /// cache keeps what that write left there.
    async fn fetch_and_keep(&self, path: &str) -> Result<Option<(Bytes, Version)>, StoreError> {
        let began = Instant::now();
        let read = self.fetch(path).await?;
        let writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        // mutants-equivalent: `< with <=` differs only for a write that ended in the same nanosecond
        if !writes.contains_key(path) && self.written.get(path).is_none_or(|at| at < began) {
            if let Some((bytes, version)) = &read {
                self.missing.remove(path);
                self.keep(path, bytes.clone(), version.clone(), began);
            } else {
                self.forget(path);
                if !self.ttl.is_zero() {
                    self.missing.insert(path, ());
                }
            }
        }
        drop(writes);
        Ok(read)
    }

    /// Reads the bytes and version at `path` through the cache, as [`Store::get`] does.
    pub async fn read(&self, path: &str) -> Result<Option<(Bytes, Version)>, StoreError> {
        let mut cached = self.cached(path);
        if matches!(cached, Cached::Stale) {
            self.revalidate(path).await;
            cached = self.cached(path);
        }
        match cached {
            Cached::Fresh(bytes, version) => Ok(Some((bytes, version))),
            Cached::Nothing if self.missing.get(path).is_some() => Ok(None),
            Cached::Stale | Cached::Nothing => self.fetch_and_keep(path).await,
        }
    }

    /// Reads a record, through the cache. The store had this record at most `cache_ttl` ago, and a path found missing
    /// is reported missing for the next 5 seconds.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>, StoreError> {
        Ok(self.get_versioned(path).await?.map(|(value, _)| value))
    }

    /// [`Store::get`], with the version to update against. An update of a record that has changed since it was cached
    /// fails with [`StoreError::Precondition`].
    pub async fn get_versioned<T: DeserializeOwned>(&self, path: &str) -> Result<Option<(T, Version)>, StoreError> {
        Self::decoded(path, self.in_time(self.read(path)).await?)
    }

    /// [`Store::get_versioned`] for a record that must hold a key that nauth issued, such as a user's session. When
    /// the cached record does not, another instance may have added it since, so the record is read again, at most
    /// once in 5 seconds for each key.
    ///
    /// # Arguments
    /// * `key` - the key's id
    /// * `holds` - whether a record holds the key
    pub async fn get_holding<T: DeserializeOwned>(
        &self,
        path: &str,
        key: &str,
        holds: impl Fn(&T) -> bool + Send,
    ) -> Result<Option<(T, Version)>, StoreError> {
        match self.get_versioned::<T>(path).await? {
            Some((record, version)) if holds(&record) => Ok(Some((record, version))),
            Some(_) | None if self.ttl.is_zero() => Ok(None),
            _ => {
                // no path holds a colon, so this is not the name of a missing record
                let gone = format!("key:{key}");
                if self.missing.get(&gone).is_some() {
                    return Ok(None);
                }
                let read = self.get_fresh::<T>(path).await?.filter(|(record, _)| holds(record));
                if read.is_none() {
                    self.missing.insert(&gone, ());
                }
                Ok(read)
            }
        }
    }

    /// Reads a record from the store itself, with the version to update against.
    pub async fn get_fresh<T: DeserializeOwned>(&self, path: &str) -> Result<Option<(T, Version)>, StoreError> {
        Self::decoded(path, self.in_time(self.fetch_and_keep(path)).await?)
    }

    /// The record in what a read gave.
    fn decoded<T: DeserializeOwned>(
        path: &str,
        read: Option<(Bytes, Version)>,
    ) -> Result<Option<(T, Version)>, StoreError> {
        read.map(|(bytes, version)| Ok((Self::decode(path, &bytes)?, version))).transpose()
    }

    /// Serializes a record as JSON.
    fn encode<T: Serialize>(value: &T) -> Bytes {
        // serializing these plain structs cannot fail
        Bytes::from(serde_json::to_vec(value).unwrap_or_default())
    }

    /// [`Store::put_now`]. A write in a local directory that takes the lock is a task of its own, which a canceled
    /// request does not stop: the write would go on without the lock, and after the cache was updated.
    async fn put_mode(&self, path: &str, bytes: Bytes, mode: PutMode) -> Result<(), StoreError> {
        match (&self.local, &mode) {
            (Some(_), PutMode::Update(_) | PutMode::Overwrite) => {
                let (store, path) = (self.clone(), path.to_string());
                finished(tokio::spawn(async move { store.put_now(&path, bytes, mode).await }).await)?
            }
            _ => self.put_now(path, bytes, mode).await,
        }
    }

    /// Writes `bytes` under the condition `mode`. The cache then holds them, or nothing for `path` when the write
    /// failed, `bytes` is an empty marker, or the store gave no version to update against.
    async fn put_now(&self, path: &str, bytes: Bytes, mode: PutMode) -> Result<(), StoreError> {
        let mut writing = self.begin(path);
        let payload = PutPayload::from(bytes.clone());
        let location = Path::from(path);
        let r = match (&self.local, mode) {
            (Some(lock), PutMode::Update(expected)) => {
                let _locked = lock.take().await?;
                self.count_read();
                let current = self.inner.get(&location).await.map_err(gone_is_changed)?.bytes().await.map_err(map)?;
                if expected.version != Some(crate::crypto::sha256_hex(&current)) {
                    return Err(StoreError::Precondition);
                }
                self.count_put();
                self.inner.put_opts(&location, payload, PutOptions::from(PutMode::Overwrite)).await
            }
            (Some(lock), PutMode::Overwrite) => {
                // not between the read and the write of an update, which would write over this one
                let _locked = lock.take().await?;
                self.count_put();
                self.inner.put_opts(&location, payload, PutOptions::from(PutMode::Overwrite)).await
            }
            (_, mode) => {
                // An overwrite is sent once. `object_store` would send it again after a timeout or a 5xx, and the
                // store may have applied the first one: the second would then write over what others wrote since.
                let once = self.once.as_ref().filter(|_| matches!(mode, PutMode::Overwrite));
                self.count_put();
                once.unwrap_or(&self.inner).put_opts(&location, payload, PutOptions::from(mode)).await
            }
        };
        let version = r.as_ref().ok().filter(|r| !bytes.is_empty() && (r.e_tag.is_some() || r.version.is_some()));
        let version = version.map(|r| self.version(&bytes, r.e_tag.clone(), r.version.clone()));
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

    /// Writes a record only if it has not changed since `version` was read.
    pub async fn update<T: Serialize>(&self, path: &str, value: &T, version: Version) -> Result<(), StoreError> {
        self.put_mode(path, Self::encode(value), PutMode::Update(version.0)).await
    }

    /// Writes a record whatever is at `path`, also when others have written there since this instance read it. No
    /// other writer can make it fail, and an [`Store::update`] that read the record before it is refused.
    ///
    /// The request is sent once. When a cloud store gives no answer or a 5xx, this is an error, and the store may
    /// have applied the write: sending the same bytes again later would undo what was written in between.
    pub async fn overwrite<T: Serialize>(&self, path: &str, value: &T) -> Result<(), StoreError> {
        self.put_mode(path, Self::encode(value), PutMode::Overwrite).await
    }

    /// Deletes the object at `path`. Deleting a path that holds nothing is not an error.
    pub async fn delete(&self, path: &str) -> Result<(), StoreError> {
        self.delete_all(&[path.to_string()]).await
    }

    /// Deletes several objects, in one request for each 100 or more where the store has a request for that. Deleting
    /// a path that holds nothing is not an error. The error is the first one, and the objects after it are deleted.
    pub async fn delete_all(&self, paths: &[String]) -> Result<(), StoreError> {
        self.delete_each(paths).await?.into_iter().collect()
    }

    /// [`Store::delete_all`], with the result for each path, in their order. In a local directory it is a task of its
    /// own, as a write is in [`Store::put_mode`].
    async fn delete_each(&self, paths: &[String]) -> Result<Vec<Result<(), StoreError>>, StoreError> {
        if self.local.is_some() {
            let (store, paths) = (self.clone(), paths.to_vec());
            finished(tokio::spawn(async move { store.delete_now(&paths).await }).await)?
        } else {
            self.delete_now(paths).await
        }
    }

    /// Does what [`Store::delete_each`] says.
    async fn delete_now(&self, paths: &[String]) -> Result<Vec<Result<(), StoreError>>, StoreError> {
        let _locked = match &self.local {
            Some(lock) => Some(lock.take().await?),
            None => None,
        };
        let _writing: Vec<_> = paths.iter().map(|p| self.begin(p)).collect();
        let locations: Vec<_> = paths.iter().map(|p| Ok(Path::from(p.as_str()))).collect();
        let deleted = self.inner.delete_stream(futures_util::stream::iter(locations).boxed());
        let results = deleted.map(|r| match r {
            Ok(_) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(map(e)),
        });
        Ok(results.collect().await)
    }

    /// Deletes a key's record and the `markers` that index it.
    ///
    /// A request for several objects can delete some of them only. When the record is left, its markers are written
    /// again, because revoking all of a user's keys finds them by the markers.
    pub async fn delete_indexed(&self, path: &str, markers: &[String]) -> Result<(), StoreError> {
        let paths: Vec<String> = std::iter::once(path.to_string()).chain(markers.iter().cloned()).collect();
        let results = self.delete_each(&paths).await?;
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

    /// Every path in the store, with the time of its last write in Unix seconds.
    pub async fn list_times(&self) -> Result<Vec<(String, i64)>, StoreError> {
        self.count_read();
        let objects = self.inner.list(None).map_ok(|m| (m.location.to_string(), m.last_modified.timestamp()));
        objects.try_collect().await.map_err(map)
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

    /// [`Store::list`] without the paths up to `after`, which the store leaves out itself.
    pub async fn list_after(&self, prefix: &str, after: &str) -> Result<Vec<String>, StoreError> {
        self.count_read();
        let objects = self.inner.list_with_offset(Some(&Path::from(prefix)), &Path::from(after));
        let mut paths: Vec<String> = objects.map_ok(|m| m.location.to_string()).try_collect().await.map_err(map)?;
        paths.sort();
        Ok(paths)
    }

    /// The path of every record under `prefix`, sorted: those that end in `.json`.
    pub async fn list_record_paths(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let mut paths = self.list(prefix).await?;
        // nauth names every record itself, always with this exact suffix
        #[allow(clippy::case_sensitive_file_extension_comparisons)]
        paths.retain(|p| p.ends_with(".json"));
        Ok(paths)
    }

    /// Every record under `prefix`, read through the cache.
    pub async fn list_records<T: DeserializeOwned + Send>(&self, prefix: &str) -> Result<Vec<T>, StoreError> {
        let paths = self.list_record_paths(prefix).await?;
        Ok(self.get_all(&paths).await?.into_iter().flatten().collect())
    }

    /// The records at `paths`, in their order, each `None` if there is none. They are read through the cache,
    /// several at a time. The first error ends the reading.
    pub async fn get_all<T: DeserializeOwned + Send>(&self, paths: &[String]) -> Result<Vec<Option<T>>, StoreError> {
        // collected, because the compiler cannot prove that a stream which holds the closure is `Send`
        let reads: Vec<_> = paths.iter().map(|path| self.get::<T>(path)).collect();
        futures_util::stream::iter(reads).buffered(READS_AT_ONCE).try_collect().await
    }

    /// The records at `paths` as [`Store::get_all`] gives them, read from the store itself. The cache stays as it is.
    pub async fn get_all_uncached<T: DeserializeOwned + Send>(
        &self,
        paths: &[String],
    ) -> Result<Vec<Option<T>>, StoreError> {
        let read = async |path: &String| -> Result<Option<T>, StoreError> {
            Ok(Self::decoded(path, self.fetch(path).await?)?.map(|(record, _)| record))
        };
        let mut out = Vec::with_capacity(paths.len());
        for some in paths.chunks(READS_AT_ONCE) {
            out.extend(futures_util::future::try_join_all(some.iter().map(&read)).await?);
        }
        Ok(out)
    }

    /// Checks that the store enforces conditional writes, which single use and unique ids depend on, and that nauth may
    /// delete from it, which revoking a token depends on.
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
        let id = crate::crypto::random_id().map_err(|e| StoreError::Config(e.to_string()))?;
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
            let Some((_, v1)) = self.fetch(path).await? else { return Err(unsafe_store("the probe vanished")) };
            self.put_mode(path, Bytes::from_static(b"1"), PutMode::Update(v1.0.clone())).await?;
            match self.put_mode(path, Bytes::from_static(b"2"), PutMode::Update(v1.0)).await {
                Err(StoreError::Precondition) => Ok(()),
                Ok(()) => Err(unsafe_store("an update with a stale version succeeded")),
                Err(e) => Err(e),
            }
        }
        .await;
        let deleted = self.delete(path).await;
        // a store that keeps what nauth deletes would keep revoked tokens, which then go on working
        result.and(deleted.map_err(|e| StoreError::Unsafe(format!("nauth cannot delete from the object store: {e}"))))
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
        assert!(s.local.is_none());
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

    /// A store whose credentials do not allow a deletion does not pass the probe.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_store_that_does_not_delete_fails_the_probe() {
        for (keep, ok) in [("nothing", true), ("probe", false)] {
            let inner = Keeping { inner: Arc::default(), keep, deletes: Arc::default() };
            let s = Store::from_parts(Arc::new(inner), None, Duration::ZERO);
            match s.probe().await {
                Ok(()) => assert!(ok),
                Err(e) => assert!(!ok && e.to_string().contains("cannot delete"), "{e}"),
            }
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
            let s = Store::from_parts(Arc::new(inner), None, Duration::from_secs(30));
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
        let s = Store::from_parts(Arc::new(inner), None, Duration::ZERO);
        let limit = Duration::from_secs(30);
        assert!(matches!(s.probe_within(limit).await, Err(StoreError::TimedOut(l)) if l == limit));
        assert_eq!(s.list("probe").await.unwrap(), Vec::<String>::new());
        // two instances that probe at once each have an object of their own
        let long = Duration::from_secs(90);
        let (a, b) = tokio::join!(s.probe_within(long), s.probe_within(long));
        a.and(b).unwrap();
    }

    #[test]
    fn a_password_is_not_in_an_error() {
        let url = |text: &str| url::Url::parse(text).unwrap();
        let with = url("s3://key:hunter2@bucket/x");
        assert_eq!(
            without_password(&with, "cannot open s3://key:hunter2@bucket/x"),
            "cannot open s3://key:***@bucket/x"
        );
        assert_eq!(without_password(&url("s3://bucket/x"), "cannot open it"), "cannot open it");
        assert_eq!(without_password(&url("s3://key:@bucket/x"), "cannot open it"), "cannot open it");
    }

    /// A listing that met more objects than it may list is not tried again while its count is believed. Once the
    /// count is older than `pages_ttl`, a store that has become smaller is listed again, in one request.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_store_that_became_smaller_is_listed_again() {
        let ttl = Duration::from_millis(100);
        let mut s = Store::from_parts(Arc::new(object_store::memory::InMemory::new()), None, ttl);
        assert_eq!(s.pages_ttl, Duration::from_secs(3600));
        let records: Vec<String> = (0..7).map(|i| format!("{i}.json")).collect();
        let markers: Vec<String> = (0..MAX_PAGES * PAGE).map(|i| format!("marker/{i}")).collect();
        for path in &records {
            s.create(path, &1).await.unwrap();
        }
        for path in &markers {
            s.create_marker(path).await.unwrap();
        }
        let read_all = async |s: &Store| {
            tokio::time::sleep(ttl).await;
            let before = s.reads();
            for path in &records {
                assert_eq!(s.get::<i32>(path).await.unwrap(), Some(1));
            }
            s.reads() - before
        };
        // a listing that stops at the sixth page, and then each record
        assert_eq!(read_all(&s).await, 8);
        assert_eq!(s.listing.lock().await.pages, MAX_PAGES + 1);
        s.delete_all(&markers).await.unwrap();
        assert_eq!(read_all(&s).await, 7, "no listing while the count is believed");
        s.pages_ttl = Duration::ZERO;
        assert_eq!(read_all(&s).await, 1, "one listing, which finds every record current");
        assert_eq!(s.listing.lock().await.pages, 1);
    }

    /// The cache holds a record that was just written, and not an empty marker, of which there can be one per token.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_marker_is_not_cached() {
        let s = Store::memory();
        s.create("a.json", &1).await.unwrap();
        s.create_marker("index/a").await.unwrap();
        assert_eq!(s.cache().keys().collect::<Vec<_>>(), ["a.json"]);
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
        let cached = |path: &str| s.cache().get(path).map(|entry| entry.bytes.clone());
        let finish = |mut writing: Writing<'_>, text| writing.record = record(text);
        finish(s.begin("a"), "one");
        assert_eq!(cached("a").as_deref(), Some(&b"one"[..]));
        // the later of two to reach the store finishes first, while a third path is written
        let (early, late, other) = (s.begin("a"), s.begin("a"), s.begin("b"));
        finish(late, "late");
        finish(early, "early");
        finish(other, "other");
        assert_eq!((cached("a"), cached("b").as_deref()), (None, Some(&b"other"[..])));
        // a delete, then a write that was canceled
        finish(s.begin("a"), "two");
        assert!(cached("a").is_some());
        drop(s.begin("a"));
        assert_eq!(cached("a"), None);
        assert!(s.writes.lock().unwrap().is_empty());
    }

    /// A full cache drops the records that are not fresh, and every record only when all of them are.
    #[test]
    #[cfg_attr(miri, ignore = "miri takes too long to fill the cache")]
    fn a_full_cache_drops_old_records_first() {
        let s = Store::from_parts(Arc::new(object_store::memory::InMemory::new()), None, Duration::from_secs(30));
        let keep = |path: &str, as_of| {
            let version = Version(UpdateVersion { e_tag: Some("1".into()), version: None });
            s.keep(path, Bytes::from_static(b"x"), version, as_of);
        };
        let now = Instant::now();
        let old = now.checked_sub(Duration::from_secs(60)).unwrap();
        keep("fresh", now);
        for i in 1..CACHE_ENTRIES {
            keep(&i.to_string(), old);
        }
        keep("1", old);
        assert_eq!(s.cache().len(), CACHE_ENTRIES, "replacing a record drops none");
        keep("new", now);
        assert_eq!(s.cache().len(), 2);
        assert!(s.cache().contains_key("fresh"));
        for i in 2..CACHE_ENTRIES {
            keep(&i.to_string(), now);
        }
        keep("last", now);
        assert_eq!(s.cache().len(), 1, "all were fresh");
    }

    /// After a listing fails, none is tried for [`MISSING_TTL`].
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_failed_listing_is_not_repeated_at_once() {
        let s = Store::from_parts(Arc::new(object_store::memory::InMemory::new()), None, Duration::from_secs(30));
        for path in ["a", "b"] {
            s.create(path, &"record").await.unwrap();
        }
        let ago = |secs| Instant::now().checked_sub(Duration::from_secs(secs)).unwrap();
        for (failed, reads) in [(0, 0), (6, 1)] {
            s.cache().values_mut().for_each(|entry| entry.as_of = ago(31));
            s.listing.lock().await.failed = Some(ago(failed));
            s.revalidate("a").await;
            assert_eq!(s.reads(), reads, "failed {failed} s ago");
        }
    }

    /// What is read while this instance writes the same path is not cached: it may be from before the write.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot open the socket of a tokio runtime")]
    async fn a_read_during_a_write_is_not_cached() {
        let s = Store::from_parts(Arc::new(object_store::memory::InMemory::new()), None, Duration::from_secs(30));
        s.create("a", &"record").await.unwrap();
        s.forget("a");
        let writing = s.begin("a");
        assert!(s.fetch_and_keep("a").await.unwrap().is_some());
        assert!(!s.cache().contains_key("a"));
        drop(writing);
        s.fetch_and_keep("a").await.unwrap();
        assert!(s.cache().contains_key("a"));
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
