//! Phase 0 spike: conditional puts through object_store under concurrency.
//!
//! For each backend, runs:
//! - create-if-absent race: N tasks put the same new path with PutMode::Create, exactly one must win.
//! - update-if-unchanged race: N tasks read the same version, then all put PutMode::Update with it,
//!   exactly one must win and the object must hold the winner's body.
//! - stale update: an update with a version that has since changed must fail with Precondition.
//! - local directory only: Update must be NotImplemented, and marker objects (Create) must be
//!   single-winner both across tasks and across processes.
//!
//! Usage: spike-store <backend>... where backend is memory | local | gcs | s3-gcs | s3 | azure
//! Credentials come from environment variables, see README.md.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use object_store::{
    Error, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion, path::Path,
};
use tokio::sync::Barrier;

const TASKS: usize = 16;
const ROUNDS: usize = 10;

type Store = Arc<dyn ObjectStore>;

#[derive(Default)]
struct Report {
    failures: Vec<String>,
}

impl Report {
    fn check(&mut self, ok: bool, what: String) {
        if ok {
            println!("  ok   {what}");
        } else {
            println!("  FAIL {what}");
            self.failures.push(what);
        }
    }
}

fn classify<T>(r: &Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(Error::AlreadyExists { .. }) => "already_exists",
        Err(Error::Precondition { .. }) => "precondition",
        Err(Error::NotImplemented { .. }) => "not_implemented",
        Err(Error::NotFound { .. }) => "not_found",
        Err(_) => "other",
    }
}

fn tally<T>(results: &[Result<T, Error>]) -> std::collections::BTreeMap<&'static str, usize> {
    let mut m = std::collections::BTreeMap::new();
    for r in results {
        *m.entry(classify(r)).or_default() += 1;
    }
    for r in results {
        if let Err(e) = r
            && classify(r) == "other"
        {
            println!("    unexpected error: {e}");
        }
    }
    m
}

async fn create_race(store: &Store, prefix: &str, report: &mut Report, label: &str) {
    for round in 0..ROUNDS {
        let path = Path::from(format!("{prefix}/{label}/{round}"));
        let barrier = Arc::new(Barrier::new(TASKS));
        let start = Instant::now();
        let results = join_all((0..TASKS).map(|i| {
            let store = store.clone();
            let path = path.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                let opts = PutOptions::from(PutMode::Create);
                store
                    .put_opts(&path, PutPayload::from(format!("task {i}")), opts)
                    .await
            })
        }))
        .await
        .into_iter()
        .map(|j| j.expect("task panicked"))
        .collect::<Vec<_>>();
        let t = tally(&results);
        report.check(
            t.get("ok") == Some(&1) && t.get("already_exists") == Some(&(TASKS - 1)),
            format!("{label} round {round}: {t:?} in {:?}", start.elapsed()),
        );
    }
}

async fn update_race(store: &Store, prefix: &str, report: &mut Report) {
    for round in 0..ROUNDS {
        let path = Path::from(format!("{prefix}/update/{round}"));
        store
            .put(&path, PutPayload::from_static(b"initial"))
            .await
            .expect("initial put");
        let barrier = Arc::new(Barrier::new(TASKS));
        let start = Instant::now();
        let results = join_all((0..TASKS).map(|i| {
            let store = store.clone();
            let path = path.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                let meta = store.head(&path).await?;
                // every task holds the same version before any of them writes
                barrier.wait().await;
                let version = UpdateVersion {
                    e_tag: meta.e_tag,
                    version: meta.version,
                };
                let opts = PutOptions::from(PutMode::Update(version));
                store
                    .put_opts(&path, PutPayload::from(format!("task {i}")), opts)
                    .await
                    .map(|_| i)
            })
        }))
        .await
        .into_iter()
        .map(|j| j.expect("task panicked"))
        .collect::<Vec<_>>();
        let t = tally(&results);
        let winner = results.iter().find_map(|r| r.as_ref().ok().copied());
        let body = store
            .get(&path)
            .await
            .expect("get")
            .bytes()
            .await
            .expect("bytes");
        let body_ok = winner.is_some_and(|w| body == format!("task {w}").as_bytes());
        report.check(
            t.get("ok") == Some(&1) && t.get("precondition") == Some(&(TASKS - 1)) && body_ok,
            format!(
                "update round {round}: {t:?}, body={:?} in {:?}",
                String::from_utf8_lossy(&body),
                start.elapsed()
            ),
        );
    }
}

async fn stale_update(store: &Store, prefix: &str, report: &mut Report) {
    let path = Path::from(format!("{prefix}/stale"));
    let first = store
        .put(&path, PutPayload::from_static(b"v1"))
        .await
        .expect("put v1");
    let v1 = UpdateVersion {
        e_tag: first.e_tag,
        version: first.version,
    };
    println!("    version after put: {v1:?}");
    let second = store
        .put_opts(
            &path,
            PutPayload::from_static(b"v2"),
            PutMode::Update(v1.clone()).into(),
        )
        .await;
    report.check(
        second.is_ok(),
        format!("update with current version: {}", classify(&second)),
    );
    let third = store
        .put_opts(
            &path,
            PutPayload::from_static(b"v3"),
            PutMode::Update(v1).into(),
        )
        .await;
    report.check(
        classify(&third) == "precondition",
        format!("update with stale version: {}", classify(&third)),
    );
    // the version returned by a put is usable for the next update, as returned by head
    if let Ok(second) = second {
        let head = store.head(&path).await.expect("head");
        report.check(
            head.e_tag == second.e_tag && head.version == second.version,
            format!(
                "put result matches head: put={:?}/{:?} head={:?}/{:?}",
                second.e_tag, second.version, head.e_tag, head.version
            ),
        );
    }
    let missing = Path::from(format!("{prefix}/never-created"));
    let r = store
        .put_opts(
            &missing,
            PutPayload::from_static(b"x"),
            PutMode::Update(UpdateVersion {
                e_tag: Some("\"abc\"".into()),
                version: Some("1".into()),
            })
            .into(),
        )
        .await;
    report.check(
        matches!(classify(&r), "precondition" | "not_found"),
        format!("update of a missing object: {}", classify(&r)),
    );
}

async fn local_no_update(store: &Store, prefix: &str, report: &mut Report) {
    let path = Path::from(format!("{prefix}/local-update"));
    let put = store
        .put(&path, PutPayload::from_static(b"v1"))
        .await
        .expect("put");
    let r = store
        .put_opts(
            &path,
            PutPayload::from_static(b"v2"),
            PutMode::Update(UpdateVersion {
                e_tag: put.e_tag,
                version: put.version,
            })
            .into(),
        )
        .await;
    report.check(
        classify(&r) == "not_implemented",
        format!("local Update is NotImplemented: {}", classify(&r)),
    );
}

/// Several OS processes race to create the same marker in one directory.
fn local_multiprocess(root: &std::path::Path, prefix: &str, report: &mut Report) {
    const PROCS: usize = 12;
    let exe = std::env::current_exe().expect("current_exe");
    for round in 0..ROUNDS {
        let key = format!("{prefix}/cred/refresh/{round}.used");
        let start_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 400;
        let children = (0..PROCS)
            .map(|_| {
                std::process::Command::new(&exe)
                    .args([
                        "child-create",
                        &root.display().to_string(),
                        &key,
                        &start_at.to_string(),
                    ])
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .expect("spawn")
            })
            .collect::<Vec<_>>();
        let codes = children
            .into_iter()
            .map(|mut c| c.wait().expect("wait").code())
            .collect::<Vec<_>>();
        let wins = codes.iter().filter(|c| **c == Some(0)).count();
        let exists = codes.iter().filter(|c| **c == Some(3)).count();
        report.check(
            wins == 1 && exists == PROCS - 1,
            format!("local marker across {PROCS} processes round {round}: {wins} won, {exists} already_exists"),
        );
    }
}

async fn child_create(root: &str, key: &str, start_at: u128) -> i32 {
    let store = object_store::local::LocalFileSystem::new_with_prefix(root).expect("local");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    if start_at > now {
        tokio::time::sleep(Duration::from_millis((start_at - now) as u64)).await;
    }
    let r = store
        .put_opts(
            &Path::from(key),
            PutPayload::from_static(b"used"),
            PutMode::Create.into(),
        )
        .await;
    match classify(&r) {
        "ok" => 0,
        "already_exists" => 3,
        _ => 1,
    }
}

async fn cleanup(store: &Store, prefix: &str) {
    use futures::StreamExt;
    let paths = store
        .list(Some(&Path::from(prefix)))
        .filter_map(|m| async move { m.ok().map(|m| Ok(m.location)) })
        .boxed();
    let n = store
        .delete_stream(paths)
        .filter(|r| futures::future::ready(r.is_ok()))
        .count()
        .await;
    println!("  cleaned up {n} objects");
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

#[tokio::main]
async fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(String::as_str) == Some("child-create") {
        let code = child_create(&args[1], &args[2], args[3].parse().unwrap()).await;
        std::process::exit(code);
    }
    let run = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let prefix = format!("spike/{run}");
    let mut all_failures = 0;
    for backend in &args {
        println!("== {backend}");
        let mut report = Report::default();
        let mut local_root = None;
        let store: Store = match backend.as_str() {
            "memory" => Arc::new(object_store::memory::InMemory::new()),
            "local" => {
                let dir = std::env::temp_dir().join(format!("nauth-spike-{run}"));
                std::fs::create_dir_all(&dir).unwrap();
                local_root = Some(dir.clone());
                Arc::new(object_store::local::LocalFileSystem::new_with_prefix(&dir).unwrap())
            }
            "gcs" => Arc::new(
                object_store::gcp::GoogleCloudStorageBuilder::new()
                    .with_bucket_name(env("SPIKE_GCS_BUCKET"))
                    .with_service_account_path(env("SPIKE_GCS_SERVICE_ACCOUNT"))
                    .build()
                    .unwrap(),
            ),
            // GCS through its S3-compatible XML API, with HMAC keys
            "s3-gcs" => Arc::new(
                object_store::aws::AmazonS3Builder::new()
                    .with_endpoint("https://storage.googleapis.com")
                    .with_region("auto")
                    .with_bucket_name(env("SPIKE_GCS_BUCKET"))
                    .with_access_key_id(env("SPIKE_GCS_HMAC_ID"))
                    .with_secret_access_key(env("SPIKE_GCS_HMAC_SECRET"))
                    .build()
                    .unwrap(),
            ),
            // any S3 endpoint: SPIKE_S3_ENDPOINT, SPIKE_S3_BUCKET, SPIKE_S3_KEY_ID, SPIKE_S3_SECRET
            "s3" => Arc::new(
                object_store::aws::AmazonS3Builder::new()
                    .with_endpoint(env("SPIKE_S3_ENDPOINT"))
                    .with_allow_http(true)
                    .with_region(
                        std::env::var("SPIKE_S3_REGION").unwrap_or_else(|_| "us-east-1".into()),
                    )
                    .with_bucket_name(env("SPIKE_S3_BUCKET"))
                    .with_access_key_id(env("SPIKE_S3_KEY_ID"))
                    .with_secret_access_key(env("SPIKE_S3_SECRET"))
                    .build()
                    .unwrap(),
            ),
            // Azurite: SPIKE_AZURE_CONTAINER
            "azure" => Arc::new(
                object_store::azure::MicrosoftAzureBuilder::new()
                    .with_use_emulator(true)
                    .with_container_name(env("SPIKE_AZURE_CONTAINER"))
                    .build()
                    .unwrap(),
            ),
            other => panic!("unknown backend {other}"),
        };

        create_race(&store, &prefix, &mut report, "create").await;
        if backend == "local" {
            local_no_update(&store, &prefix, &mut report).await;
            create_race(&store, &prefix, &mut report, "marker").await;
            local_multiprocess(local_root.as_ref().unwrap(), &prefix, &mut report);
        } else {
            update_race(&store, &prefix, &mut report).await;
            stale_update(&store, &prefix, &mut report).await;
        }
        cleanup(&store, &prefix).await;
        if let Some(dir) = local_root {
            let _ = std::fs::remove_dir_all(dir);
        }
        println!("  {backend}: {} failures", report.failures.len());
        all_failures += report.failures.len();
    }
    std::process::exit(i32::from(all_failures > 0));
}
