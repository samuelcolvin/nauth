//! The spans of starting and stopping nauth and its upstream, and the level below which nothing is exported.

use crate::common;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::nauth_with;
use opentelemetry::trace::{SpanId, Status, TracerProvider as _};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// Every span that has ended.
#[derive(Clone, Debug, Default)]
struct Exported(Arc<Mutex<Vec<SpanData>>>);

impl SpanExporter for Exported {
    fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> {
        self.0.lock().unwrap().extend(batch);
        std::future::ready(Ok(()))
    }
}

/// Starts to collect the spans of this process, once.
fn exported() -> &'static Exported {
    static EXPORTED: OnceLock<Exported> = OnceLock::new();
    EXPORTED.get_or_init(|| {
        let exported = Exported::default();
        let provider = SdkTracerProvider::builder().with_simple_exporter(exported.clone()).build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
        tracing_subscriber::registry().with(tracing_subscriber::EnvFilter::new("nauth=info")).with(layer).init();
        exported
    })
}

/// The spans with this name, in the order they ended, once there are at least `count`.
async fn named(name: &str, count: usize) -> Vec<SpanData> {
    for _ in 0..500 {
        let spans = exported().0.lock().unwrap().clone();
        let found: Vec<SpanData> = spans.into_iter().filter(|s| s.name == name).collect();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("fewer than {count} spans named {name:?}: {:#?}", exported().0.lock().unwrap());
}

fn attribute(span: &SpanData, name: &str) -> Option<String> {
    span.attributes.iter().find(|a| a.key.as_str() == name).map(|a| a.value.to_string())
}

/// Checks that the launch span of the same trace as `start` is its parent.
async fn assert_in_a_launch(start: &SpanData) {
    for _ in 0..500 {
        let launches = named("nauth launch", 1).await;
        if let Some(launch) = launches.iter().find(|s| s.span_context.trace_id() == start.span_context.trace_id()) {
            assert_eq!(start.parent_span_id, launch.span_context.span_id());
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no launch span for {start:#?}");
}

/// One span covers a start of the upstream until it accepts connections. The first is inside the launch, and that of a
/// restart is a trace of its own.
#[tokio::test]
async fn a_start_of_the_upstream_is_one_span() {
    exported();
    let child = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/child.py");
    let n = nauth_with(&format!("command = [\"python3\", \"{child}\"]"), &["open:/*"], "", BTreeMap::new()).await;
    let name = format!("starting the upstream python3 {child}");
    let start = named(&name, 1).await.remove(0);
    assert_in_a_launch(&start).await;
    assert_eq!(start.status, Status::Unset);
    // python takes longer than this to start and listen
    assert!(start.end_time.duration_since(start.start_time).unwrap() > Duration::from_millis(5), "{start:#?}");
    assert_eq!(attribute(&start, "command"), Some(format!("python3 {child}")));
    assert!(attribute(&start, "port").is_some_and(|p| p != "0"), "{start:#?}");

    let pid = attribute(&start, "pid").unwrap();
    assert!(Command::new("kill").args(["-9", &pid]).status().unwrap().success());
    let restart = named(&name, 2).await.remove(1);
    assert_eq!((restart.parent_span_id, restart.status.clone()), (SpanId::INVALID, Status::Unset));
    assert_ne!(attribute(&restart, "pid"), Some(pid));
    // the exit came after the first start had ended, so it is not an error of that start
    assert_eq!(named(&name, 2).await[0].status, Status::Unset);
    n.shutdown().await;
    // the child stopped when it was asked to
    let stopped = named("stopping the upstream", 1).await.remove(0);
    assert!(stopped.events.is_empty(), "{stopped:#?}");
}

/// A start that fails ends its span with an error: a child that exits before it accepts a connection, and a program
/// that does not exist.
#[tokio::test]
async fn a_start_that_fails_is_an_error() {
    exported();
    for (command, name) in [
        (r#"["sh", "-c", "exit 3"]"#, "starting the upstream sh -c \"exit 3\""),
        (r#"["/no/such/program"]"#, "starting the upstream /no/such/program"),
    ] {
        let n = nauth_with(&format!("command = {command}"), &["open:/*"], "", BTreeMap::new()).await;
        let start = named(name, 1).await.remove(0);
        assert!(matches!(start.status, Status::Error { .. }), "{start:#?}");
        assert_in_a_launch(&start).await;
        n.shutdown().await;
    }
}

/// A shutdown is one trace. The wait for the request in flight comes before the upstream is stopped, and the warning
/// that a process ignored SIGTERM is inside it.
#[tokio::test]
async fn a_shutdown_is_one_trace() {
    exported();
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready");
    let script = format!("trap '' TERM; touch '{}'; while :; do sleep 1; done", ready.display());
    let n = nauth_with(&format!("command = [\"sh\", \"-c\", \"{script}\"]"), &["open:/*"], "", BTreeMap::new()).await;
    // before this the shell does not ignore SIGTERM yet
    while !ready.exists() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    n.shutdown().await;
    let shutdown = named("nauth shutdown", 1).await.remove(0);
    assert_eq!(shutdown.parent_span_id, SpanId::INVALID);
    let drained = named("waiting for requests in flight", 1).await.remove(0);
    let stopped = named("stopping the upstream", 1).await.remove(0);
    for span in [&drained, &stopped] {
        assert_eq!(span.parent_span_id, shutdown.span_context.span_id(), "{span:#?}");
    }
    assert!(drained.end_time <= stopped.start_time);
    let killed: Vec<_> = stopped.events.iter().map(|e| e.name.to_string()).collect();
    assert_eq!(killed, ["the upstream outlasted its grace period and was killed"]);
    let count = stopped.events.iter().flat_map(|e| &e.attributes).find(|a| a.key.as_str() == "killed").unwrap();
    assert_eq!(count.value.to_string(), "1");
}

/// A request for a path in `otel.exclude_paths` has no span, and the upstream gets no `traceparent` with it. Another
/// spelling of the path is not excluded.
#[tokio::test]
async fn excluded_paths_have_no_span() {
    exported();
    let up = common::upstream().await;
    let extra =
        "[otel]\nincoming_traceparent = \"respect\"\nexclude_paths = [\"/public/health\", \"/public/static/*\"]\n";
    let n = nauth_with(&format!("url = \"http://{up}\""), &["open:/*"], extra, BTreeMap::new()).await;
    let cases = [
        ("/public/health", true),
        ("/public/static/a.css", true),
        ("/public/healthz", false),
        ("/public/%68ealth", false),
        ("/public/x", false),
    ];
    for (path, excluded) in cases {
        let request = common::client()
            .get(n.url(path))
            .header("traceparent", "00-11111111111111111111111111111111-2222222222222222-01");
        let echo: serde_json::Value = request.send().await.unwrap().json().await.unwrap();
        assert_eq!(echo["headers"].get("traceparent").is_none(), excluded, "{path}: {echo}");
    }
    // the requests were made one after the other, so once the last has a span the others would have theirs
    named("GET /public/x", 1).await;
    let spans = exported().0.lock().unwrap().clone();
    for (path, excluded) in cases {
        assert_eq!(!spans.iter().any(|s| s.name == format!("GET {path}")), excluded, "{path}");
    }
    n.shutdown().await;
}

/// A server that answers every request with an empty 200 and keeps what it was sent.
fn collector() -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let all = sent.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, all) = (stream.unwrap(), all.clone());
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                while let Ok(n @ 1..) = stream.read(&mut buffer) {
                    all.lock().unwrap().extend_from_slice(&buffer[..n]);
                    request.extend_from_slice(&buffer[..n]);
                    let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                    let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
                    let length = head.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok());
                    if request.len() >= end + 4 + length.unwrap_or(0) {
                        request.clear();
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
                    }
                }
            });
        }
    });
    (url, sent)
}

/// With a Logfire token in either variable, for which the `logfire` crate defaults to `TRACE`, the spans of nauth are
/// exported and what its dependencies log below `INFO` is not. `RUST_LOG` can ask for that. A request for an excluded
/// path has no span, but the warning that it failed is exported.
#[test]
fn dependencies_are_not_traced() {
    const CONFIG: &str = "[site]\naccess = [\"open:/*\"]\n[otel]\nservice_name = \"sign-in\"\nenvironment = \"staging\"\n\
         exclude_paths = [\"/health\"]\n";
    for (token, rust_log, noise) in [("NAUTH_LOGFIRE_TOKEN", None, false), ("LOGFIRE_TOKEN", Some("trace"), true)] {
        let (url, sent) = collector();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nauth.toml"), CONFIG).unwrap();
        let has = |text: &str| sent.lock().unwrap().windows(text.len()).any(|w| w == text.as_bytes());
        let wait = |what: &mut dyn FnMut() -> bool| {
            (0..500).any(|_| {
                std::thread::sleep(Duration::from_millis(20));
                what()
            })
        };
        // nauth does not print the port it gets for port 0, so take a free one for it. Another process can take the
        // same port before nauth does: nauth then exits, and gets another port.
        let start = || {
            let address = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
            let mut child = Command::new(env!("CARGO_BIN_EXE_nauth"))
                .args(["serve", "--listen", &address, "--site-url", "http://localhost:1", "--", "http://127.0.0.1:9"])
                .current_dir(dir.path())
                .env_remove("NAUTH_CONFIG")
                .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
                .env_remove("OTEL_SERVICE_NAME")
                .env_remove("PORT")
                .env_remove("RUST_LOG")
                .envs(rust_log.map(|level| ("RUST_LOG", level)))
                .env("NAUTH_SECRET", common::SECRET)
                .env_remove("NAUTH_LOGFIRE_TOKEN")
                .env_remove("LOGFIRE_TOKEN")
                .env_remove("LOGFIRE_ENVIRONMENT")
                .env(token, "test-token")
                .env("LOGFIRE_BASE_URL", &url)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut exited = false;
            let launched = wait(&mut || {
                exited = child.try_wait().unwrap().is_some();
                exited || has("nauth launch")
            });
            assert!(launched, "{rust_log:?}: no launch span");
            (!exited).then_some((child, address))
        };
        let (mut child, address) = (0..5).find_map(|_| start()).expect("nauth exited at each start");
        // `hyper_util`'s client forwards the requests below, and logs that at TRACE and DEBUG
        let get = |path: &str| {
            let mut request = std::net::TcpStream::connect(&address).unwrap();
            let head = format!("GET {path} HTTP/1.1\r\nhost: localhost:1\r\nconnection: close\r\n\r\n");
            request.write_all(head.as_bytes()).unwrap();
            request.read_to_end(&mut Vec::new()).unwrap();
        };
        // nothing listens on the upstream's port
        get("/health");
        let warned = wait(&mut || has("the upstream request failed"));
        get("/forwarded");
        let served = wait(&mut || has("GET /forwarded"));
        let noisy = noise && wait(&mut || has("hyper_util"));
        assert!(Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
        child.wait().unwrap();
        assert!(warned && served, "{rust_log:?}");
        assert!(!has("GET /health"), "{rust_log:?}");
        assert!(has("service.name") && has("deployment.environment.name"));
        // the setup in the launch span has both values too, so look for them as protobuf strings: tag, length, text
        assert!(has("\n\x07sign-in") && has("\n\x07staging"));
        assert_eq!((noisy, has("hyper_util")), (noise, noise), "{rust_log:?}");
    }
}
