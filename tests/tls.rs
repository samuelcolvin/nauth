//! `tls.acme`: nauth orders a certificate from a stub ACME server, keeps it in the store and serves HTTPS with it,
//! and its plain HTTP listener answers the challenge and redirects everything else.

use crate::common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use nauth::acme::TlsState;
use nauth::config::{Config, Env};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const HOST: &str = "site.test";

/// What nauth logged, when the test installed this as the log's writer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
const PAST: (&str, &str) = ("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z");
const FUTURE: (&str, &str) = ("2090-01-01T00:00:00Z", "2090-01-02T00:00:00Z");

/// What the stub certificate authority has been asked, and how it answers.
struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    root_pem: String,
    /// where the authority sends its `http-01` request
    plain: SocketAddr,
    accounts: u32,
    /// per order: whether the challenge passed, and the certificate once finalized
    orders: Vec<(Option<bool>, Option<String>)>,
    /// when the last order was made, and how long after it nauth said the challenge was ready
    ordered: std::time::Instant,
    ready_after: Option<Duration>,
    /// the body the last challenge request got, and its `X-Content-Type-Options`
    challenge_body: Option<String>,
    challenge_sniffing: Option<String>,
    /// bytes of padding in the directory, for an answer larger than nauth reads
    padding: usize,
    /// run when an order is finalized, which is just before nauth writes the certificate to the store
    on_finalize: Option<Box<dyn Fn() + Send>>,
    renewal_questions: u32,
    window: (&'static str, &'static str),
}

type Shared = Arc<Mutex<Ca>>;

/// The payload of a signed ACME request, which is empty for a read.
fn payload(body: &str) -> Value {
    let jws: Value = serde_json::from_str(body).unwrap();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(jws["payload"].as_str().unwrap()).unwrap();
    if raw.is_empty() { Value::Null } else { serde_json::from_slice(&raw).unwrap() }
}

/// A JSON answer with the nonce every ACME answer carries.
fn answer(status: StatusCode, location: Option<String>, body: &Value) -> Response {
    let mut r = (status, Json(body.clone())).into_response();
    r.headers_mut().insert("replay-nonce", HeaderValue::from_static("bm9uY2U"));
    if let Some(location) = location {
        r.headers_mut().insert("location", HeaderValue::from_str(&location).unwrap());
    }
    r
}

fn base(headers: &HeaderMap) -> String {
    format!("http://{}", headers["host"].to_str().unwrap())
}

fn order_json(ca: &Ca, base: &str, n: usize) -> Value {
    let (passed, cert) = &ca.orders[n];
    let status = match (passed, cert) {
        (_, Some(_)) => "valid",
        (Some(true), None) => "ready",
        (Some(false), None) => "invalid",
        (None, None) => "pending",
    };
    let mut order = json!({
        "status": status,
        "authorizations": [format!("{base}/authz/{n}")],
        "finalize": format!("{base}/finalize/{n}"),
    });
    if cert.is_some() {
        order["certificate"] = json!(format!("{base}/cert/{n}"));
    }
    order
}

fn challenge_json(ca: &Ca, base: &str, n: usize) -> Value {
    let status = match ca.orders[n].0 {
        Some(true) => "valid",
        Some(false) => "invalid",
        None => "pending",
    };
    json!({"type": "http-01", "url": format!("{base}/chall/{n}"), "token": format!("token_{n}"), "status": status})
}

/// The stub ACME server: one `http-01` challenge per order, which passes when nauth's plain listener answers
/// with the token and a key thumbprint, and certificates signed by a test authority.
async fn acme_stub(plain: SocketAddr) -> (SocketAddr, Shared) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.distinguished_name.push(rcgen::DnType::CommonName, "nauth test authority");
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
    let root_pem = params.self_signed(&key).unwrap().pem();
    let ca = Arc::new(Mutex::new(Ca {
        issuer: rcgen::Issuer::new(params, key),
        root_pem,
        plain,
        accounts: 0,
        orders: Vec::new(),
        ordered: std::time::Instant::now(),
        ready_after: None,
        challenge_body: None,
        challenge_sniffing: None,
        padding: 0,
        on_finalize: None,
        renewal_questions: 0,
        window: FUTURE,
    }));

    let app = Router::new()
        .route(
            "/directory",
            get(|State(ca): State<Shared>, headers: HeaderMap| async move {
                let base = base(&headers);
                let padding = ca.lock().unwrap().padding;
                Json(json!({
                    "padding": "x".repeat(padding),
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/account"),
                    "newOrder": format!("{base}/order"),
                    "renewalInfo": format!("{base}/renewal"),
                }))
            }),
        )
        .route("/nonce", get(|| async { answer(StatusCode::OK, None, &Value::Null) }))
        .route(
            "/account",
            post(|State(ca): State<Shared>, headers: HeaderMap| async move {
                ca.lock().unwrap().accounts += 1;
                answer(StatusCode::CREATED, Some(format!("{}/account/1", base(&headers))), &json!({"status": "valid"}))
            }),
        )
        .route(
            "/order",
            post(|State(ca): State<Shared>, headers: HeaderMap, body: String| async move {
                assert_eq!(payload(&body)["identifiers"], json!([{"type": "dns", "value": HOST}]));
                let mut ca = ca.lock().unwrap();
                ca.orders.push((None, None));
                ca.ordered = std::time::Instant::now();
                // a new certificate has a new window
                ca.window = FUTURE;
                let (base, n) = (base(&headers), ca.orders.len() - 1);
                answer(StatusCode::CREATED, Some(format!("{base}/order/{n}")), &order_json(&ca, &base, n))
            }),
        )
        .route(
            "/order/{n}",
            post(|State(ca): State<Shared>, UrlPath(n): UrlPath<usize>, headers: HeaderMap| async move {
                answer(StatusCode::OK, None, &order_json(&ca.lock().unwrap(), &base(&headers), n))
            }),
        )
        .route(
            "/authz/{n}",
            post(|State(ca): State<Shared>, UrlPath(n): UrlPath<usize>, headers: HeaderMap| async move {
                let ca = ca.lock().unwrap();
                let status = if ca.orders[n].0 == Some(true) { "valid" } else { "pending" };
                let body = json!({
                    "identifier": {"type": "dns", "value": HOST},
                    "status": status,
                    "challenges": [challenge_json(&ca, &base(&headers), n)],
                });
                answer(StatusCode::OK, None, &body)
            }),
        )
        .route(
            "/chall/{n}",
            post(|State(ca): State<Shared>, UrlPath(n): UrlPath<usize>, headers: HeaderMap| async move {
                let plain = {
                    let mut ca = ca.lock().unwrap();
                    ca.ready_after = Some(ca.ordered.elapsed());
                    ca.plain
                };
                let url = format!("http://{plain}/.well-known/acme-challenge/token_{n}");
                let got = common::client().get(url).send().await.unwrap();
                let sniffing = got.headers().get("x-content-type-options").map(|v| v.to_str().unwrap().to_string());
                let (status, body) = (got.status(), got.text().await.unwrap());
                let mut ca = ca.lock().unwrap();
                ca.challenge_sniffing = sniffing;
                // the key authorization: the token, a dot, and the thumbprint of the account key, with no newline
                let thumbprint = body.strip_prefix(&format!("token_{n}.")).unwrap_or_default();
                ca.orders[n].0 = Some(status == 200 && thumbprint.len() == 43);
                ca.challenge_body = Some(body);
                answer(StatusCode::OK, None, &challenge_json(&ca, &base(&headers), n))
            }),
        )
        .route(
            "/finalize/{n}",
            post(|State(ca): State<Shared>, UrlPath(n): UrlPath<usize>, headers: HeaderMap, body: String| async move {
                let csr = payload(&body)["csr"].as_str().unwrap().to_string();
                let der = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(csr).unwrap();
                let mut csr = rcgen::CertificateSigningRequestParams::from_der(&der.into()).unwrap();
                let now = time::OffsetDateTime::now_utc();
                csr.params.not_before = now - time::Duration::hours(1);
                csr.params.not_after = now + time::Duration::days(90);
                csr.params.use_authority_key_identifier_extension = true;
                csr.params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
                let mut ca = ca.lock().unwrap();
                assert_eq!(ca.orders[n].0, Some(true), "finalized before the challenge passed");
                if let Some(hook) = &ca.on_finalize {
                    hook();
                }
                let leaf = csr.signed_by(&ca.issuer).unwrap().pem();
                ca.orders[n].1 = Some(format!("{leaf}{}", ca.root_pem));
                answer(StatusCode::OK, None, &order_json(&ca, &base(&headers), n))
            }),
        )
        .route(
            "/cert/{n}",
            post(|State(ca): State<Shared>, UrlPath(n): UrlPath<usize>| async move {
                let chain = ca.lock().unwrap().orders[n].1.clone().unwrap();
                let mut r = chain.into_response();
                r.headers_mut().insert("replay-nonce", HeaderValue::from_static("bm9uY2U"));
                r
            }),
        )
        .route(
            "/renewal/{id}",
            get(|State(ca): State<Shared>| async move {
                let mut ca = ca.lock().unwrap();
                ca.renewal_questions += 1;
                let body = json!({"suggestedWindow": {"start": ca.window.0, "end": ca.window.1}});
                let mut r = Json(body).into_response();
                r.headers_mut().insert("retry-after", HeaderValue::from_static("2"));
                r
            }),
        )
        .with_state(ca.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, ca)
}

/// A loopback port that was free a moment ago.
async fn free_port() -> SocketAddr {
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap()
}

/// One nauth with `tls.acme`: the address it serves HTTPS on and the address of its plain HTTP listener.
struct Instance {
    https: SocketAddr,
    plain: SocketAddr,
    stop: CancellationToken,
    done: tokio::task::JoinHandle<()>,
}

/// Starts nauth with `tls.acme` and every path public, in front of the test upstream.
///
/// # Arguments
/// * `origin` - `site.url`; `None` makes it `https://site.test` on the port this instance listens on
/// * `plain` - `tls.redirect_listen`
async fn start(store: &Path, acme: SocketAddr, plain: SocketAddr, origin: Option<&str>) -> (Instance, String) {
    start_with(store, acme, plain, origin, "").await
}

/// [`start`] with `limits` as the body of the `[limits]` table.
async fn start_with(
    store: &Path,
    acme: SocketAddr,
    plain: SocketAddr,
    origin: Option<&str>,
    limits: &str,
) -> (Instance, String) {
    common::log_to_test_output();
    let upstream = common::upstream().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https = listener.local_addr().unwrap();
    let origin = origin.map_or_else(|| format!("https://{HOST}:{}", https.port()), str::to_string);
    let text = format!(
        "[site]\nurl = \"{origin}\"\nlisten = \"{https}\"\naccess = [\"open:/*\"]\n\
         [upstream]\nurl = \"http://{upstream}\"\n[store]\nurl = \"file://{}\"\n\
         [lifetimes]\ncache = \"1s\"\n[limits]\n{limits}\n\
         [tls]\nacme = true\ndirectory = \"http://{acme}/directory\"\ncontact = \"Admin@Site.Test\"\n\
         redirect_listen = \"{plain}\"\ncheck = \"1s\"\n",
        store.display()
    );
    let env = BTreeMap::from([("NAUTH_SECRET".to_string(), common::SECRET.to_string())]);
    let config = Config::parse(&text, Path::new("nauth.toml"), &Env::from_map(env)).unwrap();
    let stop = CancellationToken::new();
    let s = stop.clone();
    let done = tokio::spawn(async move { nauth::cli::run_server(config, listener, s).await.unwrap() });
    (Instance { https, plain, stop, done }, origin)
}

/// A client that trusts only the stub authority, sends `site.test` to `addr`, and reports the certificate it got.
fn https_client(ca_pem: &str, addr: SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap()])
        .resolve(HOST, addr)
        .tls_info(true)
        .timeout(Duration::from_secs(5))
        .http1_only()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// `GET /echo` on the site through the instance at `addr`: the certificate it served, or `None` when the
/// handshake failed.
async fn served(ca_pem: &str, addr: SocketAddr, origin: &str) -> Option<Vec<u8>> {
    let request = https_client(ca_pem, addr)
        .get(format!("https://{HOST}:{}/echo", addr.port()))
        .header("host", origin.trim_start_matches("https://"));
    let response = request.send().await.ok()?;
    assert_eq!(response.status(), 200);
    let info = response.extensions().get::<reqwest::tls::TlsInfo>().unwrap();
    Some(info.peer_certificate().unwrap().to_vec())
}

/// Polls `f` every 100 ms until it gives a value, for up to 20 seconds.
async fn eventually<T, F: AsyncFn() -> Option<T>>(what: &str, f: F) -> T {
    for _ in 0..200 {
        if let Some(value) = f().await {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never happened: {what}");
}

/// The certificate the instance at `addr` serves once its first order is over. Panics as soon as the record says
/// the order failed, and after ten seconds with no certificate, so a broken order fails the test quickly.
async fn first_certificate(store: &Path, ca_pem: &str, addr: SocketAddr, origin: &str) -> Vec<u8> {
    // an order takes two to three seconds here; ten is the limit
    for _ in 0..100 {
        let failed = state(store).filter(|s| s.failures > 0);
        assert!(failed.is_none(), "the order failed: {:?}", failed.and_then(|s| s.error));
        if let Some(der) = served(ca_pem, addr, origin).await {
            return der;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no certificate was served: {:?}", state(store));
}

/// How many accounts and orders the authority has made.
fn counts(ca: &Shared) -> (u32, usize) {
    let ca = ca.lock().unwrap();
    (ca.accounts, ca.orders.len())
}

fn state(store: &Path) -> Option<TlsState> {
    std::fs::read(store.join("tls/state.json")).ok().map(|raw| serde_json::from_slice(&raw).unwrap())
}

#[tokio::test]
async fn certificate_ordered_stored_served_and_renewed() {
    // nextest runs each test in its own process, so this test owns the log
    let log = Capture::default();
    let writer = log.clone();
    let capturing = tracing_subscriber::fmt()
        .with_env_filter("nauth=trace,instant_acme=trace")
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .try_init()
        .is_ok();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let plain = free_port().await;
    let (acme, ca) = acme_stub(plain).await;
    let ca_pem = ca.lock().unwrap().root_pem.clone();
    let (one, origin) = start(&store, acme, plain, None).await;

    // nauth orders a certificate and serves HTTPS with it
    let first = first_certificate(&store, &ca_pem, one.https, &origin).await;
    assert_eq!(counts(&ca), (1, 1));
    {
        let ca = ca.lock().unwrap();
        assert!(!ca.challenge_body.as_ref().unwrap().ends_with('\n'));
        assert_eq!(ca.challenge_sniffing.as_deref(), Some("nosniff"));
        // nauth waited before it said the challenge was ready, for an instance that had yet to read the answer:
        // `tls.check` is a second here, so the wait is two
        let ready_after = ca.ready_after.unwrap();
        assert!((Duration::from_secs(2)..Duration::from_secs(4)).contains(&ready_after), "{ready_after:?}");
    }

    // the store holds the certificate, and neither private key in the clear
    let text = std::fs::read_to_string(store.join("tls/state.json")).unwrap();
    assert!(!text.contains("PRIVATE KEY") && !text.contains("key_pkcs8"), "{text}");
    let stored = state(&store).unwrap();
    let cert = stored.cert.clone().unwrap();
    assert_eq!(cert.host, HOST);
    assert!(cert.chain_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(cert.not_before < cert.issued && cert.issued < cert.not_after);
    assert!(stored.account.is_some());
    assert_eq!(stored.account_url.as_deref(), Some(format!("http://{acme}/account/1").as_str()));
    assert_eq!(stored.account_directory.as_deref(), Some(format!("http://{acme}/directory").as_str()));
    // an order that is over leaves no challenge and no mark
    assert!(stored.challenges.is_empty() && stored.ordering.is_none() && stored.error.is_none());

    // the authority is asked when to renew, and its window is recorded
    let asked = eventually("a renewal question", async || state(&store).filter(|s| s.checked.is_some())).await;
    let window = asked.window.unwrap();
    // the answer's Retry-After, two seconds here, is when the authority may be asked again; nauth gets it as the
    // time left, which is a little under two seconds
    let again = asked.ask_after.unwrap() - asked.checked.unwrap();
    assert!((1..=2).contains(&again), "{again}");
    assert_eq!(window, (3_786_912_000, 3_786_998_400));
    assert!((window.0..=window.1).contains(&asked.renew_at.unwrap()));
    // and again each `tls.check`, with no new order
    let questions = ca.lock().unwrap().renewal_questions;
    eventually("a second renewal question", async || (ca.lock().unwrap().renewal_questions > questions).then_some(()))
        .await;
    assert_eq!(state(&store).unwrap().renew_at, asked.renew_at, "the chosen time is kept");

    // the plain listener: a redirect to the site whatever the Host and the method, with the path and query
    let http = common::client();
    let to = |path: &str| format!("http://{}{path}", one.plain);
    let r = http.get(to("/a/b?c=d&e=%2F")).header("host", "evil.example").send().await.unwrap();
    assert_eq!(r.status(), 308);
    assert_eq!(r.headers()["location"], format!("{origin}/a/b?c=d&e=%2F").as_str());
    let r = http.post(to("//evil.example/")).body("x").send().await.unwrap();
    assert_eq!(r.status(), 308);
    assert_eq!(r.headers()["location"], format!("{origin}//evil.example/").as_str());
    // nothing is proxied: the upstream's /echo is not reachable over plain HTTP
    assert_eq!(http.get(to("/echo")).send().await.unwrap().status(), 308);
    // a challenge nobody set, a token that is not one, and a challenge path with another method
    assert_eq!(http.get(to("/.well-known/acme-challenge/token_9")).send().await.unwrap().status(), 404);
    assert_eq!(http.get(to("/.well-known/acme-challenge/a.b")).send().await.unwrap().status(), 404);
    assert_eq!(http.post(to("/.well-known/acme-challenge/token_0")).send().await.unwrap().status(), 308);
    // the JWKS, for the application nauth runs, which is on loopback as this test is
    let jwks = http.get(to("/.well-known/jwks.json")).send().await.unwrap();
    assert_eq!(jwks.status(), 200);
    assert!(jwks.json::<Value>().await.unwrap()["keys"].is_array());
    assert_eq!(http.post(to("/.well-known/jwks.json")).send().await.unwrap().status(), 308);

    // a second instance on the same store serves the same certificate and orders nothing
    let (two, _) = start(&store, acme, free_port().await, Some(&origin)).await;
    let second = eventually("HTTPS from the second instance", async || served(&ca_pem, two.https, &origin).await).await;
    assert_eq!(second, first);
    assert_eq!(counts(&ca), (1, 1));

    // the authority moves the window to the past: one instance orders, and both serve the new certificate
    ca.lock().unwrap().window = PAST;
    let renewed = eventually("the first instance serves a new certificate", async || {
        served(&ca_pem, one.https, &origin).await.filter(|der| *der != first)
    })
    .await;
    eventually("the second instance serves the new certificate", async || {
        served(&ca_pem, two.https, &origin).await.filter(|der| *der == renewed)
    })
    .await;
    // the new certificate has its own window, so nothing more is ordered
    let renewed_state = eventually("a renewal question about the new certificate", async || {
        state(&store).filter(|s| s.checked.is_some() && s.cert.as_ref().is_some_and(|c| c.issued != cert.issued))
    })
    .await;
    assert_eq!(renewed_state.window, Some((3_786_912_000, 3_786_998_400)));
    assert_eq!(counts(&ca), (1, 2));

    // two orders and several renewal questions are in the log, and no key is
    assert!(capturing, "another log subscriber was installed before this test's");
    let logged = String::from_utf8_lossy(&log.0.lock().unwrap()).to_string();
    assert!(logged.contains("got a certificate") && logged.contains("created an account"), "{logged}");
    let secrets = nauth::crypto::Secrets::new(common::SECRET).unwrap();
    let open = |context: &str, sealed: &str| {
        String::from_utf8(secrets.decrypt(nauth::crypto::Purpose::Tls, context, sealed).unwrap().to_vec()).unwrap()
    };
    let key_pem = open(HOST, &renewed_state.cert.as_ref().unwrap().key_sealed);
    let key_line = key_pem.lines().nth(1).unwrap();
    let account: Value =
        serde_json::from_str(&open(nauth::acme::ACCOUNT_CONTEXT, &renewed_state.account.unwrap())).unwrap();
    let account_key = account["key_pkcs8"].as_str().unwrap();
    assert!(key_line.len() >= 40 && account_key.len() >= 40);
    for secret in [key_line, account_key, "PRIVATE KEY", &common::SECRET[13..]] {
        assert!(!logged.contains(secret), "the log has {secret:?}");
    }

    for instance in [one, two] {
        instance.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(40), instance.done).await;
    }
}

#[tokio::test]
async fn failed_order_is_recorded_and_not_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    // the authority's request goes to a port where nothing answers the challenge as nauth would
    let elsewhere = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wrong = elsewhere.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(elsewhere, Router::new()).await.unwrap() });
    let (acme, ca) = acme_stub(wrong).await;
    let ca_pem = ca.lock().unwrap().root_pem.clone();
    let (one, origin) = start(&store, acme, free_port().await, None).await;

    let failed = eventually("a failed order in the store", async || state(&store).filter(|s| s.failures == 1)).await;
    assert!(failed.cert.is_none() && failed.challenges.is_empty() && failed.ordering.is_none());
    assert!(failed.error.unwrap().contains("Invalid"));
    let wait = failed.retry_at.unwrap() - nauth::clock::now();
    assert!((290..=300).contains(&wait), "{wait}");
    // with no certificate the handshake fails, and the plain listener still redirects
    assert!(served(&ca_pem, one.https, &origin).await.is_none());
    let r = common::client().get(format!("http://{}/x", one.plain)).send().await.unwrap();
    assert_eq!(r.status(), 308);
    // someone who can write to the store adds a challenge of their own, in the clear
    let mut forged = state(&store).unwrap();
    forged.challenges.insert("token_7".into(), "token_7.their-account-key-thumbprint".into());
    std::fs::write(store.join("tls/state.json"), serde_json::to_vec(&forged).unwrap()).unwrap();
    // no second order while the wait lasts, though the record is read again in that time
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(ca.lock().unwrap().orders.len(), 1);
    assert_eq!(state(&store).unwrap(), forged);
    // nauth read the forged challenge and does not answer it, because nauth did not seal it
    let url = format!("http://{}/.well-known/acme-challenge/token_7", one.plain);
    assert_eq!(common::client().get(url).send().await.unwrap().status(), 404);

    one.stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(40), one.done).await;
}

/// An [`nauth::acme::Acme`] on a memory store, with an authority that is never asked.
fn acme_on(store: &nauth::store::Store) -> (nauth::acme::Acme, Arc<nauth::crypto::Secrets>) {
    let tls = nauth::config::Tls {
        host: HOST.into(),
        directory: "http://127.0.0.1:9/directory".into(),
        contact: None,
        redirect_listen: ([127, 0, 0, 1], 80).into(),
        check: Duration::from_hours(1),
    };
    let secrets = Arc::new(nauth::crypto::Secrets::new(common::SECRET).unwrap());
    let http = nauth::outbound::Http::new(nauth::tls::http_client().unwrap(), false);
    (nauth::acme::Acme::new(tls, store.clone(), secrets.clone(), http), secrets)
}

/// A check loads the certificate of the record into memory, and says which certificate that is.
#[tokio::test]
async fn check_loads_the_stored_certificate() {
    let store = nauth::store::Store::memory();
    let (acme, secrets) = acme_on(&store);
    assert_eq!(acme.resolver().issued(), None);

    let key = rcgen::KeyPair::generate().unwrap();
    let chain_pem = rcgen::CertificateParams::new(vec![HOST.to_string()]).unwrap().self_signed(&key).unwrap().pem();
    let key_sealed = secrets.encrypt(nauth::crypto::Purpose::Tls, HOST, key.serialize_pem().as_bytes()).unwrap();
    let at = nauth::clock::now();
    let cert = nauth::acme::TlsCert {
        host: HOST.into(),
        chain_pem,
        key_sealed,
        not_before: at - 60,
        not_after: at + 86400,
        issued: at - 30,
    };
    // asked a moment ago and not due, so the check has nothing to send the authority
    let stored = TlsState { cert: Some(cert), checked: Some(at), renew_at: Some(at + 600), ..TlsState::default() };
    store.create(TlsState::PATH, &stored).await.unwrap();
    let wait = acme.check().await;
    assert_eq!(acme.resolver().issued(), Some(at - 30));
    assert!((Duration::from_secs(590)..=Duration::from_secs(600)).contains(&wait), "{wait:?}");
    assert_eq!(store.get_fresh::<TlsState>(TlsState::PATH).await.unwrap().unwrap().0, stored);
}

/// An instance answers challenges from the record as it read it up to 5 seconds ago, so the store is read at most
/// once in that time however many requests come.
#[tokio::test(start_paused = true)]
async fn challenges_are_read_again_after_five_seconds() {
    let store = nauth::store::Store::memory();
    let (acme, secrets) = acme_on(&store);
    assert_eq!(acme.challenge("token_1").await, None);

    let sealed =
        secrets.encrypt(nauth::crypto::Purpose::Tls, nauth::acme::CHALLENGE_CONTEXT, b"token_1.thumb").unwrap();
    let state = TlsState { challenges: BTreeMap::from([("token_1".to_string(), sealed)]), ..TlsState::default() };
    store.create(TlsState::PATH, &state).await.unwrap();
    tokio::time::advance(Duration::from_millis(4900)).await;
    assert_eq!(acme.challenge("token_1").await, None);
    tokio::time::advance(Duration::from_millis(100)).await;
    assert_eq!(acme.challenge("token_1").await.as_deref(), Some("token_1.thumb"));
    assert_eq!(acme.challenge("token_2").await, None);

    // and a record that no longer has the challenge stops the answer after the same time
    let (_, version) = store.get_fresh::<TlsState>(TlsState::PATH).await.unwrap().unwrap();
    store.update(TlsState::PATH, &TlsState::default(), version).await.unwrap();
    tokio::time::advance(Duration::from_millis(4900)).await;
    assert_eq!(acme.challenge("token_1").await.as_deref(), Some("token_1.thumb"));
    tokio::time::advance(Duration::from_millis(100)).await;
    assert_eq!(acme.challenge("token_1").await, None);
}

/// A directory larger than nauth reads from the authority is refused, and the failure is recorded.
#[tokio::test]
async fn oversized_answer_from_the_authority_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let plain = free_port().await;
    let (acme, ca) = acme_stub(plain).await;
    // valid JSON, so only its size is wrong
    ca.lock().unwrap().padding = 1024 * 1024;
    let (one, _) = start(&store, acme, plain, None).await;
    let failed = eventually("a failed order in the store", async || state(&store).filter(|s| s.failures == 1)).await;
    assert!(failed.cert.is_none() && failed.account.is_none());
    assert!(failed.error.unwrap().chars().count() <= 500);
    assert_eq!(counts(&ca), (0, 0));
    one.stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(40), one.done).await;
}

/// How long the server takes to close a connection that the client leaves alone.
async fn closed_after<S: tokio::io::AsyncReadExt + Unpin>(mut stream: S) -> Duration {
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(6), stream.read_to_end(&mut buf)).await;
    start.elapsed()
}

/// A client that connects and sends nothing, or stops part way, is disconnected after `limits.header_timeout`: on
/// the HTTPS listener before and after the TLS handshake, and on the plain listener.
#[tokio::test]
async fn silent_connections_are_closed() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let plain = free_port().await;
    let (acme, ca) = acme_stub(plain).await;
    let ca_pem = ca.lock().unwrap().root_pem.clone();
    let (one, origin) = start_with(&store, acme, plain, None, "header_timeout = \"1s\"").await;
    first_certificate(&store, &ca_pem, one.https, &origin).await;

    let limit = Duration::from_secs(4);

    // no TLS handshake
    let waited = closed_after(tokio::net::TcpStream::connect(one.https).await.unwrap()).await;
    assert!(waited < limit, "a connection with no handshake was held for {waited:?}");

    // a handshake and then nothing
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(one.https).await.unwrap();
    let tls = connector.connect(HOST.try_into().unwrap(), tcp).await.unwrap();
    let waited = closed_after(tls).await;
    assert!(waited < limit, "a connection with a handshake and no request was held for {waited:?}");

    // the plain listener
    let waited = closed_after(tokio::net::TcpStream::connect(one.plain).await.unwrap()).await;
    assert!(waited < limit, "a plain connection with no request was held for {waited:?}");

    one.stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(40), one.done).await;
}

/// A certificate and its key for `names`, valid from `from` days ago for `days` days.
fn issued(names: &[&str], from: i64, days: i64) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(names.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(from);
    params.not_after = params.not_before + time::Duration::days(days);
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

/// What the authority sends is checked before it is stored: the certificate is for the key of the order and for
/// the site's name, and has not expired, and only the certificates are kept.
#[test]
fn issued_certificates_are_checked() {
    use nauth::acme::check_issued;
    let at = nauth::clock::now();
    let (cert, key) = issued(&["other.test", "Site.Test"], 1, 90);
    let (second, other_key) = issued(&[HOST], 1, 90);

    let kept = check_issued(&cert, &key, HOST, at).unwrap();
    assert_eq!(kept.chain_pem, cert.replace("\r\n", "\n"));
    assert!(kept.not_before < at && at < kept.not_after);
    assert_eq!(kept.not_after - kept.not_before, 90 * 86400);
    // the rest of a chain is kept, and anything that is not a certificate is not
    let sent = format!("junk\n{cert}{other_key}{second}trailing\n");
    assert_eq!(check_issued(&sent, &key, HOST, at).unwrap().chain_pem, format!("{cert}{second}").replace("\r\n", "\n"));

    let refused = |sent: &str, key: &str, host: &str, at: i64, why: &str| {
        let e = check_issued(sent, key, host, at).unwrap_err();
        assert!(e.contains(why), "{e}");
    };
    refused(&cert, &other_key, HOST, at, "not for the key");
    refused(&format!("{second}{cert}"), &key, HOST, at, "not for the key");
    refused(&cert, &key, "elsewhere.test", at, "does not name elsewhere.test");
    refused(&cert, &key, "test", at, "does not name test");
    refused(&cert, &key, HOST, kept.not_after, "expired");
    assert!(check_issued(&cert, &key, HOST, kept.not_after - 1).is_ok());
    refused("", &key, HOST, at, "no certificate");
    refused(&key, &key, HOST, at, "no certificate");
    refused(&cert, "", HOST, at, "");
    // eight certificates at most
    assert!(check_issued(&format!("{cert}{}", second.repeat(7)), &key, HOST, at).is_ok());
    refused(&format!("{cert}{}", second.repeat(8)), &key, HOST, at, "9 certificates");
}

/// The store refuses the write of a new certificate, as a store that is briefly unreachable does. nauth tries again
/// and keeps the certificate, where giving up would lose it and need a second order.
#[cfg(unix)]
#[tokio::test]
async fn certificate_kept_when_the_store_refuses_the_first_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let plain = free_port().await;
    let (acme, ca) = acme_stub(plain).await;
    let ca_pem = ca.lock().unwrap().root_pem.clone();
    // from the moment the order is finalized, the record's directory cannot be written for a second
    let record_dir = store.join("tls");
    ca.lock().unwrap().on_finalize = Some(Box::new(move || {
        let mode = |mode| std::fs::set_permissions(&record_dir, std::fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        let record_dir = record_dir.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            std::fs::set_permissions(&record_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
    }));
    let (one, origin) = start(&store, acme, plain, None).await;
    first_certificate(&store, &ca_pem, one.https, &origin).await;
    let stored = eventually("the certificate in the store", async || state(&store).filter(|s| s.cert.is_some())).await;
    assert!(stored.ordering.is_none() && stored.challenges.is_empty());
    assert_eq!(counts(&ca), (1, 1));
    one.stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(40), one.done).await;
}
