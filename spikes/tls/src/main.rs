//! Phase 0 spike: every outbound connection verifies against the system trust store.
//!
//! spike-tls [extra-url]
//!
//! Runs, each with the dependency's default client configuration:
//! - the startup check nauth would run: on Linux, count the certificates in the system store
//! - reqwest: a public site, a site whose root is not trusted, and an optional extra URL
//!   (a local server whose private CA is, or is not, in the system store)
//! - object_store: list a public GCS bucket through the S3 API, anonymously
//! - object_store: GCS with the service account in SPIKE_GCS_SERVICE_ACCOUNT, if set
//! - logfire: an export with an invalid token, where a 401 means TLS succeeded

use futures::StreamExt;
use object_store::ObjectStore;

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(e) = src {
        s.push_str(": ");
        s.push_str(&e.to_string());
        src = e.source();
    }
    s
}

fn row(name: &str, result: Result<String, String>) {
    match result {
        Ok(v) => println!("  ok    {name}: {v}"),
        Err(e) => println!(
            "  error {name}: {}",
            e.chars().take(300).collect::<String>()
        ),
    }
}

/// What nauth serve and nauth check would do at start.
fn system_store_check() -> Result<String, String> {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    {
        let found = rustls_native_certs::load_native_certs();
        if found.certs.is_empty() {
            return Err(format!(
                "the system certificate store is empty ({} errors); install ca-certificates",
                found.errors.len()
            ));
        }
        Ok(format!("{} certificates", found.certs.len()))
    }
    #[cfg(not(all(unix, not(target_vendor = "apple"))))]
    {
        Ok("platform verifier (Security.framework / CryptoAPI), not countable".into())
    }
}

async fn get(url: &str) -> Result<String, String> {
    let r = reqwest::Client::new()
        .get(url)
        .send()
        .await
        .map_err(|e| error_chain(&e))?;
    Ok(format!("HTTP {}", r.status().as_u16()))
}

async fn list(store: &dyn ObjectStore, prefix: &str) -> Result<String, String> {
    let p = object_store::path::Path::from(prefix);
    let mut s = store.list(Some(&p));
    match s.next().await {
        Some(Ok(m)) => Ok(format!("listed {}", m.location)),
        Some(Err(e)) => Err(error_chain(&e)),
        None => Ok("listed, empty".into()),
    }
}

#[tokio::main]
async fn main() {
    let extra = std::env::args().nth(1);
    println!("== {} {}", std::env::consts::OS, std::env::consts::ARCH);
    row("system store check", system_store_check());
    row(
        "reqwest https://www.google.com",
        get("https://www.google.com").await,
    );
    row(
        "reqwest https://untrusted-root.badssl.com (must fail)",
        get("https://untrusted-root.badssl.com").await,
    );
    if let Some(url) = &extra {
        row(&format!("reqwest {url}"), get(url).await);
    }

    let public = object_store::aws::AmazonS3Builder::new()
        .with_endpoint("https://storage.googleapis.com")
        .with_region("auto")
        .with_bucket_name("gcp-public-data-landsat")
        .with_skip_signature(true)
        .build()
        .unwrap();
    row(
        "object_store S3 API, public GCS bucket",
        list(&public, "LC08/01/044/034").await,
    );

    if let Ok(sa) = std::env::var("SPIKE_GCS_SERVICE_ACCOUNT") {
        let gcs = object_store::gcp::GoogleCloudStorageBuilder::new()
            .with_bucket_name(std::env::var("SPIKE_GCS_BUCKET").unwrap())
            .with_service_account_path(sa)
            .build()
            .unwrap();
        row(
            "object_store GCS, service account (oauth2 + storage)",
            list(&gcs, "").await,
        );
    }

    let lf = logfire::configure()
        .with_console(None)
        .with_install_panic_handler(false)
        .send_to_logfire(true)
        .with_token("pylf_v1_us_0000000000000000000000000000000000000000")
        .finish()
        .unwrap();
    tracing::info!("tls check");
    let flush = lf.force_flush().map_err(|e| e.to_string());
    let _ = lf.shutdown();
    row(
        "logfire export (401 expected: TLS fine, token bad)",
        match flush {
            Err(e) if e.contains("401") => Ok(e),
            Err(e) => Err(e),
            Ok(()) => Err("unexpected success".into()),
        },
    );
}
