//! Outbound TLS: the start-up check that the operating system's certificate store is not empty, and the
//! `reqwest` client used for Google, GitHub and other outbound requests.
//! Certificates come from the system store, never from a list compiled into the binary.
//!
//! Inbound TLS: [`acceptor`], which serves the certificate that [`crate::acme`] keeps.

/// Fails with a clear message when the system store is empty, as in a minimal container image. Without this,
/// building any HTTPS client panics ("No CA certificates were loaded from the system").
pub fn check_system_store() -> Result<String, String> {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    {
        let found = rustls_native_certs::load_native_certs();
        if found.certs.is_empty() {
            Err("the system certificate store is empty, so nauth cannot verify Google, GitHub, the object store \
                 or Logfire; install the ca-certificates package (or your system's equivalent)"
                .to_string())
        } else {
            Ok(format!("{} system certificates", found.certs.len()))
        }
    }
    #[cfg(not(all(unix, not(target_vendor = "apple"))))]
    {
        Ok("the operating system's certificate verifier".to_string())
    }
}

/// The HTTP client for Google, GitHub, `pages.favicon` and Cloudflare's list of addresses. [`crate::outbound::Http`]
/// wraps it, which adds the spans.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    builder().timeout(std::time::Duration::from_secs(15)).build()
}

/// The HTTP client the CLI calls the admin API with. It waits longer, because a listing can take many reads of the
/// store.
///
/// # Arguments
/// * `direct` - ignore the proxy that `HTTP_PROXY` and the like name, which would get a plain `http` request, with the
///   admin's JWT in it
pub fn admin_client(direct: bool) -> Result<reqwest::Client, reqwest::Error> {
    let builder = builder().timeout(std::time::Duration::from_mins(2));
    if direct { builder.no_proxy() } else { builder }.build()
}

/// What nauth's HTTP clients share: they follow no redirect, and a connection must open within 10 seconds.
fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(concat!("nauth/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
}

/// The TLS side of nauth's listener, with `tls.acme`: TLS 1.2 and 1.3 from aws-lc-rs with rustls's default cipher
/// suites, the certificate that `resolver` holds at the time of each handshake, and HTTP/2 and HTTP/1.1 offered
/// by ALPN. Until there is a certificate, handshakes fail.
pub fn acceptor(resolver: std::sync::Arc<crate::acme::Resolver>) -> Result<tokio_rustls::TlsAcceptor, rustls::Error> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}
