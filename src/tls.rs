//! Outbound TLS: the start-up check that the operating system's certificate store is not empty, and the
//! `reqwest` client used for Google, GitHub and other outbound requests.
//! Certificates come from the system store, never from a list compiled into the binary.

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

/// The HTTP client for Google, GitHub and `pages.favicon`. [`crate::outbound::Http`] wraps it, which adds the spans.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(concat!("nauth/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(15))
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}
