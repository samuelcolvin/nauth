//! The certificate nauth serves HTTPS with, from an ACME certificate authority (RFC 8555): Let's Encrypt, unless
//! `tls.directory` names another.
//!
//! Everything nauth knows is one record in the store, [`TlsState`]: the account with the authority, the
//! certificate and its key, the answers to an open challenge, and when to renew. Each instance keeps the
//! certificate in memory ([`Resolver`]) and runs [`Acme::run`], which reads the record every `tls.check`, asks the
//! authority when to renew (RFC 9773), and orders a certificate when it is time. An instance begins an order only
//! after a conditional write marks the record, so one instance orders at a time.
//!
//! The authority checks the name over plain HTTP (the `http-01` challenge), and any instance may get that request:
//! [`Acme::challenge`] answers it from the record.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, CertificateIdentifier, ChallengeType,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::clock::{now, secs};
use crate::config::Tls;
use crate::crypto::{Purpose, Secrets};
use crate::outbound::Http;
use crate::store::{Store, StoreError};

/// How long an instance has to finish an order before another may begin one, in seconds.
const ORDER_LEASE: i64 = 900;
/// How long an order may take before this instance gives it up.
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);
/// How long an instance answers challenges from the record it last read, unless `tls.check` is shorter.
const CHALLENGE_MEMO: Duration = Duration::from_secs(5);

/// How long an instance answers challenges from the record it last read: 5 seconds, or `check` when that is
/// shorter, since `check` is how often the record is read for everything else.
pub fn challenge_memo(check: Duration) -> Duration {
    CHALLENGE_MEMO.min(check)
}

/// How long the instance that orders waits after writing the challenge's answer, before it tells the authority to
/// check: a second longer than [`challenge_memo`], so every instance has read the answer.
pub fn challenge_wait(check: Duration) -> Duration {
    challenge_memo(check) + Duration::from_secs(1)
}
/// How often an instance with no certificate reads the record.
const NO_CERT_POLL: Duration = Duration::from_secs(15);
/// The wait after the first failed order, in seconds. It doubles with each failure, up to [`BACKOFF_MAX`].
const BACKOFF_FIRST: i64 = 300;
const BACKOFF_MAX: i64 = 6 * 3600;
/// The most bytes nauth reads of one response from the authority.
const RESPONSE_LIMIT: usize = 1_048_576;
/// The most certificates nauth keeps of the chain the authority sends.
const CHAIN_LIMIT: usize = 8;
/// The longest `Retry-After` nauth honors when it asks for the renewal window, in seconds.
const ASK_AGAIN_MAX: i64 = 86_400;
/// The most characters of an authority's error that nauth keeps in the record.
const ERROR_LIMIT: usize = 500;
/// How many times nauth tries to write a certificate it has just been issued, and how long it waits between tries.
const KEEP_TRIES: usize = 10;
const KEEP_WAIT: Duration = Duration::from_secs(2);
/// The context the ACME account's credentials are encrypted with.
pub const ACCOUNT_CONTEXT: &str = "acme account";

/// The context a challenge's answer is encrypted with. The answer itself begins with the challenge's token.
pub const CHALLENGE_CONTEXT: &str = "acme challenge";

/// `tls/state.json`: the HTTPS certificate and everything nauth knows about getting the next one. One record, so
/// that instances agree on it through conditional writes. Only `tls.acme` makes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsState {
    /// the ACME account's credentials as JSON, encrypted under a key derived from `NAUTH_SECRET`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// the directory URL of the certificate authority the account is with
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_directory: Option<String>,
    /// the account's URL at the authority, which is not a secret: a CAA record's `accounturi` names it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<TlsCert>,
    /// while an order is open: what to answer at `/.well-known/acme-challenge/<token>`, by token
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub challenges: BTreeMap<String, String>,
    /// when an instance began the order that is open, so that no other instance begins one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordering: Option<i64>,
    /// when the certificate authority was last asked when to renew the certificate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<i64>,
    /// the authority is not asked again before this time, which its last answer's `Retry-After` gave
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_after: Option<i64>,
    /// the renewal window the authority suggested then, as its start and end
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<(i64, i64)>,
    /// when nauth orders the next certificate: a time in `window`, or two thirds through the certificate's life
    /// when the authority gave no window
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_at: Option<i64>,
    /// how many orders have failed since the last one that worked
    #[serde(default)]
    pub failures: u32,
    /// no order is begun before this time, after one that failed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<i64>,
    /// why the last order or the last question to the authority failed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TlsState {
    /// The store path of the record.
    pub const PATH: &'static str = "tls/state.json";
}

/// A certificate for the site and its private key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsCert {
    /// the DNS name the certificate is for
    pub host: String,
    /// the certificate and its issuers, PEM, leaf first
    pub chain_pem: String,
    /// the private key, PEM, encrypted under a key derived from `NAUTH_SECRET`
    pub key_sealed: String,
    pub not_before: i64,
    pub not_after: i64,
    /// when nauth got it
    pub issued: i64,
}

/// What [`Acme::check`] does next for a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// nothing until the next check
    Wait,
    /// ask the authority when to renew
    Ask,
    /// order a certificate
    Order,
}

/// The step a state calls for at `at`. A certificate is ordered when there is none for `host` that is still
/// valid, or its renewal time has come, unless an order failed and its wait is not over. Otherwise the authority
/// is asked once every `check` seconds, and not before the time its last `Retry-After` gave.
pub fn next_step(state: &TlsState, host: &str, at: i64, check: i64) -> Step {
    let usable = state.cert.as_ref().is_some_and(|c| c.host == host && c.not_after > at);
    let due = state.renew_at.is_some_and(|t| t <= at);
    if !usable || due {
        if state.retry_at.is_some_and(|t| t > at) { Step::Wait } else { Step::Order }
    } else if state.checked.is_none_or(|t| at.saturating_sub(t) >= check) && state.ask_after.is_none_or(|t| t <= at) {
        Step::Ask
    } else {
        Step::Wait
    }
}

/// When to renew, given the window the authority suggests (RFC 9773 section 4.2): the time chosen before if it
/// is still in the window, now if the window has begun, and otherwise a time in the window picked by `random`.
/// Never before `earliest`, so an authority that answers "now" for every certificate gets one order per check.
pub fn renew_at(window: (i64, i64), chosen: Option<i64>, at: i64, random: u64, earliest: i64) -> i64 {
    let (start, end) = window;
    let wanted = match chosen {
        Some(t) if start <= t && t <= end => t,
        _ if start <= at => at,
        _ => {
            let span = u64::try_from(end.saturating_sub(start)).unwrap_or(0);
            start.saturating_add(i64::try_from(random % span.saturating_add(1)).unwrap_or(0))
        }
    };
    wanted.max(earliest)
}

/// How long [`Acme::check`] waits before it runs again: `check`, or less when the renewal or the end of a wait
/// after a failed order comes sooner, but at least a minute. With no certificate in memory, 15 seconds.
pub fn next_wait(state: &TlsState, has_cert: bool, at: i64, check: Duration) -> Duration {
    if has_cert {
        let next = [state.renew_at, state.retry_at].into_iter().flatten().filter(|t| *t > at).min();
        let floor = Duration::from_mins(1).min(check);
        next.map_or(check, |t| Duration::from_secs(u64::try_from(t - at).unwrap_or(0)).clamp(floor, check))
    } else {
        NO_CERT_POLL.min(check)
    }
}

/// When the authority may next be asked for the renewal window, given the `Retry-After` of its last answer in
/// seconds. A wait of more than a day is taken as a day, so one bad answer cannot stop the asking.
pub fn ask_after(at: i64, retry_after: u64) -> i64 {
    at.saturating_add(i64::try_from(retry_after).unwrap_or(ASK_AGAIN_MAX).min(ASK_AGAIN_MAX))
}

/// The first 500 characters of an error, which may be text the authority sent.
pub fn error_text(error: &str) -> String {
    error.chars().take(ERROR_LIMIT).collect()
}

/// Encodes certificates as PEM, 64 characters to a line.
fn chain_pem(chain: &[CertificateDer<'_>]) -> String {
    use base64::Engine;
    let mut out = String::new();
    for cert in chain {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
        for line in encoded.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// What nauth keeps of the chain an authority sent for an order: the certificates as PEM, and when the first one
/// begins and stops being valid.
#[derive(Debug, PartialEq, Eq)]
pub struct Issued {
    pub chain_pem: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// Checks what the authority sent before nauth stores it (RFC 8555 section 11.4): the first certificate must be
/// for `key_pem`, the key nauth made for the order, must name `host`, and must not have expired. Only the
/// `CERTIFICATE` blocks are kept, eight at most, so nothing else the authority sent reaches the store.
pub fn check_issued(sent_pem: &str, key_pem: &str, host: &str, at: i64) -> Result<Issued, String> {
    let chain = chain_of(sent_pem)?;
    if chain.len() > CHAIN_LIMIT {
        return Err(format!("the authority sent {} certificates", chain.len()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| e.to_string())?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    CertifiedKey::new(chain.clone(), signer)
        .keys_match()
        .map_err(|_| "the certificate is not for the key nauth made for the order".to_string())?;
    let (_, leaf) = x509_parser::parse_x509_certificate(chain[0].as_ref()).map_err(|e| e.to_string())?;
    let alternatives = leaf.subject_alternative_name().map_err(|e| e.to_string())?;
    let named = alternatives.is_some_and(|san| {
        san.value.general_names.iter().any(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(host),
            _ => false,
        })
    });
    let (not_before, not_after) = (leaf.validity().not_before.timestamp(), leaf.validity().not_after.timestamp());
    if !named {
        Err(format!("the certificate does not name {host}"))
    } else if not_after <= at {
        Err("the certificate has already expired".to_string())
    } else {
        Ok(Issued { chain_pem: chain_pem(&chain), not_before, not_after })
    }
}

/// When to renew a certificate the authority suggested no window for: two thirds through its life.
pub fn renew_without_window(not_before: i64, not_after: i64) -> i64 {
    not_before.saturating_add(not_after.saturating_sub(not_before) / 3 * 2)
}

/// How long to wait after the `failures`th failed order in a row, in seconds.
pub fn backoff(failures: u32) -> i64 {
    let doublings = failures.saturating_sub(1).min(10);
    BACKOFF_FIRST.saturating_mul(1 << doublings).min(BACKOFF_MAX)
}

/// Marks the state as having an order open from `at`, and returns whether this caller may order. It may not
/// while another caller's mark is less than 15 minutes old.
pub fn claim_order(state: &mut TlsState, at: i64) -> bool {
    let free = state.ordering.is_none_or(|since| at.saturating_sub(since) >= ORDER_LEASE);
    if free {
        state.ordering = Some(at);
    }
    free
}

/// Whether `token` has the form of an ACME challenge token: base64url characters (RFC 8555 section 8.1).
pub fn valid_token(token: &str) -> bool {
    (1..=128).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The certificate this instance serves, which rustls asks for at every handshake.
#[derive(Debug, Default)]
pub struct Resolver {
    /// when the certificate was issued, and the certificate with its key
    current: RwLock<Option<(i64, Arc<CertifiedKey>)>>,
}

impl Resolver {
    /// When the certificate in memory was issued, or `None` when there is none.
    pub fn issued(&self) -> Option<i64> {
        self.current.read().ok()?.as_ref().map(|(issued, _)| *issued)
    }
}

impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok()?.as_ref().map(|(_, key)| key.clone())
    }
}

/// Sends instant-acme's requests with nauth's HTTP client, which verifies the authority against the operating
/// system's certificates.
struct AcmeHttp(Http);

impl instant_acme::HttpClient for AcmeHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |e: Box<dyn std::error::Error + Send + Sync>| instant_acme::Error::Other(e);
            let (parts, body) = req.into_parts();
            let body = match body.collect().await {
                Ok(body) => body.to_bytes(),
                Err(never) => match never {},
            };
            let request = client.request(parts.method, &parts.uri.to_string()).headers(parts.headers).body(body);
            let sent = client.send(request, None).await.map_err(|e| other(e.into()))?;
            // the authority's answers are small; one that is not is refused before it is held in memory
            let (parts, body) = http::Response::from(sent).into_parts();
            let body = http_body_util::Limited::new(body, RESPONSE_LIMIT);
            Ok(BytesResponse::from(http::Response::from_parts(parts, body)))
        })
    }
}

/// The certificates of a PEM chain, leaf first.
fn chain_of(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let chain: Vec<_> =
        CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    if chain.is_empty() { Err("the authority sent no certificate".into()) } else { Ok(chain) }
}

/// Orders, renews and loads the certificate of one site. One per process, shared by the TLS listener, the plain
/// HTTP listener and the task that runs [`Acme::run`].
pub struct Acme {
    tls: Tls,
    store: Store,
    secrets: Arc<Secrets>,
    http: Http,
    resolver: Arc<Resolver>,
    /// when the record was last read for a challenge, and the answers it then held
    challenges: tokio::sync::Mutex<(Option<Instant>, BTreeMap<String, String>)>,
}

impl Acme {
    /// The certificate manager for `tls`, with no certificate in memory yet.
    pub fn new(tls: Tls, store: Store, secrets: Arc<Secrets>, http: Http) -> Self {
        Self { tls, store, secrets, http, resolver: Arc::default(), challenges: tokio::sync::Mutex::default() }
    }

    /// What rustls reads the certificate from.
    pub fn resolver(&self) -> Arc<Resolver> {
        self.resolver.clone()
    }

    /// Checks the certificate now, and again after each wait that [`Acme::check`] returns, until `stop`.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            let wait = self.check().await;
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.cancelled() => return,
            }
        }
    }

    /// Reads the record, loads its certificate into memory, asks the authority when to renew if `tls.check` has
    /// passed since anyone did, and orders a certificate if it is time. Returns how long to wait before the next
    /// check.
    pub async fn check(&self) -> Duration {
        let check = secs(self.tls.check);
        let mut state = match self.read().await {
            Ok((state, _)) => state,
            Err(e) => {
                tracing::error!(error = %e, "reading the TLS state failed");
                return NO_CERT_POLL;
            }
        };
        self.load(&state);
        if next_step(&state, &self.tls.host, now(), check) == Step::Ask {
            state = self.ask(state).await;
        }
        if next_step(&state, &self.tls.host, now(), check) == Step::Order {
            state = self.order(state).await;
            self.load(&state);
        }
        next_wait(&state, self.resolver.issued().is_some(), now(), self.tls.check)
    }

    /// The answer to the authority's `http-01` request for `token`, from the record as read at most
    /// 5 seconds ago. A token that is not of the right form costs no read. The record holds each answer
    /// encrypted, so someone who can only write to the store cannot have nauth answer a challenge of theirs.
    pub async fn challenge(&self, token: &str) -> Option<String> {
        if !valid_token(token) {
            return None;
        }
        let mut memo = self.challenges.lock().await;
        if memo.0.is_none_or(|read| read.elapsed() >= challenge_memo(self.tls.check)) {
            match self.read().await {
                Ok((state, _)) => memo.1 = state.challenges,
                Err(e) => tracing::error!(error = %e, "reading the TLS state failed"),
            }
            memo.0 = Some(Instant::now());
        }
        let answer = self.secrets.decrypt(Purpose::Tls, CHALLENGE_CONTEXT, memo.1.get(token)?).ok()?;
        String::from_utf8(answer.to_vec()).ok()
    }

    /// The record as the store has it, with its version, or an empty one when there is none yet.
    async fn read(&self) -> Result<(TlsState, Option<crate::store::Version>), StoreError> {
        Ok(match self.store.get_fresh::<TlsState>(TlsState::PATH).await? {
            Some((state, version)) => (state, Some(version)),
            None => (TlsState::default(), None),
        })
    }

    /// Changes the record with a conditional write, on the record as the store has it, trying again when another
    /// instance wrote in between. `change` returns false to leave the record alone, and the result is then `None`.
    async fn update<F>(&self, change: F) -> Result<Option<TlsState>, StoreError>
    where
        F: Fn(&mut TlsState) -> bool,
    {
        let mut last = StoreError::Precondition;
        for _ in 0..4 {
            let (mut state, version) = self.read().await?;
            if !change(&mut state) {
                return Ok(None);
            }
            let written = match version {
                Some(version) => self.store.update(TlsState::PATH, &state, version).await,
                None => self.store.create(TlsState::PATH, &state).await,
            };
            match written {
                Ok(()) => return Ok(Some(state)),
                Err(e @ (StoreError::Precondition | StoreError::AlreadyExists)) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// Puts the record's certificate in memory, unless it is the one already there or is for another host.
    fn load(&self, state: &TlsState) {
        let Some(cert) = state.cert.as_ref().filter(|c| c.host == self.tls.host) else { return };
        if self.resolver.issued() == Some(cert.issued) {
            return;
        }
        let loaded = self
            .secrets
            .decrypt(Purpose::Tls, &cert.host, &cert.key_sealed)
            .map_err(|e| e.to_string())
            .and_then(|key| {
                let key = PrivateKeyDer::from_pem_slice(&key).map_err(|e| e.to_string())?;
                let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
                Ok(CertifiedKey::new(chain_of(&cert.chain_pem)?, signer))
            });
        match loaded {
            Ok(key) => {
                if let Ok(mut current) = self.resolver.current.write() {
                    *current = Some((cert.issued, Arc::new(key)));
                }
                tracing::info!(host = %cert.host, not_after = cert.not_after, "serving the certificate in the store");
            }
            Err(e) => tracing::error!(error = %e, "the certificate in the store cannot be used"),
        }
    }

    /// The account with the authority: the one in the record, or a new one, which is then written to the record.
    /// Creating an account agrees to the authority's terms of service.
    async fn account(&self, state: &TlsState) -> Result<Account, String> {
        let builder = Account::builder_with_http(Box::new(AcmeHttp(self.http.clone())));
        // an account with another authority is replaced
        let kept = state.account.as_deref().filter(|_| state.account_directory.as_deref() == Some(&self.tls.directory));
        if let Some(sealed) = kept {
            let json = self.secrets.decrypt(Purpose::Tls, ACCOUNT_CONTEXT, sealed).map_err(|e| e.to_string())?;
            let credentials: AccountCredentials = serde_json::from_slice(&json).map_err(|e| e.to_string())?;
            builder.from_credentials(credentials).await.map_err(|e| e.to_string())
        } else {
            let contact: Vec<String> = self.tls.contact.iter().map(|c| format!("mailto:{c}")).collect();
            let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
            let new = NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false };
            let (account, credentials) =
                builder.create(&new, self.tls.directory.clone(), None).await.map_err(|e| e.to_string())?;
            let json = zeroize::Zeroizing::new(serde_json::to_vec(&credentials).map_err(|e| e.to_string())?);
            let sealed = self.secrets.encrypt(Purpose::Tls, ACCOUNT_CONTEXT, &json).map_err(|e| e.to_string())?;
            let (directory, url) = (self.tls.directory.clone(), account.id().to_string());
            self.update(|s| {
                s.account = Some(sealed.clone());
                s.account_directory = Some(directory.clone());
                s.account_url = Some(url.clone());
                true
            })
            .await
            .map_err(|e| e.to_string())?;
            // the URL is what a CAA record's `accounturi` names (RFC 8657)
            tracing::info!(directory = %self.tls.directory, account = %url, "created an account with the authority");
            Ok(account)
        }
    }

    /// Asks the authority for the certificate's renewal window, and writes the answer and the time of asking to
    /// the record. With no answer, the renewal time is two thirds through the certificate's life.
    async fn ask(&self, state: TlsState) -> TlsState {
        let Some(cert) = state.cert.clone() else { return state };
        let window = self.window(&state, &cert).await;
        if let Err(e) = &window {
            tracing::warn!(error = %e, "the certificate authority gave no renewal window");
        }
        let random = crate::crypto::random_bytes::<8>().map_or(0, u64::from_be_bytes);
        let at = now();
        let earliest = cert.issued.saturating_add(secs(self.tls.check));
        let written = self
            .update(|s| {
                // only for the certificate that was asked about
                if s.cert.as_ref().map(|c| c.issued) != Some(cert.issued) {
                    return false;
                }
                s.checked = Some(at);
                match &window {
                    Ok((window, retry_after)) => {
                        s.window = Some(*window);
                        s.renew_at = Some(renew_at(*window, s.renew_at, at, random, earliest));
                        s.ask_after = Some(ask_after(at, *retry_after));
                        s.error = None;
                    }
                    Err(e) => {
                        s.window = None;
                        s.renew_at = Some(renew_without_window(cert.not_before, cert.not_after));
                        s.ask_after = None;
                        s.error = Some(error_text(e));
                    }
                }
                true
            })
            .await;
        match written {
            Ok(Some(state)) => state,
            Ok(None) => state,
            Err(e) => {
                tracing::error!(error = %e, "writing the TLS state failed");
                state
            }
        }
    }

    /// The renewal window the authority suggests for a certificate (RFC 9773), as its start and end, and the
    /// `Retry-After` of the answer in seconds.
    async fn window(&self, state: &TlsState, cert: &TlsCert) -> Result<((i64, i64), u64), String> {
        let chain = chain_of(&cert.chain_pem)?;
        let id = CertificateIdentifier::try_from(&chain[0])?;
        let account = self.account(state).await?;
        let (info, retry_after) = account.renewal_info(&id).await.map_err(|e| e.to_string())?;
        let window = (info.suggested_window.start.unix_timestamp(), info.suggested_window.end.unix_timestamp());
        Ok((window, retry_after.as_secs()))
    }

    /// Orders a certificate, if a conditional write makes this the instance that may, and writes the certificate
    /// or the failure to the record. Returns the record as it then is.
    async fn order(&self, state: TlsState) -> TlsState {
        let at = now();
        let claimed = match self.update(|s| claim_order(s, at)).await {
            Ok(Some(claimed)) => claimed,
            // another instance is ordering
            Ok(None) | Err(StoreError::Precondition | StoreError::AlreadyExists) => return state,
            Err(e) => {
                tracing::error!(error = %e, "writing the TLS state failed");
                return state;
            }
        };
        tracing::info!(host = %self.tls.host, "ordering a certificate");
        let issued = match tokio::time::timeout(ORDER_TIMEOUT, self.issue(&claimed)).await {
            Ok(issued) => issued,
            Err(_) => Err("the order took too long".to_string()),
        };
        let at = now();
        let written = match &issued {
            Ok(cert) => {
                tracing::info!(host = %cert.host, not_after = cert.not_after, "got a certificate");
                self.keep(cert).await
            }
            Err(e) => {
                tracing::error!(error = %e, "ordering a certificate failed");
                self.update(|s| {
                    s.ordering = None;
                    s.challenges.clear();
                    s.failures = s.failures.saturating_add(1);
                    s.retry_at = Some(at.saturating_add(backoff(s.failures)));
                    s.error = Some(error_text(e));
                    true
                })
                .await
            }
        };
        self.challenges.lock().await.1.clear();
        match written {
            Ok(Some(state)) => state,
            Ok(None) => claimed,
            Err(e) => {
                tracing::error!(error = %e, "writing the TLS state failed");
                claimed
            }
        }
    }

    /// Writes a certificate nauth has just been issued to the record. A certificate that is not stored is lost,
    /// and the order that replaces it counts against the authority's limits, so when the store refuses the write
    /// nauth tries again every 2 seconds, ten times in all.
    async fn keep(&self, cert: &TlsCert) -> Result<Option<TlsState>, StoreError> {
        let write = || {
            self.update(|s| {
                *s = TlsState {
                    account: s.account.take(),
                    account_directory: s.account_directory.take(),
                    account_url: s.account_url.take(),
                    cert: Some(cert.clone()),
                    ..TlsState::default()
                };
                true
            })
        };
        let mut written = write().await;
        for _ in 1..KEEP_TRIES {
            let Err(e) = &written else { break };
            tracing::warn!(error = %e, "writing the new certificate failed; trying again");
            tokio::time::sleep(KEEP_WAIT).await;
            written = write().await;
        }
        written
    }

    /// Runs one order with the authority for `tls.host`: publishes the answer to each `http-01` challenge in the
    /// record, waits for every instance to have read it, has the authority check, and collects the certificate.
    async fn issue(&self, state: &TlsState) -> Result<TlsCert, String> {
        let text = |e: instant_acme::Error| e.to_string();
        let account = self.account(state).await?;
        let identifiers = [Identifier::Dns(self.tls.host.clone())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(text)?;

        let mut answers = BTreeMap::new();
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(text)?;
            match authorization.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(format!("the authorization is {other:?}")),
            }
            let challenge =
                authorization.challenge(ChallengeType::Http01).ok_or("the authority offered no http-01 challenge")?;
            if !valid_token(&challenge.token) {
                return Err("the authority sent a challenge token that is not base64url".into());
            }
            let sealed = self
                .secrets
                .encrypt(Purpose::Tls, CHALLENGE_CONTEXT, challenge.key_authorization().as_str().as_bytes())
                .map_err(|e| e.to_string())?;
            answers.insert(challenge.token.clone(), sealed);
        }
        if !answers.is_empty() {
            self.update(|s| {
                s.challenges.clone_from(&answers);
                true
            })
            .await
            .map_err(|e| e.to_string())?;
            // this instance answers at once; the others read the record within `challenge_memo`
            *self.challenges.lock().await = (Some(Instant::now()), answers);
            tokio::time::sleep(challenge_wait(self.tls.check)).await;
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization.map_err(text)?;
                if authorization.status == AuthorizationStatus::Pending
                    && let Some(mut challenge) = authorization.challenge(ChallengeType::Http01)
                {
                    challenge.set_ready().await.map_err(text)?;
                }
            }
        }
        let retry = RetryPolicy::default();
        let status = order.poll_ready(&retry).await.map_err(text)?;
        if status != OrderStatus::Ready {
            return Err(format!("the order is {status:?}, so the authority could not check {}", self.tls.host));
        }
        let key_pem = zeroize::Zeroizing::new(order.finalize().await.map_err(text)?);
        let sent = order.poll_certificate(&retry).await.map_err(text)?;
        let Issued { chain_pem, not_before, not_after } = check_issued(&sent, &key_pem, &self.tls.host, now())?;
        let key_sealed =
            self.secrets.encrypt(Purpose::Tls, &self.tls.host, key_pem.as_bytes()).map_err(|e| e.to_string())?;
        Ok(TlsCert { host: self.tls.host.clone(), chain_pem, key_sealed, not_before, not_after, issued: now() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(host: &str, not_after: i64) -> TlsCert {
        TlsCert {
            host: host.into(),
            chain_pem: String::new(),
            key_sealed: String::new(),
            not_before: 0,
            not_after,
            issued: 1,
        }
    }

    /// At time 1000, with a check every 100 seconds.
    #[test]
    fn steps() {
        let step = |state: &TlsState| next_step(state, "a.example", 1000, 100);
        let with = |cert: Option<TlsCert>| TlsState { cert, checked: Some(950), ..TlsState::default() };
        // no certificate, one for another host, and one that has expired are all ordered
        assert_eq!(step(&TlsState::default()), Step::Order);
        assert_eq!(step(&with(Some(cert("b.example", 5000)))), Step::Order);
        assert_eq!(step(&with(Some(cert("a.example", 1000)))), Step::Order);
        assert_eq!(step(&with(Some(cert("a.example", 1001)))), Step::Wait);
        // the renewal time
        let renew = |renew_at| TlsState { renew_at: Some(renew_at), ..with(Some(cert("a.example", 5000))) };
        assert_eq!(step(&renew(1000)), Step::Order);
        assert_eq!(step(&renew(1001)), Step::Wait);
        // no order while the wait after a failure lasts, with or without a certificate
        let failed = |retry_at, state: TlsState| TlsState { retry_at: Some(retry_at), ..state };
        assert_eq!(step(&failed(1001, TlsState::default())), Step::Wait);
        assert_eq!(step(&failed(1000, TlsState::default())), Step::Order);
        assert_eq!(step(&failed(1001, renew(900))), Step::Wait);
        assert_eq!(step(&failed(999, renew(900))), Step::Order);
        // the authority is asked when nobody has asked for a check's length
        let checked = |checked| TlsState { checked, ..with(Some(cert("a.example", 5000))) };
        assert_eq!(step(&checked(None)), Step::Ask);
        assert_eq!(step(&checked(Some(900))), Step::Ask);
        assert_eq!(step(&checked(Some(901))), Step::Wait);
        // a wait after a failed order does not stop the asking
        assert_eq!(step(&failed(2000, checked(None))), Step::Ask);
        // the authority's Retry-After does, until its time comes
        let told = |ask_after| TlsState { ask_after: Some(ask_after), ..checked(Some(900)) };
        assert_eq!(step(&told(1001)), Step::Wait);
        assert_eq!(step(&told(1000)), Step::Ask);
        assert_eq!(step(&TlsState { ask_after: Some(999), ..checked(Some(901)) }), Step::Wait);
    }

    #[test]
    fn renewal_times() {
        // a time chosen before is kept while it is in the window
        assert_eq!(renew_at((100, 200), Some(100), 50, 7, 0), 100);
        assert_eq!(renew_at((100, 200), Some(200), 50, 7, 0), 200);
        // a window that has begun means now
        assert_eq!(renew_at((100, 200), Some(99), 100, 7, 0), 100);
        assert_eq!(renew_at((100, 200), Some(201), 150, 7, 0), 150);
        assert_eq!(renew_at((100, 200), None, 300, 7, 0), 300);
        // otherwise a time in the window, both ends included
        assert_eq!(renew_at((100, 200), None, 99, 0, 0), 100);
        assert_eq!(renew_at((100, 200), None, 99, 7, 0), 107);
        assert_eq!(renew_at((100, 200), None, 99, 100, 0), 200);
        assert_eq!(renew_at((100, 200), None, 99, 101, 0), 100);
        assert_eq!(renew_at((100, 200), Some(99), 50, 3, 0), 103);
        assert_eq!(renew_at((100, 100), None, 99, 12345, 0), 100);
        // never before the earliest time, whichever case gave the time
        assert_eq!(renew_at((100, 200), Some(150), 50, 7, 151), 151);
        assert_eq!(renew_at((100, 200), None, 300, 7, 400), 400);
        assert_eq!(renew_at((100, 200), None, 99, 7, 107), 107);
        // a window that ends before it starts is its start
        assert_eq!(renew_at((100, 50), None, 99, 12345, 0), 100);
        assert_eq!(renew_without_window(1000, 1900), 1600);
        assert_eq!(renew_without_window(0, 90 * 86400), 60 * 86400);
    }

    #[test]
    fn waits() {
        let hour = Duration::from_hours(1);
        let state = |renew_at, retry_at| TlsState { renew_at, retry_at, ..TlsState::default() };
        let wait = |renew_at, retry_at| next_wait(&state(renew_at, retry_at), true, 1000, hour).as_secs();
        // nothing ahead, or nothing ahead that is still to come
        assert_eq!(wait(None, None), 3600);
        assert_eq!(wait(Some(1000), Some(999)), 3600);
        // the sooner of the two times, when it is less than a check away and more than a minute
        assert_eq!(wait(Some(1500), None), 500);
        assert_eq!(wait(None, Some(1500)), 500);
        assert_eq!(wait(Some(1500), Some(1400)), 400);
        assert_eq!(wait(Some(1400), Some(1500)), 400);
        assert_eq!(wait(Some(999), Some(1500)), 500);
        assert_eq!(wait(Some(1001), None), 60);
        assert_eq!(wait(Some(1060), None), 60);
        assert_eq!(wait(Some(1061), None), 61);
        assert_eq!(wait(Some(4600), None), 3600);
        assert_eq!(wait(Some(9000), None), 3600);
        // a check shorter than a minute is its own floor
        let short = Duration::from_secs(10);
        assert_eq!(next_wait(&state(Some(1001), None), true, 1000, short), short);
        assert_eq!(next_wait(&state(Some(1005), None), true, 1000, short), short);
        // with no certificate in memory the record is read every 15 seconds, or every check when that is shorter
        assert_eq!(next_wait(&state(Some(1500), None), false, 1000, hour), Duration::from_secs(15));
        assert_eq!(next_wait(&state(None, None), false, 1000, short), short);
    }

    #[test]
    fn asking_again() {
        assert_eq!(ask_after(1000, 0), 1000);
        assert_eq!(ask_after(1000, 21_600), 22_600);
        assert_eq!(ask_after(1000, 86_400), 87_400);
        assert_eq!(ask_after(1000, 86_401), 87_400);
        assert_eq!(ask_after(1000, u64::MAX), 87_400);
    }

    #[test]
    fn error_texts() {
        assert_eq!(error_text("the order is Invalid"), "the order is Invalid");
        assert_eq!(error_text(&"é".repeat(501)), "é".repeat(500));
    }

    #[test]
    fn challenge_times() {
        let secs = Duration::from_secs;
        assert_eq!((challenge_memo(secs(3600)), challenge_wait(secs(3600))), (secs(5), secs(6)));
        assert_eq!((challenge_memo(secs(5)), challenge_wait(secs(5))), (secs(5), secs(6)));
        assert_eq!((challenge_memo(secs(2)), challenge_wait(secs(2))), (secs(2), secs(3)));
    }

    #[test]
    fn backoffs() {
        assert_eq!([0, 1, 2, 3, 4].map(backoff), [300, 300, 600, 1200, 2400]);
        assert_eq!(backoff(7), 19200);
        assert_eq!(backoff(8), 21600);
        assert_eq!(backoff(u32::MAX), 21600);
    }

    #[test]
    fn order_claims() {
        let mut state = TlsState::default();
        assert!(claim_order(&mut state, 1000));
        assert_eq!(state.ordering, Some(1000));
        assert!(!claim_order(&mut state, 1899));
        assert_eq!(state.ordering, Some(1000));
        assert!(claim_order(&mut state, 1900));
        assert_eq!(state.ordering, Some(1900));
    }

    #[test]
    fn tokens() {
        for ok in ["a", "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0", "a-b_c", &"a".repeat(128)] {
            assert!(valid_token(ok), "{ok}");
        }
        for bad in ["", "a/b", "..", "a.b", "a b", "a%2Fb", "é", &"a".repeat(129)] {
            assert!(!valid_token(bad), "{bad}");
        }
    }
}
