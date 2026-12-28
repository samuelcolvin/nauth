//! The identity JWT sent to the upstream, and the RSA keys that sign it.
//!
//! [`Signer`] holds the signing keys, which are kept in the object store with the private half encrypted under a
//! key derived from `NAUTH_SECRET`. It signs one RS256 JWT per request and publishes the public keys as a JWKS.
//! [`rotate`] adds a key and retires the others, and [`remove_retired`] deletes a retired key once its
//! `retire_after` time has passed.

use std::borrow::Cow;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Serialize;
use tracing::Instrument as _;

use crate::crypto::{CryptoError, Purpose, Secrets};
use crate::model::{SigningKey, User, now};
use crate::store::{Store, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("signing key {0}: {1}")]
    Key(String, String),
}

/// How a request was authenticated, the `nauth_via` claim.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    Session,
    Token,
    Oauth,
    Link,
}

impl Via {
    /// The value of the `nauth_via` claim.
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Session => "session",
            Via::Token => "token",
            Via::Oauth => "oauth",
            Via::Link => "link",
        }
    }
}

/// Who a request acts as.
#[derive(Debug, Clone)]
pub struct Identity {
    /// the user, or none for a client-credentials token
    pub user: Option<User>,
    /// `nauth-session`, `nauth-token`, `nauth-link` or an OAuth client id
    pub client_id: Cow<'static, str>,
    pub via: Via,
    pub link: Option<serde_json::Value>,
    pub scopes: Vec<String>,
}

impl Identity {
    /// The `sub` claim: the user's id, or the client id when there is no user.
    pub fn sub(&self) -> &str {
        self.user.as_ref().map_or(&*self.client_id, |u| u.id.as_str())
    }
}

/// The JOSE header of the identity JWT.
#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    iat: i64,
    exp: i64,
    jti: String,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    github_orgs: Option<&'a [String]>,
    nauth_via: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nauth_link: Option<&'a serde_json::Value>,
}

struct Loaded {
    record: SigningKey,
    /// the private key, decrypted: the JWKS is made from it, never from the record's `n` and `e`, so writing to
    /// the store cannot publish a key nauth does not hold
    pair: Arc<RsaKeyPair>,
}

impl Loaded {
    /// Whether the key still signs, which is until a rotation retires it.
    fn active(&self) -> bool {
        self.record.retire_after.is_none()
    }
}

#[derive(Clone)]
struct KeySet {
    keys: Arc<Vec<Loaded>>,
    loaded_at: std::time::Instant,
}

impl KeySet {
    /// `keys`, read from the store now.
    fn new(keys: Vec<Loaded>) -> Self {
        Self { keys: Arc::new(keys), loaded_at: std::time::Instant::now() }
    }
}

/// The signing keys, reread from the store once they are `refresh` old.
struct Keys {
    store: Store,
    secrets: Arc<Secrets>,
    refresh: Duration,
    set: RwLock<KeySet>,
    /// held while the keys are reread, so that one request at a time does it
    reading: Arc<tokio::sync::Mutex<()>>,
}

pub struct Signer {
    keys: Arc<Keys>,
    issuer: String,
    lifetime: Duration,
    /// whether the JWT lists a user's GitHub organisations: `login.github.read_orgs` is not `off`
    github_orgs: bool,
}

/// Generates a 2048-bit RSA key with a random `kid`. The private half is encrypted with the `kid` as context.
fn generate(secrets: &Secrets) -> Result<SigningKey, IdentityError> {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(|e| IdentityError::Key("new".into(), e.to_string()))?;
    let der = pair.as_der().map_err(|e| IdentityError::Key("new".into(), e.to_string()))?;
    let public: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    let kid = crate::keys::random_id()?;
    Ok(SigningKey {
        private_sealed: secrets.encrypt(Purpose::SigningKey, &kid, der.as_ref())?,
        kid,
        created: now(),
        n: B64.encode(&public.n),
        e: B64.encode(&public.e),
        retire_after: None,
    })
}

/// Decrypts and parses a signing key's private half. Fails if `NAUTH_SECRET` is not the one it was encrypted under.
fn open(secrets: &Secrets, k: &SigningKey) -> Result<RsaKeyPair, IdentityError> {
    let der = secrets.decrypt(Purpose::SigningKey, &k.kid, &k.private_sealed).map_err(|_| {
        IdentityError::Key(
            k.kid.clone(),
            "cannot be decrypted: was NAUTH_SECRET changed? If so, consider running `nauth reset-secret`.".into(),
        )
    })?;
    RsaKeyPair::from_pkcs8(&der).map_err(|e| IdentityError::Key(k.kid.clone(), e.to_string()))
}

impl Keys {
    /// Reads every signing key from the store, newest first. With `create`, generates a key when none is active.
    /// A retired key that cannot be decrypted is skipped with a warning; an active one is an error.
    async fn read(store: &Store, secrets: &Secrets, create: bool) -> Result<Vec<Loaded>, IdentityError> {
        let mut records: Vec<SigningKey> = Vec::new();
        for p in store.list("keys").await? {
            if let Some((k, _)) = store.get_fresh::<SigningKey>(&p).await? {
                records.push(k);
            }
        }
        if create && !records.iter().any(|k| k.retire_after.is_none()) {
            let k = generate(secrets)?;
            store.create(&SigningKey::path(&k.kid), &k).await?;
            tracing::info!(kid = %k.kid, "created a signing key");
            records.push(k);
        }
        records.sort_by_key(|k| std::cmp::Reverse(k.created));
        let mut out = Vec::new();
        for record in records {
            match open(secrets, &record) {
                Ok(pair) => out.push(Loaded { record, pair: Arc::new(pair) }),
                Err(e) if record.retire_after.is_some() => {
                    tracing::warn!(error = %e, "a retired signing key cannot be opened; it is not published");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The keys as they were last read.
    fn loaded(&self) -> KeySet {
        self.set.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Uses `set` from now on.
    fn replace(&self, set: KeySet) {
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = set;
    }

    /// The keys, reread first when they are `refresh` old, so a rotation by another instance or the CLI is picked up.
    async fn current(&self) -> KeySet {
        if self.loaded().loaded_at.elapsed() >= self.refresh {
            let _reading = self.reading.lock().await;
            self.reread().await;
        }
        self.loaded()
    }

    /// The keys to sign with. When they are `refresh` old they are reread in the background and this request uses
    /// the ones loaded, so that it does not wait for the store. From twice `refresh` on it waits: [`rotate`] keeps
    /// the old key published for the JWTs that are signed until then.
    async fn for_signing(self: &Arc<Self>) -> KeySet {
        let set = self.loaded();
        let age = set.loaded_at.elapsed();
        // mutants-equivalent: `< with <=` differs only for keys of exactly that age
        // mutants-equivalent: `< with ==` starts a task that rereads the keys only if they are old by the time it runs
        if age < self.refresh {
            set
        // mutants-equivalent: `< with <=` differs only for keys of exactly that age
        } else if age < 2 * self.refresh {
            if let Ok(reading) = self.reading.clone().try_lock_owned() {
                let keys = self.clone();
                // a trace of its own: the request does not wait for it
                let span = tracing::info_span!(parent: None, "rereading the signing keys");
                let reread = async move {
                    let _reading = reading;
                    keys.reread().await;
                };
                tokio::spawn(reread.instrument(span));
            }
            set
        } else {
            self.current().await
        }
    }

    /// Rereads the keys, unless another request did while this one waited. The caller holds `reading`.
    async fn reread(&self) {
        let set = self.loaded();
        if set.loaded_at.elapsed() >= self.refresh {
            match Self::read(&self.store, &self.secrets, false).await {
                Ok(keys) if keys.iter().any(Loaded::active) => self.replace(KeySet::new(keys)),
                Ok(_) => self.replace(KeySet { loaded_at: std::time::Instant::now(), ..set }),
                Err(e) => tracing::warn!(error = %e, "rereading the signing keys failed; keeping the ones loaded"),
            }
        }
    }
}

impl Signer {
    /// Loads the signing keys, creating the first on first start.
    ///
    /// # Arguments
    /// * `store` - where the keys are kept, under `keys/`
    /// * `secrets` - decrypts the private keys
    /// * `issuer` - the `iss` and `aud` of every JWT, which is the site's URL
    /// * `lifetime` - how long each JWT is valid
    /// * `refresh` - how long the loaded keys are used before the store is read again; signing uses them for up to
    ///   twice as long while they are reread
    pub async fn load(
        store: Store,
        secrets: Arc<Secrets>,
        issuer: String,
        lifetime: Duration,
        refresh: Duration,
    ) -> Result<Self, IdentityError> {
        let set = RwLock::new(KeySet::new(Keys::read(&store, &secrets, true).await?));
        let keys = Arc::new(Keys { store, secrets, refresh, set, reading: Arc::default() });
        Ok(Self { keys, issuer, lifetime, github_orgs: false })
    }

    /// Sets whether the JWT has a `github_orgs` claim, for a user whose record lists their organisations. Without
    /// this call it has none, so that turning `login.github.read_orgs` off also stops lists read earlier being sent.
    #[must_use]
    pub fn with_github_orgs(mut self, on: bool) -> Self {
        self.github_orgs = on;
        self
    }

    /// Reads the keys from the store now, without waiting for `refresh`. Creates a key if none is active.
    pub async fn reload(&self) -> Result<(), IdentityError> {
        // a reread that began before must not put the older keys back
        let _reading = self.keys.reading.lock().await;
        self.keys.replace(KeySet::new(Keys::read(&self.keys.store, &self.keys.secrets, true).await?));
        Ok(())
    }

    /// Signs the identity JWT for one request with the newest active key. The JWT is RS256 with `typ: at+jwt`, and
    /// its `iss` and `aud` are both the issuer.
    pub async fn sign(&self, id: &Identity) -> Result<String, IdentityError> {
        let set = self.keys.for_signing().await;
        let Some((kid, pair)) = set.keys.iter().find(|k| k.active()).map(|k| (&k.record.kid, k.pair.clone())) else {
            return Err(IdentityError::Key("none".into(), "no active signing key".into()));
        };
        let iat = now();
        let user = id.user.as_ref();
        let claims = Claims {
            iss: &self.issuer,
            aud: &self.issuer,
            sub: id.sub(),
            iat,
            exp: iat + crate::model::secs(self.lifetime),
            jti: crate::keys::random_id()?,
            client_id: &id.client_id,
            email: user.map(|u| u.email.as_str()),
            email_verified: user.map(|_| true),
            name: user.and_then(|u| u.name.as_deref()),
            given_name: user.and_then(|u| u.given_name.as_deref()),
            family_name: user.and_then(|u| u.family_name.as_deref()),
            picture: user.and_then(|u| u.picture.as_deref()),
            github_orgs: user.filter(|_| self.github_orgs).and_then(|u| u.github_orgs.as_deref()),
            nauth_via: id.via.as_str(),
            nauth_link: id.link.as_ref(),
        };
        let header = JwtHeader { alg: "RS256", typ: "at+jwt", kid };
        // the header and the claims are signed as they are in the buffer, then the signature is appended to it
        let mut jwt = B64.encode(serde_json::to_vec(&header).unwrap_or_default());
        jwt.push('.');
        B64.encode_string(serde_json::to_vec(&claims).unwrap_or_default(), &mut jwt);
        let mut sig = vec![0; pair.public_modulus_len()];
        pair.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), jwt.as_bytes(), &mut sig)
            .map_err(|e| IdentityError::Key(kid.clone(), e.to_string()))?;
        jwt.push('.');
        B64.encode_string(sig, &mut jwt);
        Ok(jwt)
    }

    /// The public keys (RFC 7517), retired ones included until they are removed.
    pub async fn jwks(&self) -> serde_json::Value {
        let set = self.keys.current().await;
        let keys: Vec<_> = set
            .keys
            .iter()
            .filter(|k| k.record.retire_after.is_none_or(|t| t > now()))
            .map(|k| {
                let public: PublicKeyComponents<Vec<u8>> = k.pair.public_key().into();
                serde_json::json!({
                    "kty": "RSA", "use": "sig", "alg": "RS256", "kid": k.record.kid,
                    "n": B64.encode(&public.n), "e": B64.encode(&public.e),
                })
            })
            .collect();
        serde_json::json!({ "keys": keys })
    }

    /// The records of the signing keys currently loaded, newest first.
    pub async fn records(&self) -> Vec<SigningKey> {
        self.keys.current().await.keys.iter().map(|k| k.record.clone()).collect()
    }
}

/// Adds a new signing key and retires the others: they stop signing at once and leave the JWKS once every JWT
/// they signed has expired and every instance has seen the new key. Returns the new key's `kid`.
///
/// # Arguments
/// * `lifetime` - the lifetime of an identity JWT
/// * `cache` - how long an instance uses its loaded keys before rereading the store; it signs with them for up to
///   twice as long
///
/// The old keys are retired `lifetime + 2 * cache + 60` seconds from now.
pub async fn rotate(
    store: &Store,
    secrets: &Secrets,
    lifetime: Duration,
    cache: Duration,
) -> Result<String, IdentityError> {
    let k = generate(secrets)?;
    store.create(&SigningKey::path(&k.kid), &k).await?;
    let retire = now() + crate::model::secs(lifetime) + 2 * crate::model::secs(cache) + 60;
    for p in store.list("keys").await? {
        if let Some((mut old, version)) = store.get_fresh::<SigningKey>(&p).await?
            && old.kid != k.kid
            && old.retire_after.is_none()
        {
            old.retire_after = Some(retire);
            store.update(&p, &old, version).await?;
        }
    }
    Ok(k.kid)
}

/// Removes keys whose retirement has passed.
pub async fn remove_retired(store: &Store) -> Result<usize, StoreError> {
    let mut n = 0;
    for p in store.list("keys").await? {
        if let Some((k, _)) = store.get_fresh::<SigningKey>(&p).await?
            && k.retire_after.is_some_and(|t| t <= now())
        {
            store.delete(&p).await?;
            n += 1;
        }
    }
    Ok(n)
}
