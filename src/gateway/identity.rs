//! The identity JWT sent to the upstream, and the RSA keys that sign it.
//!
//! [`Signer`] holds the signing keys, which are kept in one record in the object store with the private half encrypted
//! under a key derived from `NAUTH_SECRET`. It signs one RS256 JWT per request and publishes the public keys as a JWKS.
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

use crate::clock::{now, secs};
use crate::crypto::{CryptoError, Purpose, Secrets};
use crate::gateway::model::{SigningKey, SigningKeys, User};
use crate::store::{Store, StoreError, Version};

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

/// Who a request acts as, and with which credential.
#[derive(Debug, Clone)]
pub struct Identity {
    pub user: User,
    /// `nauth-session`, `nauth-token`, `nauth-link` or the `client_id` of an app
    pub client_id: Cow<'static, str>,
    pub via: Via,
    /// the id of the session, OAuth grant, token or link, as `nauth sessions list` and `nauth tokens list` show it
    pub credential_id: String,
    /// a link's JSON
    pub link: Option<serde_json::Value>,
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
    email: &'a str,
    email_verified: bool,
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
    /// the version of the record that the keys come from
    version: Version,
}

pub struct Signer {
    store: Store,
    secrets: Arc<Secrets>,
    set: RwLock<KeySet>,
    issuer: String,
    lifetime: Duration,
    /// whether the JWT lists a user's GitHub organizations: `login.github.read_orgs` is not `off`
    github_orgs: bool,
}

/// Generates a 2048-bit RSA key with a random `kid`. The private half is encrypted with the `kid` as context.
fn generate(secrets: &Secrets) -> Result<SigningKey, IdentityError> {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(|e| IdentityError::Key("new".into(), e.to_string()))?;
    let der = pair.as_der().map_err(|e| IdentityError::Key("new".into(), e.to_string()))?;
    let public: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    let kid = crate::crypto::random_id()?;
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

/// The keys in `records`, newest first. A retired key that cannot be decrypted is skipped with a warning; an active one
/// is an error.
fn open_all(secrets: &Secrets, records: SigningKeys) -> Result<Vec<Loaded>, IdentityError> {
    let mut records = records.keys;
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

/// Whether one of the keys still signs.
fn any_active(records: &SigningKeys) -> bool {
    records.keys.iter().any(|k| k.retire_after.is_none())
}

/// Changes the record of the signing keys, as the store has it, when `change` returns true, and returns the record.
/// `change` runs again when another writer changed the record in between, up to three times.
async fn change_keys(store: &Store, change: impl Fn(&mut SigningKeys) -> bool) -> Result<SigningKeys, StoreError> {
    for _ in 0..3 {
        let read = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await?;
        let (mut keys, version) = read.map_or_else(Default::default, |(keys, version)| (keys, Some(version)));
        if !change(&mut keys) {
            return Ok(keys);
        }
        let written = match version {
            Some(version) => store.update(SigningKeys::PATH, &keys, version).await,
            None => store.create(SigningKeys::PATH, &keys).await,
        };
        match written {
            Ok(()) => return Ok(keys),
            Err(StoreError::Precondition | StoreError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
    }
    Err(StoreError::Precondition)
}

impl Signer {
    /// Loads the signing keys, creating the first on first start.
    ///
    /// # Arguments
    /// * `store` - where the keys are kept. Its cache says how soon a rotation elsewhere is noticed.
    /// * `secrets` - decrypts the private keys
    /// * `issuer` - the `iss` and `aud` of every JWT, which is the site's URL
    /// * `lifetime` - how long each JWT is valid
    pub async fn load(
        store: Store,
        secrets: Arc<Secrets>,
        issuer: String,
        lifetime: Duration,
    ) -> Result<Self, IdentityError> {
        let mut read = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await?;
        if !read.as_ref().is_some_and(|(records, _)| any_active(records)) {
            let key = generate(&secrets)?;
            change_keys(&store, |records| {
                let create = !any_active(records);
                if create {
                    records.keys.push(key.clone());
                }
                create
            })
            .await?;
            read = store.get_fresh::<SigningKeys>(SigningKeys::PATH).await?;
            // another instance may have made it
            tracing::info!("the store had no signing key; it has one now");
        }
        let (records, version) =
            read.ok_or_else(|| IdentityError::Key("new".into(), "the record of the keys is gone".into()))?;
        let set = RwLock::new(KeySet { keys: Arc::new(open_all(&secrets, records)?), version });
        Ok(Self { store, secrets, set, issuer, lifetime, github_orgs: false })
    }

    /// Sets whether the JWT has a `github_orgs` claim, for a user whose record lists their organizations. Without
    /// this call it has none, so that turning `login.github.read_orgs` off also stops lists read earlier being sent.
    #[must_use]
    pub fn with_github_orgs(mut self, on: bool) -> Self {
        self.github_orgs = on;
        self
    }

    /// The keys, opened again when the store's cache has another version of their record. They stay as they are when
    /// the store cannot be read, and when the record has no active key or one that this `NAUTH_SECRET` cannot open.
    async fn current(&self) -> KeySet {
        let set = self.set.read().unwrap_or_else(PoisonError::into_inner).clone();
        let newer = match self.store.read(SigningKeys::PATH).await {
            Ok(Some((_, version))) if version == set.version => return set,
            Ok(Some((bytes, version))) => serde_json::from_slice(&bytes)
                .map_err(|e| e.to_string())
                .and_then(|records| open_all(&self.secrets, records).map_err(|e| e.to_string()))
                .map(|keys| KeySet { keys: Arc::new(keys), version }),
            Ok(None) => Err("their record is gone".to_string()),
            Err(e) => Err(e.to_string()),
        };
        match newer {
            Ok(newer) if newer.keys.iter().any(Loaded::active) => {
                *self.set.write().unwrap_or_else(PoisonError::into_inner) = newer.clone();
                newer
            }
            Ok(_) => set,
            Err(e) => {
                tracing::warn!(error = %e, "rereading the signing keys failed; keeping the ones loaded");
                set
            }
        }
    }

    /// Signs the identity JWT for one request with the newest active key. The JWT is RS256 with `typ: at+jwt`, and
    /// its `iss` and `aud` are both the issuer.
    pub async fn sign(&self, id: &Identity) -> Result<String, IdentityError> {
        let set = self.current().await;
        let Some((kid, pair)) = set.keys.iter().find(|k| k.active()).map(|k| (&k.record.kid, k.pair.clone())) else {
            return Err(IdentityError::Key("none".into(), "no active signing key".into()));
        };
        let iat = now();
        let user = &id.user;
        let claims = Claims {
            iss: &self.issuer,
            aud: &self.issuer,
            sub: &user.id,
            iat,
            exp: iat + secs(self.lifetime),
            jti: crate::crypto::random_id()?,
            client_id: &id.client_id,
            email: &user.email,
            email_verified: true,
            name: user.name.as_deref(),
            given_name: user.given_name.as_deref(),
            family_name: user.family_name.as_deref(),
            picture: user.picture.as_deref(),
            github_orgs: user.github_orgs.as_deref().filter(|_| self.github_orgs),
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
        let set = self.current().await;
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
}

/// Adds a new signing key and retires the others: they stop signing at once and leave the JWKS once every JWT
/// they signed has expired and every instance has seen the new key. Returns the new key's `kid`.
///
/// # Arguments
/// * `lifetime` - the lifetime of an identity JWT
/// * `cache` - how long an instance uses a cached record, and so the old keys
///
/// The old keys are retired `lifetime + cache + 60` seconds from now.
pub async fn rotate(
    store: &Store,
    secrets: &Secrets,
    lifetime: Duration,
    cache: Duration,
) -> Result<String, IdentityError> {
    let new = generate(secrets)?;
    let retire = now().saturating_add(secs(lifetime)).saturating_add(secs(cache)).saturating_add(60);
    change_keys(store, |records| {
        for old in records.keys.iter_mut().filter(|k| k.retire_after.is_none()) {
            old.retire_after = Some(retire);
        }
        records.keys.push(new.clone());
        true
    })
    .await?;
    Ok(new.kid)
}

/// Removes keys whose retirement has passed, and returns how many.
pub async fn remove_retired(store: &Store) -> Result<usize, StoreError> {
    let removed = std::sync::atomic::AtomicUsize::new(0);
    change_keys(store, |records| {
        let before = records.keys.len();
        records.keys.retain(|k| k.retire_after.is_none_or(|t| t > now()));
        removed.store(before - records.keys.len(), std::sync::atomic::Ordering::Relaxed);
        records.keys.len() < before
    })
    .await?;
    Ok(removed.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys are decrypted again only when their record has changed, and not for each request that is signed.
    #[tokio::test]
    #[cfg_attr(miri, ignore = "miri cannot call aws-lc, which is C")]
    async fn unchanged_keys_are_not_opened_again() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let issuer = "https://a.example".to_string();
        let signer = Signer::load(store.clone(), secrets, issuer, Duration::from_secs(60)).await.unwrap();
        let first = signer.current().await.keys;
        assert!(Arc::ptr_eq(&first, &signer.current().await.keys));
        change_keys(&store, |records| {
            records.keys[0].created += 1;
            true
        })
        .await
        .unwrap();
        assert!(!Arc::ptr_eq(&first, &signer.current().await.keys));
    }
}
