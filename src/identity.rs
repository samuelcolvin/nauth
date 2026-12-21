//! The identity JWT sent to the upstream, and the RSA keys that sign it.
//!
//! [`Signer`] holds the signing keys, which are kept in the object store with the private half encrypted under a
//! key derived from `NAUTH_SECRET`. It signs one RS256 JWT per request and publishes the public keys as a JWKS.
//! [`rotate`] adds a key and retires the others, and [`remove_retired`] deletes a retired key once its
//! `retire_after` time has passed.

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Serialize;
use tokio::sync::RwLock;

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
    pub client_id: String,
    pub via: Via,
    pub link: Option<serde_json::Value>,
    pub scopes: Vec<String>,
}

impl Identity {
    /// The `sub` claim: the user's id, or the client id when there is no user.
    pub fn sub(&self) -> &str {
        self.user.as_ref().map_or(&self.client_id, |u| &u.id)
    }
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

struct KeySet {
    keys: Vec<Loaded>,
    loaded_at: std::time::Instant,
}

pub struct Signer {
    store: Store,
    secrets: Arc<Secrets>,
    issuer: String,
    lifetime: Duration,
    refresh: Duration,
    set: RwLock<KeySet>,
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
    let der = secrets
        .decrypt(Purpose::SigningKey, &k.kid, &k.private_sealed)
        .map_err(|_| IdentityError::Key(k.kid.clone(), "cannot be decrypted: was NAUTH_SECRET changed?".into()))?;
    RsaKeyPair::from_pkcs8(&der).map_err(|e| IdentityError::Key(k.kid.clone(), e.to_string()))
}

impl Signer {
    /// Loads the signing keys, creating the first on first start.
    ///
    /// # Arguments
    /// * `store` - where the keys are kept, under `keys/`
    /// * `secrets` - decrypts the private keys
    /// * `issuer` - the `iss` and `aud` of every JWT, which is the site's URL
    /// * `lifetime` - how long each JWT is valid
    /// * `refresh` - how long the loaded keys are used before the store is read again
    pub async fn load(
        store: Store,
        secrets: Arc<Secrets>,
        issuer: String,
        lifetime: Duration,
        refresh: Duration,
    ) -> Result<Self, IdentityError> {
        let keys = Self::read(&store, &secrets, true).await?;
        Ok(Self {
            store,
            secrets,
            issuer,
            lifetime,
            refresh,
            set: RwLock::new(KeySet { keys, loaded_at: std::time::Instant::now() }),
        })
    }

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

    /// Rereads the keys after the cache window, so a rotation by another instance or the CLI is picked up.
    async fn current(&self) -> tokio::sync::RwLockReadGuard<'_, KeySet> {
        {
            let set = self.set.read().await;
            if set.loaded_at.elapsed() < self.refresh {
                return set;
            }
        }
        let mut set = self.set.write().await;
        if set.loaded_at.elapsed() >= self.refresh {
            match Self::read(&self.store, &self.secrets, false).await {
                Ok(keys) if keys.iter().any(Loaded::active) => {
                    *set = KeySet { keys, loaded_at: std::time::Instant::now() }
                }
                Ok(_) => set.loaded_at = std::time::Instant::now(),
                Err(e) => tracing::warn!(error = %e, "rereading the signing keys failed; keeping the ones loaded"),
            }
        }
        set.downgrade()
    }

    /// Reads the keys from the store now, without waiting for `refresh`. Creates a key if none is active.
    pub async fn reload(&self) -> Result<(), IdentityError> {
        let keys = Self::read(&self.store, &self.secrets, true).await?;
        *self.set.write().await = KeySet { keys, loaded_at: std::time::Instant::now() };
        Ok(())
    }

    /// Signs the identity JWT for one request with the newest active key. The JWT is RS256 with `typ: at+jwt`, and
    /// its `iss` and `aud` are both the issuer.
    pub async fn sign(&self, id: &Identity) -> Result<String, IdentityError> {
        let set = self.current().await;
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
            nauth_via: id.via.as_str(),
            nauth_link: id.link.as_ref(),
        };
        let header = serde_json::json!({"alg": "RS256", "typ": "at+jwt", "kid": kid});
        let signing_input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header).unwrap_or_default()),
            B64.encode(serde_json::to_vec(&claims).unwrap_or_default())
        );
        let mut sig = vec![0; pair.public_modulus_len()];
        pair.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), signing_input.as_bytes(), &mut sig)
            .map_err(|e| IdentityError::Key(kid.clone(), e.to_string()))?;
        Ok(format!("{signing_input}.{}", B64.encode(sig)))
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
                serde_json::json!({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": k.record.kid, "n": B64.encode(&public.n), "e": B64.encode(&public.e)})
            })
            .collect();
        serde_json::json!({ "keys": keys })
    }

    /// The records of the signing keys currently loaded, newest first.
    pub async fn records(&self) -> Vec<SigningKey> {
        self.current().await.keys.iter().map(|k| k.record.clone()).collect()
    }
}

/// Adds a new signing key and retires the others: they stop signing at once and leave the JWKS once every JWT
/// they signed has expired and every instance has seen the new key. Returns the new key's `kid`.
///
/// # Arguments
/// * `lifetime` - the lifetime of an identity JWT
/// * `cache` - how long an instance uses its loaded keys before rereading the store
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

// miri cannot call aws-lc, which is C, or open a socket
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;
    use crate::jwt::decode_header;

    fn user() -> User {
        User {
            id: "0197c3a2-7d1e-7c53-b1a4-6f0e2d9b8a11".into(),
            email: "ada@example.com".into(),
            name: Some("Ada".into()),
            given_name: None,
            family_name: None,
            picture: None,
            active: true,
            created: 0,
            updated: 0,
        }
    }

    fn verify(jwks: &serde_json::Value, token: &str, iss: &str) -> serde_json::Value {
        let kid = crate::jwt::decode_header(token).unwrap().kid.unwrap();
        let k = jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid.as_str()).unwrap();
        let expect = crate::jwt::Expect { issuers: &[iss], audience: iss, leeway: 0 };
        crate::jwt::verify(token, k["n"].as_str().unwrap(), k["e"].as_str().unwrap(), &expect, crate::model::now())
            .unwrap()
    }

    #[tokio::test]
    async fn sign_verify_rotate() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let iss = "https://app.example.com";
        let s = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60), Duration::ZERO)
            .await
            .unwrap();
        let id = Identity {
            user: Some(user()),
            client_id: "nauth-session".into(),
            via: Via::Session,
            link: None,
            scopes: vec![],
        };
        let t = s.sign(&id).await.unwrap();
        let header = decode_header(&t).unwrap();
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        let c = verify(&s.jwks().await, &t, iss);
        assert_eq!(c["sub"], user().id);
        assert_eq!(c["email"], "ada@example.com");
        assert_eq!(c["email_verified"], true);
        assert_eq!(c["nauth_via"], "session");
        assert!(c.get("nauth_link").is_none());
        assert_eq!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap(), 60);

        // a second instance loads the same key, it does not make another
        let s2 = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60), Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(s2.jwks().await["keys"].as_array().unwrap().len(), 1);

        let new_kid = rotate(&store, &secrets, Duration::from_secs(60), Duration::from_secs(30)).await.unwrap();
        let t2 = s.sign(&id).await.unwrap();
        assert_eq!(decode_header(&t2).unwrap().kid.unwrap(), new_kid);
        let jwks = s.jwks().await;
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 2, "the old key stays until its JWTs expire");
        verify(&jwks, &t, iss);
        verify(&jwks, &t2, iss);
        assert_eq!(remove_retired(&store).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn client_credentials_have_no_person() {
        let secrets = Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let s =
            Signer::load(Store::memory(), secrets, "https://a.example".into(), Duration::from_secs(60), Duration::ZERO)
                .await
                .unwrap();
        let id =
            Identity { user: None, client_id: "nauth_client_x".into(), via: Via::Oauth, link: None, scopes: vec![] };
        let c = verify(&s.jwks().await, &s.sign(&id).await.unwrap(), "https://a.example");
        assert_eq!(c["sub"], "nauth_client_x");
        assert!(c.get("email").is_none());
    }

    /// Someone who can write the store cannot get a key of their own into the JWKS.
    #[tokio::test]
    async fn jwks_comes_from_the_private_keys() {
        let store = Store::memory();
        let secrets = Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap());
        let iss = "https://a.example";
        let s = Signer::load(store.clone(), secrets.clone(), iss.into(), Duration::from_secs(60), Duration::ZERO)
            .await
            .unwrap();
        let real = s.jwks().await["keys"][0].clone();
        // a planted key: retired (so it is never used to sign), its own n and e, a sealed key that is not nauth's
        let theirs = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let p: PublicKeyComponents<Vec<u8>> = theirs.public_key().into();
        let planted = SigningKey {
            kid: "planted".into(),
            created: now(),
            n: B64.encode(&p.n),
            e: B64.encode(&p.e),
            private_sealed: "garbage".into(),
            retire_after: Some(now() + 3600),
        };
        store.create(&SigningKey::path(&planted.kid), &planted).await.unwrap();
        // and the active key's n changed to theirs
        let path = store.list("keys").await.unwrap().into_iter().find(|p| !p.contains("planted")).unwrap();
        let (mut active, v) = store.get_fresh::<SigningKey>(&path).await.unwrap().unwrap();
        active.n = B64.encode(&p.n);
        store.update(&path, &active, v).await.unwrap();
        s.reload().await.unwrap();
        let keys = s.jwks().await["keys"].as_array().unwrap().clone();
        assert_eq!(keys, vec![real]);
    }

    #[tokio::test]
    async fn wrong_secret_cannot_open_key() {
        let store = Store::memory();
        let a = Arc::new(Secrets::new(crate::cli::TEST_SECRET).unwrap());
        Signer::load(store.clone(), a, "https://a".into(), Duration::from_secs(60), Duration::ZERO).await.unwrap();
        let b = Arc::new(Secrets::new("another secret that is long enough to be used").unwrap());
        assert!(Signer::load(store, b, "https://a".into(), Duration::from_secs(60), Duration::ZERO).await.is_err());
    }
}
