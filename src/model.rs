//! The records nauth keeps in the object store and the path of each: users, the email index, OAuth clients,
//! credentials ([`Cred`]), the per-owner index of credentials, and signing keys.

use serde::{Deserialize, Serialize};

pub const SCOPE_ADMIN: &str = "nauth:admin";
pub const SCOPE_LINKS: &str = "nauth:links";
pub const SCOPES: [&str; 2] = [SCOPE_ADMIN, SCOPE_LINKS];

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A `Duration` as whole seconds, saturating at `i64::MAX`.
pub fn secs(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
    /// lowercased; unique through the email index
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// the GitHub organisations the person belonged to at their last GitHub sign-in, lowercased and sorted;
    /// `None` until a sign-in with `login.github.read_orgs` on has read them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_orgs: Option<Vec<String>>,
    /// true when a sign-in that `signup.mode` admitted created the user, and false when an admin added them. Such a
    /// user must pass the rule of `signup.mode` again at every sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signed_up: bool,
    /// the sign-in providers the person has signed in with, by name (`google`, `github`). While one of them still
    /// confirms the person, their keys work; with none here the user has never signed in and is not asked.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub providers: std::collections::BTreeMap<String, ProviderLink>,
    pub active: bool,
    pub created: i64,
    pub updated: i64,
}

/// What nauth keeps from a person's sign-in with one provider, to ask that provider about them again later.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderLink {
    /// the provider's tokens, encrypted under a key derived from `NAUTH_SECRET` (`crypto::Purpose::ProviderToken`)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed: String,
    /// when the provider last confirmed the person: at a sign-in or a later check
    pub checked: i64,
    /// set when the provider refused the person or the tokens; only a new sign-in with the provider clears it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    /// when an instance began to replace the tokens with a refresh token that the provider accepts once, so that
    /// no other instance uses it too; cleared when the answer is written
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotating: Option<i64>,
}

impl User {
    /// The store path of a user's record: `users/<id>.json`.
    pub fn path(id: &str) -> String {
        format!("users/{id}.json")
    }
}

/// `emails/<SHA-256 of email>`: which user has an email. Created only if absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailIndex {
    pub user_id: String,
}

impl EmailIndex {
    /// The store path of an email's index entry: `emails/<hash>`, with the hash from `crypto::email_index`.
    pub fn path(hmac: &str) -> String {
        format!("emails/{hmac}")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// registered by an MCP client (RFC 7591): public, never scoped
    Dynamic,
    /// created by an admin, with a secret
    Service,
    /// a service client with nauth:admin, named
    Admin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    pub kind: ClientKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// HMAC of the secret; dynamic clients have none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<String>,
    pub created: i64,
    /// when the last token issued to it expires; drives clean-up of dynamic clients
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_token_expires: Option<i64>,
}

pub const CLIENT_PREFIX: &str = "nauth_client_";
/// The kind a client id's tag is made for (`Secrets::new_id`).
pub const CLIENT_KIND: &str = "client";

impl Client {
    /// The store path of a client's record: `clients/<client_id>.json`.
    pub fn path(client_id: &str) -> String {
        format!("clients/{client_id}.json")
    }

    /// The id part of a `client_id`, if it has the right shape.
    pub fn id_part(client_id: &str) -> Option<&str> {
        client_id.strip_prefix(CLIENT_PREFIX).filter(|id| crate::keys::valid_id(id))
    }
}

/// A key's record, `cred/<kind>/<id>.json`. One shape for every kind; each kind uses the fields
/// it needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Cred {
    pub kind: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// set when a single-use key (code, refresh token) has been used
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// the refresh token chain this belongs to; reuse revokes it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// a link's path
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefix: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// a link's JSON, given to the upstream as `nauth_link`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl Cred {
    /// Whether `expires` is set and is at or before `at` (Unix seconds). A record with no `expires` never expires.
    pub fn expired(&self, at: i64) -> bool {
        self.expires.is_some_and(|e| e <= at)
    }
}

/// `index/<owner>/<kind>/<id>`: an empty marker per key, so a user's or client's keys can be listed and revoked.
pub fn index_path(owner: &str, kind: crate::keys::Kind, id: &str) -> String {
    format!("index/{owner}/{}/{id}", kind.as_str())
}

/// The prefix of every index marker of one user or client: `index/<owner>`.
pub fn index_prefix(owner: &str) -> String {
    format!("index/{owner}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKey {
    pub kid: String,
    pub created: i64,
    /// PKCS#8, encrypted under a key derived from NAUTH_SECRET
    pub private_sealed: String,
    /// public modulus and exponent, base64url
    pub n: String,
    pub e: String,
    /// set on rotation: the key stops signing at once and leaves the JWKS after this time
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_after: Option<i64>,
}

impl SigningKey {
    /// The store path of a signing key's record: `keys/<kid>.json`.
    pub fn path(kid: &str) -> String {
        format!("keys/{kid}.json")
    }
}
