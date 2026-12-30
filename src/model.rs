//! The records nauth keeps in the object store and the path of each: users with their sessions, the email index,
//! OAuth clients, OAuth grants, tokens, links and admin tokens ([`Cred`]), the per-user index of the grants, tokens and
//! links, and the signing keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Lets a service client create links with the admin API, and revoke those it created.
pub const SCOPE_LINKS: &str = "nauth:links";
/// Lets a service client list, add, activate, deactivate and delete users with the admin API.
pub const SCOPE_USERS: &str = "nauth:users";
/// Every scope that a service client can hold.
pub const SCOPES: [&str; 2] = [SCOPE_LINKS, SCOPE_USERS];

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
    /// the GitHub organizations the person belonged to at their last GitHub sign-in, lowercased and sorted;
    /// `None` until a sign-in with `login.github.read_orgs` on has read them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_orgs: Option<Vec<String>>,
    /// true when a sign-in that `signup.mode` admitted created the user, and false when an admin added them. Such a
    /// user must pass the rule of `signup.mode` again at every sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signed_up: bool,
    /// the sign-in providers the person has signed in with, by name (`google`, `github`). While one of them still
    /// confirms the person, their keys work; with none here the user has never signed in and is not asked.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<String, ProviderLink>,
    pub active: bool,
    /// the user's sessions, by the part of the key's id that is the session's own ([`crate::keys::Key::own_id`])
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sessions: BTreeMap<String, Held>,
    /// how many times every session and OAuth grant of the user was ended. A grant works while it holds this number.
    #[serde(default)]
    pub revocations: u64,
    pub created: i64,
    pub updated: i64,
}

/// A key that is kept in the record of its owner: a session in a user's, an OAuth code or token in a grant's.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Held {
    pub hash: String,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

impl Held {
    /// Whether `expires` is set and is at or before `at` (Unix seconds).
    pub fn expired(&self, at: i64) -> bool {
        self.expires.is_some_and(|e| e <= at)
    }
}

/// Adds a key to the ones a record holds, and removes the expired ones, and then the oldest while there are more than
/// `most`. The record is read for every request that presents one of the keys, so it must stay small.
fn hold(keys: &mut BTreeMap<String, Held>, id: String, key: Held, most: usize) {
    keys.retain(|_, held| !held.expired(key.created));
    // mutants-timeout: `>= with <` never ends, because there is nothing to remove
    while keys.len() >= most {
        let oldest = keys.iter().min_by_key(|(_, held)| held.created).map(|(id, _)| id.clone());
        oldest.and_then(|id| keys.remove(&id));
    }
    keys.insert(id, key);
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

    /// Adds a session, and ends the oldest when the user has more than [`MAX_SESSIONS`].
    pub fn add_session(&mut self, id: &str, session: Held) {
        hold(&mut self.sessions, id.to_string(), session, MAX_SESSIONS);
    }

    /// Ends every session and OAuth grant of the user.
    pub fn end_sessions(&mut self) {
        self.sessions.clear();
        self.revocations += 1;
    }
}

/// The most sessions a user has at once.
pub const MAX_SESSIONS: usize = 100;
/// The most access tokens an OAuth grant has at once: a client that refreshes often would otherwise make the record
/// grow until the tokens expire.
pub const MAX_ACCESS: usize = 10;

/// The kind that a grant id's tag is made for (`Secrets::new_id`), and the grant's kind in listings.
pub const GRANT_KIND: &str = "grant";

/// What a client got from one consent, or from one use of the client credentials grant: `grants/<id>.json`. Its keys
/// are here and not in records of their own, so exchanging one for the next is a single conditional write, and
/// deleting the record ends them all.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub client_id: String,
    /// `None` for the client credentials grant
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// [`User::revocations`] when the grant was made
    #[serde(default)]
    pub revocations: u64,
    pub created: i64,
    /// the resource (RFC 8707) that the client named
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Code>,
    /// the one refresh token that works. Any other that nauth issued for the grant has been used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<(String, Held)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub access: BTreeMap<String, Held>,
}

/// A grant's authorization code. It stays in the record once used, to recognize a second use.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Code {
    pub id: String,
    pub key: Held,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub used: bool,
}

impl Grant {
    /// The store path of a grant's record: `grants/<id>.json`.
    pub fn path(id: &str) -> String {
        format!("grants/{id}.json")
    }

    /// Adds an access token, and ends the oldest when the grant has more than [`MAX_ACCESS`].
    pub fn add_access(&mut self, id: &str, token: Held) {
        hold(&mut self.access, id.to_string(), token, MAX_ACCESS);
    }

    /// Every key that can still be used.
    fn open(&self) -> impl Iterator<Item = &Held> {
        let code = self.code.iter().filter(|code| !code.used).map(|code| &code.key);
        code.chain(self.refresh.iter().map(|(_, held)| held)).chain(self.access.values())
    }

    /// When the last of the grant's keys expires. `None` when one never does.
    pub fn expires(&self) -> Option<i64> {
        self.open().map(|held| held.expires.unwrap_or(i64::MAX)).max().filter(|last| *last < i64::MAX)
    }

    /// Whether every key of the grant is used or expired.
    pub fn expired(&self, at: i64) -> bool {
        self.open().all(|held| held.expired(at))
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
    /// an admin, named: the only kind that may do everything at the admin API
    Admin,
}

/// An RSA public key, as the `n` and `e` of a JWK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    pub n: String,
    pub e: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    pub kind: ClientKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    /// what a service client may do at the admin API: nothing, or what [`SCOPES`] allow
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// HMAC of the secret; dynamic clients have none, and nor do clients with a `public_key`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<String>,
    /// verifies the client's assertions ([`crate::assertion`]); every admin has one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PublicKey>,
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

    /// Whether the client's tokens are for the admin API, and so never for the site. Any scope counts, also one that
    /// this version of nauth does not know.
    pub fn for_admin_api(&self) -> bool {
        self.kind == ClientKind::Admin || !self.scopes.is_empty()
    }

    /// The id part of a `client_id`, if it has the right shape.
    pub fn id_part(client_id: &str) -> Option<&str> {
        client_id.strip_prefix(CLIENT_PREFIX).filter(|id| crate::keys::valid_id(id))
    }
}

/// The record of a token, a link or an admin token, `cred/<kind>/<id>.json`, and what a key of any kind says about its
/// holder. Each kind uses the fields it needs.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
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

/// `index/<owner>/<kind>/<id>`: an empty marker per token and link, so a user's can be listed and revoked.
pub fn index_path(owner: &str, kind: crate::keys::Kind, id: &str) -> String {
    format!("index/{owner}/{}/{id}", kind.as_str())
}

/// `index/<user>/grant/<id>`: the marker of an OAuth grant.
pub fn grant_index_path(user_id: &str, id: &str) -> String {
    format!("index/{user_id}/{GRANT_KIND}/{id}")
}

/// The prefix of every index marker of one user: `index/<user>`.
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

/// Every signing key, in one record: `signing-keys.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigningKeys {
    pub keys: Vec<SigningKey>,
}

impl SigningKeys {
    pub const PATH: &str = "signing-keys.json";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(created: i64, expires: Option<i64>) -> Held {
        Held { hash: String::new(), created, expires }
    }

    /// Adding a key removes the expired ones, and the oldest when there would be more than the most.
    #[test]
    fn a_record_holds_a_limited_number_of_keys() {
        let mut keys = BTreeMap::new();
        hold(&mut keys, "a".into(), held(3, None), 3);
        hold(&mut keys, "b".into(), held(1, Some(5)), 3);
        hold(&mut keys, "c".into(), held(2, None), 3);
        let ids = |keys: &BTreeMap<String, Held>| keys.keys().cloned().collect::<String>();
        assert_eq!(ids(&keys), "abc");
        hold(&mut keys, "d".into(), held(5, None), 3);
        assert_eq!(ids(&keys), "acd", "b has expired");
        hold(&mut keys, "e".into(), held(6, None), 3);
        assert_eq!(ids(&keys), "ade", "c is the oldest");
    }

    /// A grant is over when its code is used or expired and each token expired.
    #[test]
    fn a_grant_expires_with_its_last_key() {
        let mut grant = Grant::default();
        assert!(grant.expired(0));
        let code = |used| Code { key: held(0, Some(10)), used, ..Code::default() };
        grant.code = Some(code(false));
        assert_eq!((grant.expires(), grant.expired(9), grant.expired(10)), (Some(10), false, true));
        grant.code = Some(code(true));
        assert!(grant.expired(0));
        grant.refresh = Some(("r".into(), held(0, Some(30))));
        grant.add_access("a", held(0, Some(20)));
        assert_eq!((grant.expires(), grant.expired(29), grant.expired(30)), (Some(30), false, true));
        grant.add_access("b", held(0, None));
        assert_eq!((grant.expires(), grant.expired(i64::MAX)), (None, false));
    }

    #[test]
    fn a_user_and_a_grant_drop_the_oldest_key() {
        let mut grant = Grant::default();
        for i in 0..=MAX_ACCESS {
            grant.add_access(&i.to_string(), held(i64::try_from(i).unwrap(), None));
        }
        assert_eq!((grant.access.len(), grant.access.contains_key("0")), (MAX_ACCESS, false));
    }
}
