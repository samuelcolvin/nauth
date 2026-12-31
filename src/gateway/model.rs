//! The records of the gateway side in the object store, and the path of each: users with their sessions, the email
//! index, the apps that registered themselves, OAuth grants, tokens, the per-user index of the grants and tokens, and
//! the signing keys.

use std::collections::BTreeMap;

use http::Method;
use serde::{Deserialize, Serialize};

use crate::access::Pattern;

/// The admin that made a record, as they were then: the record is kept when the admin is removed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatedBy {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
    /// lowercased; unique through the email index. It never changes, because a sign-in finds its user by it.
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
    /// every provider has refused the person, and deleting their tokens has not finished. If it stopped part way, the
    /// next sign-in deletes what is left, which would otherwise work again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleting_keys: bool,
    pub active: bool,
    /// the user's sessions, by the part of the key's id that is the session's own
    /// ([`crate::gateway::keys::Key::own_id`])
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sessions: BTreeMap<String, Held>,
    /// how many times every session and OAuth grant of the user was ended. A grant works while it holds this number.
    #[serde(default)]
    pub revocations: u64,
    /// `None` for a user who was created by their own sign-in
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<CreatedBy>,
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
    /// for a session, the sign-in that made it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
}

/// What a session's record says about the sign-in. The browser chose its `User-Agent`, so that is not verified.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignIn {
    /// `google` or `github`
    pub method: String,
    /// the `User-Agent` header, cut to [`USER_AGENT_LEN`] characters
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// the browser's IP address, or that of a proxy in front of nauth which `upstream.behind_proxy` does not name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// How many characters of a `User-Agent` are kept: a user's record has up to [`MAX_SESSIONS`] of them, and is read for
/// their requests.
pub const USER_AGENT_LEN: usize = 200;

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
    /// Whether to ask GitHub again for the organizations in the record: its last answer is `recheck` seconds old or
    /// older. False without a list, and without a link that GitHub has not refused.
    pub fn github_orgs_due(&self, at: i64, recheck: i64) -> bool {
        let link = self.providers.get("github").filter(|_| self.github_orgs.is_some());
        link.is_some_and(|link| !link.refused && at.saturating_sub(link.checked) >= recheck)
    }

    /// Whether the organizations in the record are too old to tell the application: GitHub has refused the person, its
    /// last answer is `limit` seconds old or older, or there is no link with which to ask again, as after a GitHub
    /// sign-in that was refused.
    pub fn github_orgs_outdated(&self, at: i64, limit: i64) -> bool {
        let link = self.providers.get("github");
        link.is_none_or(|link| link.refused || at.saturating_sub(link.checked) >= limit)
    }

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

/// What an app got from one consent of a user: `grants/<id>.json`. Its keys
/// are here and not in records of their own, so exchanging one for the next is a single conditional write, and
/// deleting the record ends them all.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    /// the app's ([`App::client_id`])
    pub client_id: String,
    /// empty only in a record of an earlier version, whose grants could be a client's own; it names no user
    #[serde(default)]
    pub user_id: String,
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

/// OAuth software that registered itself (RFC 7591) to act for users: `apps/<id>.json`. It has no secret, and nobody
/// checked its name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct App {
    /// what OAuth calls it by: [`APP_PREFIX`] and the id in the record's path
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub created: i64,
    /// when the last token issued to it expires, which decides when an unused registration is deleted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_token_expires: Option<i64>,
}

pub const APP_PREFIX: &str = "nauth_app_";
/// The kind that the tag of an app's id is made for (`Secrets::new_id`).
pub const APP_KIND: &str = "app";
/// The directory of the apps' records.
pub const APPS: &str = "apps";

impl App {
    /// The store path of the app with this `client_id`. `None` if that does not have the form of one.
    pub fn path(client_id: &str) -> Option<String> {
        Self::id_part(client_id).map(|id| format!("{APPS}/{id}.json"))
    }

    /// The id part of a `client_id`, if it has the right form.
    pub fn id_part(client_id: &str) -> Option<&str> {
        client_id.strip_prefix(APP_PREFIX).filter(|id| crate::gateway::keys::valid_id(id))
    }
}

/// How a token is sent, which is fixed when it is created. The other way is refused, because a URL is kept in histories
/// and logs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SentIn {
    /// `Authorization: Bearer`
    Header,
    /// the `auth` query parameter: the token is a link
    Url,
}

/// A key that acts as one user on the paths it lists: `tokens/<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Token {
    pub send: SentIn,
    pub hash: String,
    pub user_id: String,
    /// the paths it works for, as [`Pattern`]s. An empty list allows nothing, and `/*` everything.
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// a link's JSON, given to the upstream as `nauth_link`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<CreatedBy>,
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

/// The directory of the tokens' records.
pub const TOKENS: &str = "tokens";

impl Token {
    /// The store path of a token's record: `tokens/<id>.json`.
    pub fn path(id: &str) -> String {
        format!("{TOKENS}/{id}.json")
    }

    /// Whether `expires` is set and is at or before `at` (Unix seconds).
    pub fn expired(&self, at: i64) -> bool {
        self.expires.is_some_and(|e| e <= at)
    }

    /// Whether the token may be used for this request. One of its patterns must match the path as it is written, and a
    /// link is only for `GET` and `HEAD`. A pattern that cannot be parsed matches nothing.
    pub fn allows(&self, path: &str, method: &Method) -> bool {
        (self.send == SentIn::Header || *method == Method::GET || *method == Method::HEAD)
            && self.paths.iter().any(|p| Pattern::parse(p).is_ok_and(|pattern| pattern.matches_as_written(path)))
    }
}

/// The kind of a token's index marker, for links too.
pub const TOKEN_KIND: &str = "token";

/// `index/<user>/<kind>/<id>`: an empty marker for each token and grant, so that a user's can be listed and revoked.
/// `kind` is [`TOKEN_KIND`] or [`GRANT_KIND`].
pub fn index_path(user_id: &str, kind: &str, id: &str) -> String {
    format!("index/{user_id}/{kind}/{id}")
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
        Held { created, expires, ..Held::default() }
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

    fn token(send: SentIn, paths: &[&str]) -> Token {
        Token {
            send,
            hash: String::new(),
            user_id: String::new(),
            paths: paths.iter().map(ToString::to_string).collect(),
            name: None,
            data: None,
            created_by: None,
            created: 0,
            expires: None,
        }
    }

    #[test]
    fn what_a_token_allows() {
        let link = token(SentIn::Url, &["/pages/report.md"]);
        assert!(link.allows("/pages/report.md", &Method::GET) && link.allows("/pages/report.md", &Method::HEAD));
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS, Method::PATCH] {
            assert!(!link.allows("/pages/report.md", &method), "{method}");
        }
        for path in ["/pages/report.md/x", "/pages/report.mdx", "/pages", "/", "/Pages/report.md", "/pages/report%2emd"]
        {
            assert!(!link.allows(path, &Method::GET), "{path}");
        }

        let t = token(SentIn::Header, &["/mcp/*", "/docs*"]);
        for path in ["/mcp", "/mcp/x/y", "/docs", "/docs-private"] {
            assert!(t.allows(path, &Method::GET) && t.allows(path, &Method::DELETE), "{path}");
        }
        for path in ["/mcpx", "/doc", "/", "/MCP/x", "/%6dcp/x", "/x/mcp/"] {
            assert!(!t.allows(path, &Method::GET), "{path}");
        }
        assert!(token(SentIn::Header, &["/*"]).allows("/any/path", &Method::POST));
        // a list that says nothing allows nothing, and so does one that nauth cannot read
        for paths in [&[][..], &[""], &["*"], &["/a*b"], &["x"], &["open:/*"]] {
            for path in ["/", "/x", "/a*b", "/ab"] {
                assert!(!token(SentIn::Header, paths).allows(path, &Method::GET), "{paths:?} {path}");
            }
        }
        // a record with no list
        let old: Token =
            serde_json::from_str(r#"{"send": "header", "hash": "", "user_id": "", "created": 0}"#).unwrap();
        assert!(!old.allows("/", &Method::GET));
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
