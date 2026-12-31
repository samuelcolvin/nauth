//! Deleting, deactivating and refusing a user while other requests read or write the same record, and what an
//! instance does with a record of the user that it cached before.

use std::sync::Arc;
use std::time::Duration;

use nauth::config::Config;
use nauth::gateway::auth::{Auth, Source};
use nauth::gateway::credentials::end_session;
use nauth::gateway::identity::Signer;
use nauth::gateway::keys::Key;
use nauth::gateway::login::{Admitted, Method, ProviderTokens, Refused, Verified, admit};
use nauth::gateway::manage::{NewUser, OpError, Ops};
use nauth::gateway::model::{ProviderLink, SignIn, Token, User};
use nauth::gateway::recheck::{Inactive, Rechecker};
use nauth::store::Store;

use crate::common::{SECRET, TwoInstances, new_invitation, new_token, tokens_of};

const OPEN: &str = "[signup]\nmode = \"open\"\n";
const ID: &str = "google:ada";

fn config(signup: &str) -> Arc<Config> {
    let text = format!(
        "[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n{signup}[login.google]\nclient_id = \
         \"x\"\nclient_secret = \"y\"\n"
    );
    let env = nauth::config::Env::from_map(std::collections::BTreeMap::new());
    Arc::new(Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap())
}

fn memory() -> Ops {
    Ops::new(Store::memory(), Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
}

/// What a sign-in of Ada with Google does, which gave the tokens that nauth asks Google with later.
async fn sign_in(ops: &Ops, config: &Config, with: Option<&Key>) -> Result<Admitted, Refused> {
    let ada =
        Verified { user_id: ID.into(), email: "ada@example.com".into(), email_verified: true, ..Verified::default() };
    let tokens = ProviderTokens { refresh: Some("r".into()), ..ProviderTokens::default() };
    admit(ops, config, Method::Google, &ada, with, Some(&tokens), &SignIn::default()).await
}

/// What a request of this instance is checked with. It asks no provider in these tests: each user was confirmed now.
async fn auth(ops: &Ops) -> Auth {
    let minute = Duration::from_secs(60);
    let signer = Signer::load(ops.store.clone(), ops.secrets.clone(), "https://a.example".into(), minute);
    let http = nauth::outbound::Http::new(reqwest::Client::new(), false);
    let recheck = Rechecker::new(config(OPEN), nauth::gateway::login::shared_login(http));
    Auth {
        ops: ops.clone(),
        signer: Arc::new(signer.await.unwrap()),
        recheck: Some(Arc::new(recheck)),
        store_timeout: Duration::from_secs(10),
    }
}

/// Whether the instance accepts a token: from its cache, and when it reads the store itself.
async fn accepts(ops: &Ops, token: &str) -> (bool, bool) {
    let (auth, get) = (auth(ops).await, http::Method::GET);
    let cached = auth.check(token, Source::Bearer, "/", &get).await.is_some();
    (cached, auth.check_fresh(token, Source::Bearer, "/", &get).await.is_some())
}

async fn session_works(ops: &Ops, session: &Key) -> bool {
    auth(ops).await.check_fresh(&session.reveal(), Source::Cookie, "/", &http::Method::GET).await.is_some()
}

/// Makes the user's record say that the provider has refused them, as a recheck does.
async fn refuse(ops: &Ops) -> User {
    let refused = ops.update_user_retrying(ID, |u| {
        u.link.get_or_insert_default().refused = true;
        u.end_sessions();
    });
    refused.await.unwrap()
}

async fn stored(ops: &Ops) -> User {
    ops.store.get_fresh::<User>(&User::path(ID)).await.unwrap().unwrap().0
}

/// A user who writes their record again and again does not make their deletion fail: with sign-outs, of which they
/// have a hundred, and with sign-ins, which nothing in nauth limits.
#[tokio::test]
async fn a_user_cannot_block_their_deletion() {
    for sign_ins in [false, true] {
        let (t, config) = (TwoInstances::new(Duration::from_millis(20)), config(OPEN));
        let mut sessions = Vec::new();
        for _ in 0..if sign_ins { 1 } else { 100 } {
            sessions.push(sign_in(&t.fast, &config, None).await.unwrap().session.unwrap());
        }
        let before = stored(&t.fast).await;
        let kept = sessions.pop().unwrap();
        let (ops, again) = (t.fast.clone(), config.clone());
        let busy = tokio::spawn(async move {
            loop {
                if sign_ins {
                    let (ops, config) = (ops.clone(), again.clone());
                    tokio::spawn(async move { sign_in(&ops, &config, None).await.is_ok() });
                } else if let Some(session) = sessions.pop() {
                    end_session(&ops, &session).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        t.slow.delete_user(ID).await.unwrap();
        busy.abort();
        assert!(!session_works(&t.fast, &kept).await, "sign-ins: {sign_ins}");
        // a sign-in that came after the deletion has made a new user, which signup.mode allows here
        assert!(stored(&t.fast).await.record != before.record, "sign-ins: {sign_ins}");
    }
}

/// A deletion deletes the user and their keys in one write of the record, and reads the store twice before it: the
/// markers of the keys, and the record. A second deletion finds nothing.
#[tokio::test]
async fn a_deletion_is_one_write() {
    let (ops, config) = (memory(), config(OPEN));
    let session = sign_in(&ops, &config, None).await.unwrap().session.unwrap();
    let token = new_token(&ops, ID).await;
    let before = (ops.store.reads(), ops.store.puts());
    ops.delete_user(ID).await.unwrap();
    assert_eq!((ops.store.reads() - before.0, ops.store.puts() - before.1), (2, 1));
    assert_eq!((accepts(&ops, &token.key).await, session_works(&ops, &session).await), ((false, false), false));
    assert_eq!(ops.store.list("index").await.unwrap(), Vec::<String>::new());
    assert!(ops.store.get_fresh::<Token>(&Token::path(&token.token.id)).await.unwrap().is_none());
    assert!(matches!(ops.delete_user(ID).await, Err(OpError::NotFound(_))));
    assert!(matches!(ops.delete_user("ada@example.com").await, Err(OpError::Invalid(_))));
}

/// A deletion whose write comes after another deletion of the user, and after the person joined again, deletes the
/// new user: it writes whatever the record is. Nobody has access afterwards, and the person can join again.
#[tokio::test]
async fn a_late_deletion_deletes_the_user_who_joined_again() {
    let (t, config) = (TwoInstances::new(Duration::ZERO), config(OPEN));
    sign_in(&t.fast, &config, None).await.unwrap();
    let held = t.hold("put", "users/");
    let (late, ops) = (t.slow.clone(), &t.fast);
    let late = tokio::spawn(async move { late.delete_user(ID).await });
    held.reached().await;
    ops.delete_user(ID).await.unwrap();
    let next = sign_in(ops, &config, None).await.unwrap();
    let token = new_token(ops, ID).await.key;
    assert_eq!(accepts(ops, &token).await, (true, true));
    held.release();
    late.await.unwrap().unwrap();

    assert!(matches!(ops.current_user(ID).await, Err(OpError::NotFound(_))));
    assert_eq!((accepts(ops, &token).await.1, session_works(ops, &next.session.unwrap()).await), (false, false));
    let last = sign_in(ops, &config, None).await.unwrap().user;
    assert_ne!(last.record, next.user.record);
    // the token of the second user is left, and is not the third user's
    assert_eq!((accepts(ops, &token).await.1, tokens_of(ops, None).await.len()), (false, 0));
}

/// A deactivation whose write comes after the user was deleted finds no user, and a deletion whose write comes after
/// a deactivation deletes the user although the record has another `record` than the one it read.
#[tokio::test]
async fn a_deletion_and_a_deactivation_at_once() {
    let (t, config) = (TwoInstances::new(Duration::ZERO), config(OPEN));
    sign_in(&t.fast, &config, None).await.unwrap();
    let held = t.hold("put", "users/");
    let late = t.slow.clone();
    let late = tokio::spawn(async move { late.set_active(ID, false).await });
    held.reached().await;
    t.fast.delete_user(ID).await.unwrap();
    held.release();
    assert!(matches!(late.await.unwrap(), Err(OpError::NotFound(_))));
    assert!(stored(&t.fast).await.deleted);

    let t = TwoInstances::new(Duration::ZERO);
    sign_in(&t.fast, &config, None).await.unwrap();
    let held = t.hold("put", "users/");
    let late = t.slow.clone();
    let late = tokio::spawn(async move { late.delete_user(ID).await });
    held.reached().await;
    let off = t.fast.set_active(ID, false).await.unwrap();
    held.release();
    late.await.unwrap().unwrap();
    let left = stored(&t.fast).await;
    assert!(left.deleted && left.record != off.record);
}

/// When the store does not delete the user's keys, the deletion and the deactivation are made all the same, and the
/// keys do not work: the write to the user's record ended them. No list shows a token that is left.
#[tokio::test]
async fn keys_that_are_not_deleted_do_not_work() {
    for delete in [true, false] {
        let (t, config) = (TwoInstances::new(Duration::ZERO), config(OPEN));
        let session = sign_in(&t.fast, &config, None).await.unwrap().session.unwrap();
        let token = new_token(&t.fast, ID).await;
        t.fail_deletes();
        if delete {
            t.slow.delete_user(ID).await.unwrap();
        } else {
            t.slow.set_active(ID, false).await.unwrap();
            assert!(t.slow.set_active(ID, true).await.unwrap().active);
        }
        assert!(t.fast.store.get_fresh::<Token>(&Token::path(&token.token.id)).await.unwrap().is_some());
        assert_eq!(accepts(&t.slow, &token.key).await, (false, false), "delete: {delete}");
        // the other instance has the user as they were in its cache, so only what it reads from the store counts
        for ops in [&t.slow, &t.fast] {
            assert!(!accepts(ops, &token.key).await.1 && !session_works(ops, &session).await, "delete: {delete}");
            assert_eq!(tokens_of(ops, None).await.len(), 0);
        }
    }
}

/// A recheck that finds the provider's refusal after the user was deleted and the person joined again changes
/// nothing for the new user, and deletes none of their keys.
#[tokio::test]
async fn a_late_refusal_leaves_the_next_user_alone() {
    let (t, config) = (TwoInstances::new(Duration::ZERO), config(OPEN));
    // tokens that nauth cannot read, which is a refusal, and that were checked long ago
    let link = ProviderLink { sealed: "unreadable".into(), checked: 0, ..ProviderLink::default() };
    let new = NewUser { id: ID.into(), email: "ada@example.com".into(), link: Some(link), ..NewUser::default() };
    let first = t.fast.create_user(new).await.unwrap();
    let http = nauth::outbound::Http::new(reqwest::Client::new(), false);
    let recheck = Arc::new(Rechecker::new(config.clone(), nauth::gateway::login::shared_login(http)));
    let held = t.hold("put", "users/");
    let late = t.slow.clone();
    let late = tokio::spawn(async move { recheck.confirm(&late, first).await });
    held.reached().await;
    t.fast.delete_user(ID).await.unwrap();
    let next = sign_in(&t.fast, &config, None).await.unwrap();
    let token = new_token(&t.fast, ID).await.key;
    held.release();
    let _ = late.await.unwrap();

    let now = t.fast.current_user(ID).await.unwrap();
    assert!(now.record == next.user.record && !now.link.unwrap().refused);
    assert_eq!((accepts(&t.fast, &token).await.1, session_works(&t.fast, &next.session.unwrap()).await), (true, true));
}

/// A refusal ends the tokens from before it for good. A sign-in after it deletes nothing, so a token that was made
/// while the provider refused the person works once they have signed in again.
#[tokio::test]
async fn a_sign_in_after_a_refusal_deletes_nothing() {
    let (ops, config) = (memory(), config(OPEN));
    let first = sign_in(&ops, &config, None).await.unwrap().user;
    let old = new_token(&ops, ID).await.key;
    let refused = refuse(&ops).await;
    assert!(refused.record != first.record && refused.revocations == first.revocations + 1);
    assert_eq!(ops.store.list("index").await.unwrap(), Vec::<String>::new());
    // a second refusal makes no new `record`
    assert_eq!(refuse(&ops).await.record, refused.record);
    let made = new_token(&ops, ID).await.key;
    assert_eq!((accepts(&ops, &old).await.1, accepts(&ops, &made).await.1), (false, false));
    assert_eq!(sign_in(&ops, &config, None).await.unwrap().user.record, refused.record);
    assert_eq!((accepts(&ops, &old).await.1, accepts(&ops, &made).await.1), (false, true));
}

/// A sign-in of a user who is deleted before it writes the record starts again, and treats the person as someone
/// new: `signup.mode` or a free use of the invitation admits them, or they are refused.
#[tokio::test]
async fn a_sign_in_during_a_deletion_starts_again() {
    for (signup, uses, admitted) in [(OPEN, 1, true), ("", 2, true), ("", 1, false)] {
        let (t, config) = (TwoInstances::new(Duration::ZERO), config(signup));
        let key = Key::parse(&new_invitation(&t.fast, uses).await.key).unwrap();
        let first = sign_in(&t.fast, &config, Some(&key)).await.unwrap().user;
        let held = t.hold("put", "users/");
        let (late, again, with) = (t.slow.clone(), config.clone(), key.clone());
        let late = tokio::spawn(async move { sign_in(&late, &again, Some(&with)).await });
        held.reached().await;
        t.fast.delete_user(ID).await.unwrap();
        held.release();
        match late.await.unwrap() {
            Ok(next) => assert!(admitted && next.user.record != first.record, "{signup:?} {uses}"),
            Err(Refused::Invitation) => assert!(!admitted && stored(&t.fast).await.deleted, "{signup:?} {uses}"),
            Err(e) => panic!("{signup:?} {uses}: {e}"),
        }
    }
}

/// An instance that has a record of the user in its cache from before the user was created, activated or signed in
/// again accepts a token that was made after it: the cached record does not refuse the token, the store does.
#[tokio::test]
async fn a_cached_record_does_not_refuse_a_new_token() {
    let config = config(OPEN);
    let cases = ["deleted", "active, then deactivated", "inactive", "confirmed, then refused", "refused"];
    for cached in cases {
        let t = TwoInstances::new(Duration::ZERO);
        let (caching, other) = (&t.slow, &t.fast);
        sign_in(other, &config, None).await.unwrap();
        let cache = async || caching.store.get::<User>(&User::path(ID)).await.unwrap().unwrap();
        match cached {
            "deleted" => {
                other.delete_user(ID).await.unwrap();
                assert!(cache().await.deleted);
            }
            "active, then deactivated" => {
                assert!(cache().await.active);
                other.set_active(ID, false).await.unwrap();
                other.set_active(ID, true).await.unwrap();
            }
            "inactive" => {
                other.set_active(ID, false).await.unwrap();
                assert!(!cache().await.active);
                other.set_active(ID, true).await.unwrap();
            }
            "confirmed, then refused" => {
                assert!(!cache().await.link.unwrap().refused);
                refuse(other).await;
            }
            _ => {
                refuse(other).await;
                assert!(cache().await.link.unwrap().refused);
            }
        }
        sign_in(other, &config, None).await.unwrap();
        let token = new_token(other, ID).await.key;
        assert_eq!(accepts(caching, &token).await, (true, true), "{cached}");
    }
}

/// The store is read once in five seconds for the keys that one write to the user's record ended, and not for each
/// key or each request. A check that reads the store itself, as a step that issues a credential does, does not wait
/// for that.
#[tokio::test]
async fn keys_that_one_write_ended_share_a_read() {
    let (ops, config) = (memory(), config(OPEN));
    sign_in(&ops, &config, None).await.unwrap();
    let left = [new_token(&ops, ID).await, new_token(&ops, ID).await];
    let mut records = Vec::new();
    for token in &left {
        let path = Token::path(&token.token.id);
        records.push((path.clone(), ops.store.get_fresh::<Token>(&path).await.unwrap().unwrap().0));
    }
    ops.delete_user(ID).await.unwrap();
    // as if the deletion had not deleted them
    for (path, record) in &records {
        ops.store.create(path, record).await.unwrap();
    }
    sign_in(&ops, &config, None).await.unwrap();
    let current = new_token(&ops, ID).await.key;
    let (auth, get) = (auth(&ops).await, http::Method::GET);
    let check = async |key: &str| auth.check(key, Source::Bearer, "/", &get).await.is_some();
    // the cache has the records of the three tokens, because this instance wrote them
    let before = ops.store.reads();
    for _ in 0..25 {
        assert!(!check(&left[0].key).await && !check(&left[1].key).await && check(&current).await);
    }
    assert_eq!(ops.store.reads() - before, 1, "the user's record, once");

    // a grant from before the user's grants were ended is refused by the cached record, which is not older than it
    let user = ops.update_user_retrying(ID, User::end_sessions).await.unwrap();
    let before = ops.store.reads();
    let ended = auth.holder(ID, &user.record, Some(user.revocations - 1), false).await;
    assert!(matches!(ended, Err(Inactive::Ended)) && ops.store.reads() == before);
    assert!(auth.holder(ID, &user.record, Some(user.revocations), false).await.is_ok());

    // A token that was made while the provider refused the person is refused from then on for five seconds, also
    // after they have signed in again, unless the check reads the store itself.
    let t = TwoInstances::new(Duration::ZERO);
    sign_in(&t.fast, &config, None).await.unwrap();
    refuse(&t.fast).await;
    let made = new_token(&t.fast, ID).await.key;
    assert_eq!(accepts(&t.slow, &made).await, (false, false));
    sign_in(&t.fast, &config, None).await.unwrap();
    assert_eq!(accepts(&t.slow, &made).await, (false, true));
}
