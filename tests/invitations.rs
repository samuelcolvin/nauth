//! Invitations: how their uses are counted, whom they admit, the pages of their link, and that they are no credential.

use crate::common;
use crate::login;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use futures_util::FutureExt as _;
use login::{Person, idp, member, site};
use nauth::admin::admins::Access;
use nauth::config::Config;
use nauth::gateway::credentials::{is_open_invitation, take_use};
use nauth::gateway::keys::{Key, Kind};
use nauth::gateway::login::{Method, Refused, Verified, admit};
use nauth::gateway::manage::{OpError, Ops};
use nauth::gateway::model::{Invitation, SignIn, User};
use nauth::store::Store;
use serde_json::{Value, json};

const OPEN: &str = "[signup]\nmode = \"open\"\n";
const ACME: &str = "[signup]\nmode = \"organizations\"\ngithub_orgs = [\"acme\"]\n";

fn config(signup: &str) -> Config {
    let text = format!("[site]\nurl = \"https://a.example\"\n[store]\nurl = \"memory://\"\n{signup}");
    let env = nauth::config::Env::from_map(std::collections::BTreeMap::new());
    Config::parse(&text, std::path::Path::new("nauth.toml"), &env).unwrap()
}

/// [`config`] with GitHub as a provider, which reads the organizations.
fn github_config(signup: &str) -> Config {
    config(&format!("{signup}[login.github]\nclient_id = \"x\"\nclient_secret = \"y\"\nread_orgs = \"all\"\n"))
}

fn ops_on(store: Store) -> Ops {
    Ops::new(store, Arc::new(nauth::crypto::Secrets::new(SECRET).unwrap()))
}

/// Two instances on one store, each with a cache of its own.
fn two_instances() -> (tempfile::TempDir, [Ops; 2]) {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("file://{}", dir.path().display());
    let open = || ops_on(Store::open(&url, &[], Duration::from_secs(30)).unwrap());
    let both = [open(), open()];
    (dir, both)
}

/// A person that Google has confirmed.
fn person(id: &str) -> Verified {
    let email = format!("{id}@example.com");
    Verified { user_id: format!("google:{id}"), email, email_verified: true, ..Verified::default() }
}

/// What a sign-in with an invitation does with the person.
async fn join(ops: &Ops, config: &Config, v: &Verified, with: &Key) -> Result<User, Refused> {
    let method = if v.user_id.starts_with("github:") { Method::Github } else { Method::Google };
    admit(ops, config, method, v, Some(with), None, &SignIn::default()).await.map(|admitted| admitted.user)
}

async fn invite(ops: &Ops, uses: u32) -> Key {
    Key::parse(&new_invitation(ops, uses).await.key).unwrap()
}

async fn record(ops: &Ops, key: &Key) -> Invitation {
    ops.store.get_fresh::<Invitation>(&key.path()).await.unwrap().unwrap().0
}

/// Whether a use still counts for the person: one that was taken for what their record has now, if they have one.
async fn holds_use(ops: &Ops, key: &Key, user_id: &str) -> bool {
    let read = ops.store.get_fresh::<User>(&User::path(user_id)).await.unwrap();
    record(ops, key).await.has_use_of(user_id, read.as_ref().map(|(user, _)| user.record.as_str()))
}

/// How many uses are taken.
async fn used(ops: &Ops, key: &Key) -> usize {
    record(ops, key).await.used_by.len()
}

/// Many people sign in at once on two instances: as many as the invitation has uses get in, and nobody else.
async fn crowd(people: u32, uses: u32) {
    let (_dir, both) = two_instances();
    let key = invite(&both[0], uses).await;
    let config = config("");
    let all = (0..people).map(|i| {
        let (ops, key, config) = (both[i as usize % 2].clone(), key.clone(), config.clone());
        tokio::spawn(async move { join(&ops, &config, &person(&format!("p{i}")), &key).await })
    });
    let mut admitted = 0;
    for result in futures_util::future::join_all(all).await {
        match result.unwrap() {
            Ok(joined) => {
                assert_eq!(joined.invitation.as_ref(), Some(&key.id));
                admitted += 1;
            }
            Err(e) => assert!(matches!(e, Refused::Invitation), "{e:?}"),
        }
    }
    assert_eq!(admitted, people.min(uses));
    let mut listed: Vec<_> = record(&both[1], &key).await.used_by.into_iter().map(|u| u.user_id).collect();
    let mut created: Vec<_> = both[1].list_users().await.unwrap().into_iter().map(|u| u.id).collect();
    listed.sort();
    created.sort();
    assert_eq!(listed, created);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_admit_no_more_than_the_uses() {
    crowd(60, 7).await;
    crowd(20, 1).await;
}

/// Everyone gets in when there are as many uses as people, although their writes are in each other's way.
#[tokio::test(flavor = "multi_thread")]
async fn a_crowd_of_as_many_as_the_uses_gets_in() {
    crowd(100, 100).await;
}

/// One person who signs in twice at once takes one use, and is one user.
#[tokio::test(flavor = "multi_thread")]
async fn one_person_at_once_takes_one_use() {
    for round in 0..20 {
        let (_dir, both) = two_instances();
        let key = invite(&both[0], 2).await;
        let (config, ada) = (config(""), person("ada"));
        let (a, b) = tokio::join!(join(&both[0], &config, &ada, &key), join(&both[1], &config, &ada, &key));
        assert_eq!(a.unwrap().record, b.unwrap().record, "{round}");
        assert_eq!(used(&both[0], &key).await, 1, "{round}");
    }
}

/// nauth stops after it took the use and before it created the user: the person's next sign-in needs no other use, and
/// the page of the link lets them start it although every use is taken. Nobody else gets in.
#[tokio::test]
async fn a_stopped_sign_in_costs_one_use() {
    let ops = ops_on(Store::memory());
    let config = config("");
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, "google:ada", None).await.unwrap());
    assert!(is_open_invitation(&ops, &key).await.unwrap());
    assert!(matches!(join(&ops, &config, &person("eve"), &key).await, Err(Refused::Invitation)));
    let ada = join(&ops, &config, &person("ada"), &key).await.unwrap();
    assert_eq!((ada.invitation.as_ref(), used(&ops, &key).await), (Some(&key.id), 1));
    assert!(!is_open_invitation(&ops, &key).await.unwrap());

    // the same for a user whom the rules no longer admit
    let bob = admit(&ops, &self::config(OPEN), Method::Google, &person("bob"), None, None, &SignIn::default()).await;
    let bob = bob.unwrap().user;
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, &bob.id, Some(&bob.record)).await.unwrap());
    assert!(is_open_invitation(&ops, &key).await.unwrap());
    assert_eq!(join(&ops, &config, &person("bob"), &key).await.unwrap().record, bob.record);
    assert_eq!(used(&ops, &key).await, 1);
    assert!(!is_open_invitation(&ops, &key).await.unwrap());
}

/// A person whose user was deleted needs another use, and so does one whose user was deleted after a sign-in that
/// stopped once it had created the user.
#[tokio::test]
async fn a_deleted_user_needs_another_use() {
    let ops = ops_on(Store::memory());
    let config = config("");
    let key = invite(&ops, 2).await;
    let ada = person("ada");
    for n in 1..=2 {
        let user = join(&ops, &config, &ada, &key).await.unwrap();
        // they are a user, so signing in again takes none
        assert_eq!(join(&ops, &config, &ada, &key).await.unwrap().record, user.record);
        assert_eq!(used(&ops, &key).await, n);
        ops.delete_user(&user.id).await.unwrap();
        assert!(!holds_use(&ops, &key, &user.id).await);
    }
    assert!(matches!(join(&ops, &config, &ada, &key).await, Err(Refused::Invitation)));
    assert!(!is_open_invitation(&ops, &key).await.unwrap());
    assert_eq!(ops.list_users().await.unwrap(), vec![]);

    // a use that was taken for a user who was then deleted is not one for the person who comes back
    let bob = admit(&ops, &self::config(OPEN), Method::Google, &person("bob"), None, None, &SignIn::default()).await;
    let bob = bob.unwrap().user;
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, &bob.id, Some(&bob.record)).await.unwrap());
    ops.delete_user(&bob.id).await.unwrap();
    assert!(matches!(join(&ops, &config, &person("bob"), &key).await, Err(Refused::Invitation)));
}

/// A use counts for a person only while their record has the `record` that the use was taken for: the one of a
/// user, the one that a deleted user left, or none. So a sign-in that stopped goes on with its use, and a use from
/// before the user was created, deleted, deactivated or refused is worth nothing.
#[tokio::test]
async fn a_use_counts_for_the_record_it_was_taken_for() {
    let ops = ops_on(Store::memory());
    let (config, open) = (config(""), self::config(OPEN));
    let refused = |joined: Result<User, Refused>| matches!(joined, Err(Refused::Invitation));
    let left = async |id: &str| ops.store.get_fresh::<User>(&User::path(id)).await.unwrap().unwrap().0;

    // a person who was deleted before, and whose next sign-in stopped after it took the use
    let ada = join(&ops, &config, &person("ada"), &invite(&ops, 1).await).await.unwrap();
    ops.delete_user(&ada.id).await.unwrap();
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, &ada.id, Some(&left(&ada.id).await.record)).await.unwrap());
    assert!(is_open_invitation(&ops, &key).await.unwrap() && holds_use(&ops, &key, &ada.id).await);
    assert_eq!(join(&ops, &config, &person("ada"), &key).await.unwrap().invitation.as_ref(), Some(&key.id));
    assert_eq!(used(&ops, &key).await, 1);

    // a use of one invitation that was taken before another invitation admitted the person, who was then deleted
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, "google:bob", None).await.unwrap());
    let bob = join(&ops, &config, &person("bob"), &invite(&ops, 1).await).await.unwrap();
    ops.delete_user(&bob.id).await.unwrap();
    assert!(!is_open_invitation(&ops, &key).await.unwrap());
    assert!(refused(join(&ops, &config, &person("bob"), &key).await));

    // a use that was taken before `signup.mode` admitted the person, which it does no more
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, "google:carol", None).await.unwrap());
    assert_eq!(join(&ops, &open, &person("carol"), &key).await.unwrap().invitation, None);
    assert!(!is_open_invitation(&ops, &key).await.unwrap());
    assert!(refused(join(&ops, &config, &person("carol"), &key).await));

    // a use that was taken for a user who was then deactivated, or refused by their provider
    for end in ["deactivated", "refused"] {
        let id = format!("google:{end}");
        let user = join(&ops, &open, &person(end), &key).await.unwrap();
        let key = invite(&ops, 1).await;
        assert!(take_use(&ops, &key, &id, Some(&user.record)).await.unwrap());
        assert!(is_open_invitation(&ops, &key).await.unwrap());
        if end == "deactivated" {
            ops.set_active(&id, false).await.unwrap();
            ops.set_active(&id, true).await.unwrap();
        } else {
            ops.update_user_retrying(&id, |u| u.link.get_or_insert_default().refused = true).await.unwrap();
        }
        assert!(!is_open_invitation(&ops, &key).await.unwrap(), "{end}");
        assert!(refused(join(&ops, &config, &person(end), &key).await), "{end}");
        assert_eq!((used(&ops, &key).await, left(&id).await.invitation), (1, None), "{end}");
    }
}

/// Ada opens an invitation with one use in two tabs. The sign-in of the first creates her user, an admin deletes the
/// user, and only then does the sign-in of the second write: it creates nothing, because the use that the two shared
/// was for a person with no record.
#[tokio::test]
async fn a_slow_sign_in_does_not_create_a_deleted_user_again() {
    let (t, config) = (TwoInstances::new(Duration::ZERO), config(""));
    let key = invite(&t.fast, 1).await;
    let held = t.hold("put", "users/");
    let (slow, again, with) = (t.slow.clone(), config.clone(), key.clone());
    let slow = tokio::spawn(async move { join(&slow, &again, &person("ada"), &with).await });
    held.reached().await;
    join(&t.fast, &config, &person("ada"), &key).await.unwrap();
    t.fast.delete_user("google:ada").await.unwrap();
    held.release();
    assert!(matches!(slow.await.unwrap(), Err(Refused::Invitation)));
    assert_eq!((t.fast.list_users().await.unwrap(), used(&t.fast, &key).await), (vec![], 1));
}

/// Deleting a user leaves the uses of other people alone, also of one whose sign-in stopped after taking it. It
/// writes the user's record and not the invitation.
#[tokio::test]
async fn a_deletion_keeps_the_uses_of_others() {
    let ops = ops_on(Store::memory());
    let config = config("");
    let key = invite(&ops, 2).await;
    let ada = join(&ops, &config, &person("ada"), &key).await.unwrap();
    assert!(take_use(&ops, &key, "google:bob", None).await.unwrap());
    ops.delete_user(&ada.id).await.unwrap();
    assert!(holds_use(&ops, &key, "google:bob").await);
    join(&ops, &config, &person("bob"), &key).await.unwrap();
    assert_eq!(used(&ops, &key).await, 2);

    let before = (ops.store.puts(), ops.store.get_fresh::<Invitation>(&key.path()).await.unwrap());
    ops.delete_user("google:bob").await.unwrap();
    assert_eq!(ops.store.puts(), before.0 + 1, "only what is left of the user");
    assert_eq!(ops.store.get_fresh::<Invitation>(&key.path()).await.unwrap(), before.1);
}

/// An invitation that this nauth did not issue is refused without asking the store, which charges for each request.
#[tokio::test]
async fn an_invented_invitation_costs_no_request() {
    let ops = ops_on(Store::memory());
    let other = nauth::crypto::Secrets::new("NAUTH_SECRET_of-another-nauth-that-is-long-enough-to-use").unwrap();
    let key = Key::generate(Kind::Invitation, &other).unwrap();
    let before = ops.store.reads();
    assert!(!take_use(&ops, &key, "google:ada", None).await.unwrap());
    assert!(!is_open_invitation(&ops, &key).await.unwrap());
    assert_eq!(ops.store.reads(), before);
}

#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The traces have an event for each user whom an invitation admits, new or not, and none for a sign-in that needed no
/// invitation.
#[tokio::test]
async fn an_event_says_whom_an_invitation_admitted() {
    let cap = Capture::default();
    let w = cap.clone();
    let log = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
    let _subscriber = tracing::subscriber::set_default(log);
    let events = || {
        let text = String::from_utf8(std::mem::take(&mut *cap.0.lock().unwrap())).unwrap();
        let of = |line: &str| line.split_once("an invitation admitted ").map(|(_, rest)| rest.to_string());
        text.lines().filter_map(of).collect::<Vec<_>>()
    };
    let ops = ops_on(Store::memory());
    let (open, invite_only) = (config(OPEN), config(""));
    let key = invite(&ops, 2).await;
    join(&ops, &open, &person("bob"), &key).await.unwrap();
    assert_eq!(events(), Vec::<String>::new());
    let ids = |name: &str| format!("user=google:{name} invitation={}", key.id);
    join(&ops, &invite_only, &person("bob"), &key).await.unwrap();
    assert_eq!(events(), [format!("an existing user {}", ids("bob"))]);
    join(&ops, &invite_only, &person("ada"), &key).await.unwrap();
    assert_eq!(events(), [format!("a new user {}", ids("ada"))]);
    join(&ops, &invite_only, &person("ada"), &key).await.unwrap();
    assert_eq!(events(), Vec::<String>::new());
}

/// Two sign-ins of one person race the deletion of the user. It ends the only use, so the slower sign-in cannot create
/// the user again.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_during_a_sign_in_does_not_give_the_use_back() {
    let (config, ada) = (config(""), person("ada"));
    for round in 0..400 {
        let ops = ops_on(Store::memory());
        let key = invite(&ops, 1).await;
        let signing_in = [0, 1].map(|_| {
            let (ops, config, ada, key) = (ops.clone(), config.clone(), ada.clone(), key.clone());
            tokio::spawn(async move { join(&ops, &config, &ada, &key).await })
        });
        while matches!(ops.delete_user("google:ada").await, Err(OpError::NotFound(_))) {
            tokio::task::yield_now().await;
        }
        for task in signing_in {
            let _ = task.await.unwrap();
        }
        let left = ops.list_users().await.unwrap();
        assert_eq!(left, vec![], "{round}");
        assert!(!holds_use(&ops, &key, "google:ada").await && used(&ops, &key).await == 1);
    }
}

/// When others change the invitation again and again, nauth gives up after a number of tries, soon enough for the
/// person who waits. That is no answer about the invitation, and takes no use.
#[tokio::test(start_paused = true)]
async fn too_many_conflicts_are_not_a_refusal() {
    let ops = ops_on(Store::memory());
    let key = invite(&ops, 1).await;
    let (path, tries) = (key.path(), AtomicU32::new(0));
    let started = tokio::time::Instant::now();
    let result = ops.change_invitation(&key.id, |_| {
        // another instance's write, between the read and the write of this one
        let other = async {
            let (mut i, version) = ops.store.get_fresh::<Invitation>(&path).await.unwrap().unwrap();
            i.created += 1;
            ops.store.update(&path, &i, version).await.unwrap();
        };
        other.now_or_never().expect("a store in memory answers at once");
        tries.fetch_add(1, Ordering::SeqCst);
        (true, ())
    });
    assert!(matches!(result.await, Err(OpError::Conflict(_) | OpError::Store(_))));
    let (tries, waited) = (tries.load(Ordering::SeqCst), started.elapsed());
    assert!((15..=25).contains(&tries), "{tries}");
    assert!((Duration::from_secs(2)..=Duration::from_secs(11)).contains(&waited), "{waited:?}");
    assert_eq!(used(&ops, &key).await, 0);
}

/// The rules of `signup.mode` and being a user come first: neither takes a use. An invitation that does not work is no
/// reason to refuse someone whom they admit.
#[tokio::test]
async fn who_needs_no_use() {
    let ops = ops_on(Store::memory());
    let key = invite(&ops, 1).await;
    let gone = Key::generate(Kind::Invitation, &ops.secrets).unwrap();
    for with in [&key, &gone] {
        let user = join(&ops, &config(OPEN), &person("ada"), with).await.unwrap();
        assert_eq!(user.invitation, None);
    }
    // a user who joined by another invitation
    let other = invite(&ops, 1).await;
    join(&ops, &config(""), &person("bob"), &other).await.unwrap();
    assert_eq!(join(&ops, &config(""), &person("bob"), &key).await.unwrap().invitation.as_ref(), Some(&other.id));
    // one who is refused all the same
    ops.set_active("google:bob", false).await.unwrap();
    assert!(matches!(join(&ops, &config(""), &person("bob"), &key).await, Err(Refused::Inactive)));
    ops.set_active("google:ada", false).await.unwrap();
    assert!(matches!(join(&ops, &config(""), &person("ada"), &key).await, Err(Refused::Inactive)));
    let unverified = Verified { email_verified: false, ..person("carl") };
    assert!(matches!(join(&ops, &config(""), &unverified, &key).await, Err(Refused::Unverified(_))));
    assert_eq!(used(&ops, &key).await, 0);
}

/// A user whom the rules admitted once and admit no more gets back in with an invitation, at the cost of a use, and
/// needs no other from then on.
#[tokio::test]
async fn an_existing_user_whom_the_rules_no_longer_admit() {
    let ops = ops_on(Store::memory());
    let of = |orgs: &[&str]| Verified {
        user_id: "github:1".into(),
        github_orgs: Some(orgs.iter().map(ToString::to_string).collect()),
        ..person("ada")
    };
    let sign_in = async |v: &Verified, with: Option<&Key>| {
        admit(&ops, &github_config(ACME), Method::Github, v, with, None, &SignIn::default()).await.map(|a| a.user)
    };
    let before = sign_in(&of(&["acme"]), None).await.unwrap();
    assert!(matches!(sign_in(&of(&[]), None).await, Err(Refused::NotInvited(_))));
    let key = invite(&ops, 1).await;
    // the refused sign-in ended what the user held, with a new `User::record`
    let refused = ops.current_user("github:1").await.unwrap();
    assert_ne!(refused.record, before.record);
    let user = sign_in(&of(&[]), Some(&key)).await.unwrap();
    assert_eq!((user.record, user.invitation.as_ref()), (refused.record, Some(&key.id)));
    assert_eq!(record(&ops, &key).await.used_by[0].user_id, "github:1");
    assert!(sign_in(&of(&[]), None).await.is_ok());
    assert_eq!(used(&ops, &key).await, 1);
    // another in the same position finds no use left
    let carl = Verified { user_id: "github:2".into(), ..of(&["acme"]) };
    sign_in(&carl, None).await.unwrap();
    let left = Verified { github_orgs: Some(vec![]), ..carl };
    assert!(matches!(sign_in(&left, Some(&key)).await, Err(Refused::Invitation)));
    assert_eq!(ops.current_user("github:2").await.unwrap().invitation, None);
}

/// An invitation can be revoked at any moment of a sign-in. Then the person is a user or is refused, and not a user who
/// was told that the invitation does not work.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_during_a_sign_in() {
    let (config, ada) = (config(""), person("ada"));
    for round in 0..200 {
        let ops = ops_on(Store::memory());
        let key = invite(&ops, 1).await;
        let signing_in = {
            let (ops, config, ada, key) = (ops.clone(), config.clone(), ada.clone(), key.clone());
            tokio::spawn(async move { join(&ops, &config, &ada, &key).await })
        };
        for _ in 0..round % 20 {
            tokio::task::yield_now().await;
        }
        assert!(ops.revoke_invitation(&key.id).await.unwrap());
        let joined = signing_in.await.unwrap().is_ok();
        assert_eq!(joined, ops.list_users().await.unwrap().len() == 1, "{round}");
        // a user whom it admitted stays
        assert_eq!(join(&ops, &config, &ada, &key).await.is_ok(), joined, "{round}");
    }
}

/// Opens the sign-in page with this in `invitation`.
async fn open(n: &Nauth, key: &str) -> reqwest::Response {
    client().get(n.url(&format!("/auth/login?next=%2Fdoc&invitation={key}"))).send().await.unwrap()
}

/// Follows the link of the page to a provider, and gives nauth's redirect.
async fn follow(n: &Nauth, method: &str, page: reqwest::Response) -> reqwest::Response {
    let text = page.text().await.unwrap().replace("&amp;", "&").replace("&#x2f;", "/");
    let start = text.find(&format!("/auth/login/{method}?")).unwrap_or_else(|| panic!("{text}"));
    let href = text[start..].split('"').next().unwrap();
    client().get(n.url(href)).send().await.unwrap()
}

/// The whole flow with either provider. Opening the link changes nothing, the secret does not go to the provider, and
/// the page that has it in its address sends no referrer and is not cached.
#[tokio::test]
async fn joining_by_a_link() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let ops = n.ops();
    let key = invite(&ops, 2).await;
    let text = key.reveal();
    for (method, id) in [("google", id_of("ada@example.com")), ("github", github_id_of("ada@example.com"))] {
        let before = ops.store.list_times().await.unwrap();
        let page = open(&n, &text).await;
        assert_eq!(page.status(), 200);
        let header = |name: &str| page.headers()[name].to_str().unwrap();
        assert_eq!((header("referrer-policy"), header("cache-control")), ("no-referrer", "no-store"));
        assert!(page.headers().get("set-cookie").is_none());
        let start = follow(&n, method, page).await;
        let location = start.headers()["location"].to_str().unwrap().to_string();
        assert!(location.starts_with(&format!("http://{}/{method}/auth?", idp.addr)));
        assert!(
            !location.contains("invitation") && !location.contains(key.secret.as_str()) && !location.contains(&key.id)
        );
        assert!(!login::set_cookie(&start, "__Host-nauth-signin").unwrap().contains(key.secret.as_str()));
        assert_eq!(ops.store.list_times().await.unwrap(), before, "nothing is used up yet");
        let o = login::provider_leg(&n, &idp, method, member("ada@example.com", &[]), &start).await;
        assert_eq!(o.resp.headers()["location"], "/doc");
        assert_eq!(login::claims(&n, &o.session.unwrap()).await["sub"], json!(id));
        assert_eq!(ops.current_user(&id).await.unwrap().invitation.as_ref(), Some(&key.id));
        // later sign-ins need no invitation
        assert!(login::sign_in(&n, &idp, method, member("ada@example.com", &[]), "/").await.session.is_some());
    }
    assert_eq!(used(&ops, &key).await, 2);
    assert_eq!(login::sign_in(&n, &idp, "google", member("eve@example.com", &[]), "/").await.resp.status(), 403);
    n.shutdown().await;
}

/// Every invitation that does not work gets one answer: when the link is opened, when a provider is chosen where the
/// key alone shows it, and when the person comes back from the provider.
#[tokio::test]
async fn an_invitation_that_does_not_work() {
    let idp = idp().await;
    let n = site(&idp, "[lifetimes]\ncache = \"0s\"\n").await;
    let ops = n.ops();
    let page_of = async |r: reqwest::Response| (r.status().as_u16(), r.text().await.unwrap());
    let refusal = page_of(open(&n, "").await).await;
    assert!(refusal.0 == 403 && refusal.1.contains("This invitation does not work."), "{refusal:?}");

    let expired = invite(&ops, 1).await;
    let past = async |key: &Key| {
        ops.change_invitation(&key.id, |i| {
            i.expires = nauth::clock::now();
            (true, ())
        })
        .await
        .unwrap();
    };
    past(&expired).await;
    let revoked = invite(&ops, 1).await;
    assert!(ops.revoke_invitation(&revoked.id).await.unwrap());
    let full = invite(&ops, 1).await;
    join(&ops, &config(""), &person("ada"), &full).await.unwrap();
    let unknown = Key::generate(Kind::Invitation, &ops.secrets).unwrap();
    let wrong = Key { secret: unknown.secret.clone(), ..invite(&ops, 1).await };
    let other = Key {
        secret: wrong.secret.clone(),
        ..Key::parse(&expired.reveal().replace(&expired.id, &"0".repeat(32))).unwrap()
    };
    for (why, key) in [
        ("expired", &expired),
        ("revoked", &revoked),
        ("used up", &full),
        ("unknown", &unknown),
        ("another secret", &wrong),
        ("an id nauth did not issue", &other),
    ] {
        assert_eq!(page_of(open(&n, &key.reveal()).await).await, refusal, "{why}");
        assert!(!take_use(&ops, key, "google:x", None).await.unwrap(), "{why}");
    }
    // no other kind of key is an invitation, here or where a use is taken
    let app = new_app(&ops, "app").await.client_id;
    for kind in Kind::ALL.into_iter().filter(|kind| *kind != Kind::Invitation) {
        let key = issue(&ops, kind, "google:ada", &app, None).await;
        assert_eq!(page_of(open(&n, &key.reveal()).await).await, refusal, "{kind}");
        let start = client().get(n.url(&format!("/auth/login/google?invitation={}", key.reveal().as_str())));
        assert_eq!(page_of(start.send().await.unwrap()).await, refusal, "{kind}");
        assert!(!take_use(&ops, &key, "google:x", None).await.unwrap(), "{kind}");
        assert!(!is_open_invitation(&ops, &key).await.unwrap(), "{kind}");
    }

    // it stops working while the person is at the provider
    for (why, method) in [("expired", "google"), ("revoked", "github"), ("used up", "google")] {
        let key = invite(&ops, 1).await;
        let start = follow(&n, method, open(&n, &key.reveal()).await).await;
        match why {
            "expired" => past(&key).await,
            "revoked" => assert!(ops.revoke_invitation(&key.id).await.unwrap()),
            _ => assert!(take_use(&ops, &key, "google:someone", None).await.unwrap()),
        }
        let o = login::provider_leg(&n, &idp, method, member("eve@example.com", &[]), &start).await;
        assert!(o.session.is_none());
        assert_eq!(page_of(o.resp).await, refusal, "{why}");
    }
    assert_eq!(ops.list_users().await.unwrap().len(), 1);
    n.shutdown().await;
}

/// A store that cannot answer, or that others keep busy, is not an answer about the invitation: the person is told to
/// try again, and can.
#[tokio::test]
async fn a_busy_store_is_not_a_refusal() {
    let idp = idp().await;
    let n = site(&idp, "[lifetimes]\ncache = \"0s\"\n").await;
    let ops = n.ops();
    let key = invite(&ops, 1).await;
    let store = n.dir.path().join("store");
    let start = follow(&n, "google", open(&n, &key.reveal()).await).await;
    // a write waits for as long as another process has the lock
    let lock = std::fs::OpenOptions::new().append(true).open(store.join(".lock")).unwrap();
    lock.lock().unwrap();
    let began = std::time::Instant::now();
    let ada = || member("ada@example.com", &[]);
    let o = login::provider_leg(&n, &idp, "google", ada(), &start).await;
    assert!((8..15).contains(&began.elapsed().as_secs()), "{:?}", began.elapsed());
    assert_eq!((o.resp.status().as_u16(), o.session.is_none()), (503, true));
    let text = o.resp.text().await.unwrap();
    assert!(text.contains("Open its link again") && !text.contains("does not work"), "{text}");
    drop(lock);
    assert_eq!(ops.list_users().await.unwrap(), vec![]);
    let start = follow(&n, "google", open(&n, &key.reveal()).await).await;
    assert!(login::provider_leg(&n, &idp, "google", ada(), &start).await.session.is_some());
    assert_eq!(used(&ops, &key).await, 1);

    // a record that cannot be read
    std::fs::write(store.join(key.path()), b"{").unwrap();
    assert_eq!(open(&n, &key.reveal()).await.status(), 503);
    n.shutdown().await;
}

/// The sign-in cookie stays short enough for a browser with an invitation and a long `next`. When it would not, the
/// person loses `next` and not the invitation. A sign-in that is canceled keeps both.
#[tokio::test]
async fn the_sign_in_cookie_with_an_invitation() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let ops = n.ops();
    let mut kept = 0;
    for (i, length) in (0..4400).step_by(200).enumerate() {
        let key = invite(&ops, 1).await;
        let next = format!("/{}", "x".repeat(length));
        let url = n.url(&format!("/auth/login/google?next={next}&invitation={}", key.reveal().as_str()));
        let start = client().get(url).send().await.unwrap();
        let cookie = start.headers()["set-cookie"].to_str().unwrap();
        assert!(cookie.len() <= 4096, "{length}: {}", cookie.len());
        let o = login::provider_leg(&n, &idp, "google", member(&format!("p{i}@example.com"), &[]), &start).await;
        assert!(o.session.is_some(), "{length}");
        let to = o.resp.headers()["location"].to_str().unwrap();
        assert!(to == next || (to == "/" && length > 2000), "{length}");
        kept += usize::from(to == next);
    }
    assert!((10..22).contains(&kept), "{kept}");

    let key = invite(&ops, 1).await;
    let start = follow(&n, "github", open(&n, &key.reveal()).await).await;
    let state = url::Url::parse(start.headers()["location"].to_str().unwrap()).unwrap();
    let state = state.query_pairs().find(|(name, _)| name == "state").unwrap().1.into_owned();
    let cookie = format!("__Host-nauth-signin={}", login::set_cookie(&start, "__Host-nauth-signin").unwrap());
    let back = n.url(&format!("/auth/login/github/callback?error=access_denied&state={state}"));
    let page = client().get(back).header("cookie", cookie).send().await.unwrap();
    let start = follow(&n, "google", page).await;
    let o = login::provider_leg(&n, &idp, "google", member("ada@example.com", &[]), &start).await;
    assert_eq!((o.session.is_some(), &o.resp.headers()["location"]), (true, &"/doc".parse().unwrap()));
    n.shutdown().await;
}

/// Google gives no refresh token to a person who has consented before, and nauth starts the sign-in again. The
/// invitation admits them once.
#[tokio::test]
async fn a_sign_in_that_starts_again() {
    let idp = idp().await;
    let n = site(&idp, "").await;
    let key = invite(&n.ops(), 1).await;
    let start = follow(&n, "google", open(&n, &key.reveal()).await).await;
    let ada = || member("ada@example.com", &[]);
    let o = login::provider_leg(&n, &idp, "google", Person { no_refresh: true, ..ada() }, &start).await;
    assert!(o.session.is_none() && o.resp.headers()["location"].to_str().unwrap().contains("prompt="));
    let o = login::provider_leg(&n, &idp, "google", ada(), &o.resp).await;
    assert!(o.session.is_some());
    assert_eq!(used(&n.ops(), &key).await, 1);
    n.shutdown().await;
}

/// A user whom an invitation admitted keeps access without the organization, also when GitHub is asked again. GitHub
/// must still confirm the account.
#[tokio::test]
async fn an_invited_user_is_only_asked_to_be_confirmed() {
    let idp = idp().await;
    let n = login::site_rechecking(&idp, ACME, "read_orgs = \"all\"").await;
    let key = invite(&n.ops(), 1).await;
    let start = follow(&n, "github", open(&n, &key.reveal()).await).await;
    let session =
        login::provider_leg(&n, &idp, "github", member("ada@example.com", &[]), &start).await.session.unwrap();
    tokio::time::sleep(login::AFTER_RECHECK).await;
    assert_eq!(login::with_session(&n, &session).await, 200);
    n.ops().revoke_invitation(&key.id).await.unwrap();
    tokio::time::sleep(login::AFTER_RECHECK).await;
    assert_eq!(login::with_session(&n, &session).await, 200, "revoking it does not remove whom it admitted");
    idp.state.lock().unwrap().tokens.clear();
    tokio::time::sleep(login::AFTER_RECHECK).await;
    assert_eq!(login::with_session(&n, &session).await, 401);
    n.shutdown().await;
}

/// An invitation gets nothing from the application, the OAuth server or the admin API, however it is sent.
#[tokio::test]
async fn an_invitation_is_no_credential() {
    let n = nauth_private(upstream().await, "[lifetimes]\ncache = \"0s\"\n").await;
    let ops = n.ops();
    let app = new_app(&ops, "app").await.client_id;
    let key = invite(&ops, 1).await;
    let text = key.reveal().to_string();
    for path in ["/x", "/auth/admin/users"] {
        let get = || client().get(n.url(path));
        for (how, r) in [
            ("a bearer token", get().bearer_auth(&text)),
            ("a cookie", get().header("cookie", format!("__Host-nauth={text}"))),
            ("the query", client().get(n.url(&format!("{path}?auth={text}")))),
        ] {
            assert_eq!(r.send().await.unwrap().status(), 401, "{how} for {path}");
        }
    }
    for (grant, field) in [("authorization_code", "code"), ("refresh_token", "refresh_token")] {
        let form = [("grant_type", grant), (field, &text), ("client_id", &app), ("code_verifier", "v")];
        let r = client().post(n.url("/auth/login/oauth/token")).form(&form).send().await.unwrap();
        assert_eq!(r.status(), 400, "{grant}");
    }
    client()
        .post(n.url("/auth/login/oauth/revoke"))
        .form(&[("token", &text), ("client_id", &app)])
        .send()
        .await
        .unwrap();
    assert!(is_open_invitation(&ops, &key).await.unwrap());
    let shown = format!("{key:?}");
    assert!(!shown.contains(key.secret.as_str()) && shown.contains("redacted"), "{shown}");
    n.shutdown().await;
}

/// The admin API makes, lists and revokes invitations, and shows the secret once.
#[tokio::test]
async fn the_admin_api() {
    let n = nauth_private(upstream().await, "[lifetimes]\ncache = \"0s\"\n").await;
    let t = admin(&n, "ops", Access::ReadWrite).await;
    let call =
        async |method: reqwest::Method, path: &str, body: Value| call_api(&n, &t.jwt(), method, path, &[], body).await;
    let create = async |body: Value| call(reqwest::Method::POST, "/invitations", body).await;
    let (st, one) = create(json!({})).await;
    let i = &one["invitation"];
    assert_eq!((st, &i["uses"], &i["used"]), (201, &json!(1), &json!(0)));
    assert_eq!(i["expires"].as_i64().unwrap() - i["created"].as_i64().unwrap(), 7 * 86400);
    assert_eq!(i["created_by"], json!({"id": t.id, "name": "ops"}));
    let (st, many) = create(json!({"uses": 100, "expires": "1h"})).await;
    let j = &many["invitation"];
    assert_eq!((st, &j["uses"]), (201, &json!(100)));
    assert_eq!(j["expires"].as_i64().unwrap() - j["created"].as_i64().unwrap(), 3600);
    for uses in [0, -1, 101, i64::from(u32::MAX) + 2] {
        let (st, v) = create(json!({"uses": uses})).await;
        assert!(st == 400 && v["error"] == "an invitation can have from 1 to 100 uses", "{uses}: {st} {v}");
    }
    for expires in ["0s", "-1d", "", "7"] {
        assert_eq!(create(json!({"expires": expires})).await.0, 400, "{expires:?}");
    }
    assert_eq!(create(json!({"email": "ada@example.com"})).await.0, 422);
    let ops = n.ops();
    let by = nauth::gateway::manage::CreatedBy { id: "1".into(), name: "x".into() };
    assert!(ops.create_invitation(None, Some(Duration::ZERO), by.clone()).await.is_err());
    // the longest time does not overflow
    let ever = ops.create_invitation(None, Some(Duration::MAX), by).await.unwrap();
    assert_eq!(ever.invitation.expires, i64::MAX);
    assert!(ops.revoke_invitation(&ever.invitation.id).await.unwrap());

    let key = Key::parse(one["url"].as_str().unwrap().split_once("?invitation=").unwrap().1).unwrap();
    assert!(one["url"].as_str().unwrap().starts_with(&n.url("/auth/login?")));
    join(&ops, &config(""), &person("ada"), &key).await.unwrap();
    let (_, list) = call(reqwest::Method::GET, "/invitations", Value::Null).await;
    let items = list["items"].as_array().unwrap();
    let shown = items.iter().find(|i| i["id"] == key.id).unwrap();
    assert_eq!((items.len(), &shown["used"], &shown["used_by"]), (2, &json!(1), &json!(["google:ada"])));
    let hash = record(&ops, &key).await.hash;
    assert!(!list.to_string().contains(key.secret.as_str()) && !list.to_string().contains(&hash), "{list}");
    let (_, page) = call(reqwest::Method::GET, "/invitations?limit=1&page=2", Value::Null).await;
    assert_eq!((page["items"].as_array().unwrap().len(), &page["pages"]), (1, &json!(2)));
    assert_eq!(call(reqwest::Method::GET, "/invitations?user=google:ada", Value::Null).await.0, 400);

    let path = format!("/invitations/{}", key.id);
    assert_eq!(call(reqwest::Method::DELETE, &path, Value::Null).await.0, 204);
    assert_eq!(call(reqwest::Method::DELETE, &path, Value::Null).await.0, 404);
    // the id of a token names no invitation
    let token = new_token(&ops, "google:ada").await.token.id;
    assert_eq!(call(reqwest::Method::DELETE, &format!("/invitations/{token}"), Value::Null).await.0, 404);
    assert!(ops.current_user("google:ada").await.unwrap().active);
    n.shutdown().await;
}

/// The sweep deletes an invitation once it has expired, and not one that is used up.
#[tokio::test]
async fn the_sweep_deletes_expired_invitations() {
    let ops = ops_on(Store::memory());
    let key = invite(&ops, 1).await;
    assert!(take_use(&ops, &key, "google:1", None).await.unwrap());
    let expires = record(&ops, &key).await.expires;
    let sweep = async |at| nauth::gateway::sweep::sweep(&ops, at, 0).await.unwrap().invitations;
    assert_eq!((sweep(expires - 1).await, used(&ops, &key).await), (0, 1));
    assert_eq!(sweep(expires).await, 1);
    assert_eq!(ops.store.list("invitations").await.unwrap(), Vec::<String>::new());
}
