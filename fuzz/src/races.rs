//! Operations on users and credentials by two instances of nauth on one store, and a model of what must work after.
//!
//! The input says which operations run, which two overlap and in what order their requests to the store are answered,
//! and where one is dropped part way, as when its client goes away or its instance stops, or gets an error from the
//! store although the request was carried out. The model holds nauth to this:
//! - a credential that was made before a revocation began does not work once that revocation has succeeded;
//! - no credential of a user who is deleted or not active works, and none works again after the user was activated or
//!   the person joined again with the same id;
//! - a user who was deleted or deactivated stays so until someone creates or activates them, whatever was under way;
//! - a code or a refresh token is exchanged once, and presenting it again ends its grant;
//! - a person is not created while they have a user, and by one of two creations at once;
//! - a grant that a consent made in the step in which its user's sessions were ended does not work;
//! - while nothing overlaps or fails, a credential that was not revoked does work.
//!
//! The two instances ask a provider about a user whose last sign-in is an hour old, as nauth asks Google or GitHub. The
//! provider here always confirms, after as many turns as the input says, so the other operation can change the user
//! between the question and the answer.
//!
//! Nothing here depends on time, and the store is in memory, so an input always gives the same result.

use std::cell::Cell;
use std::fmt;
use std::pin::{Pin, pin};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::extract::State;
use futures_util::stream::BoxStream;
use futures_util::{FutureExt as _, StreamExt as _, TryStreamExt as _};
use http::{HeaderMap, Method, StatusCode};
use nauth::config::{Config, Env, Paths};
use nauth::crypto::{Secrets, pkce_challenge};
use nauth::gateway::auth::{Auth, Source};
use nauth::gateway::credentials::{self, Consent};
use nauth::gateway::identity::Signer;
use nauth::gateway::keys::Key;
use nauth::gateway::manage::{NewToken, NewUser, OpError, Ops, TokenLimits};
use nauth::gateway::model::{APP_KIND, APP_PREFIX, App, ProviderLink, User};
use nauth::gateway::recheck::{Provider, Rechecker};
use nauth::gateway::router::Shared;
use nauth::store::Store;
use object_store::memory::InMemory;
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions,
    PutOptions, PutPayload, PutResult, Result as StoreResult,
};

const SECRET: &str = "NAUTH_SECRET_a-fuzzing-secret-that-is-long-enough-to-use";
const VERIFIER: &str = "a-code-verifier-that-has-at-least-43-characters-in-it";
const REDIRECT: &str = "https://client.example/callback";
/// The ids of the people. A person who was deleted and joins again has the same one.
const PEOPLE: [&str; 2] = ["github:1", "google:1"];
/// The most operations of one input. Fewer than `MAX_ACCESS` exchanges fit, so no key ends by being the oldest.
const MOST_STEPS: usize = 18;

thread_local! {
    /// how many more requests to the store succeed before one is carried out and answered with an error
    static FAIL_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
    /// whether a request to the store waits for its turn
    static TURNS: Cell<bool> = const { Cell::new(false) };
    /// how many turns the provider takes to answer
    static PROVIDER_TURNS: Cell<u32> = const { Cell::new(0) };
}

/// Waits for `turns` turns: pending that many times. It wakes its task each time, because the question to the provider
/// and what follows it run in a task of the runtime, which polls a task again only once it was woken. An operation that
/// [`check`] polls itself has a waker that does nothing.
async fn turns(mut turns: u32) {
    let wait = |cx: &mut Context<'_>| match turns.checked_sub(1) {
        Some(left) => {
            turns = left;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        None => Poll::Ready(()),
    };
    std::future::poll_fn(wait).await;
}

/// Waits for one turn, when [`TURNS`] is set.
async fn turn() {
    turns(u32::from(TURNS.get())).await;
}

/// The provider of both instances: it confirms every user, [`PROVIDER_TURNS`] turns after it was asked.
fn provider() -> Provider {
    Arc::new(|_| {
        let wait = PROVIDER_TURNS.get();
        Box::pin(async move {
            turns(wait).await;
            Some(true)
        })
    })
}

/// The error of the request that [`FAIL_AFTER`] picks.
fn fails() -> StoreResult<()> {
    let left = FAIL_AFTER.get();
    FAIL_AFTER.set(left.and_then(|n| n.checked_sub(1)));
    if left == Some(0) {
        Err(object_store::Error::Generic { store: "fuzz", source: "the answer was lost".into() })
    } else {
        Ok(())
    }
}

/// The store in memory. A request takes effect in one turn and is answered in another, so the other operation can run
/// before it, and between the two.
#[derive(Debug)]
struct Turns(Arc<InMemory>);

impl fmt::Display for Turns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("turns")
    }
}

#[async_trait::async_trait]
impl ObjectStore for Turns {
    async fn put_opts(&self, to: &Path, payload: PutPayload, opts: PutOptions) -> StoreResult<PutResult> {
        turn().await;
        let done = self.0.put_opts(to, payload, opts).await;
        turn().await;
        fails()?;
        done
    }

    async fn put_multipart_opts(&self, to: &Path, opts: PutMultipartOptions) -> StoreResult<Box<dyn MultipartUpload>> {
        self.0.put_multipart_opts(to, opts).await
    }

    async fn get_opts(&self, from: &Path, options: GetOptions) -> StoreResult<GetResult> {
        turn().await;
        let found = self.0.get_opts(from, options).await;
        turn().await;
        fails()?;
        found
    }

    fn delete_stream(&self, paths: BoxStream<'static, StoreResult<Path>>) -> BoxStream<'static, StoreResult<Path>> {
        let inner = self.0.clone();
        // one at a time and in order, as a request for several objects may be carried out in part
        let each = paths.then(move |path| {
            let inner = inner.clone();
            async move {
                let path = path?;
                turn().await;
                let one = futures_util::stream::iter([Ok(path)]).boxed();
                let done = inner.delete_stream(one).try_collect::<Vec<_>>().await;
                fails()?;
                done.map(|mut paths| paths.remove(0))
            }
        });
        each.boxed()
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, StoreResult<ObjectMeta>> {
        let (inner, prefix) = (self.0.clone(), prefix.cloned());
        let listing = async move {
            turn().await;
            let found = inner.list(prefix.as_ref()).collect::<Vec<_>>().await;
            turn().await;
            futures_util::stream::iter(match fails() {
                Ok(()) => found,
                Err(e) => vec![Err(e)],
            })
        };
        listing.flatten_stream().boxed()
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> StoreResult<ListResult> {
        self.0.list_with_delimiter(prefix).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> StoreResult<()> {
        self.0.copy_opts(from, to, options).await
    }
}

/// The runtime whose clock the time limit on store reads and the delay before a retry use. The clock stands still but
/// for [`pass_time`].
static CLOCK: LazyLock<tokio::runtime::Runtime> =
    LazyLock::new(|| tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap());

/// Moves the clock on by a second, which is longer than any delay before a retry. So an operation that waits for one
/// goes on in its next turn.
async fn pass_time() {
    tokio::time::advance(Duration::from_secs(1)).await;
}

/// Polls a future to its end on this thread. Nothing but the clock is outside the thread, so each poll goes on.
fn run<T>(future: impl Future<Output = T>) -> T {
    CLOCK.block_on(async {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..10_000 {
            if let Poll::Ready(done) = future.as_mut().poll(&mut cx) {
                return done;
            }
            pass_time().await;
        }
        panic!("an operation on the store does not end");
    })
}

/// What every input shares, because making it is slow.
struct Fixed {
    config: Arc<Config>,
    pages: Arc<nauth::pages::Pages>,
    login: Arc<nauth::gateway::login::Login>,
    signer: Arc<Signer>,
    secrets: Arc<Secrets>,
    app: App,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let env = Env::from_map([("NAUTH_SECRET".to_string(), SECRET.to_string())].into());
    let text = "[site]\nurl = \"https://fuzz.example\"\n[upstream]\nurl = \"http://127.0.0.1:9\"\n";
    let config = Config::parse(text, std::path::Path::new("nauth.toml"), &env).unwrap();
    let secrets = Arc::new(Secrets::new(SECRET).unwrap());
    let site = config.site.origin.clone();
    let signer = run(Signer::load(Store::memory(), secrets.clone(), site, Duration::from_secs(60))).unwrap();
    let client_id = format!("{APP_PREFIX}{}", secrets.new_id(APP_KIND).unwrap());
    Fixed {
        pages: nauth::pages::Pages::load(&config.pages, &config.paths, None, config.login_page).unwrap(),
        login: nauth::gateway::login::shared_login(nauth::outbound::Http::new(
            nauth::tls::http_client().unwrap(),
            false,
        )),
        config: Arc::new(config),
        signer: Arc::new(signer),
        secrets,
        app: App { client_id, name: "fuzz".into(), redirect_uris: vec![REDIRECT.into()], ..App::default() },
    }
});

/// An instance of nauth on the store.
///
/// # Arguments
/// * `asks` - whether it asks the provider about a user. The instance that only observes does not: it must see what the
///   store has, and write nothing.
fn instance(inner: &Arc<InMemory>, cache: Duration, asks: bool) -> Shared {
    let fixed = &*FIXED;
    let ops = Ops::new(Store::on(Arc::new(Turns(inner.clone())), cache), fixed.secrets.clone());
    let recheck = asks.then(|| Arc::new(Rechecker::asking(fixed.config.clone(), fixed.login.clone(), provider())));
    Shared {
        auth: Arc::new(Auth {
            ops,
            signer: fixed.signer.clone(),
            recheck,
            // longer than the clock moves on in any step
            store_timeout: Duration::from_secs(1_000_000),
        }),
        config: fixed.config.clone(),
        pages: fixed.pages.clone(),
        login: fixed.login.clone(),
        registrations: Arc::default(),
    }
}

/// What a credential is, for the operations that end some kinds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Session,
    Token,
    Link,
    Code,
    Access,
    Refresh,
}

/// A credential that a client was given.
#[derive(Debug)]
struct Cred {
    what: What,
    key: String,
    /// whose it is: a place in [`PEOPLE`]
    user: usize,
    /// for a code or a token of a grant, the grant's id
    grant: Option<String>,
    /// for a grant, when its consent began
    from: usize,
    /// for a code or a refresh token, when a successful exchange of it ended
    used: Option<usize>,
    /// the step that ended it, and why it must not work any more
    dead: Option<(usize, &'static str)>,
}

/// An operation, with everything it needs chosen from what exists before it starts: a person, as a place in [`PEOPLE`],
/// or a credential, as a place in [`Model::creds`].
#[derive(Debug, Clone)]
enum Op {
    Create(usize),
    Activate(usize),
    Deactivate(usize),
    Delete(usize),
    EndAll(usize),
    SignIn(usize),
    Token(usize),
    Link(usize),
    Consent(usize),
    Exchange(usize),
    Revoke(usize),
    EndOne(usize),
    SignOut(usize),
}

/// What an operation that succeeded gave.
#[derive(Debug)]
enum Gave {
    Nothing,
    Cred(What, String),
    Pair {
        access: String,
        refresh: String,
    },
    /// the server refused, with this OAuth error
    Refused(String),
}

/// What the store says about a person between two steps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Person {
    /// they never joined, or were deleted
    #[default]
    Gone,
    Inactive,
    Active,
}

/// The people and the credentials that clients know of.
#[derive(Debug, Default)]
struct Model {
    /// each of [`PEOPLE`] after the last step, also as an operation that failed or was dropped left them
    people: [Person; PEOPLE.len()],
    /// the people who have had a user, in the order in which they joined first
    joined: Vec<usize>,
    creds: Vec<Cred>,
    step: usize,
    /// whether something overlapped, was dropped or failed: a credential may then be gone for no reason seen here
    disturbed: bool,
}

/// One item of `of` that `n` picks, as its place in the list.
fn pick<T>(of: &[T], n: u8, keep: impl Fn(&T) -> bool) -> Option<usize> {
    let some: Vec<usize> = of.iter().enumerate().filter(|(_, item)| keep(item)).map(|(i, _)| i).collect();
    (!some.is_empty()).then(|| some[usize::from(n) % some.len()])
}

impl Model {
    /// The operation that two bytes of the input stand for. Without what it needs it creates a user.
    fn op(&self, kind: u8, n: u8) -> Op {
        let cred = |keep: &dyn Fn(&Cred) -> bool| pick(&self.creds, n, keep);
        let user = pick(&self.joined, n, |_| true).map(|i| self.joined[i]);
        let op = match kind % 15 {
            0 => None,
            1 => user.map(Op::Activate),
            2 => user.map(Op::Deactivate),
            3 => user.map(Op::Delete),
            4 => user.map(Op::EndAll),
            5 | 6 => user.map(Op::SignIn),
            7 => user.map(Op::Token),
            8 => user.map(Op::Link),
            9 | 10 => cred(&|c| c.what == What::Session).map(Op::Consent),
            11 | 12 => cred(&|c| matches!(c.what, What::Code | What::Refresh)).map(Op::Exchange),
            13 => cred(&|c| matches!(c.what, What::Access | What::Refresh)).map(Op::Revoke),
            _ if n & 0x80 == 0 => cred(&|c| c.what != What::Code).map(Op::EndOne),
            _ => cred(&|c| c.what == What::Session).map(Op::SignOut),
        };
        op.unwrap_or(Op::Create(usize::from(n) % PEOPLE.len()))
    }

    /// Marks every credential that `which` picks and whose sign-in, consent or creation was before the step `began`.
    /// So it also ends the tokens that an exchange in the same step gave for a code that was there before.
    fn end(&mut self, began: usize, why: &'static str, which: impl Fn(&Cred) -> bool) {
        for cred in self.creds.iter_mut().filter(|c| c.from < began && c.dead.is_none() && which(c)) {
            cred.dead = Some((began, why));
        }
    }

    /// Records what an operation that began at `began` did, once it has ended with this result.
    fn ended(&mut self, op: &Op, began: usize, gave: Result<Gave, String>) {
        let made = self.step;
        let new = |what, key: String, user, from| {
            let grant = matches!(what, What::Code | What::Access | What::Refresh)
                .then(|| Key::parse(&key).unwrap().owner().to_string());
            Cred { what, key, user, grant, from, used: None, dead: None }
        };
        // an exchange that is refused as a second use has ended the grant, and so has succeeded in that
        let gave = match gave {
            Ok(gave) => gave,
            Err(_) => return,
        };
        match (op, gave) {
            // they had no user at that moment, so whatever a user of theirs had before is gone
            (Op::Create(u), _) => self.end(began, "its user was deleted, and joined again", |c| c.user == *u),
            (Op::Deactivate(u), _) => self.end(began, "its user was deactivated", |c| c.user == *u),
            (Op::Delete(u), _) => self.end(began, "its user was deleted", |c| c.user == *u),
            (Op::EndAll(u), _) => self.end(began, "the user's sessions were ended", |c| {
                c.user == *u && !matches!(c.what, What::Token | What::Link)
            }),
            (Op::SignIn(u) | Op::Token(u) | Op::Link(u), Gave::Cred(what, key)) => {
                self.creds.push(new(what, key, *u, began));
            }
            (Op::Consent(s), Gave::Cred(what, key)) => {
                let user = self.creds[*s].user;
                self.creds.push(new(what, key, user, began));
            }
            (Op::Exchange(k), Gave::Pair { access, refresh }) => {
                let old = &mut self.creds[*k];
                assert!(old.used.is_none(), "{old:?} was exchanged twice");
                // what ended it in this same step may have come second
                assert!(old.dead.is_none_or(|(at, _)| at >= began), "{old:?} was exchanged after it was ended");
                old.used = Some(made);
                let (user, from, dead) = (old.user, old.from, old.dead);
                self.creds.push(Cred { dead, ..new(What::Access, access, user, from) });
                self.creds.push(Cred { dead, ..new(What::Refresh, refresh, user, from) });
            }
            (Op::Exchange(k), Gave::Refused(error)) => {
                let old = &self.creds[*k];
                if old.used.is_some_and(|used| used < began) && error == "invalid_grant" {
                    let grant = old.grant.clone();
                    self.end(began, "a used token of its grant was presented", |c| c.grant == grant);
                }
            }
            (Op::Revoke(k) | Op::EndOne(k) | Op::SignOut(k), _) => {
                let (key, what, grant) =
                    (self.creds[*k].key.clone(), self.creds[*k].what, self.creds[*k].grant.clone());
                let whole = grant.is_some() && !(matches!(op, Op::Revoke(_)) && what == What::Access);
                self.end(began, "it was revoked", |c| c.key == key || (whole && c.grant == grant));
            }
            (Op::Activate(_), _) => {}
            (op, gave) => panic!("{op:?} gave {gave:?}"),
        }
    }

    /// Records how the store has each person after a step, and checks that nothing but creating a user or activating
    /// them gives a person more than they had.
    ///
    /// # Arguments
    /// * `now` - what the store says
    /// * `ops` - the operations of the step, and whether each succeeded
    fn observe(&mut self, now: [Person; PEOPLE.len()], ops: &[(Op, bool)]) {
        for (u, (now, before)) in now.into_iter().zip(self.people).enumerate() {
            let did = |which: &dyn Fn(&Op) -> bool| ops.iter().any(|(op, _)| which(op));
            let done = |which: &dyn Fn(&Op) -> bool| ops.iter().any(|(op, ok)| *ok && which(op));
            let create = |op: &Op| matches!(op, Op::Create(x) if *x == u);
            let activate = |op: &Op| matches!(op, Op::Activate(x) if *x == u);
            let deleted = before == Person::Gone || done(&|op| matches!(op, Op::Delete(x) if *x == u));
            let deactivated = before == Person::Inactive || done(&|op| matches!(op, Op::Deactivate(x) if *x == u));
            assert!(!deleted || now == Person::Gone || did(&create), "{} came back after {ops:?}", PEOPLE[u]);
            assert!(
                !deactivated || now != Person::Active || did(&create) || did(&activate),
                "{} is active again after {ops:?}",
                PEOPLE[u]
            );
            let created = ops.iter().filter(|(op, ok)| *ok && create(op)).count();
            assert!(created < 2, "{} was created twice at once", PEOPLE[u]);
            if let [(op, ok)] = ops
                && create(op)
            {
                assert!(!ok || before == Person::Gone, "{} was created and had a user", PEOPLE[u]);
                assert!(self.disturbed || *ok || before != Person::Gone, "{} cannot join", PEOPLE[u]);
            }
            if now != Person::Gone && !self.joined.contains(&u) {
                self.joined.push(u);
            }
            if now != Person::Active {
                // one write ends all of it, so nothing that is there now works again later
                self.end(self.step, "its user was deleted or inactive since", |c| c.user == u);
            }
        }
        self.people = now;
    }
}

/// What the store says about each person.
fn people(ops: &Ops) -> [Person; PEOPLE.len()] {
    PEOPLE.map(|id| match run(ops.current_user(id)) {
        Ok(user) if user.active => Person::Active,
        Ok(_) => Person::Inactive,
        Err(OpError::NotFound(_)) => Person::Gone,
        Err(e) => panic!("reading {id} failed: {e}"),
    })
}

/// Carries out an operation on an instance, as its handler does.
async fn perform(s: Shared, op: Op, m: &Model) -> Result<Gave, String> {
    let ops = &s.auth.ops;
    let user = |u: usize| PEOPLE[u];
    let failed = |e: OpError| e.to_string();
    let limits = TokenLimits { link_max: Duration::from_secs(3600), own_paths: &Paths::default() };
    match op {
        Op::Create(u) => {
            // as a sign-in does: the record of a deleted user is replaced on the condition that it is still that one
            let read = ops.store.get_fresh::<User>(&User::path(user(u))).await.map_err(|e| e.to_string())?;
            let replaces = read.filter(|(left, _)| left.deleted).map(|(_, version)| version);
            let new = NewUser { id: user(u).into(), replaces, ..NewUser::default() };
            ops.create_user(new).await.map(|_| Gave::Nothing).map_err(failed)
        }
        Op::Activate(u) => ops.set_active(user(u), true).await.map(|_| Gave::Nothing).map_err(failed),
        Op::Deactivate(u) => ops.set_active(user(u), false).await.map(|_| Gave::Nothing).map_err(failed),
        Op::Delete(u) => ops.delete_user(user(u)).await.map(|()| Gave::Nothing).map_err(failed),
        Op::EndAll(u) => ops.revoke_sessions(user(u)).await.map(|_| Gave::Nothing).map_err(failed),
        Op::SignIn(u) => {
            let (key, held) = credentials::new_session(ops, user(u), None, Default::default()).map_err(failed)?;
            // The provider confirmed the person a little more than an hour ago, as if the sign-in was then. That is
            // longer than `lifetimes.recheck`, so an instance asks the provider when it next checks a key of the
            // user, and more than half of `lifetimes.recheck_limit`, so it writes the answer to the record.
            let checked = nauth::clock::now() - 3700;
            let add = |user: &mut User| {
                if user.active {
                    user.add_session(key.own_id(), held.clone());
                    user.link = Some(ProviderLink { sealed: key.own_id().into(), checked, ..ProviderLink::default() });
                    Ok(())
                } else {
                    Err(OpError::Invalid("not active".into()))
                }
            };
            ops.update_user(user(u), add).await.map_err(failed)?;
            Ok(Gave::Cred(What::Session, key.reveal().to_string()))
        }
        Op::Token(u) | Op::Link(u) => {
            let link = matches!(op, Op::Link(_));
            let new = NewToken { name: Some("fuzz"), link: link.then_some("/doc"), ..NewToken::default() };
            let made = ops.create_token(user(u), new, &limits).await.map_err(failed)?;
            Ok(Gave::Cred(if link { What::Link } else { What::Token }, made.key))
        }
        Op::Consent(c) => {
            let session = &m.creds[c].key;
            let id = s.auth.check_fresh(session, Source::Cookie, "/", &Method::GET).await.ok_or("not signed in")?;
            let consent = Consent {
                user_id: id.user.id,
                user_record: id.user.record,
                revocations: id.user.revocations,
                client_id: FIXED.app.client_id.clone(),
                redirect_uri: REDIRECT.into(),
                code_challenge: pkce_challenge(VERIFIER),
                resource: None,
            };
            let code = credentials::start_grant(ops, consent, Duration::from_secs(60)).await.map_err(failed)?;
            Ok(Gave::Cred(What::Code, code.reveal().to_string()))
        }
        Op::Exchange(c) => {
            let cred = &m.creds[c];
            let client_id = FIXED.app.client_id.as_str();
            let form = if cred.what == What::Code {
                format!(
                    "grant_type=authorization_code&client_id={client_id}&code={}&code_verifier={VERIFIER}\
                     &redirect_uri={REDIRECT}",
                    cred.key
                )
            } else {
                format!("grant_type=refresh_token&client_id={client_id}&refresh_token={}", cred.key)
            };
            let r = nauth::gateway::oauth::token(State(s.clone()), HeaderMap::new(), form.into()).await;
            let status = r.status();
            let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let text = |name: &str| body[name].as_str().unwrap_or_default().to_string();
            if status == StatusCode::OK {
                Ok(Gave::Pair { access: text("access_token"), refresh: text("refresh_token") })
            } else if status.is_server_error() {
                Err(text("error"))
            } else {
                Ok(Gave::Refused(text("error")))
            }
        }
        Op::Revoke(c) => {
            let form = format!("client_id={}&token={}", FIXED.app.client_id, m.creds[c].key);
            let r = nauth::gateway::oauth::revoke(State(s.clone()), HeaderMap::new(), form.into()).await;
            if r.status() == StatusCode::OK { Ok(Gave::Nothing) } else { Err(r.status().to_string()) }
        }
        Op::EndOne(c) => {
            let cred = &m.creds[c];
            let key = Key::parse(&cred.key).unwrap();
            let done = match (cred.what, &cred.grant) {
                (What::Token | What::Link, _) => ops.revoke_token(&key.id).await.map(drop),
                (_, Some(grant)) => ops.end_one(grant).await.map(drop),
                _ => ops.end_one(&key.id).await.map(drop),
            };
            done.map(|()| Gave::Nothing).map_err(failed)
        }
        Op::SignOut(c) => {
            let key = Key::parse(&m.creds[c].key).unwrap();
            credentials::end_session(ops, &key).await.map(|_| Gave::Nothing).map_err(failed)
        }
    }
}

/// Whether a code or token works now, for an instance that has no cache. A code and a refresh token are not tried,
/// because that uses them.
fn works(s: &Shared, cred: &Cred) -> Option<bool> {
    let (source, path) = match cred.what {
        What::Session => (Source::Cookie, "/"),
        What::Token | What::Access => (Source::Bearer, "/any"),
        What::Link => (Source::Query, "/doc"),
        What::Code | What::Refresh => return None,
    };
    Some(run(s.auth.check(&cred.key, source, path, &Method::GET)).is_some())
}

/// Checks every credential against the model.
fn hold(m: &Model, observer: &Shared, last: &[Op]) {
    for cred in &m.creds {
        let Some(works) = works(observer, cred) else { continue };
        let active = m.people[cred.user] == Person::Active;
        assert!(!works || active, "{cred:?} works after {last:?}, but its user is not active");
        if let Some((_, why)) = cred.dead {
            assert!(!works, "{cred:?} works after {last:?}, but {why}");
        } else if !m.disturbed && active {
            assert!(works, "{cred:?} does not work after {last:?}, and nothing ended it");
        }
    }
}

/// An operation under way, which ends with its result.
type Running<'a> = Pin<Box<dyn Future<Output = Result<Gave, String>> + 'a>>;

/// Polls an operation once, where it can use the clock.
fn poll(running: &mut Running<'_>) -> Poll<Result<Gave, String>> {
    let _clock = CLOCK.enter();
    running.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// Runs the operations that the input stands for.
///
/// The first byte says whether the instances have a cache. Then each step takes three bytes: the operation, which user
/// or credential it is for, and how it runs. The bits of the third say on which instance (1), that the next two bytes
/// are an operation that overlaps this one on the other instance (2), that this one is dropped after some turns (4) and
/// that an answer of the store is lost (8). The other four say after how many turns or answers, and how many turns the
/// provider takes to answer. Two bytes after an overlap are the order of the turns.
pub fn check(input: &[u8]) {
    let mut input = input.iter().copied();
    let Some(first) = input.next() else { return };
    let inner = Arc::new(InMemory::new());
    let cache = if first & 1 == 0 { Duration::ZERO } else { Duration::from_secs(30) };
    let instances = [instance(&inner, cache, true), instance(&inner, cache, true)];
    let observer = instance(&inner, Duration::ZERO, false);
    TURNS.set(false);
    PROVIDER_TURNS.set(0);
    FAIL_AFTER.set(None);
    let app = &FIXED.app;
    run(observer.auth.ops.store.create(&App::path(&app.client_id).unwrap(), app)).unwrap();
    let mut m = Model::default();
    for _ in 0..MOST_STEPS {
        let (Some(kind), Some(n), Some(how)) = (input.next(), input.next(), input.next()) else { return };
        m.step += 1;
        let began = m.step;
        let amount = u32::from(how >> 4);
        let op = m.op(kind, n);
        let other = (how & 2 != 0).then(|| input.next().zip(input.next())).flatten().map(|(kind, n)| m.op(kind, n));
        let order = other.as_ref().map(|_| [input.next().unwrap_or(0), input.next().unwrap_or(0)]);
        m.disturbed |= how & 0b1110 != 0;
        // an instance with a cache may use what it read before the other one changed it
        m.disturbed |= first & 1 != 0;

        TURNS.set(true);
        PROVIDER_TURNS.set(amount);
        FAIL_AFTER.set((how & 8 != 0).then_some(amount));
        let mine = usize::from(how & 1);
        let start = |i: usize, op: &Op| -> Running<'_> { Box::pin(perform(instances[i].clone(), op.clone(), &m)) };
        let mut running = [Some(start(mine, &op)), other.as_ref().map(|op| start(1 - mine, op))];
        let mut results = [None, None];
        let mut turns = 0_u32;
        while running.iter().any(Option::is_some) {
            assert!(turns < 10_000, "{op:?} and {other:?} do not end");
            // after 16 turns each has its turn in order
            let which = match order {
                Some(order) if turns < 16 => usize::from(u16::from_le_bytes(order) >> turns & 1),
                _ => usize::try_from(turns % 2).unwrap(),
            };
            let which = if running[which].is_some() { which } else { 1 - which };
            if which == 0 && how & 4 != 0 && turns >= amount {
                running[0] = None;
            } else if let Some(Poll::Ready(done)) = running[which].as_mut().map(|f| poll(f)) {
                results[which] = Some(done);
                running[which] = None;
            }
            turns += 1;
            CLOCK.block_on(pass_time());
        }
        drop(running);
        TURNS.set(false);
        PROVIDER_TURNS.set(0);
        FAIL_AFTER.set(None);

        m.step += 1;
        let ops: Vec<Op> = std::iter::once(op).chain(other).collect();
        let done = results.iter().map(|result| matches!(result, Some(Ok(_))));
        let outcome: Vec<(Op, bool)> = ops.iter().cloned().zip(done).collect();
        let mut refused = Vec::new();
        for (op, result) in ops.iter().zip(results) {
            if let (Op::Exchange(k), Some(Ok(Gave::Refused(error)))) = (op, &result)
                && error == "invalid_grant"
            {
                refused.push(*k);
            }
            if let Some(result) = result {
                m.ended(op, began, result);
            }
        }
        // of two exchanges at once, the one that is refused is the second use
        for k in refused {
            if m.creds[k].used == Some(m.step) {
                let grant = m.creds[k].grant.clone();
                m.end(began, "a token of its grant was used twice at once", |c| c.grant == grant);
            }
        }
        // A consent and the end of its user's sessions, both done: the consent found its session, so it read the user
        // before the sessions were ended, and the grant has the number of revocations from before.
        if let [(a, true), (b, true)] = outcome.as_slice() {
            for (consent, end) in [(a, b), (b, a)] {
                if let (Op::Consent(session), Op::EndAll(user)) = (consent, end)
                    && m.creds[*session].user == *user
                {
                    let why = "its consent was in a session that was ended in the same step";
                    m.end(m.step, why, |c| c.what == What::Code && c.from == began && c.user == *user);
                }
            }
        }
        m.observe(people(&observer.auth.ops), &outcome);
        hold(&m, &observer, &ops);
    }
}
