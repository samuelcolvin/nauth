# Security Issues

This file lists every security weakness in nauth that its authors know of and have not fully closed.
Security through obscurity is not an option: nauth is open source and stands between the internet and an application
that trusts every request it receives, so an attacker can find these as easily as a reader of this file can.
Someone deploying nauth needs the list to decide what to put in front of it and what to leave to it.

Each section describes one issue and ends with its potential impact.
An issue is removed from this file when it is fixed and has a test.
Report a new one as [`SECURITY.md`](SECURITY.md) describes.

## A local process can take the port chosen for a subprocess

With `[upstream] command`, nauth asks the operating system for a free loopback port, closes it, and passes the number
to the child in `PORT`.
It takes the child as ready once anything accepts a connection on that port.
Another process on the same machine that binds the port first receives the requests until the child exits because
it cannot bind, and a child that retries or picks another port never exits.
Closing this needs another way to give the child its socket, such as an inherited listening socket or a Unix socket
in a private directory.

**Potential impact: another local user or container sharing the network namespace reads request bodies, application
cookies and valid identity JWTs, and answers as the application.**

## A client that reads a response slowly holds a concurrency permit

At most `limits.concurrency` requests are in flight, and a request counts until the last part of its response body
is ready to send.
nauth has no write timeout: a client that asks for a response larger than the socket buffers and then stops reading
keeps its place until it closes the connection.
The attacker needs a large response, so a credential or a large file on an open path.
nauth's own short answers are not affected.

**Potential impact: about `limits.concurrency` slow connections make every other request get a 503.**

## Connections are not limited or timed out when idle

nauth has no limit on the number of connections, per client or in total.
An idle HTTP/1 connection is closed after `limits.header_timeout`, but an idle HTTP/2 connection whose client
answers pings stays open, and an open WebSocket has no idle timeout.
WebSockets are passed on only with `upstream.websockets`, and open ones count against `limits.concurrency`.
nauth also has no rate limits on any endpoint.
With `tls.acme` there is no load balancer in front of nauth: a connection that never finishes its TLS handshake is
closed after `limits.header_timeout`, and the plain HTTP listener has the same absence of connection limits.
[`docs.md`](docs.md) says to put connection and rate limits in the load balancer or CDN.

**Potential impact: exposed without a load balancer, nauth can be made to run out of file descriptors or memory, or
have its WebSocket places filled, by one client.**

## Dynamic client registration can be filled

Any caller can register an OAuth client without a credential, up to `limits.registered_clients` (10,000).
A client that gets no token is deleted after 24 hours.
Someone who sends 10,000 registrations stops new MCP clients registering until then, and can repeat it each day.
Each record may hold 20 KB of redirect URIs, and the read cache is bounded by entries and not by bytes, so the
records can also take about 200 MB of the store and of each instance's memory.

**Potential impact: new MCP clients cannot connect; existing clients and browser sign-in are not affected.**

## A consent page can name any application

The name on the Allow page is the one the client registered, and anyone can register any name.
The page also shows the host of the redirect URI, but for a loopback or private-scheme redirect
(`http://127.0.0.1`, `cursor://`) that host says nothing about which program on the person's computer receives the
code.
Redirect URI schemes are refused from a list of those the browser or the operating system handles, so a scheme
missing from the list is accepted.

**Potential impact: a person who clicks Allow on a page they did not start gives the registering party an access
token and a 30-day refresh chain as themselves.**

## A script on the application's pages can open the consent page and click Allow

The application's pages and nauth's Allow page have the same origin.
nauth refuses the page and its form to a script's `fetch`, which the browser marks with `Sec-Fetch-Mode` and
`Sec-Fetch-Dest`.
A script can still open the page in a new window, which is a page load, and then read and submit the form in that
window, because the browser lets a page script a window of its own origin.
A browser that sends neither header is not checked.
The script registers the client itself, with its own redirect URI.
Signing out does not end the grant.

**Potential impact: a cross-site scripting bug in the application gives the attacker an access token and a refresh
chain as the person, which last after the person signs out and until an admin revokes them.**

## A cross-origin request is refused only when the browser labels it

A request signed in by the session cookie is refused when it could change something (any method but `GET`, `HEAD`
and `OPTIONS`, or a WebSocket) and `Sec-Fetch-Site` or `Origin` says it came from another origin.
A request with neither header is passed, because a client that is not a browser sends neither.
Current browsers send `Origin` with every cross-origin `POST` and WebSocket handshake; an old browser, or an
intermediary that removes both headers, does not.
A `GET` is not checked: `SameSite=Lax` sends the cookie with a link or a redirect from any site, so an application
that changes something on `GET` can be driven by a page on another site.

**Potential impact: a page on a sibling subdomain acts on the application as the signed-in person from a browser that
sends neither header, and a page on any site makes the application's `GET` requests as that person.**

## Anyone who has an invitation's link can use it

An invitation is not for one person or address.
Whoever gets the link, from a forwarded message or a shared screen, becomes a user while it has a use left and has not
expired, with any Google or GitHub account that has a verified address.
The link's secret is in the query of a URL, so the browser's history has it.
nauth asks such a user for no Workspace domain or GitHub organization, then or later.
An admin sees who joined in `nauth invitations list`, by id.

**Potential impact: someone who sees the link before the intended person uses it becomes a user, until an admin notices
and removes them.**

## An email address does not say who a person is

nauth finds a user by the id of their account, and gives the application the address that the provider last reported as
verified.
Google reports as verified an address that is not its own once the person has confirmed it, and does not say when the
address is given to someone else.
GitHub does the same for every address.

**Potential impact: an application that decides by `email`, or by its domain, and not by `sub`, gives access to someone
who has lost that address, or to another user with the same one.**

## A person who leaves keeps access until the next check

nauth asks Google or GitHub about a person again only once their last confirmation is older than `lifetimes.recheck`
(5 minutes), and only when one of their keys is used.
While a provider gives no answer, the keys work until `lifetimes.recheck_limit` (2 hours) after the last
confirmation.
After `nauth reset-secret`, nauth cannot ask about a user until they sign in again.
A person with a user at each provider is two users, and what ends one leaves the other: someone who loses their
Workspace account keeps the user that their GitHub account has.
What Google and GitHub do with a suspended account's tokens is not in their documentation: nauth treats a refused
token as a refusal of the person, and an account whose tokens a provider still honors is not noticed.

**Potential impact: a person whose account is disabled, or who leaves the organization or the Workspace domain, acts
as the user for up to `lifetimes.recheck`, or `lifetimes.recheck_limit` while the provider is unreachable, and
without limit if nauth holds no provider tokens for them.**

## A provider's refusal can be wrong

nauth deletes everything a person holds when their provider refuses them.
GitHub does not list an organization for a token that lacks a current SAML single sign-on authorization for it, or
when the organization restricts OAuth apps and has not approved nauth's.
A person who withdraws nauth's access at Google or GitHub, or whose new primary GitHub address is not verified yet, is
refused in the same way.
GitHub accepts a refresh token once.
nauth loses the new tokens when it gets no answer to a refresh that GitHub did carry out, or when an instance stops
between using a refresh token and writing the new ones to the store.

**Potential impact: a current member loses their sessions, tokens and OAuth grants, and has to sign in and
create the tokens again.**

## The store holds provider tokens

Each user's record holds the provider's tokens from their sign-in, encrypted with AES-256-GCM-SIV under a key derived
from `NAUTH_SECRET`.
Google's refresh token gets ID tokens for nauth's client and nothing else.
GitHub's access token reads the person's profile and email addresses, and their organization memberships with
`read_orgs = "all"`.

**Potential impact: someone with the store's contents and `NAUTH_SECRET`, who can already forge any credential for
the site, can also read those details at GitHub until the person withdraws nauth's access.**

## An admin key is a file that does not expire

`nauth admins add` writes the admin's private key to `.nauth_key.json`, not encrypted and readable by its owner.
The default is the working directory.
The application that `nauth serve` starts there runs as the same user and can read the file, and one that serves its
own directory could publish it.
It works until `nauth admins remove`.
The holder can create a token without an expiry for any user, and an invitation, with which 100 people can join whatever
`signup.mode` says.
They can also delete every user.
Removing the admin does not revoke the tokens, links and invitations it made, whose records name it, nor the users who
joined.
What an admin did is recorded only when nauth exports traces.

**Potential impact: someone who copies the file acts as every user toward the application, and keeps what access they
made for themselves after the admin is removed.**

## Two names can look the same in the CLI's tables

The CLI replaces the characters that a terminal acts on in names, ids and the answers of a server.
It does print some that are invisible and that a terminal ignores, such as U+00AD and U+3164.

**Potential impact: an admin who reads a list takes one OAuth client for another with the same visible name.**

## An admin's JWT can be used again until it expires

An admin signs a JWT for each request to the admin API.
nauth does not record it, and accepts it for up to 60 seconds, and 30 more for the difference between the clocks.
The JWT names neither the method nor the path of the request.

**Potential impact: someone who reads the headers of an admin's request, such as in the log of a proxy, can make any
request that the admin may make until the JWT expires.**

## Admin requests have no capacity of their own

A request to the admin API counts towards `limits.concurrency` like any other.
While other clients fill it, as [described above](#a-client-that-reads-a-response-slowly-holds-a-concurrency-permit), an
admin gets a 503 too.
`nauth admins` works on the store and is not affected, but it cannot deactivate a user or revoke a token.

**Potential impact: a user cannot be deactivated, or a credential revoked, until nauth is restarted or the slow
connections end.**

## An application that creates links holds a full admin key

An admin is either `read-write` or `read-only`, so an application that creates links or invitations needs a `read-write`
key.
With it the application can also create tokens that do not expire for any user, delete users and rotate the signing
keys.

**Potential impact: a leaked key of such an application lets its holder act as every user, and lock everyone out.**

## Sign-ins are recorded with the browser and address

A session's record has the first 200 characters of the `User-Agent` header and the IP address of the sign-in, until the
session is ended or the user signs in again after it has expired.
nauth has no setting to leave them out.

**Potential impact: anyone who can read the store, and every admin, sees from where and with which browser each person
signed in.**

## Revocation reaches other instances after the cache window

Each instance caches a record for `lifetimes.cache` (30 s).
A credential that is revoked, or a user that is deactivated, on one instance stays valid on the others until their
copy expires.
An admin that `nauth admins remove` deletes stays valid for that time on every instance that has a copy of its record.
Issuing an authorization code reads the store itself, so no new grant starts in a revoked session.
Open streams and WebSockets are rechecked once a minute.

**Potential impact: a revoked credential works for up to `lifetimes.cache` longer, and an open stream for up to a
minute more.**

## A user can make their deactivation fail

Deactivating a user is a write to their record on the condition that nobody else has written it meanwhile, and each
sign-in and sign-out of the user is such a write.
nauth tries the deactivation eight times within about two seconds, and then answers with a conflict.
A user who signs in and out again and again for that long, which a script with several sessions can do, keeps their
access until an admin tries again.
Removing the user has no such condition, and cannot be made to fail.

**Potential impact: a user whom an admin deactivates keeps their access for as long as they keep writing their own
record, until the admin removes them instead.**

## A late removal removes a user who has just joined again

Removing a user writes their record whatever it holds then.
When two removals of one user overlap, and the person joins again in between, the later write removes the new user
too.
nauth sends that write to the store once, so a write that the store applied without answering is not applied again
later.
They can join again, and need another use of an invitation unless `signup.mode` admits them.
Nobody gets access by this.

**Potential impact: a person who joins again while a second removal of their earlier user is under way is removed
again, and may need a new invitation.**

## Refresh token chains have no absolute lifetime

Each use of a refresh token issues a new one valid for `lifetimes.refresh_token` (30 days).
A client that refreshes at least that often keeps access until the user is deactivated or
the grant is revoked.

**Potential impact: access granted once to a client, including one a person allowed by mistake, lasts indefinitely
if nobody revokes it.**

## A directory store depends on file locks

A `file://` store has no update-if-unchanged.
nauth locks the file `.lock` in the directory for each update, overwrite and deletion, and an update compares the record
with the one it read before it writes.
A network file system that does not pass locks on to the other machines, or a program that writes to the directory
without the lock, can change the record between the two.

**Potential impact: on such a file system, a deletion or deactivation made by one instance at the same moment as another
instance's write to the record may not take effect.**

## The conditional-write check at start is sequential

`nauth serve` and `nauth check` refuse a store that accepts a second create or a stale update.
The check makes its writes one after another, so it does not detect a backend whose conditions hold in sequence but
not under concurrent writes.
S3, GCS through `gs://` and Azure enforce them; other S3-compatible services have not been tested.

**Potential impact: on such a backend, a code or refresh token could be exchanged twice, and an invitation could
admit more people than it has uses.**

## Responses the application marks public are cached as it says

nauth adds `Cache-Control: private` to a response for a signed-in request only when the application set no
`Cache-Control`.
A response the application marks `public` passes through unchanged for a session or a token, and a shared cache in
front may serve it to people who are not signed in.
The same goes for `CDN-Cache-Control` and the other headers that a CDN reads in place of `Cache-Control`.
nauth keeps a link's response out of shared caches whatever the application sets, except in a CDN that reads a header
nauth does not know or that is configured to ignore `Cache-Control`.

**Potential impact: with a CDN in front, a private page that the application marks cacheable is served to anyone who
asks for the same URL.**

## Path checks cover the decodings nauth knows of

nauth refuses a path with a dot segment or an encoded separator, encoded once or twice, and a path that is not UTF-8
once decoded.
It does not model an upstream that decodes three times, that normalizes Unicode before routing (a fullwidth `．` or
`／`), or that trims trailing dots and spaces from a segment as Windows does.
With such an upstream, a path under an `open:` prefix or a link's prefix could be routed outside it.

An `auth:` entry of `site.access` that comes before a wider `open:` one has more to cover.
It also matches other letter case, percent-encoding once or twice, `;params`, an encoded `?` or `#`, and spaces and
dots at the end of a segment.
With `auth:/account/*` followed by `open:/*`, these are open:

- a second address that the application gives the same page: a rewritten URL, an extension (`/account.json`, which
  `auth:/account*` does match), a script name in front (`/index.php/account`), a framework's data route
  (`/_next/data/<build>/account.json`), or a route that the application takes from the query or from a request
  header
- a path that is percent-encoded three times (`/%252561ccount`)
- letters that only Unicode normalization makes equal: a fullwidth `ａ`, or a letter and a combining accent
- white space other than a space at the end of a segment, such as a no-break space (`/account%C2%A0/x`), and a space
  at the start of one (`/%20account/x`)
- the other names Windows has for a file: an 8.3 short name and a data stream (`/account::$DATA`)

Listing only what is open closes these, because a path that no entry matches needs a credential.
It does not help with an application that chooses the page by the query or a header, because nauth looks only at the
path.
With `open:/`, anyone reaches what the application serves for `/?rest_route=/wp/v2/users` or `/?page=admin`, or runs
the action that a `Next-Action` header names.
A link has the same limit: its key also works with another query on the same path.

**Potential impact: with an upstream that rewrites paths in one of these ways, or that routes on the query or a
header, an anonymous request to an open path reaches a private page.**

## Anyone's Cloudflare account can reach a nauth that is behind Cloudflare

With `upstream.behind_proxy = "cloudflare"` and no `upstream.proxy_addresses`, nauth answers only connections from
Cloudflare's addresses, which all of Cloudflare's customers share.
Someone can point their own Cloudflare zone, or a Worker, at the server.
A Worker can send any `CF-Connecting-IP`, and nauth passes that address to the application.
nauth's sign-in and its check of `Host` still apply.
nauth does not verify the client certificate of Cloudflare's Authenticated Origin Pulls, because it does not serve
HTTPS.

**Potential impact: a request goes around the firewall and rate limits of the site's own Cloudflare account, and the
application reads a client address that the sender chose.**

## nauth cannot check that `behind_proxy` names the right proxy

`upstream.behind_proxy` says which address of which header is the client's, and nauth cannot see a wrong setting:

- `"x-forwarded-for"` sends the application the last address in the header.
  An AWS Application Load Balancer whose `routing.http.xff_header_processing.mode` is `preserve` passes the header on as
  the client sent it, so the client chooses that address.
  The default, `append`, is right.
- `"x-forwarded-for"` with Google Cloud's Application Load Balancer, which adds its own address last, sends the load
  balancer's address for every client.
- `"gcp-application-lb"` with a proxy that adds one address sends the address before it, which the client can choose.

nauth's own decisions do not use the address.

**Potential impact: with a wrong setting, an application that limits, blocks or records by address takes the client's
word for its address, or treats all clients as one.**

## Headers that only a proxy should set are removed from lists

nauth removes `Forwarded`, every `X-Forwarded-*` header, every header whose name has a character other than a
letter, a digit or `-`, and a list of client address, host and method override headers.
Unless `upstream.block_known_headers` is false, it also removes a list of headers that other authenticating proxies,
platforms and frameworks set: who the person is, a client certificate, the client's address, and the path a
framework serves in place of the request's own.
That list was gathered from the documentation of about 70 products and is not complete.
`upstream.block_headers` adds names to it, and `upstream.allow_headers` takes names out of it.
A header in `upstream.allow_headers` is forwarded as the client sent it unless the proxy in front of nauth replaces it
on every request.
A header outside the lists that the application or its framework trusts is forwarded as the client sent it.

**Potential impact: an application that reads such a header takes the client's word for its address, host, method
or path, or for who the person is.**

## `NAUTH_SECRET` is checked for its prefix and length only

nauth requires `NAUTH_SECRET_` and 32 more characters, and does not measure their entropy.
Every id nauth issues carries a 64-bit tag made with a key derived from the secret, and a client id can be had from
the registration endpoint without a credential.
So a guess at a weak secret can be tested offline.
`nauth secret` generates 256 random bits.

**Potential impact: a guessable `NAUTH_SECRET` lets an attacker who also has the store's contents forge any
credential.**

## Recorded bodies can hold secrets

`otel.record_http_bodies` records JSON and form bodies of nauth's requests to other services, and of their responses:
Google, GitHub, the store, the service that gives nauth its store credentials, the server of `pages.favicon`, and
Cloudflare for the list of its addresses.
It is off by default, and does not record the bodies of requests to the application.
nauth masks a JSON or form field only when its name matches the list in `outbound::sensitive`, so a secret in a field
with another name is recorded.

**Potential impact: anyone with access to the traces can read the personal data of the people who sign in, and a secret
that one of these services sends or receives in a field whose name is not in the list.**

## The application can read nauth's secrets

A subprocess gets nauth's environment without the `NAUTH_*` variables, but it runs as the same operating-system
user.
It can read nauth's environment from the operating system and use whatever the machine's cloud identity can.

**Potential impact: an application that an attacker controls can obtain `NAUTH_SECRET` and the object store
credentials.**

## The store holds the HTTPS private key

With `tls.acme`, `tls/state.json` in the store holds the certificate's private key and the key of nauth's account
with the certificate authority, each encrypted with AES-256-GCM under a key derived from `NAUTH_SECRET`.
Every instance needs the private key, so it cannot stay on one machine.
The rest of the object is not authenticated.
Someone who can write to the store can delete the object, or change the certificate or the times in it, so that
nauth serves no usable certificate, or orders certificates until the authority's rate limit refuses the site's name.
They cannot have nauth answer an ACME challenge of their own, because nauth answers only what it encrypted.

**Potential impact: someone with the store's contents and `NAUTH_SECRET` can impersonate the site to anyone whose
traffic they can intercept, until the certificate expires or is revoked. Someone who can write to the store can take
HTTPS down.**

## A request over plain HTTP is redirected after it was sent in the clear

With `tls.acme`, the plain HTTP listener answers with a redirect to the HTTPS site.
The request has already crossed the network by then, with its path and query, which hold the credential when the
URL is a temporary link (`?auth=`).
nauth sends no `Strict-Transport-Security` header, so a browser makes the plain request again the next time it is
given an `http://` URL, and someone on the network path can answer it in nauth's place.
The session cookie is not sent over plain HTTP.

**Potential impact: someone on the network path of a person who follows an `http://` URL of the site reads the
URL, with a link's credential if it has one, and can send the browser to another site.**

## The certificate authority decides who holds the site's name

A certificate authority issues a certificate for the site's name to whoever answers its HTTP request on port 80 of
the address the name resolves to.
nauth does not publish or check CAA records, and does not watch certificate transparency logs.
[`docs.md`](docs.md) shows the CAA record that limits issuance to nauth's account; only the owner of the DNS zone can add
it.
Certificate transparency logs also publish the site's host name.

**Potential impact: someone who controls the site's DNS, or the route to its address, for the length of one check
can get a certificate for the site from any authority, with or without nauth.**
