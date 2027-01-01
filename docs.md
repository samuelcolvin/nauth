# nauth documentation

_(this is written by agents and designed primarily to be read by agents)_

nauth is a reverse proxy that signs people in before they reach your application.
It protects one site: browsers sign in with Google or GitHub, and API and MCP clients use bearer tokens or OAuth 2.1.
Each request reaches the application with a signed JWT that says who sent it.

```
browser / MCP client / curl  ->  nauth  ->  your application
                                   |
                                   +-> object store (S3, GCS, Azure or a directory)
```

nauth only authenticates.
Which user may do what is left to the application, which reads the user from the JWT.

## Install

```bash
cargo install nauth
uv tool install nauth          # the same binary, from PyPI
```

## Quick start

```bash
export NAUTH_SECRET=$(nauth secret)          # keep this; it is the root of every key
nauth -c examples/nauth.toml check
nauth -c examples/nauth.toml admins add me   # writes .nauth_key.json, which the next commands use
nauth -c examples/nauth.toml serve
```

Then in another terminal, in the same directory:

```bash
nauth invitations create                     # prints a link; open it to sign in and become a user
nauth users list                             # shows your id, such as github:583231
nauth tokens create github:583231 --name laptop
curl -H "Authorization: Bearer nauth_token_..." http://localhost:8080/api/whoami
```

A person becomes a user only by signing in, so the file needs `[login.google]` or `[login.github]` first: see
[Google and GitHub credentials](#google-and-github-credentials).

`examples/nauth.toml` runs [`examples/server.py`](examples/server.py) as the upstream.
It has a page that shows who is signed in, a public page, a JSON API and an MCP server, and `/api/whoami` returns
the identity it was given.
The upstream can be given on the command line instead, after `--`:

```bash
nauth serve -- uv run server.py              # a command to run
nauth serve --processes 4 -- uv run server.py
nauth serve -- http://127.0.0.1:9000         # an application that is already running
```

Everything after `--` is the upstream, and it is a URL when it starts with `http://` or `https://`.
It replaces `url` or `command` under `[upstream]` in the file, which can then be left out, and `--processes` replaces
`upstream.processes`.
The other settings of `[upstream]`, such as `upstream.websockets` and `upstream.behind_proxy`, are read from the file
either way.

The address to bind can be given there too, with `--listen 127.0.0.1:9000` or `--port 9000` (before the `--`).
`--port`, like `site.port` in the file, binds that port on every address, `0.0.0.0`.
`listen` and `port` together are an error, on the command line and in the file.
If the `PORT` environment variable is set, as container platforms set it, it replaces the port of the file's
address and leaves the host alone. `--listen` and `--port` come before `PORT`.

`nauth serve` and `nauth check` start by printing the setup to stderr: the settings that the file, the command line
or the environment set, with `***` in place of each secret.
`--show-all` prints every setting, with the ones left at their default dimmed.
When the configuration is refused, they print what it sets and then the error.
`check` then tries each part and prints a list on stdout: `✓` for a part that passed, `!` for a warning and `✗` for
a failure.
A part that fails does not stop the ones after it, except that nothing is tried without system certificates, and
`check` exits 1 if any failed:

- the store, by writing to it, which tests the credentials and that it enforces conditional writes.
  With no `NAUTH_STORE_*` variable, an `s3://`, `gs://` or `az://` store is tried with the credentials of the machine,
  as `serve` does. No answer within 30 seconds is a failure;
- the client id and secret of Google and GitHub, when they are configured, by sending the provider an authorization
  code that it never issued: a provider that accepts the client answers that the code is wrong.
  A provider that gives no answer, or another one, is a failure too.
  The callback URL is printed and not tested, and neither is anything that a provider decides at a sign-in, such as
  the consent screen or an organization's approval of the app;
- `pages.favicon`, when it is a URL, by fetching it;
- the upstream, given the same way as to `serve`: a URL must answer a request, with any status, and a command's
  program must exist and be executable. No upstream at all is a warning.

A warning leaves the exit code at 0.
`serve` also records it on the `nauth launch` span, which covers the start up to the first request.

## What the application receives

Each authenticated request has a `Nauth-Jwt-Assertion` header holding an RS256 JWT (RFC 9068, `typ: at+jwt`):

```json
{
  "iss": "https://app.example.com",
  "aud": "https://app.example.com",
  "sub": "github:583231",
  "exp": 1798000060,
  "client_id": "nauth-session",
  "email": "ada@example.com",
  "email_verified": true,
  "name": "Ada Lovelace",
  "nauth_via": "session"
}
```

- `sub` is the user's id: `github:` or `google:` and the permanent id of their account at that provider.
  It never changes, and no other person gets it, so the application must identify people by `sub` alone.
  One person who signs in with Google and with GitHub is two users.
  Every JWT names a user: a token or an app acts for one, and nauth has no accounts for machines.
- `email` is information for people to read.
  It is the address that the provider last gave as verified. It can change, and two users can have the same one.
  Do not decide what someone may do by the domain of `email`: a GitHub account can have an address in your domain long
  after its owner has left.
- `client_id` is the app's for an OAuth access token, and `nauth-session`, `nauth-token` or `nauth-link` otherwise.
- `nauth_via` is `session`, `token`, `oauth` or `link`. `nauth_link` holds a temporary link's JSON.
- `github_orgs` is there only with `read_orgs` set to `"all"` or `"public"` in `[login.github]`, for a user who has
  signed in with GitHub since: the names, in lower case, of the organizations nauth read at their last GitHub
  sign-in.
- The JWT lasts for `lifetimes.identity_jwt`, 60 seconds by default.
- On an open path (`site.access`) with no credential the header is absent.

The application must verify the JWT: RS256 only, the key from `https://<site>/.well-known/jwks.json` matching the
header's `kid`, `iss` and `aud` equal to the site URL, and `exp` in the future.
When nauth runs the application, it sets `NAUTH_JWKS_URL` (on loopback, and plain HTTP) and `NAUTH_ISSUER`.
`verify` in [`examples/server.py`](examples/server.py) and [`examples/typescript/app.ts`](examples/typescript/app.ts)
do this.
The application should listen on loopback only (the examples bind `127.0.0.1`), and treat a request with no JWT as
anonymous: anything that reaches it some other way carries no identity.
A response to a request with a credential gets `Cache-Control: private` unless the application set `Cache-Control`
itself, so a shared cache in front does not keep one person's page for others.
A link's response gets `private`, or `no-store` if the application's value has that word, unless the value already
keeps it out of shared caches: the key is in the URL, so a copy in a shared cache would be served after the link
expires.
`private="set-cookie"` does not keep it out, and neither does `no-store` with `must-understand`.
A response that clears a stale session cookie gets `Cache-Control: no-store`.
From each of these responses nauth removes the headers that a CDN reads in place of `Cache-Control`:
`CDN-Cache-Control`, the same with a vendor's name in front (`Cloudflare-CDN-Cache-Control`), `Surrogate-Control` and
`X-Accel-Expires`.
They stay on a response whose `Cache-Control` the application set, unless the request had a link.

Before forwarding, nauth removes `Authorization`, `Expect`, `Proxy`, any client-sent `Nauth-Jwt-Assertion`, the `auth`
query parameter, its own cookies, hop-by-hop headers and every `X-Forwarded-*` and `Forwarded` header.
It also removes every header whose name has a character other than a letter, a digit or `-` (CGI-style servers read
`X_Forwarded_For` as `X-Forwarded-For`, and PHP reads `X.Forwarded.For` as that too), and the headers some
frameworks take in place of the request's own client address, host, path or method.
The client address headers are `X-Real-IP`, `X-Client-IP`, `Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
`X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `X-Forwarded` and `Forwarded-For`.
The host headers are `X-Host`, `X-Original-Host` and `X-HTTP-Host-Override`.
The path and method headers are `X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`, `X-Original-Method`,
`X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`.
A `_method` parameter in a query or form is the application's to refuse.

By default nauth also removes headers that an application may trust because another proxy, a platform or its own
framework sets them.
They say who the person is according to another authenticating proxy (`Remote-User`, `X-Auth-Request-Email`,
`Cf-Access-Jwt-Assertion`), carry a client certificate, give the client's address, scheme or location as a platform
saw it, or are read by a framework in place of the request's own path or to skip its middleware (`X-Astro-Path`,
`X-Script-Name`, `X-Middleware-Subrequest`).

**This list is a best effort and is not complete.**
It has the names found in the documentation of the about 70 products we read.
The header of a product we did not read is forwarded as the client sent it, so do not rely on the list: the
application must take who the person is from `Nauth-Jwt-Assertion` and from no other header.
A name that ends in `*` stands for every header whose name starts with the text before it.

<!-- known headers -->

```text
remote-user remote-groups remote-name remote-email remote-role remote-sub x-remote-user x-remote-group x-user
x-userinfo x-id-token x-jwt-assertion x-auth-user x-auth-userid x-auth-username x-auth-email x-auth-name
x-auth-given-name x-auth-family-name x-auth-groups x-auth-roles x-auth-subject x-auth-expiresin
x-authenticated-user x-authenticated-userid x-authenticated-scope x-credential-identifier x-anonymous-consumer
x-endpoint-api-userinfo x-apigateway-api-userinfo teleport-jwt-assertion x-goog-iap-jwt-assertion client-cert
client-cert-chain x-arr-clientcert
cf-connecting-ip true-client-ip cf-connecting-ipv6 cf-pseudo-ipv4 cf-visitor cf-ipcountry cf-worker fly-client-ip
fly-forwarded-port cloudfront-forwarded-proto x-arr-ssl x-appservice-proto
x-script-name x-scheme x-url-scheme x-waws-unencoded-url x-sendfile-type x-accel-mapping x-matched-path
x-now-route-matches x-middleware-subrequest x-middleware-subrequest-id x-middleware-invoke
x-middleware-rewrite x-middleware-redirect x-middleware-next x-middleware-override-headers
x-middleware-set-cookie x-middleware-skip x-react-router-prerender-data x-react-router-spa-mode
x-auth-request-* x-authentik-* x-pomerium-* x-vouch-* x-webauth-* cf-access-* cf-client-cert-* cf-cert-*
x-goog-authenticated-user-* x-amzn-oidc-* x-amzn-ava-* x-amzn-mtls-* x-ms-client-principal* x-ms-token-*
ms-aspnetcore-* tailscale-* x-consumer-* x-remote-extra-* x-appengine-* cloudfront-viewer-* x-azure-* x-vercel-*
x-nf-* ssl-client-* x-ssl-client-* x-client-cert* x-envoy-* l5d-* x-astro-* x-invoke-*
```

Three settings under `[upstream]` change what is removed.
nauth removes `X-Forwarded-*`, `Forwarded`, the names with a character other than a letter, a digit or `-`, and the
client address, host, path and method headers whatever the three settings are.
In `allow_headers` and `block_headers` an entry is a whole name, or the start of one and a `*` for every header whose
name starts with that text, in any letter case.
A `*` is allowed only at the end, and not alone.

- `allow_headers = ["cf-connecting-ip", "cf-visitor", "cf-access-*"]` forwards those headers of the list above.
  Use it when nauth runs behind the proxy or platform that sets them.
  For the client's address, use [`behind_proxy`](#behind-another-proxy).
  That proxy must replace the header on every request, and no client may reach nauth except through it: otherwise
  the application reads what a client sent.
  nauth refuses an entry that is not in the list above or within one of its families, so `x-real-ip` and
  `x-forwarded-for` cannot be allowed.
- `block_known_headers = false` forwards every header in the list above.
- `block_headers = ["x-tenant-id", "x-acme-*"]` removes more headers.
  Use it for a header that your application trusts and the list does not have.
  It removes a name that `allow_headers` has too.
  nauth refuses `host`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `nauth-jwt-assertion` and
  `traceparent`, which it sets itself after removing the client's.

It then sets `X-Forwarded-Proto` and `X-Forwarded-Host` from `site.url`, `X-Forwarded-For` to the connection's
address or the one that [the proxy in front of nauth](#behind-another-proxy) gives, and `traceparent`.
The upstream cannot set a cookie named `__Host-nauth*`, nor one with no name whose value starts with that.

### Behind another proxy

Behind a CDN or a load balancer every connection comes from that proxy, so `X-Forwarded-For` would have the proxy's
address for every client.
`behind_proxy` under `[upstream]` names the header that has the client's address, and is off by default:

```toml
[upstream]
behind_proxy = "cloudflare"
```

```toml
[upstream]
behind_proxy = "x-forwarded-for"
proxy_addresses = ["10.0.0.0/8"]       # where the load balancer connects from: addresses and ranges
```

- `"cloudflare"` takes the address from `CF-Connecting-IP`, and forwards `CF-Connecting-IP` and `CF-Visitor`, which
  Cloudflare sets on every request.
  The other headers of Cloudflare are still removed by default, because they depend on a setting there.
  Once `CF-IPCountry` is turned on in Cloudflare, for example, `allow_headers = ["cf-ipcountry"]` forwards it.
- `"gcp-application-lb"` takes the address before the last in `X-Forwarded-For`, because Google Cloud's Application Load
  Balancers, external and internal, add the client's address and then their own.
  `proxy_addresses` needs the ranges that Google
  [documents](https://docs.cloud.google.com/load-balancing/docs/firewall-rules) for the kind of load balancer.
  For a global external one that connects over IPv4 they are `35.191.0.0/16` and `130.211.0.0/22`, and for a regional
  or internal one your proxy-only subnet.
  Health checks of a regional or internal one can come from `35.191.0.0/16` too, and get a 403 if it is not listed.
- `"x-forwarded-for"` takes the last address in `X-Forwarded-For`.
  Use it for a proxy that adds the client's address at the end of the header or replaces the header with it, such as an
  AWS Application Load Balancer with its default settings.
  Do not use it with that load balancer's `routing.http.xff_header_processing.mode` set to `preserve`, which passes on
  what the client sent.
  With two proxies in front, the last address is that of the first proxy.

A client can send addresses in `X-Forwarded-For` too, which come before those that the proxy adds.

The application gets that one address in `X-Forwarded-For`.
It gets the address of the connection instead if the header is missing or its value is not an address, if
`CF-Connecting-IP` is there twice, or if, with `"gcp-application-lb"`, the last line of the header does not end with two
addresses.
In these cases, with `"cloudflare"`, nauth also removes `CF-Connecting-IP`.

With `behind_proxy` nauth answers only the proxy.
A connection from any address but those in `proxy_addresses`, or Cloudflare's ranges when that is not set, gets a 403.
So nobody can send these headers to nauth directly, or go around the proxy's firewall and rate limits.
The one exception is a `GET` of the JWKS from this machine, which the application that nauth runs needs.
The refused address is in nauth's trace.
Two kinds of request that do not come through the proxy are refused too:

- a health check that connects to nauth directly, unless it is from one of those addresses;
- a request from the application to nauth's own endpoints on loopback: send it to `site.url`, or add `127.0.0.1` to
  `proxy_addresses`.

With `"cloudflare"` and no `proxy_addresses`, `serve` reads the ranges from
[`cloudflare.com/ips-v4`](https://www.cloudflare.com/ips-v4) and [`ips-v6`](https://www.cloudflare.com/ips-v6) when it
starts, and exits with an error if it cannot.
nauth reads them only then: if Cloudflare adds a range, requests from it get a 403 until nauth is restarted.
`nauth check` does not read them.
Set `proxy_addresses`, which replaces Cloudflare's ranges, if the connection is not from Cloudflare itself:

- with Cloudflare Tunnel it is from `cloudflared`, on your own machine or network;
- with a load balancer between Cloudflare and nauth it is from the load balancer.
  Let the load balancer accept only Cloudflare's addresses, or a client can send it any `CF-Connecting-IP`.

**The check shows that a request came through Cloudflare, and not that it came through your account.**
Anyone can point their own Cloudflare zone at your server, which goes around your firewall rules, and a Worker of
theirs can send any `CF-Connecting-IP`.
nauth's sign-in still applies to those requests.
To close this, use Cloudflare Tunnel, or a proxy in front of nauth that verifies a client certificate of your own
([Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)).
Until then do not use the address to decide who may do what.

## Credentials

| How it is sent           | Kind               | Created by                                     |
| ------------------------ | ------------------ | ---------------------------------------------- |
| `__Host-nauth` cookie    | session            | signing in with Google or GitHub               |
| `Authorization: Bearer`  | token              | `nauth tokens create`, or the admin API        |
| `Authorization: Bearer`  | OAuth access token | the OAuth flow (MCP clients)                   |
| `?auth=` query parameter | link               | `nauth tokens create --link`, or the admin API |

Each of them acts as one user.
None works for the [admin API](#the-admin-api), and an admin's key does not work for the application.

Every key has the form `nauth_<kind>_<id><secret>`.
After the kind a key is letters and digits only.
The last 43 are the secret, which is 256 random bits, and the 32 before them are the key's own id.
In a session the same 22 characters that name the user's record come first, and in an OAuth access token, refresh token or code the id
of its grant, which is 32.
`nauth secret` prints `NAUTH_SECRET_` and a value of the same form as the secret.
The store holds an HMAC of the secret, keyed from `NAUTH_SECRET`: for a session in the user's record
(`users/<key>.json`), for the keys of an OAuth grant in the grant's (`grants/<id>.json`), for a token or a link in
a record of its own (`tokens/<id>.json`), and for an [invitation](#invitations) in `invitations/<id>.json`.
The `<key>` of a user is 22 letters and digits of a hash of their id, which does not depend on `NAUTH_SECRET`.
A user has at most 100 sessions and a grant at most 10 access tokens; one more ends the oldest.
Someone who can read the store gets no usable key.
Someone who can write it cannot make a key, nor publish a signing key (the JWKS is made from the private keys, which
are encrypted under `NAUTH_SECRET`), but can change who has access: records are not signed, so they could change a
token's owner, add a user, or add an admin.
Give write access to the store only to what you would let administer nauth.
The id ends in a tag, an HMAC of the kind, the user or grant, and the id's random part, also keyed from
`NAUTH_SECRET`.
The tag of a refresh token covers its secret too, so a used one is recognized though its hash is no longer stored.
nauth checks the tag before reading the store, so an id it did not issue costs no store request.
The ids of OAuth apps and of admins carry the same tag.
Each place accepts only its own kinds: a link does not work as a bearer token, and a token does not work in a URL.

A session's record says how it was made: the provider, the `User-Agent` header (its first 200 characters) and the IP
address of the browser.
Behind a proxy that `upstream.behind_proxy` does not name, the address is the proxy's.
Those are personal data, which anyone who can read the store and every admin can see.
They are deleted with the session: when it is ended, or at the user's next sign-in after it has expired.

A credential that is present but invalid gets 401, on open paths too.
The one exception is a stale session cookie, which is cleared and treated as absent.
A token, an OAuth access token or a link gets 503 with `Retry-After` when nauth cannot check it, because the store
fails or the person's sign-in provider has given no answer for `lifetimes.recheck_limit`.
With no credential, a private path gets a 302 to the sign-in page for a browser page load
(a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`).
Anything else, such as a `fetch`, an XHR, a stylesheet, an image, a script, an `<iframe>` or a client that is not a
browser, gets a plain text 401 whose body is `pages.unauthorized_message`.
With `login_page = false` a browser page load gets a 401 too, see [below](#a-site-with-no-sign-in-page).
nauth's plain text responses have `X-Content-Type-Options: nosniff`, so a browser does not read the text as HTML.
The 401 has `WWW-Authenticate: Bearer resource_metadata=...`, which starts an MCP client's OAuth flow.

nauth has no rate limits: put them in the load balancer or CDN, which sees the client's address.
Let it limit connections per client too: nauth closes an idle HTTP/1 connection after `limits.header_timeout`
(10 s), but an idle HTTP/2 connection whose client answers pings stays open.
The number of clients that dynamic registration may create is capped at 10,000 (`registered_clients` under
`[limits]`), and a registered client that gets no token within a day is deleted.

At most `limits.concurrency` requests (1000) are in flight at once, and further ones get a 503.
A request counts until the last part of its response body is ready to send and its own body has ended, and an open
WebSocket counts until it closes.
An application can answer before it has read the whole request body: the client may go on sending, and the request
counts until it is done.
A request to one of nauth's own endpoints may have a body of at most 64 KiB, which must arrive within
`limits.header_timeout`; the admin API checks who is calling before it reads the body.
nauth does not time out a client that reads a response from the application slowly or not at all: that request
counts until the connection closes, so let the load balancer limit it.

Streaming responses (server-sent events) pass through unbuffered.
WebSockets pass through only with `websockets = true` under `[upstream]`; without it a WebSocket upgrade gets a 403
and the application is not asked.
After the upstream switches protocol nauth sees nothing more of what is sent, so the setting is off by default, and
only a WebSocket upgrade (a `GET` with no body, over HTTP/1.1) is ever passed on.
Any other `Upgrade`, such as `h2c`, is removed and the request goes on as a plain one.
A `CONNECT` request gets a 405 on every version of HTTP: its target is an address and not a path, so the
application would get a request with no path, whatever path nauth had checked.
A `TRACE` request gets a 405 too: an application that implements it answers with the request it received, which
holds the identity JWT and the application's `HttpOnly` cookies.
A request signed in by the session cookie that could change something (any method but `GET`, `HEAD` and `OPTIONS`,
and any WebSocket) is refused when the browser says it came from another origin (`Sec-Fetch-Site` or `Origin`).
`SameSite=Lax` alone lets a page on a sibling subdomain post a form with the cookie.
So a page on another host cannot call the application with nauth's cookie, even with CORS allowing it; use a token.
A request body that stops arriving for `limits.idle_timeout` (60 s) is ended.
nauth rechecks the credential once a minute during an upload, a streamed response and a WebSocket, and ends them once it
is revoked or has expired, or when nauth cannot check it because the store fails or the sign-in provider has given no
answer for `lifetimes.recheck_limit`.

nauth keeps an idle connection to the application for `limits.upstream_idle_timeout` (1 s), to send the next request on.
Set it shorter than the time after which the application closes an idle connection, which is 5 seconds in uvicorn and 2
in gunicorn by default.
When the application closes a connection just as nauth sends a request on it, the client gets a 502.
nauth does not send the request again, because the application may have handled it.

The store must give nauth the records for one check of a credential within `limits.store_timeout` (10 s), which covers
all of them together and every retry.
When it does not, the request is refused and the credential is kept.
The limit is only for reading: nauth waits for a write that it has started, because the store may carry the write out
after nauth has given up.

## Signing in

`[signup] mode` sets who may sign in:

- `invite`: only people with an [invitation](#invitations), and users who joined by one.
- `organizations`: also members of your organizations, who get a user at their first sign-in.
  That is a Google sign-in whose Workspace domain (`hd`) is in `signup.google_domains`, or a GitHub sign-in by a member
  of an organization in `signup.github_orgs`.
  At least one of the two lists must be set.
  `google_domains` is only for Google sign-ins, whose address must be in the Workspace domain too, and `github_orgs` only
  for GitHub sign-ins.
  So a member of one of the GitHub organizations is admitted whatever their address, also one in `google_domains`.
  A subdomain counts as another domain.
- `open`: anyone with a verified email.

A user whom this rule admitted must pass it again at every sign-in, with the `signup` settings then in force.
So a person who leaves the organization or the Workspace domain is refused the next time they sign in, as is every
such user once `mode` is `invite`.

An invitation admits people in every mode.
A user who joined by one is never asked for the rule, whatever their address and organizations: their provider only has
to confirm the account, with a verified address.
So leaving an organization does not end their access: deactivate or remove them, unless the provider refuses the
account itself.

A user belongs to one provider, and nauth finds them by the permanent id of their account there.
Changing the username or the address at the provider changes nothing about who they are: nauth takes the new address at
the next sign-in or check.

### Invitations

An invitation is a secret link.
**Anyone who opens it and signs in becomes a user**, with Google or GitHub as they choose, until it expires or its uses
run out.
It is not for one address, so send it as you would a password.

```bash
nauth invitations create                          # one person, within 7 days
nauth invitations create --uses 20 --expires 12h
nauth invitations list                            # the uses, the expiry, who created it, and the ids of who joined
nauth invitations revoke ID
```

- `--uses` is how many people it lets in, from 1 to 100.
  To let in more, set `mode` to `organizations` or `open`.
- `--expires` is how long it works, and has no upper limit.
- Opening the link uses nothing up, because mail scanners and previews open links too.
  A use is taken when the provider has confirmed the person and only the invitation admits them.
  Someone who is a user already, or whom the rule of `signup.mode` admits, takes none.
- A user whom the rule admitted once and admits no more can come back with an invitation, which takes a use.
  From then on they count as invited.
- A deactivated user stays refused with an invitation.
  A person whose user was removed can join again with an invitation that has a use left, unless you revoke it.
  The use that admitted them before does not count again.
- A person whose sign-in stopped after it took a use goes on with that use at their next sign-in.
  That use does not count any more once their user was created by `signup.mode`, removed, deactivated, or refused by
  the provider in between.
- Revoking an invitation does not remove the users whom it admitted: use `nauth users remove`.
- The page for an invitation that is expired, used up, revoked or unknown is the same, and does not say which it is.
- When many people use one link at the same moment, their writes to its record wait for each other, for at most 10
  seconds.
  A person who does not get a turn sees a page that says to open the link again, which has cost no second use.
  Google Cloud Storage accepts about one write a second to one object, so there about 10 people can join at once.
- nauth deletes the record of an expired invitation within about two days, and with it the list of who joined by it.
  [Traces](#traces) have an event for each user whom an invitation admitted, with both ids.

### Asking the provider again

A sign-in is not the only time nauth asks.
It keeps the provider's tokens from each sign-in, encrypted in the user's record: Google's refresh token, and GitHub's
access token with its refresh token when the GitHub app's tokens expire.
Once a person's last confirmation is older than `lifetimes.recheck` (5 minutes), the next request with any of their
keys makes nauth ask the provider again.
That covers the session cookie, tokens, OAuth access and refresh tokens, and links.

- Google: nauth uses the refresh token and reads the ID token that comes back.
- GitHub: nauth reads the account's primary email and organizations again, as at sign-in, and the identity JWT then
  lists the organizations it read.
  GitHub accepts a refresh token once, so an instance first marks the user's record with a conditional write, and
  the others leave the token alone for five minutes.

The answer must be about the same account and give its address as verified, and a user whom `signup.mode` admitted must
still pass it.
What happens next depends on the answer:

- The provider confirms the person: their keys work for another `lifetimes.recheck`.
- The provider refuses the token, as Google does for a disabled account and for one that has withdrawn nauth's
  access, or its answer no longer passes: nauth ends every session, token, link and OAuth grant the person holds,
  with one write to their record.
  None of them works again, also after the person has signed in again.
  nauth then deletes their records, and the daily sweep deletes the ones that a store error left.
  A token made for them afterwards does not work until they sign in again.
- The provider gives no answer (it cannot be reached, limits the rate, or answers with a status that says nothing about
  the person, such as a 5xx): nothing changes while the last confirmation is younger than `lifetimes.recheck_limit`
  (2 hours).
  After that the person's keys are refused and kept, and they work again at the provider's next confirmation.
  A browser keeps its session cookie meanwhile, as it does when nauth cannot read the store.
  The OAuth token endpoint then answers 503 `temporarily_unavailable` and leaves the client's code or refresh token
  unused, so the client can send it again.

An instance keeps confirmations in memory, and writes one to the user's record when the one there is older than half of
`lifetimes.recheck_limit`.
So each instance asks the provider for itself, and after a restart nauth can count up to that much of the limit as
already passed.

After `nauth reset-secret` nauth has no provider tokens, so it does not ask about a user until they sign in again.

Google gives a refresh token only the first time a person allows an application.
When a sign-in brings none and nauth holds none that works, nauth sends the person to Google once more with
`prompt=consent`, and Google asks them to allow nauth again.
If a sign-in method is removed from the configuration, its users are refused after `lifetimes.recheck_limit`.
With the other method the same people are other users.

Every Google sign-in shows Google's account chooser, because nauth sends `prompt=select_account`.
With `select_account = false` in `[login.google]`, Google asks nothing of a person who has one Google account in
the browser and has signed in to the site before.
The chooser is how a person who was refused picks another account, and how sign-out on a shared computer stops the
next click from signing the same person in.
`read_orgs` in `[login.github]` says which of the person's organizations nauth reads at every GitHub sign-in:

- `"off"`, the default: none.
- `"all"`: every organization the person is an active member of.
  nauth asks for the `read:org` scope, and GitHub's consent page then says the application can read organization and
  team membership and private project boards. GitHub has no narrower scope.
- `"public"`: only the organizations where the person has made their membership public.
  nauth asks for no further scope.
  A membership is private until the member changes it on the organization's People page, so each member has to do
  that before `signup.github_orgs` admits them.

nauth keeps the names in lower case on the user, and the identity JWT lists them as `github_orgs`.
`signup.github_orgs` needs `"all"` or `"public"`.
The list is as old as nauth's last answer from GitHub about the person, which is at most `lifetimes.recheck` while
they use the site (see "Asking the provider again").
The JWT has no list for a person whose only GitHub sign-in was refused.
While GitHub gives no answer, the identity JWT has the list until `lifetimes.recheck_limit` after the last one, and then
none.
A sign-in fails when GitHub does not return the organizations, or returns 1000 or more.
With `"all"`, GitHub lists an organization that restricts OAuth apps only once an owner has approved the app, so
its members are refused until then.

A person whom GitHub shows in none of `signup.github_orgs` gets a page that says so, with a link to change it.
With `"all"` the link opens the application's page in their GitHub settings, where they can click "Grant" next to the
organization: GitHub offers that during sign-in only until the person has authorized the application.
With `"public"` it opens the list of their organizations.
The page does not name the organizations that may sign in unless `show_organizations = true` in `[signup]`, which shows
them to anyone with a GitHub account.

Sessions last 30 days by default and end at `POST /auth/logout`, sent from one of the site's own pages.
nauth answers that request with a redirect to the sign-in page, which says that the person has signed out.
If the store fails, nauth answers 503 with a page that says the person is still signed in, and the browser keeps the
cookie.
After a sign-in the browser goes back to the page it asked for, or to `/` when that address, about 2,700 characters or
more, does not fit in the sign-in cookie.

### Google and GitHub credentials

Each provider needs an OAuth client that you register in its web console.
Neither `gcloud` nor `gh` can create one: `gcloud iam oauth-clients` makes Workforce Identity Federation clients,
which cannot sign in a Google account.

For Google:

1. Open <https://console.cloud.google.com/auth/clients> in the project that will own the client, and configure the
   consent screen if the console asks.
   The "Internal" audience admits only accounts of your Workspace organization.
2. Create a client of type "Web application".
3. Add the authorized redirect URI `https://<site>/auth/login/google/callback`.
4. Copy the client ID and the client secret.

nauth requests the scopes `openid email profile`, which need no verification by Google.

For GitHub:

1. Open <https://github.com/settings/developers>, or "Developer settings" then "OAuth Apps" in an organization's
   settings, and choose "New OAuth App".
2. Set the homepage URL to the site and the authorization callback URL to
   `https://<site>/auth/login/github/callback`.
3. Register the app, then choose "Generate a new client secret". GitHub shows the secret once.

Create an OAuth App and not a GitHub App: nauth requests the scopes `read:user user:email`, and `read:org` with
`read_orgs = "all"`, and a GitHub App ignores scopes.

Both providers accept `http://localhost` in a redirect URI, for a site that runs on your own machine.
A GitHub OAuth App has one callback URL, so each site needs its own app; a Google client can list several
redirect URIs.

The client IDs go in `[login.google]` and `[login.github]` in `nauth.toml`, and the secrets in
`NAUTH_GOOGLE_CLIENT_SECRET` and `NAUTH_GITHUB_CLIENT_SECRET`: see [Configuration](#configuration).

## OAuth and MCP

nauth is the authorization server for its own site.
MCP clients (tested with Claude Code, Codex, claude.ai and ChatGPT) find it from the 401 and register themselves
(RFC 7591).
A registered app has no secret (it is a public client), and its tokens never work for the admin API.
Its redirect URIs are `https`, `http` on loopback, or an application's own scheme (`cursor://`, `com.example.app:/`).
A redirect URI on the site itself is refused, and so is a scheme the browser or the operating system handles, such
as `javascript:`, `file:`, `smb:` or `mailto:`.
A redirect URI whose host ends with a dot (`https://app.example.com./`) is refused too: it names the same host as
the one without the dot, so it would otherwise let the site's own host be registered.
Every authorization shows an Allow page naming the client and the host it will redirect to, and nothing is remembered.
The page and its form answer 403 to a request the browser marks as anything but a page load
(`Sec-Fetch-Mode: navigate` with `Sec-Fetch-Dest: document`), so a script on the application's pages cannot fetch
the page and submit the form.
A malformed authorization request gets an error page, never a redirect, so nauth cannot be used as an open
redirector by a client anyone can register.
nauth has no OAuth scopes: its metadata lists none, and its tokens hold none.
An authorization request may name a scope, which nauth ignores without saying so in the token response.

- Authorization code with PKCE `S256` (required), and refresh tokens that rotate on every use.
  There is no client credentials grant, because an app acts only for a user who allowed it.
- Presenting a used code or an old refresh token deletes the grant with every token in it.
- `resource` (RFC 8707) must be the site URL or a URL under it.
  The site is one resource: an access token is accepted on every path, whatever path `resource` named.
  An application that gives an OAuth client less than the person reads `nauth_via` and `client_id` in the JWT.
- The endpoints are under `/auth/login/oauth/`, and revocation is at `/auth/login/oauth/revoke` (RFC 7009).

## Administration

An admin manages nauth over HTTP, with the `nauth` command line or with their own requests to the admin API.
An admin is a key, and not a user: nobody becomes one by signing in, and an admin's key does not open the application.
A user's session, token, link or OAuth access token does not work for the admin API.

Create the first admin where nauth's configuration, `NAUTH_SECRET` and store are:

```bash
nauth admins add Samuel             # writes .nauth_key.json
nauth admins add auditor --read-only --key-file auditor.json
nauth admins list
nauth admins remove Samuel
```

An admin is `read-write` and may do everything that the admin API does, or with `--read-only` may only read.
A read-only admin sees every user, token, invitation and session, but no secret.
`admins` and `reset-secret` use the store directly, so they also work while nauth is not running.
The admin API has no endpoint for admins: creating one takes `NAUTH_SECRET` and write access to the store, and an
admin's key is not enough.

The other commands need only the key and a running nauth.
They read neither `nauth.toml` nor `NAUTH_SECRET`:

```bash
nauth users list|show|deactivate|activate|remove
nauth invitations create|list|revoke
nauth tokens create|list|revoke     # tokens and links
nauth sessions list|revoke          # sessions, and the grants of OAuth apps
nauth keys list|rotate
```

Deactivating or removing a user ends everything they hold with one write to their record: every session, token, link
and OAuth grant.
Activating the user again brings none of it back.
nauth then deletes the records of the tokens, links and grants, and the daily sweep deletes the ones that a store error
left, which no list shows meanwhile.
Nothing that the user does can make `nauth users remove` fail.
nauth sends the write that removes a user to the store once: when the store answers with an error or not at all, the
command fails.
Running it again says that there is no such user if the store had applied the write, or removes the new user if the
person has joined again since.
`nauth users deactivate` can fail with a conflict while the user signs in and out again and again: remove the user then.
A removal applies to whoever has the id when it is written, so when two removals of one user overlap and the person
joins again between them, the second removes the new user too.
The commands and the admin API name a user by the whole id, such as `github:583231`, and never by an address or a
username, which can be another person's later.
`nauth users list` shows the id, the provider and the address of each user.
No command adds a user: create an [invitation](#invitations).
A person who was removed and joins again has the same id, but no session, token, link or grant from before works.
A small record stays in the store for each removed user, with no id, name or address in it.
Without it, a sign-in that was under way during the removal could create the user again.
No endpoint or command accepts a secret chosen by the caller: nauth generates every secret and shows it once.

### Tokens and links

A token acts as one user, and works on the paths that it is created for.
It is sent in the `Authorization` header, or it is a link, which has the secret in its URL.

```bash
nauth tokens create github:583231 --name laptop
nauth tokens create github:583231 --name ci --path '/api/*' --expires 90d
nauth tokens create github:583231 --link /reports/q3.pdf --expires 30m --data '{"mode": "view"}'
```

The last one prints `https://app.example.com/reports/q3.pdf?auth=nauth_link_...`.

- `--path` can be repeated.
  A path that ends in `*` stands for every path that starts with the text before it, by the rules of an `open:` entry
  in [`site.access`](#open-and-private-paths): `/api/*` also covers `/api`, and another spelling of a path does not
  match.
  Without `--path`, a token works on every path, and a link only for its own page.
  Only the path counts, and never the query: a link for `/report` also opens `/report?id=7` and `/report?id=8`.
  Do not make a link to a page that shows different private data for another query.
  A link whose page loads images or styles that need a sign-in needs their paths too, and the application has to put
  `?auth=` in their URLs.
- nauth answers its own paths itself, so a token cannot be for one of them.
- A token works until it is revoked unless `--expires` gives a lifetime.
  A link works for 1 hour, or for the lifetime in `--expires`, up to `lifetimes.link_max` (7 days by default).
  If `link_max` is under 1 hour, it is the default too.
- A link works only for `GET` and `HEAD`, and cannot open a WebSocket.
  A token works for every method.
- `--data` is JSON for the application, which gets it as `nauth_link` in the JWT.
- nauth removes the `auth` parameter before forwarding, and a link's responses carry `Referrer-Policy: no-referrer`.
- A token or a link cannot be created for a user who is not active, nor for a person who has never signed in.

### Sessions

`nauth sessions list github:583231` lists a user's sessions and OAuth grants, and `nauth sessions list` those of
everyone.
An entry's `kind` is `session` or `grant`, and a grant stands for one app's access with all its tokens.
The browser and the app gave their own names, which nauth does not check.

`nauth sessions revoke github:583231` ends all of a user's sessions and grants, with every access token, refresh token
and code. Their tokens and links stay.
`nauth sessions revoke --id ID` ends one session or grant.

Sessions are in the users' records, so a page of everyone's is the sessions of 50 users.
Each page reads those users and their grants from the store, whose provider charges for each request: `--all` for 10,000
users costs at least 10,000 of them.

nauth keeps no history of ended sessions.
The span of each request has the user's id (`enduser.id`), and the id of the session or grant (`session.id`) or of the
token or link (`nauth.credential.id`), so [traces](#traces) can list the requests of one session.

### The admin key

`nauth admins add` writes the key to `.nauth_key.json` in the working directory, or to the path in `--key-file`.
It never overwrites a file, and only the file's owner can read it.
The other commands read the path in `--key-file`, or else `.nauth_key.json` in the working directory.

The key is an RSA private key.
nauth stores only the public half, and the commands never send the private one.
They sign a JWT for each request, which names the URL in the file and expires after a minute.
So another server that a wrong URL leads to gets nothing it can use at the real site.

The key works until `nauth admins remove`, and the holder of a `read-write` one can delete every user, and act as any
of them with a token.
Keep it out of version control and container images: add `.nauth_key.json` to `.gitignore` and `.dockerignore`.
Keep it out of the directory that nauth runs in too: the application that `nauth serve` starts runs there as the same
user, so it can read the file.

The file has the site's URL and the path of the admin API.
After changing `site.url` or `paths.prefix`, edit the file or create a new admin.
The URL must be `https`, except on `localhost` and loopback addresses, because the signed requests
and the secrets of new tokens and invitations go over it.
It is always the site's own URL: nauth refuses a request for any other host, such as another name of the same server.

With `--key-file -` the key is printed and not written, which is how to get it out of a container:

```bash
(umask 077 && docker exec my-app nauth admins add Samuel --key-file - > .nauth_key.json)
```

If a key leaks, run `nauth admins remove`.
That does not revoke what was made with the key.
`nauth tokens list` and `nauth invitations list` show who created each token and invitation, in `created_by`, and
`nauth users list --json` shows the `invitation` that admitted each user.

### Listings

`users list`, `tokens list` and `invitations list` print the first 50 records as a table.
`--page 2` prints the second 50, `--all` prints every record, and `--json` prints JSON:

```bash
nauth users list --all --json > users.json
```

`sessions list` without a user takes `--page` and `--all` too, and counts users.
If a request fails during `--all`, the command prints no records and exits 1.
The order of the records has no meaning, and stays the same.
A page of users has fewer than 50 when some of its records are what removed users left.
`sessions list USER`, `keys list` and `admins list` take `--json` too, and have no pages.

### The admin API

Each request has a JWT that the admin signs, in the `Authorization` header.
nauth has no token endpoint for admins.
It has no request that adds a user.
An application that manages its own users creates an invitation for each person and gives them its `url`, here from
Python:

```python
import json, time

import httpx, jwt

key = json.load(open(".nauth_key.json"))
api = key["url"] + key["admin_path"]


def headers() -> dict[str, str]:
    now = int(time.time())
    claims = {"iss": key["id"], "sub": key["id"], "aud": api, "iat": now, "exp": now + 60}
    return {"Authorization": f"Bearer {jwt.encode(claims, key['private_key'], algorithm='RS256')}"}


response = httpx.post(f"{api}/invitations", headers=headers(), json={"uses": 1, "expires": "7d"})
print(response.json()["url"])
```

`iss` and `sub` are the admin's id, `aud` is the URL of the admin API, and `exp` is at most 60 seconds away.
nauth allows for 30 seconds between its clock and the admin's.
It does not record a JWT, so one works again until it expires.
A request that no admin signed gets a 401, and a read-only admin gets a 403 for every method but `GET`.

| Endpoint                  | Methods                                       |
| ------------------------- | --------------------------------------------- |
| `/auth/admin/users`       | `GET`; `GET`, `PATCH`, `DELETE ?user=`        |
| `/auth/admin/invitations` | `GET`, `POST`; `DELETE /{id}`                 |
| `/auth/admin/tokens`      | `GET`, `POST`; `DELETE /{id}`                 |
| `/auth/admin/sessions`    | `GET`; `GET`, `DELETE ?user=`; `DELETE /{id}` |
| `/auth/admin/keys`        | `GET`; `POST /rotate`                         |

`user` is a user's whole id, such as `github:583231`.
`PATCH /auth/admin/users` takes `{"active": false}` or `{"active": true}`.
`POST /auth/admin/invitations` takes `{"uses", "expires"}`, both optional: from 1 to 100 uses, 1 by default, and a
duration, `"7d"` by default.
The answer has the `url`, which is not shown again, and the `invitation` as the list shows it: `uses`, how many are
`used`, and `used_by` with the ids of the users.
A person's id is not known before they join, so the application finds it in `used_by`, or in `sub` at their first
request.
`POST /auth/admin/tokens` takes `{"user", "send", "name", "page", "paths", "expires", "data"}`.
`send` is `"header"` for a token, which needs a `name`, or `"url"` for a link, which needs the `page` that it opens.
`paths` is a list, and `expires` a duration such as `"90d"`.
The `name` of a token has at most 200 characters.
The answer has the `key`, the `token` as the list shows it, and for a link its `url`.

`GET` on `users`, `invitations` and `tokens`, and on `sessions` without `user`, returns part of the listing:

```json
{"items": [], "page": 1, "pages": 7, "next": "<id>"}
```

- `limit` is how many records to return, and for `sessions` of how many users: 50 by default and at most 500.
  Records that removed users left count, and are not returned, so a page can have fewer items and still not be the last.
- `page` is the page to return, from 1.
- `after` returns the records after the one with this id, instead of a page. Give it the `next` of the last answer to
  get every record once, although others are deleted meanwhile. The answer has no `next` when there are no more.
- `user` returns only that user's tokens.

`GET /auth/admin/sessions?user=` returns a list and not a page.

`site.access` does not apply to the admin API, as to none of nauth's own paths.
Its requests count towards `limits.concurrency` as all others do.

nauth records each change that an admin makes as an event in its [traces](#traces): the admin's id, what was done,
and the id of the user, token, invitation, session or signing key.
The event has no email address and no secret.
A change that failed because of the store has an event too, which says that it may be partly made.
Without a place to export traces to, there is no record of the changes.

## Configuration

Settings go in `nauth.toml`, which holds no secret and can be committed.
The file is optional: see [Running without a file](#running-without-a-file).
[`examples/nauth.full.toml`](examples/nauth.full.toml) has every setting with a comment on each, and every secret under
a warning.
The main ones:

```toml
[site]
url = "https://app.example.com"        # scheme and host come only from here
listen = "0.0.0.0:8080"                # or: port = 8080
access = ["open:/public/*", "open:/healthz"] # what needs no sign-in; see below

[upstream]
command = ["uv", "run", "server.py"]   # or: url = "http://127.0.0.1:9000"
processes = 2
websockets = true                      # pass WebSocket upgrades to the application; off by default
# behind_proxy = "cloudflare"          # take the client's address from this proxy, and answer no other; see above
# proxy_addresses = ["10.0.0.0/8"]     # where that proxy connects from; by default the ranges Cloudflare publishes
# allow_headers = ["cf-access-*"] # forward these of the other proxies' headers nauth removes; see above
# block_known_headers = false          # forward all of them
# block_headers = ["x-tenant-id", "x-acme-*"] # more request headers to remove; a * at the end is a prefix
# remove_env = ["DEPLOY_TOKEN", "OTEL_*"] # variables the command does not get; a * at the end is a prefix

[store]
url = "s3://my-bucket/nauth"           # gs://..., az://..., file:///var/lib/nauth

[signup]
mode = "organizations"
google_domains = ["example.com"]        # Google Workspace domains; github_orgs lists GitHub organizations

[login.google]
client_id = "..."
# select_account = false                # skip Google's account chooser when it has one account to offer

[login.github]
client_id = "..."

[lifetimes]                             # the defaults
session = "30d"
access_token = "1h"
refresh_token = "30d"
identity_jwt = "60s"
cache = "30s"                           # how long a change takes to reach other instances
link_max = "7d"
recheck = "5m"                          # how long a provider's word on a person lasts before nauth asks again
recheck_limit = "2h"                    # how long their keys work while the provider gives no answer

[pages]
name = "Example"                        # the site's name on nauth's pages; the default is the site's host
# heading = "Sign in to Example"        # the first line of the sign-in page; by default "Sign in to" and the name,
                                        # or "Sign in" when no name is set
# subheading = "Use your work account." # the line under the heading; without one, there is none
accent = "#4f46e5"                      # the focus ring and notices; the pages are otherwise gray
theme = "auto"                          # "light", "dark", or "auto" to follow the browser's setting
# logo = "https://example.com/logo.svg" # shown 36px high above the heading; without one, no logo is shown
# favicon = "https://example.com/favicon.png" # a URL nauth fetches once at start, or an open path; see below
# secured_by = false                    # removes the "Secured by nauth" link at the foot of nauth's pages
# unauthorized_message = "Sign in at https://app.example.com/" # what the 401 says; by default "unauthorized", or how
                                        # to connect with login_page = false
# dir = "./pages"                       # templates here replace the built-in ones of the same name

[paths]
prefix = "/auth"                        # the default; nauth answers every path under it itself
```

nauth answers every path under `paths.prefix` itself, signed in or not, so the application never receives them:

| Path                 | What it is                                              |
| -------------------- | ------------------------------------------------------- |
| `/auth/login`        | the sign-in page; the providers' callbacks are under it |
| `/auth/login/oauth/` | the endpoints of the OAuth server                       |
| `/auth/logout`       | a `POST` ends the session                               |
| `/auth/static/`      | the stylesheet and the favicon of nauth's pages         |
| `/auth/admin/`       | the [admin API](#the-admin-api)                         |

If the application has a route under `/auth`, set another prefix, made of letters, digits and `-._~`.
Changing it changes the redirect URIs registered with Google and GitHub and the URLs of the OAuth endpoints.
`pages.favicon` is a URL or a path on the site.
nauth fetches a URL once at start, and its pages link the copy it serves at `/auth/static/favicon.ico`, `favicon.png`
or `favicon.svg`, named after the `Content-Type` of the response.
The URL must be `https`, or `http` on loopback, and must answer 200 with an ICO, PNG or SVG image of at most 1 MiB;
nauth follows no redirect.
If the fetch fails, `serve` logs a warning and starts with no favicon, and `check` exits 1.
A path, such as `/favicon.svg`, is an image the application serves: nauth's pages link it and nauth fetches nothing.
`site.access` must open it, because the sign-in page is shown to people who are not signed in.
Use a path for an icon from the application itself, which is not running yet when nauth fetches a URL.
The application's own pages are not changed: `/favicon.ico` still goes to the application.
A template in `pages.dir` gets the favicon's address as `{{ favicon }}`, the path of the static files as
`{{ static_path }}`, the sign-in page's as `{{ login_path }}`, the OAuth endpoints' as `{{ oauth_path }}` and
`pages.secured_by` as `{{ secured_by }}`.
`error.html` also gets `{{ link }}`, which is none or has a `text` and a `url` for a button to another site.
The only other endpoints are under `/.well-known/`, and those are fixed: `jwks.json` and the two OAuth discovery
documents.

### Checking the file in an editor

[`nauth.schema.json`](nauth.schema.json) is a JSON Schema of `nauth.toml`.
With it, an editor marks unknown settings, wrong types, unknown words and durations of the wrong form, and shows the
description of each setting.
Name the schema in a comment at the top of the file, followed by an empty line:

```toml
#:schema https://raw.githubusercontent.com/samuelcolvin/nauth/main/nauth.schema.json

[site]
url = "https://app.example.com"
```

[Taplo](https://taplo.tamasfe.dev/configuration/directives.html), which the VS Code extension Even Better TOML uses,
and [Tombi](https://tombi-toml.github.io/tombi/docs/json-schema) read that comment.
The comment can also give a path relative to the file, such as `#:schema ./nauth.schema.json`.
The URL is the schema of the `main` branch, which can have settings that your version of nauth does not.

In `[store]` the schema accepts the options of every kind of store, whichever kind `store.url` names, and any other
name of lower-case letters, digits and underscores that starts with `aws_`, `google_` or `azure_`.
It does not cover rules between settings or the longest duration a setting allows.
`nauth check` tests all of these, and the values of the `NAUTH_*` variables that nauth reads.
It ignores a variable whose name nauth does not know, such as `NAUTH_STORE_REGOIN`.

### Open and private paths

`site.access` says which paths of the application need a credential:

```toml
[site]
access = [
  "open:/account/public/*",
  "auth:/account/*",
  "open:/*",
]
```

`open:` forwards a request with no credential, and `auth:` requires one.
`auth:` admits every signed-in user: what each may do is up to the application.
The first entry that matches decides, so put the narrower ones first.
A path that no entry matches needs a credential, so with no `access` the whole application does.

- A path that ends in `*` stands for every path that starts with the text before it: `/account*` covers `/account`,
  `/accounts`, `/account.json` and `/account/x`. A `*` is allowed nowhere else.
- `/account/*` covers every path that starts with `/account/`.
  It also covers `/account`, so that the page at the top of a private section is not left open by mistake.
  To treat that page alone differently, put an entry for `/account` before it.
- A path with no `*` is exact: `open:/favicon.ico` does not open `/favicon.ico/x`.
- An `open:` path matches only as it is written.
  Another spelling of it, such as `/Public/x` for `open:/public/*`, goes on to the next entry, and needs a credential if
  none matches.
- An `auth:` path also matches the other spellings that some servers route to the same page: other letter case,
  percent-encoding (once or twice), `;params`, and a `/`, spaces or dots at the end.
  So `auth:/account/*` covers `/Account/x`, `/%61ccount/x` and `/account;a=1/x`, which a later `open:/*` would open.

nauth refuses to start if an entry can never apply because an earlier one matches the same paths, as with `open:/*`
before `auth:/account/*`.
It also refuses an entry for one of its own paths, which are not affected by `access`.

Where you can, list what is open and leave the rest to the default.
With `open:/*` last, a private page is open under any other address that the application gives it.
`auth:/account/*` does not cover `/account.json`, for example, and `auth:/account*` does.

### A site with no sign-in page

For an application that is not used in a browser, such as an MCP server or an API, turn off the sign-in page:

```toml
[site]
login_page = false

[pages]
unauthorized_heading = "Nothing to see here"   # by default "Authorization required"
unauthorized_message = "Add https://mcp.example.com/mcp to your MCP client."
```

- A browser that loads a private path with no valid credential gets a 401 page with
  `pages.unauthorized_heading` and `pages.unauthorized_message`, which keeps its line breaks.
  Anything else gets the message as a plain text 401.
  Without a message of your own, it says to use an OAuth app, a token or a link.
- `/auth/login`, `/auth/login/google` and `/auth/login/github` show the same page with a 404.
- Signing in is only a step of something else.
  An OAuth app sends the person to `/auth/login/oauth/authorize`, which shows the sign-in buttons itself, and the link of
  an [invitation](#invitations) opens the sign-in page.
  The buttons of the first hold an encrypted value from nauth, and those of the second hold the invitation.
  The addresses of the two providers do not work without one of the two.
- The session cookie does not work for the application, on open paths either.
  The browser still gets one when a person signs in, and it only saves them signing in again to allow another app.
- Tokens, links and `site.access` work as before.
- The page shows `pages.logo`, or a padlock if there is none.
- `unauthorized.html` in `pages.dir` replaces the page, and gets the two as `{{ title }}` and `{{ message }}`.
  Every template gets `{{ login_page }}`, which is this setting.

### Running without a file

`nauth.toml` is optional.
Without `-c` or `NAUTH_CONFIG`, nauth reads `nauth.toml` from the working directory if there is one.
If there is none, every setting has its default, and `serve` takes the upstream from the command line:

```bash
export NAUTH_SECRET=$(nauth secret)
nauth serve -- uv run server.py              # on 0.0.0.0:8080
```

Then in another terminal, with the same `NAUTH_SECRET` and in the same directory:

```bash
nauth admins add Samuel
nauth invitations create
```

Nobody can sign in without a provider, which only the file can configure: see
[Google and GitHub credentials](#google-and-github-credentials).

A file named with `-c` or `NAUTH_CONFIG` must exist.

`serve` also starts without `NAUTH_SECRET`: it generates one and prints it once on stderr, on the line after a
warning.
Set that value as `NAUTH_SECRET` for the next run and for `check`, `admins` and `reset-secret`, which do not generate
one.
The value starts with `NAUTH_SECRET_`, as one from `nauth secret` does, and nauth refuses a `NAUTH_SECRET` that does
not start with it or has fewer than 32 characters after it.
In every line nauth prints, it replaces what follows `NAUTH_SECRET_`, up to the next space, with `***`.
So a secret in the wrong setting of `nauth.toml` is not shown in the list of settings or in an error.
The only lines printed without this are the output of `nauth secret` and the secret that `serve` generates.

If you lose `NAUTH_SECRET`, set a new one and run `nauth reset-secret --confirm`.
It deletes every session, token, link, invitation, OAuth grant, app, admin and signing key, and the HTTPS certificate of
`tls.acme`, because only the lost secret could use them.
It keeps every user, and whether they are deactivated and joined by an invitation.
It also deletes the provider tokens kept in each user's record, so nobody is asked about again until they sign in.
Everyone signs in again, admins, tokens, links and invitations have to be created again, and `serve` makes a new signing key
and orders a new certificate.
Without `--confirm` the command prints how many of each it would delete and changes nothing.
It refuses to run when the secret it is given made anything in the store, so it cannot empty a store whose secret
is not lost.
The name of a user's record is a hash of their id without a key, so that it does not depend on the secret.
Someone who can list the store's object names can test whether a certain Google or GitHub account is or was a user.

nauth refuses to start on a store with users of a version that identified them by email address, and changes nothing in
it.
There is no migration: set `store.url` to an empty store, create an admin, and invite the people again.
A run with another secret cannot read the signing keys in the store and stops with an error, and no key made
under the first secret is valid under it.
The warning is not sent to the traces, but anything that collects nauth's stderr gets the secret, so set
`NAUTH_SECRET` yourself in a deployment.

Two of the defaults suit only a single machine:

- `site.url` is `http://localhost:<port>`, with the port nauth listens on.
  nauth answers no request whose `Host` is anything else, so a site with another name must set it.
- `store.url` is the directory `nauth-store` beside the configuration file, or in the working directory when
  there is no file.
  It is a `file://` store, for one instance, and the commands must run in the same directory to read it.
  nauth writes a `.gitignore` into every `file://` store that ignores the whole directory, so a store inside a
  repository is not committed.

`--site-url` and `--store` set the two on the command line, for every command, in place of the file's values:

```bash
nauth --site-url https://app.example.com --store s3://my-bucket/nauth serve -- uv run server.py
```

A relative directory in `--store`, such as `file://data`, is under the working directory.
`serve` and `check` print `site.url` and `store.url` at the start, whether or not anything set them.
The commands other than `serve` do not see `serve`'s `--port` or `--listen`, so after `serve --port 9000` with no
`site.url`, give `admins add` the `--site-url` for its key file to have the right port.

Secrets come from `NAUTH_*` environment variables, or from an env file.
nauth passes the other variables of the env file to the upstream `command`, and does not use them itself.
`--env-file` (`-e`) names the env file, or `env_file` at the top of `nauth.toml`, where a relative path is relative to
`nauth.toml`.
With neither, nauth reads `.env.nauth` beside `nauth.toml`, or in the working directory when there is no `nauth.toml`,
if that file is there.
An env file that is named must exist.
A variable in the environment replaces the same variable in the env file.
The env file has `KEY=value` lines and `#` comments.
It must not set `PORT`, which nauth sets for the `command`.
A value may be in single quotes, taken as written, or double quotes, with `\n`, `\"` and `\\` escapes.
Nothing is expanded, so a `$` in a secret is read as written.
[`examples/.env.full.nauth`](examples/.env.full.nauth) has every variable but the less common settings of the store.
The variables:

| Variable                     | For                                                       |
| ---------------------------- | --------------------------------------------------------- |
| `NAUTH_SECRET`               | key hashing, signing-key encryption, sign-in state        |
| `NAUTH_STORE_*`              | the store's credentials, e.g. `NAUTH_STORE_ACCESS_KEY_ID` |
| `NAUTH_GOOGLE_CLIENT_SECRET` | Google sign-in                                            |
| `NAUTH_GITHUB_CLIENT_SECRET` | GitHub sign-in                                            |
| `NAUTH_LOGFIRE_TOKEN`        | sending nauth's traces to Logfire, see [Traces](#traces)  |

`nauth.toml` can hold each of these secrets, for a deployment that cannot set variables.
Avoid it where you can: the file is committed, copied and read more easily than a variable, and the other
settings in it are not secret.
A variable replaces the file's value, and `serve` and `check` warn about each secret they took from the file.

| In `nauth.toml`                                              | In place of                  |
| ------------------------------------------------------------ | ---------------------------- |
| `secret`, before the first table                             | `NAUTH_SECRET`               |
| a key of `[store]` beside `url`, such as `secret_access_key` | `NAUTH_STORE_*`              |
| `client_secret` in `[login.google]`                          | `NAUTH_GOOGLE_CLIENT_SECRET` |
| `client_secret` in `[login.github]`                          | `NAUTH_GITHUB_CLIENT_SECRET` |
| `logfire_token` in `[otel]`                                  | `NAUTH_LOGFIRE_TOKEN`        |

An error about `nauth.toml` gives the number of the line and not its text, because the line may hold a secret.
It can quote a value that has the wrong type, so only `NAUTH_SECRET` is certain to be masked in it.

The store's settings are keys of `[store]` beside `url`.
Each has the name of its `NAUTH_STORE_*` variable without the prefix, in lower case.
nauth refuses a key that the kind of store in `url` does not read, and a directory store reads none.

nauth passes none of its own `NAUTH_*` variables to a process it runs, whether they come from its environment or
from the env file.
It sets `NAUTH_JWKS_URL` and `NAUTH_ISSUER` for the process, which are not secret.
The process gets every other variable of both, except those in `remove_env` under `[upstream]`: see
[Running the application](#running-the-application).

### HTTPS

nauth serves plain HTTP unless `tls.acme` is set, for a load balancer or platform in front of it that terminates TLS.
With `tls.acme`, nauth serves HTTPS on `site.listen` with a certificate that it gets from
[Let's Encrypt](https://letsencrypt.org) and renews.

```toml
[site]
url = "https://app.example.com"
listen = "0.0.0.0:443"

[tls]
acme = true                        # setting this agrees to the certificate authority's terms of service
# contact = "ops@example.com"      # where the authority may write about the certificate
# redirect_listen = "0.0.0.0:80"   # the plain HTTP listener; by default port 80 on the address of site.listen
# check = "6h"                     # how often nauth asks the authority when to renew
# directory = "https://acme-staging-v02.api.letsencrypt.org/directory"   # another ACME certificate authority
```

`site.url` must be `https` with a DNS name, and port 80 of that name must reach `tls.redirect_listen` from the
internet: the authority checks the name with an HTTP request to it (the ACME `http-01` challenge).
`tls.directory` must be `https`, or `http` on loopback for a test authority, and nauth verifies it against the
operating system's certificates.

The listener on `tls.redirect_listen` answers the authority's request at `/.well-known/acme-challenge/`.
It answers every other request with a 308 redirect to the same path and query on `site.url`, whatever `Host` the
request names, and forwards nothing to the application.
The one exception is `/.well-known/jwks.json` for a caller on loopback, because `NAUTH_JWKS_URL` points an
application that nauth runs at this listener.

The certificate, its private key and nauth's account with the authority are one object in the store,
`tls/state.json`.
The two keys are encrypted with AES-256-GCM under a key derived from `NAUTH_SECRET`.
Each instance keeps the certificate in memory, and reads the object every `tls.check`, or every 15 seconds while
there is no certificate.
With several instances on one store, a conditional write decides which instance orders, and the others wait up to 15
minutes for that order before one of them starts another.
The authority's request can reach any instance: the instance that orders writes the answer to the store, encrypted,
and waits 6 seconds before it tells the authority to check, and an instance asked for a challenge reads the store at
most once in 5 seconds.
(With a `tls.check` under 5 seconds, which only a test has, the two times are `tls.check` and a second more.)

Every `tls.check`, one instance asks the authority when to renew the certificate
([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)).
nauth picks a random time in the window the authority suggests and orders the next certificate then, or at once when
the window has begun, which is how the authority has a certificate replaced early.
A certificate is not replaced within one `tls.check` of being issued.
nauth does not ask again before the time the authority's `Retry-After` gives, up to a day.
If the authority gives no window, nauth orders two thirds of the way through the certificate's life.
Before nauth stores what the authority sent, it checks that the certificate is for the key nauth made for that order,
names the site's host and has not expired, and it keeps only the certificates, eight at most.
nauth makes a new key for every order, and reads at most 1 MiB of any response from the authority.
If the store refuses the write of a new certificate, nauth tries again every 2 seconds, ten times in all.
A certificate that is still not stored after that is lost, and another order starts 15 minutes later.
An order that fails is logged and recorded in `error` in the object, and nauth tries again after 5 minutes, then 10,
doubling up to 6 hours.
nauth keeps serving the certificate it has until that certificate expires.

Before nauth has its first certificate, TLS handshakes fail; the first order takes the 6 second wait and the
authority's own time.
A TLS handshake must finish within `limits.header_timeout`.
nauth offers TLS 1.3 and 1.2, and HTTP/2 and HTTP/1.1.
nauth sends no `Strict-Transport-Security` header; the application can send one.

Any certificate authority will issue for the site's name to whoever answers on port 80 of its address.
A CAA record in the site's DNS limits that to one authority and one account ([RFC 8657](https://www.rfc-editor.org/rfc/rfc8657)):

```
app.example.com.  CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1234567890; validationmethods=http-01"
```

The account's URL is `account_url` in `tls/state.json`, and nauth logs it when it creates the account.
`nauth reset-secret` deletes the account, so the record needs the new URL afterwards.

### Traces

`[otel]` says where nauth's traces go, and they go to one place:

```toml
[otel]
endpoint = "https://collector.example.com:4318"  # an OTLP/HTTP collector, without /v1/traces
headers = { X-Tenant = "example" }               # sent with every export
```

- With `endpoint`, traces go to that collector with `headers`.
- With a Logfire token and no endpoint, traces go to the Logfire region that the token names.
- With both, traces go to `endpoint` with the token as `Authorization: Bearer`, which is how a self-hosted Logfire
  is set. `headers` may then not set `Authorization`.
- With neither, traces go nowhere.

`serve` and `check` list `headers` as the names of the headers and never print a value.

The token is `NAUTH_LOGFIRE_TOKEN`, or `logfire_token` in `[otel]`.
With neither of these and no endpoint, nauth uses `LOGFIRE_TOKEN`, so one variable is enough when the application sends
its traces to the same Logfire project.
`service_name` in `[otel]` is the service name of the traces, `nauth` by default.
`environment` is their deployment environment, such as `production`.
Without it nauth uses `LOGFIRE_ENVIRONMENT`, and with neither the traces have no environment.
`incoming_traceparent = "respect"` in `[otel]` continues the trace that a request's `traceparent` header names; by
default nauth ignores the header and starts a trace.
`nauth serve` and `nauth check` export traces.
nauth opens a span for each request it handles, and for each HTTP request it sends to another service: Google, GitHub,
an `s3://`, `gs://` or `az://` store with the service that gives nauth its credentials, the server of
`pages.favicon`, and Cloudflare for the list of its addresses.
A request to the application has no span of its own.
Its `traceparent` header names the span of the request that nauth received.
`exclude_paths` in `[otel]` lists paths whose requests get no span, such as a health check that runs every few seconds:

```toml
[otel]
exclude_paths = ["/health", "/static/*"]
```

An entry matches a path as it is written, as an `open:` entry of `site.access` does.
One that ends in `*` matches every path that starts with the text before it, and `/static/*` also matches `/static`.
nauth still exports the warnings and errors of these requests, and the spans of requests that it sends to other services
for them, each as a trace of its own.
The application gets no `traceparent` header with these requests, so it decides itself whether to trace them.

The span of a request to another service records the method, server, path and response status.
It does not record the query string or the headers, which can contain credentials.

`record_http_bodies = true` in `[otel]` records the request and response bodies of the requests to other services in the
span attributes `http.request.body.text` and `http.response.body.text`.
The default is `false`.
Bodies sent to and from the application are never recorded.

**Recorded bodies contain personal data: the names, email addresses and GitHub organizations of the people who sign
in, and nauth's own records of them. Enable this only if everyone with access to the traces may read that data.**

- In JSON and form bodies, nauth replaces the value of a field with `***` when its name matches a list of secret names,
  including `client_secret`, `access_token`, `refresh_token` and `code`.
  JSON is parsed and serialized again to do this, so whitespace and field order can differ from the original.
- A body is not recorded when it is neither a JSON object or array nor a form, is compressed, is longer than 256 KiB, or
  was not read to the end, because nauth cannot mask it.
- `http.request.body.note` and `http.response.body.note` give the reason when a body is not recorded.
- With `record_http_bodies`, a span ends when the response body has been read or dropped. Without it, a span ends when
  the response headers arrive.

nauth also reads these variables, from the environment only and not from the env file:

| Variable                      | Effect                                                                       |
| ----------------------------- | ---------------------------------------------------------------------------- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | replaces `otel.endpoint`                                                     |
| `OTEL_EXPORTER_OTLP_HEADERS`  | `name=value` pairs separated by commas; each replaces that name in `headers` |
| `OTEL_SERVICE_NAME`           | replaces `otel.service_name`                                                 |
| `LOGFIRE_TOKEN`               | the Logfire token, when there is no other token and no endpoint              |
| `LOGFIRE_ENVIRONMENT`         | the environment, when `otel.environment` is not set                          |
| `LOGFIRE_BASE_URL`            | with a token and no endpoint, the Logfire server, such as a self-hosted one  |

`NAUTH_LOGFIRE_TOKEN` or `logfire_token` is sent to whichever endpoint is set, including one from
`OTEL_EXPORTER_OTLP_ENDPOINT`.
`LOGFIRE_TOKEN` is never sent to an endpoint, because it can be the application's and the endpoint another company's.
The headers of `OTEL_EXPORTER_OTLP_HEADERS` are used only when there is an endpoint.

An upstream command gets these variables from nauth's environment too, so an application that exports traces sends
them to the same collector with the same headers.
One in the env file is passed to the command and has no effect on nauth.
To keep a collector's credential from the application, give it to nauth as `NAUTH_LOGFIRE_TOKEN` or in `headers`
under `[otel]`, or list `OTEL_EXPORTER_OTLP_HEADERS` in `upstream.remove_env`.

nauth exports spans and events of level `info` and above.
`RUST_LOG` overrides that, for example `RUST_LOG=debug`, which includes what nauth's HTTP libraries log.

With an upstream command, each start of a process has a span named `starting the upstream <command>`, which ends when
the process accepts connections, or with an error when it cannot be started or exits first.
The first starts are inside `nauth launch`, and a restart is a trace of its own.
The span has the command's arguments, so do not pass a secret to the application in one.

A shutdown is one trace, `nauth shutdown`, with a span for the wait for requests in flight and one for stopping the
processes of the upstream command.

### The store

At start, `nauth serve` and `nauth check` test that the store enforces conditional writes and lets nauth delete, and
refuse to run if it does not.
GCS through its S3-compatible API ignores them, so use a `gs://` URL for GCS.
A `file://` store is for one instance.
nauth and its commands lock the file `.lock` in the directory while they update or delete a record, so the file
system must support file locks.
nauth creates the directory, if it does not exist, with mode `0700`.

nauth keeps the records it uses in memory for `lifetimes.cache`.
After that, the next request that needs one makes nauth list the store, once for all the records in memory, and read
again only the records that changed.
Without requests nauth sends the store nothing, apart from a sweep.
A listing takes one request for each 1,000 objects.
With more than 5,000 objects, or when a listing would take as many requests as there are records in use, nauth reads
each record in use again instead.

Once a day one of the instances sweeps the store: it deletes expired tokens, links and invitations, tokens, links and
grants that a user left who was removed, deactivated or refused by their provider, OAuth grants in which every key is
used or expired, apps that registered themselves and are no longer used, and signing keys that were rotated out.
Records that earlier versions of nauth wrote and this one does not use stay until someone deletes them: everything in
`cred/`, `clients/`, `emails/` and `keys/`, and what is in `index/<user>/` other than `token/` and `grant/`.
An expired credential is refused whether or not it has been swept.

### Certificates

nauth verifies outbound TLS with the operating system's certificates.
In a minimal container image, install `ca-certificates`, as
[`examples/docker-proxy/Dockerfile`](examples/docker-proxy/Dockerfile) does.

## Running the application

With `command`, nauth starts `processes` copies, each with `PORT` set to a free loopback port, and sends requests to
them in turn.
A copy that exits is restarted, with a longer delay each time it keeps failing.
nauth picks the port, closes it and passes the number on, and takes the copy as ready once anything accepts a
connection there.
So another process on the machine that binds the port first receives the requests, with their identity JWTs, until
the copy exits because it cannot bind: run nauth with a `command` only where every local process is trusted.
The copies get nauth's environment and the variables of the [env file](#configuration), without any `NAUTH_*` variable
and without the variables in `remove_env`.
nauth then sets `PORT`, `NAUTH_JWKS_URL` and `NAUTH_ISSUER`.
For example, this withholds one variable and every variable whose name starts with `OTEL_`:

```toml
[upstream]
command = ["uv", "run", "server.py"]
remove_env = ["DEPLOY_TOKEN", "OTEL_*"]
```

An entry is a whole name, or the start of one and a `*` for every variable whose name starts with it.
Names are case-sensitive, and nauth refuses `PORT`, a `NAUTH_*` name and a `*` alone.
A variable in nauth's environment replaces the same variable in the env file, and `remove_env` removes it from both.
The `NAUTH_*` variables hold nauth's own secrets, but not every credential nauth reads:
`OTEL_EXPORTER_OTLP_HEADERS` can hold a collector's, and the copies get it unless `remove_env` has it.
Withholding a variable keeps its value out of the application's logs and error pages, but not from an application an
attacker has taken over: it runs as the same operating-system user, so it can read nauth's environment and use whatever
the machine's cloud identity can.
Run an application you do not trust as another user or in another container, and give nauth its `url`.
On `SIGTERM` nauth stops accepting, waits up to 30 seconds for requests in flight, sends `SIGTERM` to the copies and
kills any still running after 10 seconds.

## Development

```bash
make install    # fetch the dependencies and install the prek git hooks
make all        # fmt, pedantic clippy, nextest, cargo deny
make cov        # coverage with cargo llvm-cov
make miri       # the unit tests that miri can run; needs nightly with the miri component
make mutants    # cargo-mutants over the crate
make fuzz TIME=60   # cargo-fuzz; needs nightly and `cargo install cargo-fuzz`
make build-py   # the PyPI wheel, built with maturin into ./dist
make help       # every recipe; also what `make` alone prints
```

`fuzz/` holds one cargo-fuzz target.
It calls the parsing functions with every input, and sends an input that starts with `>` as raw bytes to a running
nauth, in front of an upstream that records what it receives and answers as the input says.
An input that starts with `~` is sent to a second nauth, which has `upstream.websockets` on, and one that starts with
`2` is sent over HTTP/2.
The upstream reads HTTP/1.1 with its own strict parser, and records malformed framing or a byte after the end of a
request.
The target then checks what the upstream received and what the client got back: no request without a credential off a
open path, no credential or proxy header forwarded, an identity only for the key that was sent, none of nauth's
cookies set by the upstream, no link response a shared cache would keep, no 500, and the request's place in
`limits.concurrency` free afterwards.
An input that starts with `!` is a list of operations on users and credentials.
Two instances carry them out on one store in memory, and the input decides the order of their store requests, which
operation is dropped half way, and which answer of the store is lost.
The target checks after each step that no ended credential works, that a user who was deleted or deactivated has not
come back, and that a person is created only while they have no user.
`make fuzz TIME=36000 FUZZ_ARGS=-fork=8` runs it for ten hours in eight processes; what it finds is kept in
`fuzz/corpus/nauth` for the next run.
`tests/properties.rs` checks the same rules with proptest on every test run.
