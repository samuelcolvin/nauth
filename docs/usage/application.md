# Your application

nauth sends the application only requests that it has checked, and says who sent each of them in one header.
[Request headers](../reference/headers.md) lists the headers that nauth removes and sets.

## The identity JWT

Each authenticated request has a `Nauth-Jwt-Assertion` header holding an RS256 JWT (RFC 9068, `typ: at+jwt`):

```json
{
  "iss": "https://app.example.com",
  "aud": "https://app.example.com",
  "sub": "0197c3a2-7d1e-7c53-b1a4-6f0e2d9b8a11",
  "exp": 1798000060,
  "client_id": "nauth-session",
  "email": "ada@example.com",
  "email_verified": true,
  "name": "Ada Lovelace",
  "nauth_via": "session"
}
```

- `sub` is the user's id.
  Every JWT names a user: a token or an app acts for one, and nauth has no accounts for machines.
- `client_id` is the app's for an OAuth access token, and `nauth-session`, `nauth-token` or `nauth-link` otherwise.
- `nauth_via` is `session`, `token`, `oauth` or `link`.
  `nauth_link` holds a temporary link's JSON.
- `github_orgs` is there only with `read_orgs` set to `"all"` or `"public"` in `[login.github]`, for a user who has
  signed in with GitHub since: the names, in lower case, of the organizations nauth read at their last GitHub sign-in.
- The JWT lasts 60 seconds.
  On an open path (`site.access`) with no credential the header is absent.

## Verify the JWT

The application must verify the JWT: RS256 only, the key from `https://<site>/.well-known/jwks.json` matching the
header's `kid`, `iss` and `aud` equal to the site URL, and `exp` in the future.
When nauth runs the application, it sets `NAUTH_JWKS_URL` (on loopback) and `NAUTH_ISSUER`.
With `[upstream] url`, set the two yourself: `NAUTH_ISSUER` to `site.url`, and `NAUTH_JWKS_URL` to
`https://<site>/.well-known/jwks.json`.

In Python, with `pyjwt[crypto]`:

```python
import os

import jwt

ISSUER = os.environ['NAUTH_ISSUER']
# caches the keys, and fetches them again when a JWT names a key it has not seen
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])


def verify(assertion: str) -> dict:
    """The claims of a `Nauth-Jwt-Assertion` header. Raises `jwt.PyJWTError` if it is not valid."""
    key = jwks.get_signing_key_from_jwt(assertion)
    return jwt.decode(assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)
```

In TypeScript, with [`jose`](https://github.com/panva/jose):

```ts
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose'

const issuer = process.env.NAUTH_ISSUER!
// caches the keys, and fetches them again when a JWT names a key it has not seen
const jwks = createRemoteJWKSet(new URL(process.env.NAUTH_JWKS_URL!))

/** The claims of a `Nauth-Jwt-Assertion` header. Throws if it is not valid. */
export async function verify(assertion: string): Promise<JWTPayload> {
  const { payload } = await jwtVerify(assertion, jwks, { issuer, audience: issuer, algorithms: ['RS256'] })
  return payload
}
```

The framework pages use these: [FastAPI](../examples/fastapi.md), [Django](../examples/django.md),
[Next.js](../examples/nextjs.md) and [MCP server](../examples/mcp.md).
[`examples/server.py`](https://github.com/samuelcolvin/nauth/blob/main/examples/server.py) and
[`examples/typescript/app.ts`](https://github.com/samuelcolvin/nauth/blob/main/examples/typescript/app.ts) are complete
programs.

## What to rely on

Use `sub` as the key of your own records about a person, and not the email address.
The application should listen on loopback only (the examples bind `127.0.0.1`), and treat a request with no JWT as
anonymous: anything that reaches it some other way carries no identity.
A response to a request with a credential gets `Cache-Control: private` unless the application set `Cache-Control`
itself, so a shared cache in front does not keep one person's page for others.
A link's response gets `private` unless the application's value already has `private` or `no-store`: the key is in the
URL, so a copy in a shared cache would be served after the link expires.
A response that clears a stale session cookie gets `Cache-Control: no-store`.

## Signing out

Send a `POST` to `/auth/logout` from one of the site's own pages:

```html
<form method="post" action="/auth/logout"><button>Sign out</button></form>
```

## Streaming, WebSockets and methods

Streaming responses (server-sent events) pass through unbuffered.
WebSockets pass through only with `websockets = true` under `[upstream]`; without it a WebSocket upgrade gets a 403 and
the application is not asked.
After the upstream switches protocol nauth sees nothing more of what is sent, so the setting is off by default, and only
a WebSocket upgrade (a `GET` with no body, over HTTP/1.1) is ever passed on.
Any other `Upgrade`, such as `h2c`, is removed and the request goes on as a plain one.
A `CONNECT` request gets a 405 on every version of HTTP: its target is an address and not a path, so the application
would get a request with no path, whatever path nauth had checked.
A `TRACE` request gets a 405 too: an application that implements it answers with the request it received, which holds
the identity JWT and the application's `HttpOnly` cookies.
A request signed in by the session cookie that could change something (any method but `GET`, `HEAD` and `OPTIONS`, and
any WebSocket) is refused when the browser says it came from another origin (`Sec-Fetch-Site` or `Origin`).
`SameSite=Lax` alone lets a page on a sibling subdomain post a form with the cookie.
So a page on another host cannot call the application with nauth's cookie, even with CORS allowing it; use a token.
A request body that stops arriving for `limits.idle_timeout` (60 s) is ended. nauth rechecks the credential once a
minute on connections that stay open, and closes them once it is revoked.
