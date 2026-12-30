# Open and private paths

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

## A request with no valid credential

A credential that is present but invalid gets 401, on open paths too.
The one exception is a stale session cookie, which is cleared and treated as absent.
With no credential, a private path gets a 302 to the sign-in page for a browser page load
(a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`).
Anything else, such as a `fetch`, an XHR, a stylesheet, an image, a script, an `<iframe>` or a client that is not a
browser, gets a plain text 401 whose body is `pages.unauthorized_message`.
nauth's plain text responses have `X-Content-Type-Options: nosniff`, so a browser does not read the text as HTML.
The 401 has `WWW-Authenticate: Bearer resource_metadata=...`, which starts an MCP client's OAuth flow.
