---
id: oauth-scope-attack-2012
project: OAuth 2.0 drafts (Facebook)
category: mcp-oauth-jwt
published: 2012-02-17
severity: unknown
cvss: unknown
affected: draft-ietf-oauth-v2-23
fixed: unknown
class: client not told which scope it got
relevance: high
summary: "A user edited the scope in the authorization URL, and the client could not tell that its token allowed less."
---

# oauth-scope-attack-2012: A user could change the scope and the client was not told

## What happened
The person who signs in can edit the scope in the authorization request before it reaches the server. The draft required a scope in the token response only when the server saw a difference from the request, and here it saw none. The client gave its service without the permission it had asked for. The authors showed it with Facebook and proposed to always return the scope.

Mechanism: Remove a scope from the authorization URL in the address bar before the page loads.

## Relevance to nauth
nauth does this. `oauth::authorize` ignores a scope that it does not know, and the token response has no `scope`, which RFC 6749 section 5.1 says means that the client got what it asked for. A client whose authorization request asked for `read` got a token with which it could GET and POST any path of the application. A client credentials request that names a scope is refused. The Allow page says that the client will act as the person, and the README that nauth has no scopes. See `known-security-issues.md`. Checked with requests to a running nauth at commit 7229414.

## References
- https://go.mail-archive.com/oauth@ietf.org/msg07404.html
