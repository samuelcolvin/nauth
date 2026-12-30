---
id: github-csrf-oauth-scope-downgrade-2014
project: GitHub
category: mcp-oauth-jwt
published: 2014-11-25
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: consent does not cover what is granted
relevance: high
summary: "A request for fewer scopes needed no consent, so a cross-site request took scopes away from an allowed application."
---

# github-csrf-oauth-scope-downgrade-2014: A forged request removed scopes from an allowed application

## What happened
An application that was authorized before is redirected without a page when it asks for the same scopes. A request for fewer scopes also needed no confirmation. An attacker could start that flow in the browser of a signed-in user and remove scopes from the token of an authorized application.

Mechanism: A cross-site authorization request for an authorized application, with fewer scopes.

## Relevance to nauth
nauth has the same page for clients that anyone can register. Every authorization shows it, and nothing is remembered: `prompt=none`, `confirm=1` and `decision=allow` in the request still gave the page. It names the client, the host the code goes to and the person the client will act as. What Allow approves is sealed in the form by `oauth::authorize` and read from there by `oauth::decide`, so it cannot change in between. The page does not show a requested scope, which nauth ignores. Checked with requests to a running nauth at commit 7229414.

## References
- https://bounty.github.com/2014/11/25/csrf-oauth-scope-downgrade.html
