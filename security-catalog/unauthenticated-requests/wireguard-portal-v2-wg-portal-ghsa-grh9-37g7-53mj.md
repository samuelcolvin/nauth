---
id: GHSA-grh9-37g7-53mj
project: WireGuard Portal v2 (wg-portal)
category: unauthenticated-requests
published: 2026-02-02
severity: medium
cvss: 6.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
affected: github.com/h44z/wg-portal <= 2.1.1
fixed: "2.1.2"
class: return url open redirect
relevance: medium
summary: "The endpoint that starts OAuth login accepts a return parameter with insufficient validation and redirects there after login."
---

# GHSA-grh9-37g7-53mj: wg-portal: return parameter of the OAuth login start not validated

## What happened
The OAuth login initialization endpoint takes a return parameter naming where to go after authentication. Its validation was insufficient, so the user could be redirected to an external site once login completed.

Mechanism: return=<external URL> on the OAuth login start; form not given.

## Relevance to nauth
nauth's return address is the `next` parameter of the login page. `login::safe_next` accepts it only if it starts with one `/`, does not start with `//` or `/\`, has no backslash and no control character anywhere, and its path passes `path::check` (no empty, dot or encoded-slash segment) and is not one of nauth's own pages; anything else becomes `/`. The value is checked again when the provider flow starts and is carried in an encrypted cookie. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with the URL forms of the 2026 findings, which are now in the unit test `next_only_local_paths`: all are refused. The 302 that sends a page load to the login page builds `next` from the request's own path and query, percent-encoded whole.

## References
- https://github.com/h44z/wg-portal/security/advisories/GHSA-grh9-37g7-53mj
- https://github.com/h44z/wg-portal/commit/e62db0d62ebabbec39c767b953b92fb4b4d08a81
- https://github.com/h44z/wg-portal/releases/tag/v2.1.2
- https://github.com/advisories/GHSA-grh9-37g7-53mj
