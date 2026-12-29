---
id: GHSA-j7f5-gfqm-pcx3
project: Pterodactyl Panel
category: unauthenticated-requests
published: 2026-06-26
severity: medium
cvss: 5.5 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P
affected: pterodactyl/panel < 1.12.3
fixed: "1.12.3"
class: user or path enumeration
relevance: low
summary: "An authenticated user can test whether an email is registered through the account email update endpoint."
---

# GHSA-j7f5-gfqm-pcx3: Email change endpoint confirms registered addresses without rate limiting

## What happened
The account email update endpoint reveals whether an address is already registered. Unlike the login and reset forms it has no rate limit or CAPTCHA, so it can be automated.

Mechanism: The response of the account email update request.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-j7f5-gfqm-pcx3
- https://github.com/pterodactyl/panel/security/advisories/GHSA-j7f5-gfqm-pcx3
