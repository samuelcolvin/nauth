---
id: GHSA-jrc6-fmhw-fpq2
project: Kimai
category: unauthenticated-requests
published: 2026-04-17
severity: low
cvss: 3.7 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N
affected: kimai/kimai <= 2.53.0
fixed: "2.54.0"
class: user or path enumeration
relevance: low
summary: "The same 403 body arrives about 25 ms sooner when the X-AUTH-USER username does not exist."
---

# GHSA-jrc6-fmhw-fpq2: API token authenticator hashes only for existing X-AUTH-USER values

## What happened
TokenAuthenticator loads the user first and calls the argon2id hasher only when one is found. The body and the 403 status are identical in both cases, so only timing leaks. The API firewall has no login throttling.

Mechanism: Response time of the 403 "Invalid credentials" for requests with X-AUTH-USER.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-jrc6-fmhw-fpq2
- https://github.com/kimai/kimai/security/advisories/GHSA-jrc6-fmhw-fpq2
