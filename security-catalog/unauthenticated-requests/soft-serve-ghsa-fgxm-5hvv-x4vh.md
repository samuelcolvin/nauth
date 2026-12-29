---
id: GHSA-fgxm-5hvv-x4vh
project: Soft Serve
category: unauthenticated-requests
published: 2026-10-30
severity: medium
cvss: 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
affected: github.com/charmbracelet/soft-serve >= 0.5.0, < 0.12.3
fixed: "0.12.3"
class: user or path enumeration
relevance: low
summary: "A ?go-get=1 request for a path inside a private repository returns 200 with that repository's name and clone URL."
---

# GHSA-fgxm-5hvv-x4vh: go-get responses name private repositories

## What happened
Soft Serve answers go-get requests by walking up the path until it finds a repository and printing its name in a go-import meta tag. The walk checked that the repository existed but not that the caller could read it. An anonymous request therefore confirms and names private repositories.

Mechanism: A 200 response with a go-import meta tag for GET /<private>/anything?go-get=1.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-fgxm-5hvv-x4vh
- https://github.com/charmbracelet/soft-serve/security/advisories/GHSA-fgxm-5hvv-x4vh
- https://github.com/charmbracelet/soft-serve/commit/74e41543304d1e12fd54fc59e410bd428373dd34
- https://github.com/charmbracelet/soft-serve/commit/dc351aa0d824c8bef528c6924a7acdfb9f20c852
- https://github.com/charmbracelet/soft-serve/releases/tag/v0.12.3
