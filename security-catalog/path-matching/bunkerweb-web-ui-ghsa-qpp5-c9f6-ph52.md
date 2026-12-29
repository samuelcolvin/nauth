---
id: GHSA-qpp5-c9f6-ph52
project: BunkerWeb web UI
category: path-matching
published: 2026-11-09
severity: low
cvss: unknown
affected: bunkerweb >= 1.6.9-rc2, < 1.6.17-rc2
fixed: 1.6.17-rc2
class: path suffix match for authorization
relevance: high
summary: "BunkerWeb's web UI classified POST requests as read-only by path suffix, so a reader passed the check on a configuration editor route."
---

# GHSA-qpp5-c9f6-ph52: Path suffix match for authorisation in BunkerWeb web UI

## What happened
The web UI decides that some POST requests are read-only by matching the end of the URL path. A user with the reader role passes the check on POST /configs/global/reports/data. The same collision exists for /reports/fetch, /reports/filters and /bans/fetch. The advisory says the editor does not change a configuration through these paths.

Path form: POST /configs/global/reports/data ends with a suffix the UI classes as read-only, though Flask routes it to the configuration editor.

## Relevance to nauth
This is the gap nauth has when `open:/*` is the last entry of `site.access` (the `access-rules` branch (pull request 34)). `auth:/account/*` covers `/account` and what is under it. It does not cover a second address that the application gives the same page: an extension (`/account.json`), a script name in front (`/index.php/account/x`), a framework's data route (`/_next/data/<build>/account.json`), or a view name appended to an open path. Checked: `/account.json` and `/_next/data/b/account.json` are open under `auth:/account/*` followed by `open:/*`. `auth:/account*` covers the first. The README and `known-security-issues.md` say to list what is open and leave the rest to the default, which has no such gap. With only `open:` entries, an exact one does not open a longer path: `/healthz/x` needs a credential.

## References
- https://github.com/bunkerity/bunkerweb/security/advisories/GHSA-qpp5-c9f6-ph52
