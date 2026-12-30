---
id: GHSA-p6ph-3jx2-3337
project: OpenList
category: path-matching
published: 2026-07-24
severity: medium
cvss: 4.3 (CVSS v3)
affected: github.com/OpenListTeam/OpenList/v4 <= 4.2.3
fixed: "4.2.4"
class: prefix match without segment boundary
relevance: medium
summary: "OpenList search checked BasePath by plain string prefix, exposing metadata of files in sibling directories with the same prefix."
---

# GHSA-p6ph-3jx2-3337: Prefix match without segment boundary in OpenList

## What happened
With the bleve search engine, the search handler limits results to the user namespace with a non-separator-aware prefix check, and the backend count is unfiltered. A low-privileged user can discover metadata of files in unauthorized sibling directories.

Path form: The search handler restricts results to the user BasePath with a simple string prefix check that is not separator-aware, so sibling directories sharing the prefix match.

## Relevance to nauth
In `site.access` (the `access-rules` branch (pull request 34)) the boundary is written in the entry. `auth:/account/*` and `open:/public/*` match `/account` or `/public` and what follows a `/`, never `/accounts` or `/publicity`. `/account*` matches every path that starts with that text, and is written that way on purpose. nauth's own paths are matched at a `/` boundary (`config::under`), and a link with a prefix covers only what follows a `/` (`src/gateway/auth.rs`). Checked: `/publicity` and `/healthzz` get a 401 with `open:/public/*` and `open:/healthz`. With `open:/*` last, `/accounts` and `/account.json` are open under `auth:/account/*`, which the README says.

## References
- https://github.com/advisories/GHSA-p6ph-3jx2-3337
