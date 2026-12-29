---
id: GHSA-x8cf-7x64-p9hm
project: Logto
category: identity-proxy
published: 2026-12-07
severity: medium
cvss: 6.3
affected: "<= 1.45.0"
fixed: none (CI workflow fix, no release)
class: command injection
relevance: low
summary: "Logto integration-test workflow interpolated github.head_ref into a shell step, allowing script injection from a crafted branch name."
---

# GHSA-x8cf-7x64-p9hm: GitHub Actions script injection via unsanitized github.head_ref in integration-test.yml (pwn request)

## What happened
A Logto CI workflow placed `github.head_ref`, the branch name of a PR, directly into a shell `run:` step. A branch name containing shell syntax could run commands on the runner. The fix moved the value into an environment variable and quoted it; no release was involved.

## Relevance to nauth
This concerns CI, not nauth runtime code. A search of nauth .github/workflows (ci.yml, release.yml) found no `head_ref` or `github.event` interpolation in `run:` steps.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-x8cf-7x64-p9hm
