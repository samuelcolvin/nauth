---
id: acme-tiny-issue-262
project: acme-tiny
category: acme-tls
published: 2021-07-04
severity: unknown
cvss: unknown
affected: unknown
fixed: no code change identified; a path traversal test was added in pull request 266
class: path traversal via challenge token (disputed)
relevance: medium
summary: "A reporter suggested the challenge token could reach os.path.join, open and os.remove unsanitized."
---

# acme-tiny-issue-262: A reporter suggested the challenge token could reach os.path.join, open and os.remove unsanitized.

## What happened
acme_tiny.py replaces characters outside [A-Za-z0-9_-] in the token with re.sub before joining it to the challenge directory. The reporter argued that special cases of re.sub could leave a malformed token unchanged and allow a path outside the directory to be written and removed. Another commenter replied that the pattern matches single characters, so every disallowed character is replaced. The maintainer added a test asserting that traversal is not possible and closed the issue.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no file for a challenge. The answers are a map in the `tls/state.json` record, and the token is only a key of that map. `acme::valid_token` accepts 1 to 128 base64url characters: `Acme::issue` refuses an order whose authority sends any other token, and `Acme::challenge` answers 404 for a request that names one without reading the store. The unit test `tokens` covers `..`, `/`, `.` and percent-encoding.

## References
- https://github.com/diafygi/acme-tiny/issues/262
