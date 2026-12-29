---
id: GHSA-78m5-6mqx-vrvm
project: Posh-ACME
category: acme-tls
published: 2026-12-19
severity: high
cvss: 7.4
affected: Posh-ACME >= 4.0.0-beta, < 4.37.1; Posh-ACME 4.38.0-beta; Posh-ACME.net46 >= 4.0.0, < 4.37.1
fixed: 4.37.1; 4.38.0-beta2
class: path traversal through the challenge token
relevance: medium
summary: "Posh-ACME did not check that HTTP-01 tokens use only base64url characters, so an ACME server could make the WebRoot plugin overwrite and delete files outside the web root."
---

# GHSA-78m5-6mqx-vrvm: Posh-ACME did not check that HTTP-01 tokens use only base64url characters, so an ACME server could make the WebRoot plugin overwrite and delete files outside the web root.

## What happened
ConvertTo-PAAuthorization passed the token values of the ACME server's challenges to the caller unchanged. With the WebRoot plugin, Submit-ChallengeValidation calls Publish-Challenge and Unpublish-Challenge with that token as part of a file path. A token containing path separators therefore writes, and later deletes, a file outside the configured web root.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no file for a challenge. The answers are a map in the `tls/state.json` record, and the token is only a key of that map. `acme::valid_token` accepts 1 to 128 base64url characters: `Acme::issue` refuses an order whose authority sends any other token, and `Acme::challenge` answers 404 for a request that names one without reading the store. The unit test `tokens` covers `..`, `/`, `.` and percent-encoding.

## References
- https://github.com/rmbolger/Posh-ACME/security/advisories/GHSA-78m5-6mqx-vrvm
