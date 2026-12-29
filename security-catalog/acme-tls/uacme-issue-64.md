---
id: uacme-issue-64
project: uacme (uacme.sh hook script)
category: acme-tls
published: 2023-02-15
severity: unknown
cvss: unknown
affected: before 1.7.4
fixed: 1.7.4 (2023-02-15)
class: path traversal via challenge token
relevance: medium
summary: "The example hook uacme.sh built a file path from the server-supplied token and wrote the server-supplied key authorization to it."
---

# uacme-issue-64: The example hook uacme.sh built a file path from the server-supplied token and wrote the server-supplied key authorization to it.

## What happened
In uacme.sh the TOKEN value, which the ACME server controls, was used to construct the path of the challenge file, and AUTH, also from the server, was written into it. A hostile ACME server could therefore overwrite arbitrary files with content of its choosing. Release 1.7.4, published the same day, makes uacme validate the token received from the server.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no file for a challenge. The answers are a map in the `tls/state.json` record, and the token is only a key of that map. `acme::valid_token` accepts 1 to 128 base64url characters: `Acme::issue` refuses an order whose authority sends any other token, and `Acme::challenge` answers 404 for a request that names one without reading the store. The unit test `tokens` covers `..`, `/`, `.` and percent-encoding.

## References
- https://github.com/ndilieto/uacme/issues/64
- https://github.com/ndilieto/uacme/blob/master/ChangeLog
