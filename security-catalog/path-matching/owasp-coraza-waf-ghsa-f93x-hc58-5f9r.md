---
id: GHSA-f93x-hc58-5f9r
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.0.0, <= 3.8.1
fixed: "3.8.2"
class: absolute-form request target in WAF variables
relevance: medium
summary: "Coraza kept the scheme and host in REQUEST_URI for absolute-form targets, so rules anchored at the start of the path missed."
---

# GHSA-f93x-hc58-5f9r: Absolute-form request target in WAF variables in OWASP Coraza WAF

## What happened
ProcessURI sets REQUEST_URI to the string form of the parsed URL. For an absolute-form target that string keeps the scheme and authority, while REQUEST_FILENAME holds only the path. A client can write the target in absolute form and avoid a rule anchored at the start of REQUEST_URI.

Path form: A request target in absolute form leaves the scheme and authority in REQUEST_URI, so a rule anchored at the start of REQUEST_URI does not match.

## Relevance to nauth
hyper parses the request target, and nauth takes the path from the parsed URI and forwards only the path and query, in origin form. Checked on a running nauth on the `access-rules` branch (pull request 34): `GET x:account`, `GET account/x` and `GET *` get a 400; `GET http://other.example/x` and `GET file://x?/y` get a 400 for the host; `GET http://<site>/account/x` is decided as `/account/x` and gets a 401; `GET //account/x` gets a 400 for the empty segment; CONNECT gets a 405. `odd_request_targets_refused` in `tests/proxy.rs` holds most of these.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-f93x-hc58-5f9r
