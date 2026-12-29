---
id: GHSA-p9mv-4x95-hm55
project: ModSecurity (libmodsecurity3)
category: path-matching
published: 2026-12-21
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: libmodsecurity3 <= 3.0.18
fixed: "3.0.19"
class: absolute-form request target in WAF variables
relevance: medium
summary: "libModSecurity v3 set REQUEST_URI and REQUEST_FILENAME wrongly for absolute-form request targets, so path rules could be bypassed."
---

# GHSA-p9mv-4x95-hm55: Absolute-form request target in WAF variables in ModSecurity (libmodsecurity3)

## What happened
When the request target is written in absolute form, libModSecurity v3 fills REQUEST_URI and REQUEST_FILENAME with values that do not match the path the server handles. Rules written against those variables can miss the request. ModSecurity v2 is not affected.

Path form: A request line in absolute form (GET http://host/path) gives wrong REQUEST_URI and REQUEST_FILENAME values in libModSecurity v3.

## Relevance to nauth
hyper parses the request target, and nauth takes the path from the parsed URI and forwards only the path and query, in origin form. Checked on a running nauth on the `access-rules` branch (pull request 34): `GET x:account`, `GET account/x` and `GET *` get a 400; `GET http://other.example/x` and `GET file://x?/y` get a 400 for the host; `GET http://<site>/account/x` is decided as `/account/x` and gets a 401; `GET //account/x` gets a 400 for the empty segment; CONNECT gets a 405. `odd_request_targets_refused` in `tests/proxy.rs` holds most of these.

## References
- https://github.com/owasp-modsecurity/ModSecurity/security/advisories/GHSA-p9mv-4x95-hm55
