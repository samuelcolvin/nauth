---
id: GHSA-3qrj-qhp9-8p3c
project: FrankenPHP
category: path-matching
published: 2026-12-17
severity: medium
cvss: 4.8 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N
affected: github.com/dunglas/frankenphp <= 1.14.1
fixed: "1.14.2"
class: opaque request target
relevance: medium
summary: "FrankenPHP passed an opaque request target to PHP as REQUEST_URI, though Caddy's path matchers saw an empty path."
---

# GHSA-3qrj-qhp9-8p3c: Opaque request target in FrankenPHP

## What happened
A client sends an HTTP/1.1 request line with an opaque target such as x:admin. Caddy path rules such as deny or basic_auth on /admin see an empty path and do not apply. The request reaches a front controller, and PHP routes on REQUEST_URI=admin.

Path form: The request line GET x:admin gives Caddy's matchers an empty path while PHP receives REQUEST_URI=admin.

## Relevance to nauth
hyper parses the request target, and nauth takes the path from the parsed URI and forwards only the path and query, in origin form. Checked on a running nauth on the `access-rules` branch (pull request 34): `GET x:account`, `GET account/x` and `GET *` get a 400; `GET http://other.example/x` and `GET file://x?/y` get a 400 for the host; `GET http://<site>/account/x` is decided as `/account/x` and gets a 401; `GET //account/x` gets a 400 for the empty segment; CONNECT gets a 405. `odd_request_targets_refused` in `tests/proxy.rs` holds most of these.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-3qrj-qhp9-8p3c
