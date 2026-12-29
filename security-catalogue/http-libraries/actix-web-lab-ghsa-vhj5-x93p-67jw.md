---
id: GHSA-vhj5-x93p-67jw
project: actix-web-lab
category: http-libraries
published: 2026-03-11
severity: medium
cvss: 5.4
affected: "<0.26.0"
fixed: "0.26.0"
class: Host / authority / forwarded-header confusion
relevance: medium
summary: "actix-web-lab: actix-web-lab has host header poisoning in redirect middleware can generate attacker-controlled absolute redirects; fixed in 0.26.0"
---

# GHSA-vhj5-x93p-67jw: actix-web-lab has host header poisoning in redirect middleware can generate attacker-controlled absolute redirects

## What happened
The actix-web-lab crate was found to have this flaw: actix-web-lab has host header poisoning in redirect middleware can generate attacker-controlled absolute redirects. Affected versions: <0.26.0; fixed in 0.26.0. When the host or forwarding information one layer checks differs from what another layer routes on, attackers can reach virtual hosts or paths they should not, or poison caches and generated URLs.

## Relevance to nauth
nauth builds URLs and makes routing and auth decisions from Host and forwarded headers (src/headers.rs, src/server.rs). It does not use this project, but the same mismatch class (HTTP/2 :authority vs Host, X-Forwarded-* trust) applies to its design.

## References
- https://github.com/advisories/GHSA-vhj5-x93p-67jw
- https://github.com/robjtede/actix-web-lab/security/advisories/GHSA-vhj5-x93p-67jw
- https://github.com/robjtede/actix-web-lab/pull/292
- https://github.com/robjtede/actix-web-lab/commit/142c28b82eb59b67445a859a2a9b75e01a9964ee
- https://github.com/robjtede/actix-web-lab
- https://osv.dev/vulnerability/GHSA-vhj5-x93p-67jw
