---
id: GHSA-647x-xcgh-6rpq
project: heimdall (Envoy gRPC decision API)
category: path-matching
published: 2026-08-05
severity: high
cvss: 7.8 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: github.com/dadrus/heimdall <= 0.17.18
fixed: "0.17.19"
class: duplicate slashes not normalized
relevance: medium
summary: "heimdall did not normalize duplicate slashes in Envoy gRPC decision mode, so a different rule applied than for the normalized path."
---

# GHSA-647x-xcgh-6rpq: Duplicate slashes not normalised in heimdall (Envoy gRPC decision API)

## What happened
In Envoy ext_authz gRPC mode heimdall matches rules on a path that still has adjacent slashes. The upstream service reads the normalized path. heimdall can therefore evaluate the request with a rule other than the one for the resource actually served. The HTTP decision API and proxy mode are not affected.

Path form: Adjacent slashes in the request path are not merged before rule matching in Envoy gRPC decision API mode.

## Relevance to nauth
nauth answers 400 for a path with an empty segment (`//admin`, `/a//b`), so it never matches or forwards one (`path::check`); one slash at the end is allowed. A request target that starts with `//` is refused the same way and is not read as an authority. Checked on the `access-rules` branch (pull request 34): `//account/x`, `/account//x` and `/public//admin` are refused, by the function and by a running nauth. An application whose URLs have empty segments cannot be put behind nauth.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-647x-xcgh-6rpq
