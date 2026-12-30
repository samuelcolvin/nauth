---
id: GHSA-gcc4-wwpg-r8q8
project: mod_auth_openidc
category: proxy-webserver
published: 2026-08-09
severity: medium
cvss: unknown
affected: "<= 2.4.20 (per-issue start versions from v1.5 to v2.4.11.3)"
fixed: "2.4.20.1"
class: header injection / session fixation / XSS / CSRF / credential logging (8 issues)
relevance: high
summary: "mod_auth_openidc: multiple security fixes in mod_auth_openidc 2.4.20.1"
---

# GHSA-gcc4-wwpg-r8q8: Multiple security fixes in mod_auth_openidc 2.4.20.1 (header scrub bypass, session fixation, XSS, CSRF, duplicate params, logout, log leakage)

## What happened
An internal audit found eight issues, fixed together with no CVEs requested. The worst: four request paths answered without authentication (including the CORS preflight OPTIONS shortcut) skipped scrubbing of client-sent OIDC_* and claim headers, so the backend received forged identity headers. The others: login wrote the identity into whatever session id the browser presented (session fixation); unescaped values in generated discovery and auto-POST pages (XSS); discovery-response scopes and parameters applied without the CSRF check; extra authorization parameters could duplicate redirect_uri/prompt/max_age; unauthenticated front-channel logout revoked tokens at the OP by `sid`; back-channel logout tokens accepted without iat/jti; and tokens, client secrets and cookies written to the debug log.

## Relevance to nauth
Every item maps onto nauth. Checked: header stripping in to_upstream (src/headers.rs) runs for every forward including public paths (src/gateway/proxy.rs line 87), and src/gateway/auth.rs has no OPTIONS shortcut; login issues a fresh session key via ops.issue in callback_inner (src/gateway/login.rs), so no fixation; logout requires same-origin and a valid session; token/revoke forms refuse duplicate parameters (parse_form in src/gateway/oauth.rs). Still worth checking: that the authorize endpoint's Query<AuthorizeParams> rejects duplicated parameters, that minijinja auto-escaping covers every page value (src/pages.rs), and that reqwest error strings logged in src/gateway/login.rs never contain codes or tokens.

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-gcc4-wwpg-r8q8
