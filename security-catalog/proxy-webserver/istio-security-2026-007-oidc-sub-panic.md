---
id: ISTIO-SECURITY-2026-007 malformed sub panic (no CVE or GHSA)
project: Istio
category: proxy-webserver
published: 2026-10-15
severity: unknown
cvss: unknown
affected: 1.31.0 to 1.31.1, 1.30.0 to 1.30.5, 1.29.0 to 1.29.8
fixed: 1.31.2, 1.30.6, 1.29.9
class: DoS (panic in JWT claim handling)
relevance: medium
summary: "istiod panicked when its OIDC/JWT authenticator received a token with a malformed sub claim"
---

# ISTIO-SECURITY-2026-007 (OIDC sub claim): istiod panic on JWT with malformed sub claim

## What happened
Bulletin ISTIO-SECURITY-2026-007 lists, without a CVE, GHSA or score, a fix for an istiod panic when the OIDC/JWT authenticator received a token whose sub claim was malformed. A client presenting such a token could crash the control plane. The bulletin gives no further detail.

## Relevance to nauth
nauth reads claims from Google ID tokens (src/gateway/login.rs) and from its own OAuth tokens (src/gateway/oauth.rs, src/gateway/auth.rs). Check that a missing, non-string or oddly formatted sub, email or hd claim produces an error rather than an unwrap panic, ideally with a test using a validly signed token carrying such claims.

## References
- https://istio.io/latest/news/security/istio-security-2026-007/
