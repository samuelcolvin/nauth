---
id: mcp-remote F-10 (no CVE)
project: mcp-remote
category: mcp-oauth-jwt
published: unknown
severity: unknown
cvss: unknown
affected: mcp-remote 0.1.32 through 0.1.38
fixed: unknown
class: SSRF via redirect following in OAuth discovery
relevance: medium
summary: "mcp-remote OAuth discovery follows redirects without re-validating each hop"
---

# mcp-remote F-10 (no CVE): mcp-remote OAuth discovery follows redirects without re-validating each hop

## What happened
mcp-remote's OAuth discovery requests use fetch's automatic redirects, so a check on the first URL does not cover where the request ends up. A public attacker URL can redirect to localhost, private ranges or cloud metadata. Reported from source review; a CVE was listed as pending.

## Relevance to nauth
nauth's outbound reqwest client disables redirects entirely (src/tls.rs redirect::Policy::none()), which is the right control; keep it for provider token, JWKS and API calls.

## References
- https://github.com/playb0t/mcp-remote-oauth-security/blob/v1.0.1/advisories/F-10-redirect-validation-bypass.md
- https://github.com/playb0t/mcp-remote-oauth-security
