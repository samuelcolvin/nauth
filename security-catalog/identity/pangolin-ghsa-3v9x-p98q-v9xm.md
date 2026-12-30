---
id: GHSA-3v9x-p98q-v9xm
project: Pangolin
category: identity
published: 2026-11-30
severity: high
cvss: 8.5
affected: "< 1.27.2"
fixed: "1.27.2"
class: SSRF
relevance: low
summary: "AI gateway fetches an org-configured upstreamUrl without destination checks, reaching the unauthenticated internal control plane"
---

# GHSA-3v9x-p98q-v9xm: SSRF in AI gateway provider `upstreamUrl` allows reach into the internal control plane and cross-tenant data disclosure

## What happened

Any user who created an org could set an AI provider upstreamUrl, validated only as a syntactically valid URL. The gateway fetched it and streamed the response back, reaching the internal API on localhost and disclosing other tenants' data.

## Relevance to nauth

nauth's outbound requests go only to configured Google/GitHub endpoints (src/gateway/login.rs) and its configured store (src/store.rs); DCR redirect_uris in src/gateway/oauth.rs are never fetched server-side. Not applicable as long as no admin- or client-supplied URL is fetched.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-3v9x-p98q-v9xm
