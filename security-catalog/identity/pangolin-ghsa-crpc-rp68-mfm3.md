---
id: GHSA-crpc-rp68-mfm3
project: Pangolin
category: identity
published: 2026-11-30
severity: high
cvss: 8.1
affected: "< 1.27.2"
fixed: "1.27.2"
class: auth bypass
relevance: medium
summary: "Private AI gateway skips per-resource authorization and trusts a client-supplied identity"
---

# GHSA-crpc-rp68-mfm3: Private AI Gateway skips per-resource authorization and trusts client-supplied identity

## What happened

Pangolin's private AI gateway resources were documented as per-user grants, but the gateway did not check the requester against the resource and accepted identity information the client could set. Any client with overlay access to one gateway resource could use others and impersonate users.

## Relevance to nauth

The nauth equivalent is the upstream trusting identity headers: src/headers.rs drops client Nauth-Jwt-Assertion and src/gateway/identity.rs signs a fresh short-lived JWT. The upstream must verify that JWT against /.well-known/jwks.json rather than trust any header blindly.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-crpc-rp68-mfm3
