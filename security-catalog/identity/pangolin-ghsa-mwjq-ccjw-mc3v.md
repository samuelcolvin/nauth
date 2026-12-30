---
id: GHSA-mwjq-ccjw-mc3v
project: Pangolin
category: identity
published: 2026-11-30
severity: medium
cvss: 5.6
affected: "< 1.27.2"
fixed: "1.27.2"
class: auth bypass
relevance: medium
summary: "AI gateway attributes requests to users from unauthenticated client-supplied resource-type and client-IP headers"
---

# GHSA-mwjq-ccjw-mc3v: AI gateway site-resource identity resolution trusts unauthenticated client-supplied headers for user attribution

## What happened

Pangolin's AI gateway relied on headers that Traefik was supposed to stamp to decide which user a request came from. Clients reaching the gateway directly could set them and have usage and budget charged to another user.

## Relevance to nauth

nauth deletes client X-Forwarded-* and Nauth-Jwt-Assertion in src/headers.rs and sets X-Forwarded-For from the socket peer. With `upstream.behind_proxy` (commits 17c07a3 and f186396) the address is the one that the proxy in front gives, or that of the connection if the proxy's header is missing or invalid. The setting must name the right kind of proxy, or a client may choose that address (`known-security-issues.md`). `server::route` answers 403 to any peer that `server::from_the_proxy` does not accept, except for a `GET` of the JWKS from the same machine. The deployment note matters too: the upstream run by src/upstream.rs should not be reachable except through nauth, or it must verify the signed JWT.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-mwjq-ccjw-mc3v
