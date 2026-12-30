---
id: GHSA-5wcc-hf24-rf5h
project: authentik
category: identity
published: 2026-05-12
severity: high
cvss: 8.7
affected: "<= 2025.12.4; <= 2026.2.2"
fixed: 2025.12.5, 2026.2.3
class: auth bypass
relevance: high
summary: "authentik nginx forward-auth trusted a client-supplied X-Original-URI header, so attackers could point it at an outpost path and get a 200 for any request."
---

# GHSA-5wcc-hf24-rf5h: Unauthenticated Access via Client-Controlled X-Original-URI Header in Nginx Forward-Auth Mode

## What happened
In nginx forward-auth mode, the outpost built the URL to evaluate from a header nginx never sets but which clients can send, and nginx forwards client headers to the auth subrequest. An attacker setting that header to an internal outpost path made the outpost answer 200, so nginx passed the real request to the backend unauthenticated.

## Relevance to nauth
nauth makes decisions only on the request line path (src/server.rs route, src/gateway/auth.rs proxy use req.uri().path()) and reads no X-Original-URI or X-Forwarded-* from clients; src/headers.rs to_upstream deletes every X-Forwarded-*, Forwarded and X-Real-IP. No code path consults such headers for authorization, and `to_upstream` also removes X-Original-URI, X-Original-URL and X-Rewrite-URL before forwarding.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-5wcc-hf24-rf5h
