---
id: GHSA-hgp3-38vh-pv72
project: tornado
category: python-web
published: 2026-12-02
severity: low
cvss: 3.7
affected: "<=6.6.1"
fixed: "6.6.2"
class: request framing error on redirect (client)
relevance: low
summary: "SimpleAsyncHTTPClient sends a streamed request body, unframed, to the target of a redirect that changes the method to GET"
---

# GHSA-hgp3-38vh-pv72: SimpleAsyncHTTPClient sends a streamed request body, unframed, to the target of a redirect that changes the method to GET

## What happened
When a redirect changed the method to GET, SimpleAsyncHTTPClient cleared the body and framing headers but kept body_producer, so the streamed body was sent unframed to the redirect target, where it could be read as further requests.

## Relevance to nauth
HTTP client-side issue in the upstream application's outbound requests; nauth's request path does not touch it.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-hgp3-38vh-pv72
