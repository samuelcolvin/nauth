---
id: GHSA-pxh4-839p-c8c8
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: 5.3 (CVSS v3)
affected: elysia >= 1.3.9, <= 1.4.30
fixed: elysia 1.4.31
class: request smuggling
relevance: high
summary: "Dynamic route params can smuggle a literal '/' via percent-encoding, enabling directory traversal"
---

# GHSA-pxh4-839p-c8c8: Dynamic route params can smuggle a literal "/" via percent-encoding, enabling directory traversal

## What happened
Elysia's router determines a :param segment's boundary by scanning the raw, still-percent-encoded URL for a literal "/", then decodes the captured value afterward. A percent-encoded "/" (%2f) inside what should be a single path segment survives the boundary check but becomes a literal "/" once decoded, so params. can contain full "../" sequences even though a :param is documented and structurally supposed to be exactly one path component. Any handler that joins a :param into a filesystem path without its own pattern validation is exposed to directory traversal via ordinary percent-encoding, with arbitrary depth (confirmed by stacking %2e%2e%2f).

## Relevance to nauth
nauth parses requests with hyper, refuses `Content-Length` together with `Transfer-Encoding` (src/server.rs `check_framing`) and re-frames each request on its own HTTP/1.1 connection to the upstream (src/gateway/proxy.rs), which makes client-driven desync against the upstream much harder; the same bug class still applies to nauth's own parsing and its pooled upstream connections.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-pxh4-839p-c8c8
- https://github.com/advisories/GHSA-pxh4-839p-c8c8
