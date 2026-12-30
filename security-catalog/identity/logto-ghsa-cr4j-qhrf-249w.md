---
id: GHSA-cr4j-qhrf-249w
project: Logto
category: identity
published: 2026-11-09
severity: high
cvss: 7.5
affected: "<= 0.3.11"
fixed: "0.3.12"
class: DoS
relevance: low
summary: "@logto/tunnel sized a read buffer from the unclamped Range end, so one unauthenticated request aborted the Node process."
---

# GHSA-cr4j-qhrf-249w: Unauthenticated one-request denial of service in `@logto/tunnel`: the `Range` end is never clamped to the file size, so `fileHandle.read()` gets a length above `INT32_MAX` and Node aborts

## What happened
The tunnel's static file handler allocated a buffer from the requested Range end without limiting it to the file size and passed its length to a native read. A length above the 32-bit signed limit failed a native assertion, which JavaScript cannot catch, and the process aborted. One GET with a large Range killed the tunnel.

## Relevance to nauth
nauth does not serve files or handle Range itself; it streams the upstream response through src/gateway/proxy.rs and passes Range on. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-cr4j-qhrf-249w
