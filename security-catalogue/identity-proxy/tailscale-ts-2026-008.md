---
id: TS-2026-008
project: Tailscale
category: identity-proxy
published: 2026-07-13
severity: unknown
cvss: unknown
affected: "< 1.98.9 (Serve and Funnel)"
fixed: "1.98.9"
class: DoS
relevance: medium
summary: "A request with a non-absolute path sent the Serve handler lookup into an endless loop pinning a CPU core"
---

# TS-2026-008: Single malformed HTTP request pins a CPU core in Serve and Funnel

## What happened
Serve found the handler for a request by repeatedly trimming the path toward the root. A request whose path was not absolute never reached the root, so the loop never ended, and with no request timeout one request held a core indefinitely. Over Funnel this was reachable from the internet without authentication. The fix stops the walk for non-absolute paths.

## Relevance to nauth
nauth sees the same unusual request targets (asterisk-form, authority-form, absolute-form, empty paths) pre-auth. src/path.rs check() is called first in src/server.rs route() and refuses anything not normal with 400; worth confirming it rejects paths not starting with / and that config.rs public_match() and auth.rs link_matches() contain no loops over path segments.

## References
- https://tailscale.com/security-bulletins#ts-2026-008
