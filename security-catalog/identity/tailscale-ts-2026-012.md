---
id: TS-2026-012
project: Tailscale
category: identity
published: 2026-10-13
severity: unknown
cvss: unknown
affected: libtailscale < 0.2.0 (and its bindings)
fixed: libtailscale 0.2.0
class: info disclosure
relevance: low
summary: "libtailscale keyed passed descriptors by the sender fd so connections got the wrong remote address"
---

# TS-2026-012: libtailscale SCM_RIGHTS descriptor mismatch returns wrong remote addresses

## What happened
libtailscale passed accepted connections to the embedding application over SCM_RIGHTS and kept their remote addresses in a table keyed by the sender's descriptor number. The receiver looked them up with its own number, which differs, so a connection could be reported with another connection's address. The copy path could also shut down an unrelated descriptor. The fix sends the address together with the descriptor.

## Relevance to nauth
nauth takes the peer address straight from the accepted socket in src/server.rs handle() and uses it only for X-Forwarded-For in src/headers.rs, never for an access decision, except that with `upstream.behind_proxy` (commits 17c07a3 and f186396) `server::route` answers 403 to a peer that is not the proxy (`server::from_the_proxy`), but for a `GET` of the JWKS from the same machine. Not applicable beyond that.

## References
- https://tailscale.com/security-bulletins#ts-2026-012
