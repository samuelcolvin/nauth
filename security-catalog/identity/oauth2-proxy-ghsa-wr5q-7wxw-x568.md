---
id: GHSA-wr5q-7wxw-x568
project: oauth2-proxy
category: identity
published: 2026-10-01
severity: critical
cvss: 9.1
affected: ">= 6.1.0, <= 7.15.3"
fixed: 7.15.5 (advisory lists patched as > v7.15.4)
class: auth bypass
relevance: high
summary: "Trusted-IP exemption bypassed by spoofing the real-client-IP header or abusing leftmost X-Forwarded-For selection"
---

# GHSA-wr5q-7wxw-x568: Authentication bypass via spoofed client-IP headers

## What happened

oauth2-proxy can exempt configured source IPs from authentication. In reverse-proxy mode it took the client address from a configurable header without first checking that the connecting peer was a trusted proxy, so anyone reaching it could claim an exempt address. When the header was X-Forwarded-For it also picked the leftmost entry, which an attacker controls even when a legitimate proxy appends the real address. The fix checks the transport peer and walks the chain right to left, but operators must also scope trusted proxy ranges explicitly.

## Relevance to nauth

nauth has no IP-based authentication exemption, and src/headers.rs to_upstream() removes every client X-Forwarded-* and Forwarded header before setting X-Forwarded-For from the socket peer. With `upstream.behind_proxy` (commits 17c07a3 and f186396) the address is the one that the proxy in front gives, or that of the connection if the proxy's header is missing or invalid. The setting must name the right kind of proxy, or a client may choose that address (`known-security-issues.md`). `server::route` answers 403 to any peer that `server::from_the_proxy` does not accept, except for a `GET` of the JWKS from the same machine. The thing to keep checking is that no auth decision in src/gateway/auth.rs or src/server.rs ever reads a client-supplied address header.

## References

- https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-wr5q-7wxw-x568
