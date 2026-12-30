---
id: GHSA-rr42-h8r2-f28g
project: traefik
category: proxy-webserver
published: 2026-11-12
severity: medium
cvss: 6.3
affected: v2 <= v2.11.61; v3 >= v3.0.0, <= v3.7.17; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.1
fixed: v2.11.62, v3.7.18, v3.8.0-rc.2
class: DoS (CPU amplification in credential check)
relevance: medium
summary: "BasicAuth hashes passwords of any length with MD5-crypt, giving ~1857x CPU amplification before authentication"
---

# GHSA-rr42-h8r2-f28g: Unbounded BasicAuth password length gives ~1857x CPU amplification through MD5-crypt, pre-authentication

## What happened
The BasicAuth middleware did not limit password length before hashing, and MD5-crypt ($apr1$, $1$) cost grows with password length. An unauthenticated client could send passwords up to the entry point's header limit (1 MiB by default) and burn a lot of CPU per request. Patched versions reject passwords over 1024 bytes.

## Relevance to nauth
nauth checks presented credentials before authentication (Bearer tokens in src/gateway/auth.rs, client secrets via Secrets::verify_secret in src/crypto.rs and src/gateway/manage.rs, Basic client auth in src/gateway/oauth.rs). These use HMAC-SHA256, which is linear and cheap, and header size is capped by limits.header_bytes, so amplification is small; still worth rejecting over-long tokens early (Key::parse in src/gateway/keys.rs) before any store lookup or hashing.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-rr42-h8r2-f28g
- https://github.com/advisories/GHSA-rr42-h8r2-f28g
- https://github.com/traefik/traefik/releases/tag/v2.11.62
- https://github.com/traefik/traefik/releases/tag/v3.7.18
- https://github.com/traefik/traefik/releases/tag/v3.8.0-rc.2
