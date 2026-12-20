---
id: GHSA-gxvx-r3w2-mm6m
project: josekit (Rust)
category: mcp-oauth-jwt
published: 2026-11-22
severity: medium
cvss: unknown
affected: josekit <= 0.10.3
fixed: unknown
class: unknown crit header accepted
relevance: low
summary: "JWE decrypt ignores crit and inflates zip with no limit"
---

# GHSA-gxvx-r3w2-mm6m: JWE decrypt ignores crit and inflates zip with no limit

## What happened
The josekit (Rust) advisory "JWE decrypt ignores crit and inflates zip with no limit" was published on 2026-11-22. Three things in 0.10.3, the latest release. 1. JWE ignores crit. JweContext keeps an acceptable_criticals set, but neither JWE decoder reads it (compact decoder). A JWE with "crit":["myhdr"] decrypts and comes back with the header as is, through josekit::jwe::deserialize_compact and through a fresh JweContext. RFC 7516 §4.1.13 gives JWE crit the same rules as JWS: an extension the recipient doesn't understand makes it invalid. The same header on a compact JWS is refused, as it should be. 2. Affected: josekit <= 0.10.3. Fixed: unknown.

## Relevance to nauth
nauth never accepts JWTs from clients; it only verifies Google ID tokens (src/login.rs google). jsonwebtoken does not use crit for RS256 verification, so this class has little reach here.

## References
- https://github.com/advisories/GHSA-gxvx-r3w2-mm6m
- https://github.com/hidekatsu-izuno/josekit-rs/security/advisories/GHSA-gxvx-r3w2-mm6m
