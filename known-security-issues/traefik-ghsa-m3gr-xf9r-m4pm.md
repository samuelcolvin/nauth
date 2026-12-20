---
id: GHSA-m3gr-xf9r-m4pm
project: traefik
category: proxy-webserver
published: 2026-12-11
severity: high
cvss: 7
affected: v2 >= v2.4.10, <= v2.11.64; v3 >= v3.0.0, <= v3.7.20; v3 >= v3.8.0-rc.1, <= v3.8.0
fixed: v2.11.65, v3.7.21, v3.8.1
class: auth fail-open on config error
relevance: medium
summary: "Unreadable clientAuth.caFiles entry is dropped, so the TLS option is built with no client CA and mTLS stops being enforced"
---

# GHSA-m3gr-xf9r-m4pm: File provider silently disables client-certificate authentication when a CA file cannot be read

## What happened
When a file-provider TLS option listed a CA file that existed but could not be read (a directory, or no read permission), Traefik logged the error and dropped the entry instead of failing. The option then had no client CA, so routers that relied on it accepted clients without a certificate while still being reported healthy. The same code dropped unreadable serversTransports rootCAs, falling back to system roots for backend verification. An attacker cannot cause the state, but anyone can exploit it once it exists. Patched versions keep the bad entry so the option fails closed.

## Relevance to nauth
nauth does not terminate TLS itself (src/server.rs serves a plain TcpListener; the scheme comes from site.url in src/config.rs) and has no client-certificate or per-host TLS options, so there is no analogue. The general lesson applies to nauth's config loading: a config value that cannot be read or parsed must stop startup, not be skipped. src/config.rs already returns errors for bad public_paths (check_public_path); worth checking the same holds for every security-relevant setting (keys, secrets, allowed users, upstream).

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-m3gr-xf9r-m4pm
- https://github.com/advisories/GHSA-m3gr-xf9r-m4pm
- https://github.com/traefik/traefik/releases/tag/v2.11.65
- https://github.com/traefik/traefik/releases/tag/v3.7.21
- https://github.com/traefik/traefik/releases/tag/v3.8.1
