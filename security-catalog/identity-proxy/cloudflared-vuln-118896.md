---
id: VULN-118896, VULN-143514
project: cloudflared
category: identity-proxy
published: 2026-07-15
severity: unknown
cvss: unknown
affected: "< 2026.7.2 (Linux, macOS); < 2026.7.3 (Windows)"
fixed: 2026.7.2 (Linux, macOS); 2026.7.3 (Windows)
class: token leak
relevance: low
summary: "cloudflared service install put the tunnel token on the --token command line, so unprivileged local users could read it with ps."
---

# VULN-118896: Tunnel token visible in process list after service install

## What happened
Installing cloudflared as a service with a token configured the init system to start it with --token on the command line, which any local user can see in ps output. 2026.7.2 changed the Linux and macOS installers to write the token to a mode-600 file and pass --token-file; 2026.7.3 did the same for the Windows service (VULN-143514).

## Relevance to nauth
Low: nauth passes the upstream only non-secret values (PORT, NAUTH_JWKS_URL, NAUTH_ISSUER) via environment in src/upstream.rs. Check that the nauth CLI in src/cli.rs and src/config.rs does not encourage passing signing keys, OAuth client secrets or admin tokens as command-line flags.

## References
- https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES
- https://github.com/cloudflare/cloudflared/commit/f70adda11cf4c1acf1aa9c1df952baa05269f074
- https://github.com/cloudflare/cloudflared/commit/45c0f22e97e3351021d006cf88b319f3cc3a657b
