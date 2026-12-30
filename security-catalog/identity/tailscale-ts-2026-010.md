---
id: TS-2026-010
project: Tailscale
category: identity
published: 2026-07-24
severity: unknown
cvss: unknown
affected: "< 1.102.1 (Tailscale SSH with acceptEnv)"
fixed: "1.102.1"
class: info disclosure
relevance: medium
summary: "Forwarded SSH environment variables were visible on the child command line and written to logs"
---

# TS-2026-010: Accepted SSH environment variables exposed on command line and in logs

## What happened
Environment variables accepted from SSH clients were handed to a child process as a command-line argument, readable by other local users through /proc while it started. They were also logged at session start, including to Tailscale's log service. Tokens carried in those variables could leak. The fix passes them through an inherited file descriptor and keeps them out of logs.

## Relevance to nauth
The analogous risks are secrets leaking to the upstream child or into logs. src/upstream.rs run_slot() clears inherited variables before spawning and sets only PORT, NAUTH_JWKS_URL and NAUTH_ISSUER; check it removes NAUTH_SECRET and store credentials, and that tracing calls in src/gateway/auth.rs, src/gateway/oauth.rs and src/gateway/login.rs never log presented keys, codes or the ?auth= value.

## References
- https://tailscale.com/security-bulletins#ts-2026-010
