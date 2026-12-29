---
id: TS-2026-009
project: Tailscale
category: identity-proxy
published: 2026-07-13
severity: unknown
cvss: unknown
affected: "< 1.98.9 (Tailscale SSH on Linux)"
fixed: "1.98.9"
class: argument injection
relevance: low
summary: "SSH usernames starting with a dash were passed to getent as flags, leading to a root session"
---

# TS-2026-009: Leading dash in SSH username enables root login on Linux

## What happened
Tailscale SSH looked up the requested user by running getent with the username as an argument. A name beginning with a dash was read as an option, getent dumped the passwd database, and Tailscale ended up opening a root session. This sidestepped the ACL rules on root. Leading dashes are now rejected.

## Relevance to nauth
nauth does not shell out with user-controlled values; src/upstream.rs runs the configured argv only, with values from config. Not applicable.

## References
- https://tailscale.com/security-bulletins#ts-2026-009
