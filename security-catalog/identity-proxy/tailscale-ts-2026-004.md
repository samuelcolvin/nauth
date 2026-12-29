---
id: TS-2026-004
project: Tailscale
category: identity-proxy
published: 2026-06-03
severity: unknown
cvss: unknown
affected: "< 1.98.9"
fixed: "1.98.9"
class: privilege escalation
relevance: low
summary: "Tailscale SSH checked Unix socket forwarding permissions lexically without resolving symlinks, exposing root-only sockets"
---

# TS-2026-004: Tailscale SSH Unix socket forwarding ignores symlink permissions

## What happened

Tailscale SSH authorized Unix socket forwarding by matching paths as strings without resolving symlinks. An unprivileged user could make a symlink in their own directory pointing at a protected socket and reach it over SSH, and since the daemon runs as root this exposed privileged sockets. The fix resolves symlinks and checks the destination.

## Relevance to nauth

nauth has no SSH or socket forwarding. The nearest code is the directory object store in src/store.rs, which should keep object paths under its root (paths are built from generated ids, not user input) and need not follow symlinks.

## References

- https://tailscale.com/security-bulletins#ts-2026-004
