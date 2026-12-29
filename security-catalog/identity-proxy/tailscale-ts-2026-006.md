---
id: TS-2026-006
project: Tailscale
category: identity-proxy
published: 2026-06-11
severity: unknown
cvss: unknown
affected: "< 1.98.9 (Tailscale SSH on Linux/Unix)"
fixed: "1.98.9"
class: auth bypass
relevance: low
summary: "Tailscale SSH accepted numeric UIDs as usernames so UID 0 bypassed nonroot ACL restrictions"
---

# TS-2026-006: Numeric UID login to Tailscale SSH bypasses root restrictions

## What happened
Tailscale SSH resolved a login name either as a username or as a numeric UID, but the policy check for root only compared names. A user allowed only non-root logins could ask for UID 0 and get a root shell. The fix rejects UIDs and all-digit usernames.

## Relevance to nauth
nauth has no SSH server or local accounts. The general lesson (check identity after canonicalising it, not before) maps loosely to email matching in src/login.rs admit() and normalise_email in src/ops.rs, which already canonicalise before comparing.

## References
- https://tailscale.com/security-bulletins#ts-2026-006
