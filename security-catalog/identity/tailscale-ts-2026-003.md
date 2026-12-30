---
id: TS-2026-003
project: Tailscale
category: identity
published: 2026-05-29
severity: unknown
cvss: unknown
affected: tokens created 2026-03-01 to 2026-05-29 (service-side)
fixed: unknown
class: token leak
relevance: medium
summary: "Tailscale coordination server wrote complete OAuth client access tokens into tailnet audit log entries"
---

# TS-2026-003: OAuth access tokens recorded in tailnet audit logs

## What happened

Between March 1 and May 29, 2026, Tailscale's coordination server recorded full OAuth client access tokens in the audit log entries describing their creation. Tailnet admins who could read audit logs could use these tokens against the Tailscale API while valid; tokens lasted one hour. New entries are redacted.

## Relevance to nauth

Directly relevant to nauth's logging. Check that src/gateway/oauth.rs token()/issue_pair(), src/admin/api.rs token and link creation, and src/gateway/manage.rs issue() never log Key::reveal() output or the response body, and that request spans in src/server.rs do not record query strings (which can carry ?auth= link secrets) or Authorization headers; logged fields seen so far are ids, not secrets.

## References

- https://tailscale.com/security-bulletins#ts-2026-003
