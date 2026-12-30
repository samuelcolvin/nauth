---
id: GHSA-wcr3-9x4c-f5gj, GO-2026-5823
project: Blnk
category: admin-api
published: 2026-05-26
severity: high
cvss: unknown
affected: "<= 0.14.2"
fixed: "0.14.3"
class: limited credential makes a stronger one
relevance: high
summary: "A key could create, list and revoke keys of another owner, or create one with wider scopes, by naming them in the request."
---

# GHSA-wcr3-9x4c-f5gj: Blnk took the owner and scopes of a new API key from the request

## What happened
The key management endpoints used the owner and scopes in the request to decide what the caller may do. A key that was not the master key could manage the keys of another owner and create a key with broader scopes than its own. The fix takes the owner from the authenticated key and requires the new scopes to be covered by it.

Mechanism: Key create, list and revoke requests with a different owner value, or a create request with scopes the calling key lacks.

## Relevance to nauth
An admin of this API is `read-write` or `read-only`, and a read-only admin gets a 403 for every method but `GET`, on every route (`caller::check`). No request makes an admin or changes the access of one: only `nauth admins` does, on the store itself and with `NAUTH_SECRET`. A user's session, token, link or OAuth token is refused here, and no endpoint issues an admin a credential. An application that creates links needs a `read-write` key, with which it can act as any user, as `known-security-issues.md` says. A link acts as one user, on the paths in its record, for `GET` and `HEAD` only. `tests/admin_boundary.rs` checks these.

## References
- https://github.com/blnkfinance/blnk/security/advisories/GHSA-wcr3-9x4c-f5gj
