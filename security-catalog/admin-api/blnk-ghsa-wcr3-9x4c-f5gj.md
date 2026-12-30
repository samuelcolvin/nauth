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
An admin may do everything with this API, and a service client may do only what its scopes say (`admin::Needs`). A `nauth:links` token may create a link, revoke one that it created and end itself. It got a 403 for each of the 16 other operations (checked again when `nauth:users` was added). No request makes an admin: `admin::create_client` refuses any scope but `nauth:links` and `nauth:users`, `admin::delete_client` refuses an admin, and no endpoint rotates a client's secret. The tokens of this API have a kind and an endpoint of their own (`admin::token`), and hold no scopes. A client that registered itself cannot use that endpoint. What `nauth:links` does allow is broad: a link acts as any user, on any path, as `known-security-issues.md` says. Checked with requests to a running nauth. Checked at commit 5312b6e, and the tokens again at 149a227, after 8c8d9dd gave them a kind and an endpoint of their own (`tests/admin_boundary.rs`).

## References
- https://github.com/blnkfinance/blnk/security/advisories/GHSA-wcr3-9x4c-f5gj
