---
id: GHSA-mm2q-qcmx-gw4w
project: RustFS
category: admin-api
published: 2026-04-25
severity: high
cvss: unknown
affected: "<= 1.0.0-alpha.91"
fixed: "1.0.0-alpha.98"
class: admin endpoint without its own check
relevance: medium
summary: "The service account list checked the update permission, so an updater could list root accounts and then replace a secret."
---

# GHSA-mm2q-qcmx-gw4w: RustFS list handler checked the permission of another admin action

## What happened
Each admin handler names the action it authorizes. The service account list named UpdateServiceAccount where its three sibling list handlers name ListServiceAccounts, so holders of the list permission got a 403 and holders of the update permission got the list. The update handler did not check who owned the target key, so the listed access keys let a delegated updater replace the secret of a root service account.

Mechanism: GET /rustfs/admin/v3/list-service-accounts?user=<other> is checked against AdminAction::UpdateServiceAccountAdminAction in rustfs/src/admin/handlers/service_account.rs.

## Relevance to nauth
Every route under `paths.admin` has the `admin::authenticate` middleware, and each handler then checks what the caller may do. A session, a user's token, a user's access token from an admin's client, and no token got a 401 on every route. The admin token was refused in `?auth=` and in the cookie. `/auth/%61dmin/users`, `/AUTH/admin/users` and `/auth/admin;x/users` are not the API: they need a credential for the application like any other path. `X-HTTP-Method-Override` did nothing. Checked with requests to a running nauth. Checked at commit 5312b6e.

## References
- https://github.com/rustfs/rustfs/security/advisories/GHSA-mm2q-qcmx-gw4w
