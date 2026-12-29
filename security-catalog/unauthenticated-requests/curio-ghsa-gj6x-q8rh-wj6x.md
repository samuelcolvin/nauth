---
id: GHSA-gj6x-q8rh-wj6x
project: Curio
category: unauthenticated-requests
published: 2026-02-26
severity: high
cvss: 7.1 CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N
affected: github.com/filecoin-project/curio >= 1.24.3, <= 1.27.2
fixed: 1.27.3-rc2
class: refusal reveals reason
relevance: medium
summary: "Several Curio handlers return raw database errors that can include the connection string and its password."
---

# GHSA-gj6x-q8rh-wj6x: Database errors with the connection string passed to http.Error

## What happened
Handlers passed database driver errors straight to http.Error(). Errors from the driver could contain the connection string, with host, user and password, because the string was built with the password in the URL.

Mechanism: The body of HTTP error responses built with http.Error().

## Relevance to nauth
Every 401 from nauth's proxy has the same body, `pages.unauthorized_message`, whether the credential is absent, expired, revoked, of the wrong kind or for an inactive person. The `WWW-Authenticate` challenge adds `error="invalid_token"` when a credential was presented, as RFC 6750 asks, which tells the caller only what it already knows. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23, by the test `unauthorized_text_from_config`. A 400 does say what is wrong with a path, which is not a credential. The log has the reason.

## References
- https://github.com/advisories/GHSA-gj6x-q8rh-wj6x
- https://github.com/filecoin-project/curio/security/advisories/GHSA-gj6x-q8rh-wj6x
- https://github.com/filecoin-project/curio/pull/919
- https://github.com/filecoin-project/curio/commit/551da78e0123892600d8e6dfe9de7a579055d80b
- https://github.com/filecoin-project/curio/blob/main/documentation/en/design/README.md#security-boundary
