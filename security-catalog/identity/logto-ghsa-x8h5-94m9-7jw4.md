---
id: GHSA-x8h5-94m9-7jw4
project: Logto
category: identity
published: 2026-11-09
severity: medium
cvss: 6.8
affected: "<= 1.45.0"
fixed: "1.46.0"
class: info disclosure
relevance: medium
summary: "Logto email/SMS connector credentials were returned in API responses and stored in audit logs when an outbound request failed."
---

# GHSA-x8h5-94m9-7jw4: Email/SMS connector credentials returned in the API response body and stored in audit logs on an outbound network error

## What happened
When a connector's outbound request failed at the network level, several Logto connectors wrapped the raw HTTP client error, which carries the full request including API keys in headers, inside the error they threw. That error ended up in the API response body and in audit logs. The fix sanitizes these errors in core.

## Relevance to nauth
nauth logs provider errors in the callback in src/gateway/login.rs as `error = %e`, where the error is a reqwest error string. reqwest errors include the URL but not headers or bodies; check that no request URL carries a secret (the GitHub token is sent as a bearer header and the client secret in the form body) and that errors shown to users stay generic, as they do now.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-x8h5-94m9-7jw4
