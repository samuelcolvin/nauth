---
id: GHSA-j4gj-f54h-56j5
project: Kanidm
category: identity
published: 2026-05-27
severity: low
cvss: 1.8
affected: "<= 1.10"
fixed: ">= 1.11.0"
class: secret leak in logs
relevance: low
summary: "kanidm's Python FreeRADIUS module logged RADIUS passwords, returned secrets and the service account password"
---

# GHSA-j4gj-f54h-56j5: Python RADIUS module logs RADIUS passwords and returned cleartext RADIUS secrets

## What happened
The pykanidm FreeRADIUS integration set its logger to DEBUG and logged the whole RADIUS request (including User-Password), the token data returned by kanidm (including the user's cleartext RADIUS secret), and the service account credentials. Anyone with access to the container logs could recover them.

## Relevance to nauth
nauth has no RADIUS. The general lesson about not logging secrets applies: the request span in src/server.rs records only the path, not the query (which can carry ?auth= link credentials), and credentials should never appear in tracing fields in src/gateway/auth.rs, src/gateway/oauth.rs or src/gateway/login.rs.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-j4gj-f54h-56j5
