---
id: teleport-18-7-6-encrypted-recordings-authz-bypass
project: teleport
category: identity-proxy
published: 2026-04-29
severity: high
cvss: unknown
affected: 18.x < 18.7.4
fixed: 18.7.4
class: auth bypass
relevance: low
summary: "Some Teleport v18 encrypted session recording APIs lacked authorization checks, letting an attacker upload recordings to the cluster."
---

# teleport-18-7-6-encrypted-recordings-authz-bypass: Authorization bypass in encrypted session recordings

## What happened
Teleport v18 added encrypted session recordings. Several of the upload APIs for them did not check authorization properly, so an attacker could create, upload and complete encrypted session uploads into the cluster. The changelog lists debug log lines that show the vulnerable APIs being called on clusters that do not use the feature. Announced in 18.7.6, which recommends upgrading from versions before 18.7.4.

## Relevance to nauth
Not applicable directly: nauth records no sessions. The lesson (every new API needs the same auth check as its siblings) applies to src/admin.rs and src/scim.rs routes, which should all pass through the same admin authentication.

## References
- https://goteleport.com/docs/changelog/
