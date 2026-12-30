---
id: teleport-18-7-6-aws-db-endpoint-ssrf
project: teleport
category: identity
published: 2026-04-29
severity: medium
cvss: unknown
affected: unknown
fixed: "18.7.4"
class: SSRF
relevance: low
summary: "Teleport did not validate AWS database endpoints for DynamoDB, OpenSearch and Keyspaces, so a crafted endpoint could steal signed database credentials."
---

# teleport-18-7-6-aws-db-endpoint-ssrf: SSRF via AWS database access endpoint

## What happened
For AWS-hosted database access, Teleport did not check that the configured connection endpoint really belonged to AWS. Someone able to edit Teleport configuration could point the endpoint at their own domain and receive requests signed with the database access credentials. Announced in 18.7.6 (rated medium).

## Relevance to nauth
Not applicable: nauth makes outbound requests only to Google and GitHub endpoints fixed in src/gateway/login.rs and to its object store; none of these URLs is taken from requests or admin API input.

## References
- https://goteleport.com/docs/changelog/
