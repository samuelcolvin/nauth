---
id: teleport-18-10-3-roles-anywhere-authz-bypass
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.3"
class: auth bypass
relevance: low
summary: "Teleport issued AWS Roles Anywhere credentials before the normal app authorization ran, so users could get AWS credentials for apps and roles they were denied."
---

# teleport-18-10-3-roles-anywhere-authz-bypass: AWS Roles Anywhere credential generation authorization bypass

## What happened
When generating credentials for AWS Roles Anywhere apps, Teleport produced externally usable AWS credentials before the request went through the usual application authorization. A user able to call the certificate-generation APIs could ask for credentials for any Roles Anywhere app and role ARN, even ones their Teleport roles did not allow. Fixed in 18.10.3 and announced in 18.10.7.

## Relevance to nauth
nauth does not broker cloud credentials. The pattern to avoid (issuing a credential before the authorization check) applies to src/gateway/oauth.rs token(): check that issue_pair() is only reached after the client, code, PKCE verifier, redirect URI and resource have all been validated.

## References
- https://goteleport.com/docs/changelog/
