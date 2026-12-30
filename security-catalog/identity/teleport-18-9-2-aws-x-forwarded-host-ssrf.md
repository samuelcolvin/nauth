---
id: teleport-18-9-2-aws-x-forwarded-host-ssrf
project: teleport
category: identity
published: 2026-06-26
severity: unknown
cvss: unknown
affected: unknown
fixed: "18.9.2"
class: SSRF
relevance: high
summary: "Teleport AWS app access trusted a client X-Forwarded-Host header, letting a crafted value send IAM-signed AWS API requests to an attacker host."
---

# teleport-18-9-2-aws-x-forwarded-host-ssrf: SSRF in AWS application access via X-Forwarded-Host

## What happened
Teleport AWS application access re-signs AWS API calls with IAM credentials and forwards them. It used the client-supplied X-Forwarded-Host header when deciding where to send the request, so a crafted header could divert IAM-signed requests to an attacker-controlled host. The changelog lists the fix under 18.9.2 (PR 67706).

## Relevance to nauth
This is the trusted-forwarding-header class nauth is built to avoid. src/headers.rs strips every client X-Forwarded-* and Forwarded header and sets X-Forwarded-Host from site.url; also confirm that nothing in src/gateway/login.rs, src/gateway/oauth.rs (issuer, redirect and resource_metadata URLs) or src/server.rs builds absolute URLs from the request Host or X-Forwarded-Host rather than the configured site URL.

## References
- https://goteleport.com/docs/changelog/
- https://github.com/gravitational/teleport/pull/67706
