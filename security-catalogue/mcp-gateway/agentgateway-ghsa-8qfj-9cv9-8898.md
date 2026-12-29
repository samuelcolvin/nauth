---
id: GHSA-8qfj-9cv9-8898, CVE-2026-145313
project: agentgateway
category: mcp-gateway
published: 2026-12-01
severity: medium
cvss: 4.3
affected: "<v1.8.0"
fixed: v1.8.0
class: SSRF
relevance: low
summary: "The loopback and link-local restriction for dynamic backends was not enforced for CONNECT requests in route mode."
---

# GHSA-8qfj-9cv9-8898: Dynamic backend loopback and link-local restrictions skipped with CONNECT route mode

## What happened
agentgateway has a setting that stops dynamic backends from reaching localhost and link-local addresses. It was ignored for CONNECT requests when the connect front-end policy was in route mode, letting clients tunnel to loopback or metadata addresses. Also tracked as CVE-2026-145313 by aggregators.

## Relevance to nauth
nauth does not support CONNECT tunnelling or dynamic backends; the upstream is fixed. nauth rejects CONNECT requests with a 405 rather than forwarding them (`server::route`).

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-8qfj-9cv9-8898
- https://www.cve.org/CVERecord?id=CVE-2026-145313
