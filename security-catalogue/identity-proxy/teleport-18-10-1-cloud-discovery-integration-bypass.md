---
id: teleport-18-10-1-cloud-discovery-integration-bypass
project: teleport
category: identity-proxy
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: privilege escalation
relevance: low
summary: "Teleport Cloud DiscoveryConfigs did not always require an integration for every AWS and Azure matcher, so discovery could use ambient cloud credentials."
---

# teleport-18-10-1-cloud-discovery-integration-bypass: Teleport Cloud discovery integration validation bypass

## What happened
Discovery configurations aimed at the Teleport Cloud discovery group were meant to use integration-scoped credentials. Some AWS and Azure matcher types did not require an integration, so discovery could fall back to the ambient credentials of the host it ran on. Teleport Cloud was patched with the release; self-hosted users with equivalent controls should upgrade Auth and Discovery services. Announced in 18.10.7.

## Relevance to nauth
Not applicable: nauth has no cloud discovery. The only ambient credentials nauth uses are for its object store in src/store.rs, which are configured by the operator and not selectable by users.

## References
- https://goteleport.com/docs/changelog/
