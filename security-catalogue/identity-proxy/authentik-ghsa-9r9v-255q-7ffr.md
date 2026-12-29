---
id: GHSA-9r9v-255q-7ffr
project: authentik
category: identity-proxy
published: 2026-11-25
severity: high
cvss: 8.8
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: command execution
relevance: low
summary: "A kubeconfig on an authentik Kubernetes outpost integration could make the server execute commands and leak local secrets."
---

# GHSA-9r9v-255q-7ffr: Command execution via Kubernetes outpost integrations

## What happened
Kubeconfig files can name exec credential plugins and local file paths. authentik used the supplied kubeconfig as-is, so users allowed to create or edit Kubernetes outpost integrations could run commands on the server and read its secrets, taking over the IdP.

## Relevance to nauth
nauth has no Kubernetes integration. Not applicable; src/upstream.rs runs only the operator-configured child command from config.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-9r9v-255q-7ffr
