---
id: GHSA-q656-jppg-j2qr
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-11-23
severity: medium
cvss: 6.8
affected: ">= 0.15.0, < 0.68.0"
fixed: "0.68.0"
class: authentication too broad
relevance: low
summary: "A kubernetesServiceAccount OIDC config did not restrict which service accounts could authenticate."
---

# GHSA-q656-jppg-j2qr: MCPOIDCConfig kubernetesServiceAccount does not restrict which service accounts can authenticate

## What happened
The serviceAccount and namespace fields were documented as limiting accepted tokens but were not enforced, so any service account token from the cluster was accepted.

## Relevance to nauth
nauth has no Kubernetes token auth. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-q656-jppg-j2qr
