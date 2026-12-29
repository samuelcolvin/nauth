---
id: GHSA-3278-c88v-xrh4
project: Kong Kubernetes Ingress Controller
category: proxy-webserver
published: 2026-05-13
severity: medium
cvss: 4.9
affected: v3.5.6 (per advisory)
fixed: "3.5.7"
class: credential leak (diagnostics)
relevance: medium
summary: "KIC diagnostics dumps showed secret-backed plugin config in plaintext despite --dump-sensitive-config=false"
---

# GHSA-3278-c88v-xrh4: Secret-backed plugin configurations leak through the diagnostics endpoint

## What happened
With diagnostics enabled (--dump-config=true) and sensitive dumping disabled, KIC still did not redact the Plugins field, so values resolved from configFrom.secretKeyRef (API keys, tokens, passwords) appeared in plaintext. The diagnostics endpoints have no authentication, so any workload able to reach the port could read them.

## Relevance to nauth
nauth exposes ops endpoints and telemetry (src/endpoints.rs, src/telemetry.rs). Check that no health, metrics or debug output includes NAUTH_SECRET, OAuth client secrets, provider secrets or store credentials, and that such endpoints are not reachable unauthenticated if they return config.

## References
- https://github.com/Kong/kubernetes-ingress-controller/security/advisories/GHSA-3278-c88v-xrh4
