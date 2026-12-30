---
id: GHSA-cvvj-vqcj-pr6v
project: FastMCP
category: mcp-gateway
published: 2026-12-02
severity: medium
cvss: unknown
affected: fastmcp >= 2.11.0, < 3.4.12; fastmcp-slim >= 3.3.0b1, < 3.4.12; fastmcp >= 4.0.0a1, < 4.2.1; fastmcp-slim >= 4.0.0a1, < 4.2.1
fixed: fastmcp 3.4.12; fastmcp-slim 3.4.12; fastmcp 4.2.1; fastmcp-slim 4.2.1
class: missing scope enforcement
relevance: low
summary: "Several auth providers dropped required_scopes when a custom token_verifier was passed."
---

# GHSA-cvvj-vqcj-pr6v: Auth providers drop required_scopes when a custom token_verifier is passed

## What happened
Providers for WorkOS AuthKit, Supabase, Keycloak, Scalekit, Descope and others ignored required_scopes when given a custom verifier, so tokens without the required scopes were accepted.

## Relevance to nauth
nauth does not use scopes for interactive users; client-credentials scopes are checked in src/gateway/oauth.rs. Low relevance.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-cvvj-vqcj-pr6v
