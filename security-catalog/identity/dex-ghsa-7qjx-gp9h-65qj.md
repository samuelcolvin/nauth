---
id: GHSA-7qjx-gp9h-65qj
project: Dex
category: identity
published: 2026-05-20
severity: high
cvss: unknown
affected: "> 2.45.1"
fixed: unknown
class: auth bypass
relevance: low
summary: "Dex's token-exchange handler skipped the per-client AllowedConnectors check enforced by its other flows"
---

# GHSA-7qjx-gp9h-65qj: Token-exchange endpoint missing AllowedConnectors enforcement

## What happened
Dex lets each client be restricted to a list of connectors (upstream identity sources). The login and authorization-code paths enforce that list, but handleTokenExchange read connector_id from the request and issued tokens without checking it. A client limited to one connector could obtain tokens carrying identities from a connector it was not allowed to use.

## Relevance to nauth
nauth has no token exchange grant and no per-client connector restrictions; every sign-in goes through src/gateway/login.rs with the same admit() policy. The general lesson (every grant type in src/gateway/oauth.rs token handling must apply the same client checks) still applies to the authorization code, refresh and client credentials branches.

## References
- https://github.com/dexidp/dex/security/advisories/GHSA-7qjx-gp9h-65qj
