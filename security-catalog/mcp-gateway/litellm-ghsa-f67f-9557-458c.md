---
id: GHSA-f67f-9557-458c
project: LiteLLM
category: mcp-gateway
published: 2026-12-16
severity: high
cvss: 8.2
affected: litellm < 1.108.32; litellm >= 1.109.0, < 1.112.8; litellm >= 1.113.0rc1, < 1.113.6; litellm >= 1.114.0.dev1, < 1.114.0
fixed: litellm 1.108.32; litellm 1.112.8; litellm 1.113.6; litellm 1.114.0
class: auth bypass (config type confusion)
relevance: medium
summary: "Pass-through endpoints with auth set to a non-boolean like 'true' accepted unauthenticated requests."
---

# GHSA-f67f-9557-458c: Pass-through endpoints with a non-boolean auth value such as "true" accept unauthenticated requests

## What happened
The auth setting of a pass-through endpoint was read one way at registration and another at request time, so a string value such as "true" ended up disabling authentication.

## Relevance to nauth
nauth parses its TOML config with typed serde structs (src/config.rs), so a string where a boolean is expected is a startup error. Keep config parsing strict (deny_unknown_fields, no loose coercion).

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-f67f-9557-458c
