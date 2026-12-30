---
id: GHSA-6g5v-v6mm-qqfv
project: LiteLLM
category: mcp-gateway
published: 2026-12-18
severity: critical
cvss: 9.9
affected: litellm < 1.108.33; litellm >= 1.109.0, < 1.112.9; litellm >= 1.113.0, < 1.113.7; litellm >= 1.114.0, < 1.114.1
fixed: litellm 1.108.33; litellm 1.112.9; litellm 1.113.7; litellm 1.114.1
class: request validation bypass
relevance: medium
summary: "A mixed-case form Content-Type let any virtual key bypass request body checks and read the proxy's credentials."
---

# GHSA-6g5v-v6mm-qqfv: Mixed-case form Content-Type header lets any virtual key bypass request body checks and read the proxy's credentials

## What happened
LiteLLM's body checks keyed on a lower-case form content type. Sending the same type in mixed case skipped them while the body was still parsed, letting a key holder set parameters that exposed the proxy's provider credentials.

## Relevance to nauth
nauth's token and register endpoints parse forms and JSON directly (src/gateway/oauth.rs parse_form). Check content-type handling there is case-insensitive or irrelevant to security decisions.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv
