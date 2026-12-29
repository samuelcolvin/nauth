---
id: GHSA-vwf3-4xxj-qg6h
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-06-15
severity: high
cvss: unknown
affected: "< 1.0.0"
fixed: "1.0.0"
class: server-side template injection
relevance: low
summary: "Prompt templates were rendered with an unsandboxed Jinja2 environment, letting template authors run code."
---

# GHSA-vwf3-4xxj-qg6h: Server-Side Template Injection (SSTI) leading to Remote Code Execution in `PromptService._render_template` via unsandboxed Jinja2 Environment

## What happened
PromptService rendered stored prompt templates with a plain Jinja2 Environment, so a user allowed to create or edit templates could run arbitrary Python on the gateway.

## Relevance to nauth
nauth renders only its own built-in pages (src/pages.rs) with fixed templates. Check that client-provided values on the consent page (client_name and the host of the redirect URI) are escaped.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-vwf3-4xxj-qg6h
