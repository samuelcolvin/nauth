---
id: GHSA-9qxh-fpx5-vxvw
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: high
cvss: 8.8
affected: "< v1.0.7"
fixed: v1.0.7
class: parser differential / SSRF
relevance: low
summary: "The SQL sanitizer and resource_filter plugins decided on a string that the downstream consumer parsed differently, allowing privilege escalation and SSRF."
---

# GHSA-9qxh-fpx5-vxvw: Parse-gap bypasses in mcp-context-forge: SQL Sanitizer (privesc/DROP/mass-DELETE) and resource_filter SSRF

## What happened
Two policy plugins checked inputs with regexes and urlparse while the real consumers (a SQL engine and a WHATWG URL parser) interpreted the same text differently. Inputs crafted for the gap passed the checks but did something else downstream, including destructive SQL and requests to internal hosts.

## Relevance to nauth
nauth makes no content-based policy decisions on proxied bodies. The general lesson applies to nauth's own URL checks (redirect_uri_ok and resource_ok in src/gateway/oauth.rs use the url crate, which is WHATWG-compatible, and redirect URIs are compared exactly).

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-9qxh-fpx5-vxvw
