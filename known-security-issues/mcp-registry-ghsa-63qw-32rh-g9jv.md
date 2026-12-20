---
id: GHSA-63qw-32rh-g9jv
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 1.2.0, < 1.8.18
fixed: github.com/modelcontextprotocol/registry 1.8.18
class: other
relevance: low
summary: "Registry edits can exceed the 4 KiB publisher-metadata limit"
---

# GHSA-63qw-32rh-g9jv: Registry edits can exceed the 4 KiB publisher-metadata limit

## What happened
The MCP Registry advisory "Registry edits can exceed the 4 KiB publisher-metadata limit" was published on 2026-11-27. In MCP Registry versions 1.2.0 through 1.8.17, a user with edit permission for a server could save more than 4 KiB of publisher-provided metadata on an existing version. The registry stored and served that larger metadata block to readers of the record. The confirmed impact is limited to publisher-provided metadata on records the user was already authorized to edit. Upgrade the registry to v1.8.18 or later. Starting with v1.8.18, full edits enforce the same 4 KiB limit as publishing, measured across the entire serialized publisher metadata object. Affected: github.com/modelcontextprotocol/registry >= 1.2.0, < 1.8.18. Fixed: github.com/modelcontextprotocol/registry 1.8.18.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-63qw-32rh-g9jv
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-63qw-32rh-g9jv
