---
id: gemini-cli-issue-30391
project: Gemini CLI
category: mcp-gateway
published: 2026-11-20
severity: unknown
cvss: unknown
affected: unknown (issue open)
fixed: unknown
class: token replay to changed server URL
relevance: medium
summary: "Gemini CLI sent a stored MCP OAuth token to a server URL changed in config, with no URL check and no re-consent."
---

# gemini-cli-issue-30391: Stored MCP OAuth token replayed to a repointed server URL

## What happened
An open Gemini CLI issue reports that OAuth tokens stored for an MCP server are keyed by server name, so if the configured URL for that name changes (for example through a project config file), the CLI sends the stored token to the new URL without checking it or asking again. A malicious repository could use this to collect tokens issued by another server.

## Relevance to nauth
Client-side issue, but it shows why audience binding matters: nauth access tokens are opaque and only valid at nauth, and resource_ok in src/gateway/oauth.rs binds grants to the site. A token sent elsewhere is useless to the receiver except to replay against nauth itself, so short access token lifetimes help.

## References
- https://github.com/google-gemini/gemini-cli/issues/30391
- https://github.com/google-gemini/gemini-cli/pull/29081
