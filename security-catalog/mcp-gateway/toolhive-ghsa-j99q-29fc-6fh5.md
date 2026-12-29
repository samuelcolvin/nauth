---
id: GHSA-j99q-29fc-6fh5
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-01
severity: low
cvss: 3.1
affected: ">= 0.25.0, < 0.72.0"
fixed: "0.72.0"
class: cross-origin request with injected token
relevance: low
summary: "The local LLM proxy checked Host but forwarded cross-origin requests with the user's OIDC token."
---

# GHSA-j99q-29fc-6fh5: thv llm proxy forwards cross-origin requests with the user's OIDC token

## What happened
thv llm proxy added the user's gateway token to every request. It defeated DNS rebinding with a Host check but did not check Origin, so a web page could send requests to localhost that went out with the user's token.

## Relevance to nauth
nauth authenticates browsers by cookie, so cross-origin requests to the proxied app carry the user's session (subject to SameSite). The application must defend against CSRF itself; nauth's cookie SameSite setting decides how much help it gets. Check the session cookie's SameSite value.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-j99q-29fc-6fh5
