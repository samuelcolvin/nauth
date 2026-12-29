---
id: GHSA-953h-535j-jg2v
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-10-07
severity: high
cvss: unknown
affected: "<= 1.1.0"
fixed: "1.2.0"
class: session hijack
relevance: high
summary: "Session resume did not check the subject embedded in the MCP session id, and the default Helm seed made session ids forgeable."
---

# GHSA-953h-535j-jg2v: MCP session resume does not verify the embedded anti-hijacking subject; default Helm seed makes session IDs forgeable

## What happened
Session ids embedded the caller's JWT sub to prevent hijacking, but the resume path never compared it with the current caller. The Helm chart also shipped a fixed default encryption seed, so attackers could forge valid session ids for other users. The Go vulnerability database tracks it as GO-2026-6808.

## Relevance to nauth
This is the MCP spec's session-binding requirement. nauth does not issue MCP session ids, so the upstream must bind sessions to the JWT sub nauth signs; consider documenting this in the README alongside the JWT verification instructions.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-953h-535j-jg2v
- https://pkg.go.dev/vuln/GO-2026-6808
