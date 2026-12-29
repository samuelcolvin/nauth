---
id: mcp-dcr-deprecation-2026-07-28, CVE-2026-32235
project: MCP Dynamic Client Registration abuse and deprecation (MCP spec 2026-07-28); Backstage experimental OIDC provider
category: cross-product
published: 2026-03-12
severity: medium
cvss: 5.9 (CVE-2026-32235); unknown otherwise
affected: Authorization servers offering open RFC 7591 registration to MCP clients; @backstage/plugin-auth-backend < 0.27.1 with DCR or CIMD enabled
fixed: "@backstage/plugin-auth-backend 0.27.1; spec moves to Client ID Metadata Documents (CIMD)"
class: Client impersonation / consent phishing / redirect_uri allowlist bypass
relevance: high
summary: "Open DCR lets anyone register a client named like a trusted app with an attacker redirect URI; MCP 2026-07-28 deprecates DCR in favour of CIMD, and Backstage's DCR/CIMD redirect allowlist was bypassable"
---

# Dynamic Client Registration abuse in MCP, and the move to CIMD

## What happened
The MCP 2026-07-28 specification formally deprecated Dynamic Client Registration in favour of Client ID Metadata Documents (CIMD), where the client_id is an HTTPS URL whose metadata the authorization server fetches, and added SEP-837 (`application_type` during DCR) for localhost redirect URIs. The MCP security best-practices page notes that the confused-deputy and consent attacks against DCR-based proxies still apply while DCR is supported. Vendor research in 2026 described attackers registering clients named "Claude Desktop", "Cursor" or "Claude Code" with their own redirect URIs, so the user approves a familiar-looking consent screen, plus registration spam as a resource-exhaustion vector. Backstage's experimental OIDC provider (CVE-2026-32235, 2026-03-12) let a crafted redirect URI pass `allowedRedirectUriPatterns` for DCR/CIMD clients while resolving to an attacker host.

## Relevance to nauth
oauth.rs implements open RFC 7591 registration with a rate limit, a cap on registered clients, and redirect URIs restricted to https, loopback http or private-use schemes; the consent page shows `client_name` and the redirect host. Because names are attacker-chosen, the redirect host (not the name) is what protects users: test that it is shown for every scheme (private-use schemes have no host), that unicode/IDN and look-alike hosts are displayed in punycode, and that `localhost.evil.com`-style hosts are refused (a test exists). Consider tracking CIMD support, since 2026-07-28 clients will prefer it, and the IETF "shared consent" guidance (never reuse consent across client_ids).

## References
- https://blog.modelcontextprotocol.io/posts/2026-07-28/
- https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
- https://github.com/backstage/backstage/security/advisories/GHSA-wqvh-63mv-9w92
- https://workos.com/blog/dynamic-client-registration-dcr-mcp-oauth
- https://www.descope.com/blog/post/dcr-hardening-mcp
