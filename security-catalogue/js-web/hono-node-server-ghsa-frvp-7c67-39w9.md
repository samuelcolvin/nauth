---
id: GHSA-frvp-7c67-39w9
project: Hono (@hono/node-server)
category: js-web
published: 2026-07-21
severity: medium
cvss: 5.9 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.0.5; @hono/node-server < 1.19.15"
fixed: "@hono/node-server 2.0.5; @hono/node-server 1.19.15"
class: path traversal / file disclosure
relevance: low
summary: "Node.js Adapter for Hono: Path traversal in `serve-static` on Windows via encoded backslash (`%5C`)"
---

# GHSA-frvp-7c67-39w9: Node.js Adapter for Hono: Path traversal in `serve-static` on Windows via encoded backslash (`%5C`)

## What happened
On Windows hosts, an encoded backslash (%5C) in the request path decodes to \, which the Windows path resolver treats as a separator. serve-static then resolves a single URL segment such as admin\secret.txt into a nested file under the root and serves it, letting an attacker read static files meant to be protected behind prefix-mounted middleware. Directory escape (..) remains blocked.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream.

## References
- https://github.com/advisories/GHSA-frvp-7c67-39w9
- https://github.com/honojs/node-server/security/advisories/GHSA-frvp-7c67-39w9
- https://github.com/honojs/node-server/commit/cd076e117cfe4cb8d31f9eb11d2e8f38a6cb8faf
- https://github.com/honojs/node-server/releases/tag/v2.0.5
