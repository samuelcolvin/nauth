---
id: GHSA-57vm-5fr9-3r5x
project: FastMCP
category: mcp-oauth-jwt
published: 2026-10-16
severity: high
cvss: unknown
affected: fastmcp < 3.4.8; fastmcp >= 4.0.0, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: injection / code execution
relevance: low
summary: "Incomplete fix for CVE-2025-64340: command injection in claude-code/gemini-cli installers via unsanitized --with deps, entrypoint, and env (Windows)"
---

# GHSA-57vm-5fr9-3r5x: Incomplete fix for CVE-2025-64340: command injection in claude-code/gemini-cli installers via unsanitized --with deps, entrypoint, and env (Windows)

## What happened
The FastMCP advisory "Incomplete fix for CVE-2025-64340: command injection in claude-code/gemini-cli installers via unsanitized --with deps, entrypoint, and env (Windows)" was published on 2026-10-16. The fix for CVE-2025-64340 (command injection in the Gemini CLI installer) added validate_server_name(name) and applied it to the name field only. The same two subprocess-backed installers (claude-code, gemini-cli) pass several other user/attacker-controlled fields into the same subprocess.run(cmd_parts) sink without any sanitization: the --with dependency list, the server entrypoint, and environment variable keys/values. Affected: fastmcp < 3.4.8; fastmcp >= 4.0.0, < 4.0.11. Fixed: fastmcp 3.4.8; fastmcp 4.0.11.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-57vm-5fr9-3r5x
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-57vm-5fr9-3r5x
