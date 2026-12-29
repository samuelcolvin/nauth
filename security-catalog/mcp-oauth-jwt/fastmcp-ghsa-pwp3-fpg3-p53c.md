---
id: GHSA-pwp3-fpg3-p53c
project: FastMCP
category: mcp-oauth-jwt
published: 2026-10-16
severity: low
cvss: unknown
affected: fastmcp >= 4.0.0b1, < 4.1.0; fastmcp >= 3.0.0b1, < 3.4.9
fixed: fastmcp 4.1.0; fastmcp 3.4.9
class: injection / code execution
relevance: low
summary: "Skill providers read a symlinked SKILL.md that points outside its skill folder"
---

# GHSA-pwp3-fpg3-p53c: Skill providers read a symlinked SKILL.md that points outside its skill folder

## What happened
The FastMCP advisory "Skill providers read a symlinked SKILL.md that points outside its skill folder" was published on 2026-10-16. FastMCP's SkillProvider confines supporting-file reads with the MCP SDK's safe_join(), and its manifest scanner deliberately omits symlinks whose targets resolve outside the configured skill directory. The main skill file is handled differently: both initial parsing and later MCP resource reads construct skill_info.path / skill_info.main_file directly. Consequently, a skill whose SKILL.md is a symbolic link to a file outside the skill directory causes FastMCP to read and expose that target through resources/read. Affected: fastmcp >= 4.0.0b1, < 4.1.0; fastmcp >= 3.0.0b1, < 3.4.9. Fixed: fastmcp 4.1.0; fastmcp 3.4.9.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-pwp3-fpg3-p53c
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-pwp3-fpg3-p53c
