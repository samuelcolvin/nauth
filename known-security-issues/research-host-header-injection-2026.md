---
id: CVE-2026-27959, CVE-2026-29199, CVE-2026-81179
project: Host header trust: Koa ctx.hostname, phpBB, SysReptor
category: research
published: 2026-02-26
severity: high
cvss: 8.1 (CVE-2026-81179); 7.5 (CVE-2026-27959); unknown (CVE-2026-29199)
affected: Koa < 3.1.2 and < 2.16.4; phpBB 3.0.0-3.3.15; SysReptor < 2026.58
fixed: Koa 3.1.2, 2.16.4; phpBB 3.3.16; SysReptor 2026.58
class: Host header injection / reset-link poisoning
relevance: low
summary: "Frameworks derived hostnames from an unvalidated Host header (including userinfo tricks like evil@host), poisoning password-reset and other absolute links"
---

# Host header injection into generated links

## What happened
Koa's `ctx.hostname` took everything before the first colon, so a Host containing `@` returned an attacker hostname (CVE-2026-27959). phpBB (CVE-2026-29199) and SysReptor with wildcard ALLOWED_HOSTS (CVE-2026-81179) built password-reset links from the Host header, so a victim's reset link could point at the attacker's server. The common fix is to build absolute URLs from configured base URLs and to reject unknown or malformed Host values at the edge.

## Relevance to nauth
nauth refuses any request whose authority is not `site.host` (server.rs, case-insensitive compare) and builds absolute URLs from `site.url` (for example scim.rs `location`, oauth.rs metadata, `iss`), then overwrites Host and sets `X-Forwarded-Host` from config before forwarding. This is the recommended design, so relevance is low; keep tests for `Host: site@evil`, `Host: evil@site`, `site:443` vs `site` and trailing-dot hosts so the comparison cannot be confused, and note that `/.nauth/jwks.json` is answered for any host.

## References
- https://github.com/koajs/koa/security/advisories/GHSA-7gcc-r8m5-44qm
- https://hackerone.com/reports/3543246
- https://www.cve.org/CVERecord?id=CVE-2026-29199
- https://github.com/Syslifters/sysreptor/security/advisories/GHSA-9x2r-5pff-8w6c
- https://www.endorlabs.com/learn/cve-2026-27959-koa
