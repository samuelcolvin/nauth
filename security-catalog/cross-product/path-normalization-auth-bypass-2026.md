---
id: CVE-2026-50559, CVE-2026-3125, CVE-2026-48710
project: "Path normalisation differentials: Quarkus, @opennextjs/cloudflare, Starlette (BadHost), AWS API Gateway trailing slash"
category: cross-product
published: 2026-03-04
severity: high
cvss: 7.7 (CVE-2026-3125); 7.5 (CVE-2026-50559); 6.5 (CVE-2026-48710)
affected: Quarkus before 3.37.0/3.36.3/3.33.2.1/3.27.4.1/3.20.6.2; @opennextjs/cloudflare (dev /cdn-cgi/image handler); Starlette < 1.0.1; an AWS HTTP API + Lambda authorizer deployment
fixed: Quarkus 3.37.0, 3.36.3, 3.33.3, 3.27.5, 3.20.6.2; Starlette 1.0.1; opennextjs per PR 1147
class: Path-based authorization bypass (parser differential)
relevance: medium
summary: "Security layers and routers disagreed on %3B matrix params, %2F/%5C, backslashes, Host-derived paths and trailing slashes, bypassing path-based auth"
---

# Path normalisation differentials that bypass path-based authorization

## What happened
Quarkus path-based authorization policies could be bypassed with encoded semicolons (`%3B`) that smuggle matrix parameters past the security layer, and with encoded slashes or backslashes (CVE-2026-50559). @opennextjs/cloudflare's worker normalized a backslash to a slash after Cloudflare's edge had treated it literally, reaching a development-only `/cdn-cgi/image/` handler and giving SSRF (CVE-2026-3125). Starlette rebuilt `request.url.path` from the Host header, so a crafted Host made middleware see a different path than the router (BadHost, CVE-2026-48710). A bug-bounty write-up (April 2026) showed an AWS HTTP API where `/v1/accounts` required auth but `/v1/accounts/` reached the backend without the authorizer context.

## Relevance to nauth
path.rs is designed against exactly this: it never rewrites a path and refuses empty segments, dot segments, backslashes, controls and encoded `/`, `.` and `\`, so nauth and the upstream see the same bytes. Gaps worth checking: `;` and `%3B` are allowed except straight after a dot segment, so an upstream framework (Java/Tomcat-style matrix params, Quarkus) may strip `;x` and route `/admin;x` to `/admin`; nauth's public-path rules match the literal string, and `/admin;x` is not public unless `/admin` is. A trailing slash is allowed, so public-path rules should be tested with `/public` vs `/public/` variants. The Host-derived-path trick does not apply because nauth checks and overwrites Host (server.rs, proxy.rs).

## References
- https://github.com/quarkusio/quarkus/security/advisories/GHSA-qcxp-gm7m-4j5v
- https://github.com/opennextjs/opennextjs-cloudflare/pull/1147
- https://www.cve.org/CVERecord?id=CVE-2026-3125
- https://badhost.org/
- https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr
- https://theguptalog.blogspot.com/2026/04/i-bypassed-aws-api-gateway-auth-with.html
