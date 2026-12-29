---
id: GHSA-rf68-8gjr-36q7, CVE-2026-101090
project: Nezha Monitoring
category: unauthenticated-requests
published: 2026-09-15
severity: low
cvss: 2.9 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/E:P
affected: github.com/nezhahq/nezha 2.2.3
fixed: unknown (commit 38824dbc11a63964c5b9296ae4c68e62b34fa04b)
class: location from request header
relevance: high
summary: "Version 2.2.3 falls back to the request Host for the OAuth2 callback URL when the new dashboard_host setting is empty."
---

# GHSA-rf68-8gjr-36q7: Nezha: Host header again used for the OAuth2 callback URL when dashboard_host is empty

## What happened
The earlier fix took the host from the install_host setting. Version 2.2.3 added an optional dashboard_host setting and only uses a configured host when that new setting is non-empty. Deployments that upgraded with only install_host set therefore reflect the Host header into the callback URL again.

Mechanism: GET /api/v1/oauth2/github?type=1 with Host: evil.attacker.test and X-Forwarded-Proto: https while dashboard_host is empty.

## Relevance to nauth
The `Location` of nauth's login redirect is `paths.login` from the configuration with a `next` parameter, a path with no scheme or host, and absolute URLs nauth builds use `site.url`. No `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto` or `X-Forwarded-Prefix` header is read: a request for another host gets a 400. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with all four headers set to another site.

## References
- https://github.com/nezhahq/nezha/security/advisories/GHSA-rf68-8gjr-36q7
- https://github.com/nezhahq/nezha/commit/38824dbc11a63964c5b9296ae4c68e62b34fa04b
- https://github.com/advisories/GHSA-rf68-8gjr-36q7
