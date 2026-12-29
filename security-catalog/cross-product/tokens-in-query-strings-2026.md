---
id: CVE-2026-26196, CVE-2026-34969, CVE-2026-62386
project: "Credentials in URL query strings (CWE-598): Gogs, Nhost, Grav API plugin"
category: cross-product
published: 2026-03-05
severity: high
cvss: 8.2 (CVE-2026-62386); 6.9 (CVE-2026-26196); 2.3 (CVE-2026-34969)
affected: Gogs < 0.14.2; Nhost < 0.48.0; Grav API plugin < 1.0.0-rc.16
fixed: Gogs 0.14.2; Nhost 0.48.0; Grav API plugin 1.0.0-rc.16
class: Sensitive token in URL (leak via logs, history, Referer)
relevance: medium
summary: "Apps accepting or emitting tokens in ?token=/?access_token= or redirect URLs leaked them via access logs, proxy/CDN logs, history and Referer"
---

# Access and refresh tokens in query strings

## What happened
Several 2026 advisories concerned tokens carried in URLs. Gogs still accepted `token` and `access_token` query parameters on its API, exposing them through logs, browser history and Referer (CVE-2026-26196). Nhost's OAuth callback put the refresh token in the redirect URL (CVE-2026-34969). The Grav API plugin accepted JWT access tokens via `?token=` on every route, giving broad admin API access to anyone who saw a log line or Referer (CVE-2026-62386). The common fix is to move tokens to headers or fragments, restrict query tokens to narrow, short-lived uses, and set a restrictive Referrer-Policy.

## Relevance to nauth
nauth deliberately supports `?auth=` temporary links. It strips the `auth` parameter before forwarding (headers.rs `split_auth_param`), sets `Referrer-Policy: no-referrer` on responses to link requests (auth.rs) and on its own pages (pages.rs). Remaining exposure: nauth's own access logs and tracing spans (check `url.path`/query fields never record the `auth` value), any CDN or proxy in front of nauth, browser history, and upstream pages that override Referrer-Policy or link out via JavaScript. Tests should assert the `auth` value never appears in logs, OTEL attributes or the upstream request, and that a link key is scoped (path, expiry, single-use where configured) so a leaked URL has limited value.

## References
- https://github.com/gogs/gogs/security/advisories/GHSA-x9p5-w45c-7ffc
- https://github.com/nhost/nhost/security/advisories/GHSA-g2qj-prgh-4g9r
- https://github.com/getgrav/grav/security/advisories/GHSA-4hpj-wmpw-ghwq
