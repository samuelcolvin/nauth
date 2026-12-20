---
id: CVE-2026-152637, CVE-2026-113703, CVE-2026-80349, CVE-2026-30975
project: Identity/forwarding header spoofing: GoDoxy ForwardAuth, SuggestArr, TarsWeb, Sonarr
category: research
published: 2026-03-25
severity: critical
cvss: 9.3 (CVE-2026-80349); 9.1 (CVE-2026-113703); 8.6 (CVE-2026-152637); 8.1 (CVE-2026-30975)
affected: GoDoxy 0.35.2 before 0.35.3; SuggestArr before 3.0.0; TarsWeb <= 3.0.14; Sonarr < 4.0.16.2942
fixed: GoDoxy 0.35.3; SuggestArr 3.0.0; Sonarr 4.0.16.2942; TarsWeb unknown
class: Authentication bypass by header spoofing
relevance: high
summary: "Auth proxies that strip X-Forwarded-For / Remote-User by exact hyphenated name were bypassed with underscore spellings that CGI/PHP/WSGI back-ends map to the same variable"
---

# Underscore header spellings and trusted X-Forwarded-For bypasses

## What happened
GoDoxy's ForwardAuth middleware stripped client identity headers by their hyphenated names, but `Remote_User` or `X_Forwarded_For` passed through; CGI and PHP back-ends map both spellings to the same `HTTP_REMOTE_USER` / `HTTP_X_FORWARDED_FOR` variable, so an attacker could impersonate users (CVE-2026-152637, 2026-12-15). A related 2026 cluster of apps trusted a client-supplied `X-Forwarded-For` for "local" access: SuggestArr via `ProxyFix(x_for=1)` with no proxy (CVE-2026-113703), TarsWeb via Koa `proxy=true` (CVE-2026-80349), and Sonarr's "disabled for local addresses" mode (CVE-2026-30975). In each case whoever reached the app directly, or through a proxy that passed the header on, became localhost or admin.

## Relevance to nauth
headers.rs strips `x-forwarded-*` by prefix, `forwarded`, `x-real-ip`, `authorization` and `nauth-jwt-assertion` by exact name, but nothing strips underscore spellings such as `X_Forwarded_For`, `X_Forwarded_Host`, `X_Real_IP` or `Nauth_Jwt_Assertion`, and hyper accepts underscores in header names. A WSGI/CGI-style upstream (and some Python and PHP servers) would merge these with nauth's own headers; for the JWT header this matters less because the upstream must verify the signature, but an upstream that reads `X-Forwarded-For`/`X-Forwarded-Host` through `environ` could see attacker values. Test sending `X_Forwarded_For: 127.0.0.1` and `Nauth_Jwt_Assertion: x` through nauth to examples/python/app.py; consider dropping any header whose name, with `_` mapped to `-`, matches a stripped name, or dropping all underscore names.

## References
- https://github.com/yusing/godoxy/security/advisories/GHSA-vq9j-8r8f-p6g2
- https://github.com/giuseppe99barchetta/SuggestArr/security/advisories/GHSA-fcjm-xhw8-pmh5
- https://github.com/TarsCloud/TarsWeb/issues/212
- https://github.com/Sonarr/Sonarr/security/advisories/GHSA-h5qx-5hjf-7c9r
- https://www.cve.org/CVERecord?id=CVE-2026-152637
