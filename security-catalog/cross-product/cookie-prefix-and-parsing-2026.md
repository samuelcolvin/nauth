---
id: CVE-2026-150259, CVE-2026-9679, CVE-2026-115779, CVE-2026-128125, curl-issue-23773
project: "Cookie name/prefix and Set-Cookie parsing: ngx-cookie-service, curl, undici, @effect/platform, aiohttp"
category: cross-product
published: 2026-06-17
severity: medium
cvss: 2.3 (CVE-2026-150259); 5.9 (CVE-2026-9679); 6.3 (CVE-2026-115779, CVE-2026-128125); curl issue unknown
affected: ngx-cookie-service 1.0.0-22.2.1; curl (cookie engine, before fix in issue 23773); undici < 6.26.0 and 7.x < 7.28.0; @effect/platform < 0.97.1; aiohttp < 3.14.4
fixed: ngx-cookie-service 22.2.2; undici 6.26.0, 7.28.0; @effect/platform 0.97.1; aiohttp 3.14.4; curl per issue 23773
class: Cookie prefix bypass / cookie parsing differential
relevance: medium
summary: "__Host- protections were bypassed by decoding (%5F_Host-) and case (__host-) differences, and Set-Cookie parsers decoded or passed delimiters that enable header injection"
---

# Cookie prefix bypasses and cookie parsing differentials

## What happened
ngx-cookie-service URL-decoded cookie names in `getAll()`, so a sibling subdomain could set `%5F_Host-csrf` (which the browser does not treat as prefixed) and shadow the real `__Host-csrf` (CVE-2026-150259, 2026-12-11). A curl issue filed from Anthropic's OSS scanner (2026-11-06) reported that curl detected `__Host-`/`__Secure-` case-sensitively, so `__host-sid` could be stored without Secure or with a Domain and sent alongside the real cookie, which matters for sites that match names case-insensitively as RFC 6265bis expects. undici percent-decoded Set-Cookie values (`%0D%0A`, `%3B`), enabling response header injection in proxies that forward parsed values (CVE-2026-9679). @effect/platform allowed `;` in cookie name/domain/path (CVE-2026-115779), and aiohttp parsed unknown attributes as extra cookies without a jar limit (CVE-2026-128125).

## Relevance to nauth
nauth's `session_cookie` (headers.rs) matches the name `__Host-nauth` exactly after `trim()`, never decodes names, and treats two values as none, which defeats the shadowing pattern; `strip_session_cookie` and `to_client` use a case-sensitive `starts_with(COOKIE_NAME)`. Tests worth adding: `%5F_Host-nauth`, `__host-nauth` and `__HOST-nauth` from the client are ignored for auth (they currently are) and an upstream `Set-Cookie: __host-nauth=...` or `__HOST-nauth` is also blocked in `to_client`, since browsers apply prefixes case-insensitively and the current check would let the upstream set a differently-cased name. Rust's `str::trim` strips Unicode whitespace, but `HeaderValue::to_str` rejects non-ASCII, so the PortSwigger Unicode-whitespace trick should not apply; a test would lock that in.

## References
- https://github.com/stevermeister/ngx-cookie-service/security/advisories/GHSA-hq5c-xrc8-rvf7
- https://github.com/curl/curl/issues/23773
- https://github.com/nodejs/undici/security/advisories/GHSA-p88m-4jfj-68fv
- https://github.com/Effect-TS/effect/security/advisories/GHSA-chp3-j5qr-2vfr
- https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5pv8-vvhc-h7jv
