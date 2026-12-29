---
id: web-cache-deception-path-confusion-2026
project: Web cache deception via cache/origin path parsing differentials (CDNs and caches in front of origins)
category: cross-product
published: 2026-08-18
severity: unknown
cvss: unknown
affected: Cache/CDN plus origin combinations that disagree on delimiters, %2F decoding or %0A/%00 key truncation
fixed: n/a
class: Web cache deception
relevance: low
summary: "Cache deception still works via delimiter, encoded-slash and newline/null key-truncation differentials between cache and origin"
---

# Web cache deception through path confusion (2026 survey)

## What happened
A 2026-08-18 write-up by ZeddYu frames web cache deception as a cache/origin parser differential: the origin routes `/account/settings/x.css` to the account page while the cache stores it as a static asset. It reports three variants still working in 2026: delimiter disagreements (`;`, path parameters, `%3F`), encoded-slash disagreements over `%2F`, and caches truncating keys at `%0A` or `%00` while the origin serves the full path. Recommended mitigations are `Cache-Control: no-store` on authenticated responses and shared normalization between cache and origin. No CVEs are attached.

## Relevance to nauth
nauth has no cache, but operators may put a CDN in front of it, and authenticated responses from the upstream pass through nauth with `Cache-Control: private` added when the application set none. path.rs already rejects `%0A`, `%00` and encoded `/`, which removes two of the three variants at nauth itself; `;` is allowed except straight after a dot segment. nauth adds `Cache-Control: private` to an authenticated proxied response that sets none, so a shared cache in front does not store one user's page for another; it adds no `Vary: Cookie` or `Authorization`, and leaves a `Cache-Control` the application set as it is.

## References
- https://blog.zeddyu.info/2026/08/18/Web-Cache-Deception-Path-Confusion-2026/
