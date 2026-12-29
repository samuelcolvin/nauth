---
id: RUSTSEC-2026-0592, GHSA-hrj5-67jp-wqp9
project: url
category: nauth-dependency
published: 2026-11-20
severity: unknown
cvss: unknown
affected: "<2.5.9"
fixed: "2.5.9"
class: stack overflow / DoS (URL parsing)
relevance: medium
summary: "url 2.5.8 and earlier recursed once per blob: prefix in Url::origin(); locked 2.5.9 is fixed"
---

# RUSTSEC-2026-0592: Stack overflow in Url::origin() on nested blob: URLs

## What happened
`Url::origin()` handled `blob:` URLs by parsing the path as another URL and recursing, with no depth limit. A 50 KB URL with ten thousand `blob:` prefixes overflowed a 2 MiB thread stack and aborted the process. Fixed in 2.5.9.

## Relevance to nauth
url 2.5.9 is locked and fixed. nauth parses redirect URIs and resource URLs from clients, so this was the most relevant URL-parsing bug of the year; a grep of src/ finds no Url::origin() call. (Locked version: 2.5.9.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0592.html
- https://crates.io/crates/url
- https://github.com/servo/rust-url/pull/1186
- https://github.com/advisories/GHSA-hrj5-67jp-wqp9
- https://osv.dev/vulnerability/RUSTSEC-2026-0592
