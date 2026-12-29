---
id: GHSA-v8g8-cp5j-42fg
project: tornado
category: python-web
published: 2026-10-22
severity: low
cvss: unknown
affected: "<6.6"
fixed: "6.6.0"
class: path traversal (file hashing)
relevance: low
summary: "static_url()/get_version() hashes files outside static_path on traversal input"
---

# GHSA-v8g8-cp5j-42fg: static_url()/get_version() hashes files outside static_path on traversal input

## What happened
static_url() hashed the named file to build a version string without checking that the path stayed inside static_path, so untrusted input with ../ made Tornado read and hash files elsewhere.

## Relevance to nauth
Application misuse of an API with untrusted input; nauth's path rules do not apply because the input is not the request path.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-v8g8-cp5j-42fg
