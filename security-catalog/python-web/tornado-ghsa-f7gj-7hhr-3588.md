---
id: GHSA-f7gj-7hhr-3588
project: tornado
category: python-web
published: 2026-12-02
severity: medium
cvss: 5.3
affected: ">= 1.2.0, <= 6.6.1"
fixed: "6.6.2"
class: ReDoS
relevance: low
summary: "Denial of service through quadratic-time regular expression in tornado.escape.linkify"
---

# GHSA-f7gj-7hhr-3588: Denial of service through quadratic-time regular expression in tornado.escape.linkify

## What happened
tornado.escape.linkify took quadratic time on inputs with long runs of hyphenated words, so a few tens of kilobytes of text took seconds to process.

## Relevance to nauth
Application-level text processing; unrelated to nauth.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-f7gj-7hhr-3588
