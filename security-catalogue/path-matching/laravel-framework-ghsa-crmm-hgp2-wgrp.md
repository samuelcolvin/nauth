---
id: GHSA-crmm-hgp2-wgrp
project: Laravel Framework
category: path-matching
published: 2026-06-17
severity: medium
cvss: 4.2 (CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N)
affected: laravel/framework >= 13.0.0, < 13.12.0; laravel/framework < 12.61.1
fixed: 13.12.0, 12.61.1
class: signed URL path confusion
relevance: low
summary: "Laravel local-disk temporary signed URLs can be parsed ambiguously, bypassing expiry or resolving another file."
---

# GHSA-crmm-hgp2-wgrp: Signed URL path confusion in Laravel Framework

## What happened
Under certain conditions a generated temporary signed URL is read differently by the server than at signing time. The request may resolve to an unintended resource and expiry may not be enforced. The upload variant may allow writing to an unintended location.

Path form: A temporary signed URL of the local filesystem driver can be parsed ambiguously, so the server resolves a different resource than was signed; the page does not give the path form.

## Relevance to nauth
This is specific to that project's own rule engine, cache or configuration, and nauth has no counterpart. On the `access-rules` branch (pull request 34) a path is checked once (`path::check`), matched once against the entries of `site.access` in order, and forwarded as it arrived, for every request on a connection: a second request on a kept-alive connection for an `auth:` path gets a 401.

## References
- https://github.com/advisories/GHSA-crmm-hgp2-wgrp
