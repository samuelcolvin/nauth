---
id: GHSA-j3r2-rrfw-mq2r
project: Hono
category: js-web
published: 2026-12-14
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 5.0.0, < 5.0.3; hono < 4.13.27
fixed: hono 5.0.3; hono 4.13.27
class: information disclosure
relevance: low
summary: "`validator()` skips validation for a `Content-Type` with more than one media type"
---

# GHSA-j3r2-rrfw-mq2r: `validator()` skips validation for a `Content-Type` with more than one media type

## What happened
validator('json') and validator('form') did not read the request body when the Content-Type header held more than one media type, for example when the header was sent twice. The validation callback then received an empty object, while c.req.json() and c.req.formData() in the handler still read the body. This case was not covered by the fix for GHSA-92p4-j3wq-jmqx.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-j3r2-rrfw-mq2r
- https://github.com/advisories/GHSA-j3r2-rrfw-mq2r
