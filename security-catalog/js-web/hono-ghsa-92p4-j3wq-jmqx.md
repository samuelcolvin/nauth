---
id: GHSA-92p4-j3wq-jmqx
project: Hono
category: js-web
published: 2026-11-11
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.5.1, <= 4.13.17
fixed: hono 4.13.18
class: information disclosure
relevance: low
summary: "`validator()` skips validation for requests whose `Content-Type` parameters are formatted differently (incomplete fix for GHSA-4h7h-rv7c-7m2v)"
---

# GHSA-92p4-j3wq-jmqx: `validator()` skips validation for requests whose `Content-Type` parameters are formatted differently (incomplete fix for GHSA-4h7h-rv7c-7m2v)

## What happened
validator('json') and validator('form') decide whether to read the request body by matching the whole Content-Type value against a strict pattern. A value that is legal but formatted differently, such as whitespace before ;, a trailing ;, or a parameter name with an underscore, does not match. The validation callback then receives an empty object, while c.req.json() and c.req.parseBody() in the handler still read the body. GHSA-4h7h-rv7c-7m2v fixed this for a multipart/form-data value with extra parameters.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-92p4-j3wq-jmqx
- https://github.com/advisories/GHSA-92p4-j3wq-jmqx
