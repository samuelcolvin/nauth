---
id: GHSA-656w-x92q-369m
project: Hono
category: js-web
published: 2026-11-26
severity: medium
cvss: 5.9 (CVSS v3)
affected: hono >= 4.8.0, < 4.13.23; hono >= 3.11.7, < 4.1.2; hono >= 5.0.0-rc.0, <= 5.0.0-rc.1
fixed: hono 4.13.23; hono 4.1.2; hono unknown
class: other
relevance: low
summary: "TrieRouter treats `__proto__` as a registered HTTP method, leading to `Object.prototype` pollution and failed responses"
---

# GHSA-656w-x92q-369m: TrieRouter treats `__proto__` as a registered HTTP method, leading to `Object.prototype` pollution and failed responses

## What happened
TrieRouter looked up the handler of a route by the HTTP method name on a plain object. When the method of a request was the name of an inherited property such as proto, the router wrote a property to Object.prototype. As a result, later requests in the same process could fail until the process was restarted.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-656w-x92q-369m
- https://github.com/advisories/GHSA-656w-x92q-369m
