---
id: GHSA-p442-5rpj-jqg7
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@sveltejs/kit >= 2.61.0, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: other
relevance: low
summary: "Private `query.live` functions could collide, returning results from a different function"
---

# GHSA-p442-5rpj-jqg7: Private `query.live` functions could collide, returning results from a different function

## What happened
Under certain circumstances, private (non-exported) query.live functions called with the same argument during a single request could end up sharing an underlying iterator. As a result, iterating one function could yield values produced by another, and the second function's own body (including any authorization or filtering logic it contains) would not run. This only affects apps using the experimental remote functions flag that iterate multiple non-exported query.live functions on the server within one request. The issue is fixed in @sveltejs/kit 3.4.1.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-p442-5rpj-jqg7
- https://github.com/advisories/GHSA-p442-5rpj-jqg7
