---
id: GHSA-jccv-hmjw-vv9j
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: medium
cvss: 4.2
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: cookie shadowing
relevance: medium
summary: "get_cookie() trimmed Unicode whitespace from cookie names, letting a padded cookie shadow the real one."
---

# GHSA-jccv-hmjw-vv9j: Rustformation: Rustformation get_cookie() trims Unicode whitespace, potentially letting a padded cookie shadow the real one

## What happened
The template helper stripped Unicode whitespace such as U+00A0 from cookie names and returned the first match, so a client could send a padded duplicate before the real cookie and have its value used instead.

## Relevance to nauth
Relevant to nauth's cookie parsing in src/headers.rs: session_cookie() trims ASCII whitespace from names and treats two values as none, which defends against shadowing; strip_session_cookie() uses starts_with(COOKIE_NAME) after trim. Check both handle non-ASCII whitespace and odd encodings consistently so the cookie nauth authenticates is the one it strips.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-jccv-hmjw-vv9j
