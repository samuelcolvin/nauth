---
id: post-becomes-get-method-interchange-2026
project: "Research: When POST Becomes GET (Golinelli, Hannachi, Crispo)"
category: unauthenticated-requests
published: 2026-10-27
severity: unknown
cvss: unknown
affected: 407 of the Tranco top 10,000 sites tested
fixed: unknown
class: csrf method or content type
relevance: medium
summary: "An arXiv paper found 407 of 10,000 top sites answer a POST rewritten as GET equivalently; some checked CSRF tokens on POST only."
---

# Measurement of endpoints that accept a POST rewritten as a GET, including ones that skip CSRF token checks

## What happened
The authors built a tool that records POST requests in a browser, replays them as GET with the body moved to the query string and compares the responses against a baseline. High-confidence interchangeability appeared on 407 sites, 12.7% of those with captured POSTs. A token-replay check found sites that rejected an invalid CSRF token on POST but accepted it on the equivalent GET.

Mechanism: GET /endpoint?<former body parameters> in place of the POST, with an invalid or absent CSRF token.

## Relevance to nauth
nauth's cross-origin check for cookie requests is by method alone: every method except `GET`, `HEAD` and `OPTIONS` is checked, whatever the content type, and nauth removes the method override headers before forwarding, so a `POST` cannot become a `DELETE` after the check. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23: an unknown method and a lower-case `get` count as unsafe. Open: `GET`, `HEAD` and `OPTIONS` are forwarded without the check, and a `_method` field in a form body or query is the application's to refuse. An application that changes state on `GET` can be driven by a cross-site link while the person is signed in.

## References
- https://arxiv.org/abs/2610.37474
