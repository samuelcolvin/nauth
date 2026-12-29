---
id: GHSA-7qx6-f23w-3w7f
project: goshs
category: unauthenticated-requests
published: 2026-04-14
severity: low
cvss: 0 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N
affected: github.com/patrickhener/goshs <= 1.1.4; goshs/v2 <= 2.0.0-beta.6
fixed: unknown
class: redirect header injection
relevance: medium
summary: "GET /?redirect sends a redirect to any url value and adds any caller-supplied header to the response, without authentication or CSRF check."
---

# GHSA-7qx6-f23w-3w7f: goshs: /?redirect endpoint redirects to any url= and writes any header= pair into the response

## What happened
The redirect endpoint of the file server takes a url parameter and redirects to it with no scheme or host validation. It also takes header parameters of the form Name: Value and writes them into the response with no allow-list of header names. The endpoint needs no authentication in the default deployment, lacks the CSRF guard added to other GET routes, and still answers in the mode that is meant to hide the server.

Mechanism: GET /?redirect&url=https://attacker.example&header=Set-Cookie: a=b.

## Relevance to nauth
nauth percent-encodes every byte of `next` that is not a letter or digit when it builds the login redirect, and `login::safe_next` refuses a value with any control character. A `Location` that is not a valid header value is not sent. `path::check` refuses a request path with an encoded control character with a 400. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with `%0d%0a` in the path, the query and `next`.

## References
- https://github.com/patrickhener/goshs/security/advisories/GHSA-7qx6-f23w-3w7f
- https://github.com/advisories/GHSA-7qx6-f23w-3w7f
