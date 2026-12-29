---
id: GHSA-qmqf-6vxq-c7f4
project: d9 (Directus fork, @wbce-d9/api)
category: unauthenticated-requests
published: 2026-12-08
severity: medium
cvss: 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N
affected: "@wbce-d9/api <= 12.5.11"
fixed: "12.6.0"
class: return url open redirect
relevance: medium
summary: "The SAML assertion consumer redirects to the posted RelayState without checking it, even when the SAML response is invalid."
---

# GHSA-qmqf-6vxq-c7f4: d9: SAML ACS endpoint redirects to an unvalidated RelayState, also on the error path

## What happened
The ACS handler reads RelayState from the request body and redirects to it after a successful login and also when parsing the SAML response fails. The start route validates the redirect target, but the ACS handler never calls that validator. Because the error path needs no valid assertion, anyone can make the endpoint redirect to an external site.

Mechanism: POST /auth/login/<saml-provider>/acs with SAMLResponse=invalid&RelayState=https://attacker.example.

## Relevance to nauth
nauth's return address is the `next` parameter of the login page. `login::safe_next` accepts it only if it starts with one `/`, does not start with `//` or `/\`, has no backslash and no control character anywhere, and its path passes `path::check` (no empty, dot or encoded-slash segment) and is not one of nauth's own pages; anything else becomes `/`. The value is checked again when the provider flow starts and is carried in an encrypted cookie. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with the URL forms of the 2026 findings, which are now in the unit test `next_only_local_paths`: all are refused. The 302 that sends a page load to the login page builds `next` from the request's own path and query, percent-encoded whole.

## References
- https://github.com/LaWebcapsule/d9/security/advisories/GHSA-qmqf-6vxq-c7f4
- https://github.com/LaWebcapsule/d9/commit/fbaca91348958934721cb67936c92ac26b97a2dc
- https://github.com/advisories/GHSA-qmqf-6vxq-c7f4
