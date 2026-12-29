---
id: rails-csrf-global-token-per-form-2026
project: Ruby on Rails
category: unauthenticated-requests
published: 2026-12-01
severity: unknown
cvss: unknown
affected: 8.1.4.1 named in the post
fixed: unknown
class: csrf token flaw
relevance: low
summary: "A Full Disclosure post says Rails checks the global CSRF token before the per-form token and still accepts legacy real_csrf_token forms."
---

# Full Disclosure post: global and legacy CSRF tokens still satisfy per-form token validation

## What happened
The author argues that the 2020 fix for CVE-2020-8166 was incomplete. Validation compares against the global token before the per-form token, so the token from the csrf-token meta tag satisfies the check on any action and method, which defeats per_form_csrf_tokens isolation. Rails also still accepts the unmasked and masked legacy forms of real_csrf_token, which is the HMAC key for per-form tokens. The post assigns no new CVE and notes that an attack still needs the session and must pass Origin checks.

Mechanism: Submit the global token from <meta name="csrf-token"> with a request to an action that expects a per-form token.

## Relevance to nauth
nauth has no CSRF token of its own. Its two forms, sign-out and OAuth consent, are protected by `Sec-Fetch-Site` or `Origin`, and the consent form also carries the request encrypted and bound to the session that was shown the page. The provider sign-in is bound by a random `state` kept in an encrypted cookie. Tokens of the application behind nauth pass through unchanged.

## References
- https://seclists.org/fulldisclosure/2026/Dec/2
