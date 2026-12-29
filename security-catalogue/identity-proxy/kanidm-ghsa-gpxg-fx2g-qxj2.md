---
id: GHSA-gpxg-fx2g-qxj2
project: Kanidm
category: identity-proxy
published: 2026-04-30
severity: medium
cvss: 6.1
affected: "< 1.9.2"
fixed: ">= 1.9.3"
class: XSS
relevance: low
summary: "A displayname containing a closing script tag broke out of kanidm's passkey enrolment JSON and injected HTML"
---

# GHSA-gpxg-fx2g-qxj2: Stored HTML injection in passkey-enrolment partial via displayname → htmx-driven authenticated request forgery

## What happened
Kanidm's passkey registration page embedded the WebAuthn challenge, which includes the account displayname, as raw JSON in a script element marked safe. serde_json does not escape angle brackets, so a displayname with </script> ended the element and injected markup. With htmx and a CSP allowing unsafe-eval, injected attributes could make authenticated requests as the viewer, letting a people-admin escalate when a high-privilege user enrolled a passkey.

## Relevance to nauth
nauth has no passkeys and no inline scripts; src/pages.rs serves pages under a CSP with default-src none. User names from providers are stored on the user and sent in the identity JWT, and the consent page shows the user's email, so those values must stay HTML-escaped by the templates in src/pages.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-gpxg-fx2g-qxj2
