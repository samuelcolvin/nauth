---
id: CVE-2026-55075, CVE-2026-55076, CVE-2026-138408, CVE-2026-68551, CVE-2026-143989, CVE-2026-59208, CVE-2026-0953, CVE-2026-114617
project: "OIDC/OAuth identity linking: Coder, Forgejo (as IdP), Budget Board, WordPress OpenID Connect Generic, n8n, Tutor LMS Pro, Authlib"
category: cross-product
published: 2026-03-10
severity: critical
cvss: 9.8 (CVE-2026-0953, CVE-2026-143989); 8.3 (CVE-2026-68551); 7.7 (CVE-2026-138408); 7.6 (CVE-2026-59208); 7.4 (CVE-2026-55075, CVE-2026-55076); 4.2 (CVE-2026-114617)
affected: Coder before 2.29.7/2.32.7/2.33.8/2.34.2; Forgejo before 15.0.12 and 17.0.2; Budget Board < 3.6.2; OpenID Connect Generic Client < 3.11.7; n8n < 2.27.4 and 2.28.0; Tutor LMS Pro <= 3.9.5; Authlib < 1.9.0
fixed: Coder 2.29.7, 2.32.7, 2.33.8, 2.34.2; Forgejo 15.0.12, 17.0.2; Budget Board 3.6.2; OIDC Generic 3.11.7; n8n 2.27.4, 2.28.1; Authlib 1.9.0; Tutor LMS Pro per vendor
class: Account takeover via identity-claim handling
relevance: high
summary: "Relying parties linked accounts by email without strict email_verified, let a non-boolean claim fail open, ignored iss when matching sub, or trusted a request email over the token"
---

# OIDC email_verified, issuer and email-matching account takeovers

## What happened
A 2026 cluster of relying-party bugs turned identity claims into account takeover. Coder linked OIDC logins to existing users by email and enforced `email_verified` only when it was a JSON boolean, so a string `"false"` or a missing claim failed open (CVE-2026-55075/55076). Budget Board matched on email alone with no `email_verified` check (CVE-2026-68551). Forgejo, acting as an IdP, let users make an unverified secondary address primary, so downstream services saw `email_verified: true` for an unverified address (CVE-2026-138408). n8n resolved tokens from several trusted issuers using only `sub`, ignoring `iss` (CVE-2026-59208). Tutor LMS Pro's social login did not check that the email in the request matched the validated token (CVE-2026-0953). The WordPress OpenID Connect Generic plugin had a privilege escalation (CVE-2026-143989) that a third-party write-up attributes to accent-insensitive email matching. Authlib let an ID token disable its own nonce check via a `nonce_supported: false` claim (CVE-2026-114617).

## Relevance to nauth
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. With `signup.mode = "organizations"` Google's `hd` must equal an entry of `signup.google_domains`, and the address must be in that domain. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://github.com/coder/coder/security/advisories/GHSA-9r87-mvcw-x35f
- https://github.com/coder/coder/security/advisories/GHSA-75vm-6w67-gwvp
- https://codeberg.org/forgejo/forgejo/src/branch/forgejo/release-notes-published/17.0.2.md
- https://github.com/teelur/budget-board/security/advisories/GHSA-576g-r8m3-q9vp
- https://patchstack.com/database/wordpress/plugin/daggerhart-openid-connect-generic/vulnerability/wordpress-openid-connect-generic-client-plugin-3-11-7-privilege-escalation-vulnerability
- https://blog.ostorlab.co/openid-connect-generic-account-takeover-cve-2026-143989.html
- https://github.com/n8n-io/n8n/security/advisories/GHSA-mq3m-f8x3-579w
- https://www.strix.ai/blog/n8n-cross-issuer-account-takeover
- https://www.wordfence.com/threat-intel/vulnerabilities/id/92a120ac-66ae-4678-a87a-e62da885d50b
- https://github.com/authlib/authlib/security/advisories/GHSA-c5mf-xmp2-59rc
