---
id: CVE-2026-73420, CVE-2026-134838
project: Unicode email normalisation/matching: NextAuth.js (Auth.js), Weblate
category: research
published: 2026-08-13
severity: critical
cvss: 9.1
affected: next-auth < 4.24.15 and 5.0.0-beta.4 to < 5.0.0-beta.32, @auth/core < 0.41.3; Weblate < 2026.11
fixed: next-auth 4.24.15, 5.0.0-beta.32; @auth/core 0.41.3; Weblate 2026.11
class: Account takeover via Unicode normalisation / case folding
relevance: medium
summary: "Validating an email before NFKC let a fullwidth @ redirect magic links; locale-sensitive case folding (dotless i) matched look-alike mailboxes in password reset"
---

# Unicode email normalisation and case-folding account takeovers

## What happened
NextAuth.js's default email normaliser checked for a single `@` before applying Unicode normalisation, so an address containing U+FF20 FULLWIDTH COMMERCIAL AT passed validation and then became a different address under NFKC, letting an attacker receive a victim's magic link (CVE-2026-73420, 2026-08-13). Weblate matched password-reset emails with case-insensitive Unicode folding, so a look-alike mailbox using a dotless i received the victim's reset link (CVE-2026-134838, 2026-11-22). The shared lesson is to canonicalise once, identically, before validation, storage and every lookup, and to send mail only to the stored address.

## Relevance to nauth
nauth identifies people by email for allow-lists, sign-up domains, `users add`, SCIM userName and admission after Google/GitHub sign-in (login.rs, ops.rs, scim.rs). Check how emails are compared (ASCII lowercase only, or Unicode lowercasing/case folding) and whether SCIM or the CLI can create a user whose address differs from a provider's only by Unicode case, width or a homoglyph. The safest rule for nauth is to reject non-ASCII local parts or compare exact bytes after ASCII lowercasing; test upper-case, fullwidth and Cyrillic look-alike variants against an existing ASCII address.

## References
- https://github.com/nextauthjs/next-auth/security/advisories/GHSA-7rqj-j65f-68wh
- https://github.com/WeblateOrg/weblate/security/advisories/GHSA-6hph-c9x9-4mcv
- https://blog.ostorlab.co/weblate-unicode-email-account-takeover-cve-2026-134838.html
