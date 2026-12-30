---
id: fusionauth-1-69-2-account-takeover
project: fusionauth
category: identity
published: 2026-09-14
severity: critical
cvss: unknown
affected: "< 1.69.2"
fixed: "1.69.2"
class: account takeover
relevance: low
summary: "FusionAuth 1.69.2 fixed a critical, undisclosed security issue that could result in account takeover."
---

# fusionauth-1-69-2-account-takeover: Critical account takeover issue

## What happened
FusionAuth 1.69.2 fixes one security issue the vendor calls critical, which could lead to account takeover. The notes give no technical detail. A known issue in the same release (non-encoded query parameters on /oauth2/passwordless links causing a 403 on /confirmation-required) suggests the change touched passwordless link handling, but the notes do not say so directly.

## Relevance to nauth
nauth has no passwordless email links or passwords, so the likely area does not exist. Temporary ?auth= links in src/gateway/auth.rs are the closest feature; they are scoped by path and method via Token::allows() and stripped before proxying in src/headers.rs.

## References
- https://fusionauth.io/docs/release-notes
