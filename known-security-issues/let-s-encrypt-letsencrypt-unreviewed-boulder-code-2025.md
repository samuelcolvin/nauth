---
id: letsencrypt-unreviewed-boulder-code-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-06-18
severity: unknown
cvss: unknown
affected: Boulder release-2025-06-09, in production from 2025-06-12 to 2025-06-16; 0 certificates affected
fixed: Commit pushed to a release branch after review 2025-06-16
class: CA change control
relevance: low
summary: "A Boulder release was tagged from a developer's local branch and ran in production with one commit that had not been reviewed."
---

# letsencrypt-unreviewed-boulder-code-2025: A Boulder release was tagged from a developer's local branch and ran in production with one commit that had not been reviewed.

## What happened
A developer ran git switch -c origin/main instead of git switch -d origin/main, which created a branch from an in-progress commit, and the release tag was made from it. The unreviewed commit only removed dead code tied to a DNS-over-HTTPS feature flag. An external developer filed GitHub issue 8253. No certificates were affected and issuance was not stopped. What a client can do: Even a well-run ACME CA makes process mistakes, so the client should verify what it receives (names, key, chain, validity) rather than assume the CA's output is correct.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is an error inside a certificate authority, which no client can prevent. What nauth does about the class: it asks the authority for the renewal window every `tls.check` and renews at once when told to, makes a new key for every order, and checks the certificate it is sent with `acme::check_issued`.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1972745
