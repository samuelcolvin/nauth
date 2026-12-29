---
id: certificate-transparency-hostname-exposure
project: Certificate Transparency
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: Every hostname placed in a publicly trusted certificate
fixed: Not applicable (by design)
class: information disclosure, monitoring
relevance: low
summary: "Every certificate Let's Encrypt issues is submitted to certificate transparency logs, so each hostname in it becomes public, and the same logs are how unauthorised issuance is found."
---

# certificate-transparency-hostname-exposure: Every certificate Let's Encrypt issues is submitted to certificate transparency logs, so each hostname in it becomes public, and the same logs are how unauthorised issuance is found.

## What happened
Let's Encrypt states that it submits all certificates it issues to CT logs. MDN describes the logs as append-only Merkle trees of issued certificates, notes that most valid publicly trusted certificates embed SCTs since June 2021, and that Firefox desktop requires CT inclusion from version 135. The jabber.ru operators found the attacker's certificates through a crt.sh review, and the TrackJS post recommends CT monitoring for the same reason. What a client can do: Tell operators that a hostname is published once a certificate is issued for it, so internal names should not be put in public certificates, and recommend a CT monitor that alerts on certificates the server did not request.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The certificate for the site's host is published in certificate transparency logs, as every public certificate is. nauth orders one name and no wildcard, and does not watch the logs for certificates it did not order; known-security-issues.md says so.

## References
- https://letsencrypt.org/docs/ct-logs/
- https://developer.mozilla.org/en-US/docs/Web/Security/Certificate_Transparency
