---
id: letsencrypt-duplicate-serials-2023
project: Let's Encrypt / Boulder
category: acme-tls
published: 2023-06-15
severity: unknown
cvss: unknown
affected: 645 serial numbers issued during a nine-minute deploy window on 2023-06-15
fixed: Issuance halted and resumed the same day; revocations completed 2023-06-19
class: rolling deploy, precertificate mismatch
relevance: low
summary: "During a rolling restart, precertificates and final certificates were produced by CA instances with different profiles, so 645 serials had mismatched contents."
---

# letsencrypt-duplicate-serials-2023: During a rolling restart, precertificates and final certificates were produced by CA instances with different profiles, so 645 serials had mismatched contents.

## What happened
A profile change removing a policy OID and URL was deployed by rolling restart on 2023-06-15. For about nine minutes a precertificate request and the matching final certificate request could reach instances with different profiles, so one serial number had mismatched contents. Andrew Ayer reported it by email within minutes; issuance was halted for about 40 minutes and the affected certificates were revoked by 2023-06-19. What a client can do: A freshly issued certificate can be revoked days later through no fault of the client, so renewal checks must start soon after issuance and not only late in the lifetime.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is an error inside a certificate authority, which no client can prevent. What nauth does about the class: it asks the authority for the renewal window every `tls.check` and renews at once when told to, makes a new key for every order, and checks the certificate it is sent with `acme::check_issued`.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1838667
