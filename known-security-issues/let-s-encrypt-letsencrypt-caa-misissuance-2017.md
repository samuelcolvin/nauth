---
id: letsencrypt-caa-misissuance-2017
project: Let's Encrypt / Boulder
category: acme-tls
published: 2017-09-09
severity: unknown
cvss: unknown
affected: Boulder CAA checking in September 2017
fixed: Clock-skew allowance removed within 24 hours of the report; CAA checking changed on 2017-09-14
class: CAA processing, DNSSEC validation
relevance: low
summary: "Let's Encrypt issued two certificates that Andrew Ayer reported as contrary to CAA: one through a CNAME whose parent zone restricted issuance, one where the resolver accepted expired DNSSEC signatures."
---

# letsencrypt-caa-misissuance-2017: Let's Encrypt issued two certificates that Andrew Ayer reported as contrary to CAA: one through a CNAME whose parent zone restricted issuance, one where the resolver accepted expired DNSSEC signatures.

## What happened
Andrew Ayer reported two certificates on 2017-09-08 (Pacific). For the first, the name was a CNAME to a subdomain with no CAA record while the parent zone's CAA record named another CA; Let's Encrypt called its behaviour deliberate and Mozilla ruled that certificate was not misissued. For the second, the resolver accepted DNSSEC RRSIGs that had expired, because of a default clock-skew grace period. Both certificates were revoked. What a client can do: A site that relies on CAA should publish the record at the exact names it serves and at CNAME targets, sign the zone, and still watch certificate transparency, because CAA is enforced only by the CA's own code.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is an error inside a certificate authority, which no client can prevent. What nauth does about the class: it asks the authority for the renewal window every `tls.check` and renews at once when told to, makes a new key for every order, and checks the certificate it is sent with `acme::check_issued`.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1398427
