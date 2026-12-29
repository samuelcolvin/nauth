---
id: acme-rfc8555-dns-forgery
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: All ACME challenge types, since each depends on DNS
fixed: "CA-side mitigations: DNSSEC-validating resolvers, multiple vantage points, DNS over TCP or added query entropy"
class: DNS spoofing of validation
relevance: medium
summary: "RFC 8555 sections 10.2 and 11.2 name DNS as the common point of failure: forged A/AAAA records send the HTTP-01 request to the attacker's server."
---

# acme-rfc8555-dns-forgery: RFC 8555 sections 10.2 and 11.2 name DNS as the common point of failure: forged A/AAAA records send the HTTP-01 request to the attacker's server.

## What happened
An entity that can provision false DNS records can attack the DNS challenge directly and can direct the CA's HTTP validation query to a server of its choosing. The RFC recommends that ACME servers use DNSSEC-validating resolvers that they operate inside their trusted network, query from multiple vantage points, and resist off-path forgery by using TCP or adding entropy to queries. It also recommends connecting from multiple points in the network because routing attacks give access to the validation channel. What a client can do: Sign the zone with DNSSEC where possible and publish CAA, because DNSSEC is the only one of these protections the domain owner controls.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
