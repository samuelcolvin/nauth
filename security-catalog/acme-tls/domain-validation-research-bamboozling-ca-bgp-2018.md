---
id: bamboozling-ca-bgp-2018
project: Domain validation research
category: acme-tls
published: 2018-08
severity: unknown
cvss: unknown
affected: Domain validation by CAs that validate from a single network vantage point
fixed: Multiple vantage point validation (Let's Encrypt 2020; CA/Browser Forum ballot SC-067 in 2024)
class: BGP hijack of the validation path
relevance: medium
summary: "A network attacker can hijack the route between a CA and a domain with BGP and answer the validation request, obtaining a certificate for a domain they do not control."
---

# bamboozling-ca-bgp-2018: A network attacker can hijack the route between a CA and a domain with BGP and answer the validation request, obtaining a certificate for a domain they do not control.

## What happened
Birge-Lee, Sun, Edmundson, Rexford and Mittal (Princeton, USENIX Security 2018) demonstrated BGP attacks against domain validation ethically against top CAs. The attacker uses BGP to hijack traffic to the victim domain so that the CA's validation reaches the attacker, who then completes the challenge. The abstract says an adversary could obtain a bogus certificate for the vast majority of domains, from a dataset of about 1.8 million certificates. The proposed defences were validation from multiple vantage points and a BGP monitoring system that delays issuance on suspicious routes. What a client can do: A client cannot prevent a routing attack on validation; restrict issuance with CAA accounturi on a DNSSEC-signed zone and monitor certificate transparency for certificates the deployment did not request.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.usenix.org/conference/usenixsecurity18/presentation/birge-lee
