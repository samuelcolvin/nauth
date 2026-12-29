---
id: cloud-strife-stale-dns-ip-reuse-2018
project: Domain validation research
category: acme-tls
published: 2018-07-16
severity: unknown
cvss: unknown
affected: Domains with DNS records that still point at cloud IP addresses the owner has released
fixed: No fix; the authors propose a validation method that takes a name's existing trust into account, and DNS hygiene
class: dangling DNS, IP address reuse
relevance: medium
summary: "A stale DNS record pointing at a freed cloud IP address lets whoever is next allocated that address pass domain validation and get a trusted certificate."
---

# cloud-strife-stale-dns-ip-reuse-2018: A stale DNS record pointing at a freed cloud IP address lets whoever is next allocated that address pass domain validation and get a trusted certificate.

## What happened
Borgolte, Fiebig, Hao, Kruegel and Vigna showed that attackers can allocate cloud IP addresses that stale DNS records still point to, then obtain a domain-validated certificate trusted by major browsers and impersonate the service. The paper says the attack can be run in under 70 seconds, below common DNS TTLs, so DNS caching can be exploited without waiting for a record to go stale. The residual trust also enables phishing, mail interception and serving code that clients load from the name. What a client can do: Remove a hostname's DNS record before releasing the address it points to, and bind issuance to the deployment's ACME account with CAA accounturi so a new tenant of the address cannot pass validation.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://softsec.rub.de/publications/anrw2018-cloud-strife/
