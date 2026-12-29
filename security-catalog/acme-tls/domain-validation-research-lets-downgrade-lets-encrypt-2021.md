---
id: lets-downgrade-lets-encrypt-2021
project: Domain validation research
category: acme-tls
published: "2021"
severity: unknown
cvss: unknown
affected: Let's Encrypt multi-vantage-point validation as deployed in 2020; more than 24.53 percent of 1 million tested domains
fixed: unknown
class: off-path downgrade of multi-vantage validation
relevance: medium
summary: "An off-path attacker could reduce Let's Encrypt's multi-vantage-point validation to validation against a single attacker-selected nameserver."
---

# lets-downgrade-lets-encrypt-2021: An off-path attacker could reduce Let's Encrypt's multi-vantage-point validation to validation against a single attacker-selected nameserver.

## What happened
Dai, Shulman and Waidner (ACM CCS 2021) exploited two design properties: the validation vantage points came from a small fixed set, and a remote adversary could manipulate how those vantage points choose nameservers. That downgraded validation to a single attacker-selected nameserver. In a dataset of 1 million domains with Let's Encrypt certificates the downgrade succeeded against more than 24.53 percent, and the authors report that fraudulent certificates could be obtained for more than 107,000 domains, about 10 percent. What a client can do: Do not treat multi-perspective validation as proof that only the server can get a certificate; DNSSEC, CAA accounturi and certificate transparency monitoring remain necessary.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.athene-center.de/en/research/publications/let-s-downgrade-let-s-encrypt-3407
