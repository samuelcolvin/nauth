---
id: letsencrypt-multi-perspective-validation-2020
project: Let's Encrypt / Boulder
category: acme-tls
published: 2020-02-19
severity: unknown
cvss: unknown
affected: Domain validation from a single network location
fixed: Deployed in production 2020-02-19
class: BGP hijack mitigation
relevance: medium
summary: "Let's Encrypt began validating from several network perspectives, so that a BGP hijack must capture the path from the primary data centre and from at least two of three remote perspectives."
---

# letsencrypt-multi-perspective-validation-2020: Let's Encrypt began validating from several network perspectives, so that a BGP hijack must capture the path from the primary data centre and from at least two of three remote perspectives.

## What happened
In response to the Princeton BGP research, Let's Encrypt added remote validation perspectives to its own data centers. An attacker must now compromise three paths at once: the primary data-center path and at least two of the three remote paths. At launch the remote perspectives were multiple regions of one cloud provider. The USENIX Security 2021 paper on the deployment reports more than half a billion certificates secured in the first year. What a client can do: Expect the challenge to be fetched several times from different addresses, answer every one identically, and do not allow-list CA source addresses.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://letsencrypt.org/2020/02/19/multi-perspective-validation.html
- https://www.usenix.org/conference/usenixsecurity21/presentation/birge-lee
