---
id: letsencrypt-google-tg-2017
project: Let's Encrypt / Boulder
category: acme-tls
published: 2017-11-02
severity: unknown
cvss: unknown
affected: Every DV CA issuing for .tg names between about 2017-10-25 and 2017-11-02
fixed: Registry patched its platform and reset passwords; Let's Encrypt revoked 38 certificates and paused .tg issuance
class: registry compromise, DNS control equals domain control
relevance: medium
summary: "An attacker who compromised the .tg registry changed NS records and obtained a Let's Encrypt certificate for google.tg that was used in the wild."
---

# letsencrypt-google-tg-2017: An attacker who compromised the .tg registry changed NS records and obtained a Let's Encrypt certificate for google.tg that was used in the wild.

## What happened
Google reported an attacker-controlled certificate for google.tg and subdomains. The .tg registry had been compromised through a flaw in its web platform, and the attacker pointed NS records at name servers under their control, then passed domain validation normally. Let's Encrypt revoked 38 certificates, and Let's Encrypt and Comodo stopped .tg DV issuance for a time. Chrome's key pinning and an emergency block stopped the main certificate. What a client can do: Domain validation proves control of DNS at one moment, so a client cannot defend against a registry or DNS compromise; the deployment should monitor certificate transparency for its names and use registry lock where offered.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1414039
