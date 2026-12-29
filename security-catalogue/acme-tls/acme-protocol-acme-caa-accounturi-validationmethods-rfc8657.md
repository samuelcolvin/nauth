---
id: acme-caa-accounturi-validationmethods-rfc8657
project: ACME protocol (RFC 8657)
category: acme-tls
published: 2019-11
severity: unknown
cvss: unknown
affected: Domains that want to limit which ACME account and which challenge type may obtain certificates
fixed: Let's Encrypt enabled it in production, announced in a post dated 2022-12-17
class: issuance restriction, defence in depth
relevance: medium
summary: "RFC 8657 adds accounturi and validationmethods parameters to CAA so that only one ACME account, using only listed challenge types, can obtain certificates from a CA that supports them."
---

# acme-caa-accounturi-validationmethods-rfc8657: RFC 8657 adds accounturi and validationmethods parameters to CAA so that only one ACME account, using only listed challenge types, can obtain certificates from a CA that supports them.

## What happened
A CAA issue or issuewild property can carry accounturi, naming the CA account allowed to issue, and validationmethods, a comma-separated list of permitted methods. The restrictions hold only at a CA that recognises them, and the RFC says domains must not assume they apply without the CA confirming it; other CAs that CAA permits can still issue. The RFC says a domain using DNSSEC should use accounturi or DNSSEC-only validation methods, and a supporting CA must validate CAA through a trusted DNSSEC-validating resolver. Let's Encrypt documents both parameters and checks CAA before each issuance. What a client can do: Expose the account URL to the operator and document a CAA issue record for the CA with accounturi set to that URL and validationmethods=http-01, which makes the account key the thing an on-path attacker would need.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.rfc-editor.org/rfc/rfc8657.html
- https://www.devever.net/~hl/acme-caa-live
- https://letsencrypt.org/docs/caa/
