---
id: acme-rfc8555-http-01-shared-webroot-and-redirects
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: Web servers where non-administrators can write under /.well-known, hosted sites, and sites with catch-all redirects
fixed: Not applicable (operational guidance)
class: HTTP-01 answered by an unintended party
relevance: medium
summary: "RFC 8555 section 10.2 warns that anyone who can write under .well-known, the hosting provider, or the target of a catch-all redirect can complete HTTP-01 for the hostname."
---

# acme-rfc8555-http-01-shared-webroot-and-redirects: RFC 8555 section 10.2 warns that anyone who can write under .well-known, the hosting provider, or the target of a catch-all redirect can complete HTTP-01 for the hostname.

## What happened
HTTP-01 assumes only the domain's administrator can provision files under .well-known on the web server. The RFC lists the ways this fails: a server that lets non-administrative users write to .well-known, a compromised server, and a hosting provider, against whose tampering nothing can be done. If the ACME server follows redirects and the site redirects requests for unknown resources to a different domain, the redirect target can answer the challenge and obtain the certificate. An active attacker on the validation channel can run a normal ACME transaction with their own account key. What a client can do: Reserve /.well-known/acme-challenge/ for the ACME client alone, answer it before any redirect, proxy or upstream routing, and never forward or redirect that prefix to another host or to the application behind the proxy.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
