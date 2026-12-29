---
id: alwaysdata-shared-well-known-report-2026
project: alwaysdata (shared hosting, HTTP-01)
category: acme-tls
published: 2026-04-26
severity: high
cvss: 8.1
affected: Reported against alwaysdata shared hosting; the vendor rejected the report
fixed: Closed as invalid 2026-04-27
class: HTTP-01 on shared hosting (disputed report)
relevance: medium
summary: "A researcher reported that a tenant who could write to a shared /.well-known/acme-challenge/ webroot could pass HTTP-01 for a domain another tenant configured; the vendor closed it as invalid."
---

# alwaysdata-shared-well-known-report-2026: A researcher reported that a tenant who could write to a shared /.well-known/acme-challenge/ webroot could pass HTTP-01 for a domain another tenant configured; the vendor closed it as invalid.

## What happened
The report said the platform issues Let's Encrypt certificates through HTTP-01 by placing tokens under /.well-known/acme-challenge/ in the webroot, and alleged that when two tenants share a domain alias the earlier tenant can write to that directory. The reporter rated it 8.1 (CWE-345). alwaysdata rejected it, stating that two customers cannot configure the same domain. It is recorded here as an example of the shared-webroot concern in RFC 8555 section 10.2, not as a confirmed flaw. What a client can do: Keep challenge responses in memory or in a private store, never in a directory that the application, an upstream or another tenant can write.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://security.alwaysdata.com/task/321
