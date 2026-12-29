---
id: trackjs-dangling-dns-takeover-2026
project: Domain validation in practice (dangling DNS)
category: acme-tls
published: 2026-09
severity: unknown
cvss: unknown
affected: dev-docs.trackjs.com, an A record left pointing at a released DigitalOcean address
fixed: A record deleted
class: dangling DNS, subdomain takeover
relevance: medium
summary: "A record created around 2013 still pointed at a destroyed droplet's IP address; an attacker took the address, passed HTTP-01 and obtained a Let's Encrypt certificate for the subdomain."
---

# trackjs-dangling-dns-takeover-2026: A record created around 2013 still pointed at a destroyed droplet's IP address; an attacker took the address, passed HTTP-01 and obtained a Let's Encrypt certificate for the subdomain.

## What happened
The droplet had been destroyed and its address returned to DigitalOcean while the A record remained. The attacker took the address, obtained one 90-day Let's Encrypt certificate through the HTTP-01 challenge, hosted spam and added themselves as a Search Console owner; the company learned of it from Google's notice on 2026-08-27, not from its own monitoring. The post cites research counting thousands of dangling records and recommends auditing A and CNAME records, RFC 8657 CAA bindings and certificate transparency monitoring. What a client can do: When a hostname is removed from the configuration, tell the operator to remove its DNS record too, and bind issuance to the account with CAA accounturi so the next holder of the address cannot validate.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.certkit.io/blog/dangling-dns-subdomain-takeover
