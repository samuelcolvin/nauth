---
id: jabber-ru-mitm-2023
project: Let's Encrypt / domain validation in practice
category: acme-tls
published: 2023-10-20
severity: unknown
cvss: unknown
affected: jabber.ru and xmpp.ru, hosted at Hetzner and Linode; interception confirmed from at least 2023-07-21 to 2023-10-19
fixed: No CA fix; mitigations are CAA bound to the ACME account on a DNSSEC-signed zone and certificate transparency monitoring
class: on-path interception at the hosting provider
relevance: medium
summary: "An attacker positioned in the hosting providers' networks obtained Let's Encrypt certificates for jabber.ru and xmpp.ru and decrypted client connections for months, until one of the attacker's certificates expired."
---

# jabber-ru-mitm-2023: An attacker positioned in the hosting providers' networks obtained Let's Encrypt certificates for jabber.ru and xmpp.ru and decrypted client connections for months, until one of the attacker's certificates expired.

## What happened
The administrator received a certificate-expired error on 2023-10-16 and found that connections to STARTTLS port 5222 were being intercepted at the application layer inside the Hetzner and Linode networks. Certificate transparency showed Let's Encrypt certificates for the two domains that the operators had not requested, the first issued on 2023-04-18; one summary counts six. The pages read do not state which challenge type the attacker used. The interception stopped soon after the investigation began, and the perpetrator is unknown. Hugo Landau wrote that a CAA record binding issuance to the operator's ACME account (RFC 8657) with DNSSEC would have prevented it. What a client can do: Publish CAA with accounturi and validationmethods on a DNSSEC-signed zone and monitor certificate transparency for certificates whose key the server does not hold, because whoever controls the network path to a server can answer HTTP-01 for it.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://news.ycombinator.com/item?id=37962383
- https://www.devever.net/~hl/xmpp-incident
- https://snikket.org/blog/on-the-jabber-ru-mitm/
- https://gigazine.net/gsc_news/en/20231023-russia-xmpp-mitm/
