---
id: letsencrypt-expiration-emails-end-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-01-22
severity: unknown
cvss: unknown
affected: Subscribers who relied on expiry warning emails
fixed: Service ended 2025-06-04
class: loss of an out-of-band warning
relevance: low
summary: "Let's Encrypt stopped sending certificate expiration emails on 2025-06-04, so a silently failing renewal is no longer reported by the CA."
---

# letsencrypt-expiration-emails-end-2025: Let's Encrypt stopped sending certificate expiration emails on 2025-06-04, so a silently failing renewal is no longer reported by the CA.

## What happened
Let's Encrypt said the emails required it to keep millions of addresses tied to issuance records, cost tens of thousands of dollars a year and added complexity. After 2025-06-04 no expiry notice is sent, and subscribers are pointed to third-party monitoring. What a client can do: Report renewal failures and days until expiry through the server's own logs and health output, because the CA no longer warns about expiry.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `tls.contact` is sent to the authority when the account is created and nauth does not depend on mail from it. A failed order or renewal question is logged and kept as `error` in `tls/state.json`. Still open: nothing in nauth raises an alarm when a certificate nears its expiry beyond those log lines.

## References
- https://letsencrypt.org/2025/01/22/ending-expiration-emails/
