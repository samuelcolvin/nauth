---
id: letsencrypt-dns-persist-01-2026
project: Let's Encrypt / Boulder
category: acme-tls
published: 2026-02-18
severity: unknown
cvss: unknown
affected: Deployments that adopt the dns-persist-01 challenge
fixed: Not applicable (new challenge type; production targeted for Q2 2026 in the post)
class: standing authorization bound to the account key
relevance: medium
summary: "dns-persist-01 replaces a per-order DNS challenge with a standing TXT record that names the CA and an ACME account URI, which makes the account key the central thing to protect."
---

# letsencrypt-dns-persist-01-2026: dns-persist-01 replaces a per-order DNS challenge with a standing TXT record that names the CA and an ACME account URI, which makes the account key the central thing to protect.

## What happened
The TXT record at _validation-persist under the domain names the CA and the accounturi allowed to issue, with optional policy=wildcard and persistUntil parameters, and it is valid indefinitely unless persistUntil is set. DNS write access can stay tightly controlled after setup. Let's Encrypt's post states the consequence: protecting the ACME account key becomes the central concern. What a client can do: If this method is ever supported, the account key needs stronger protection than the certificate key, and the record should carry persistUntil.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The account credentials are sealed in `tls/state.json` under a key derived from `NAUTH_SECRET`. Someone with the store and the secret can order and revoke as nauth's account; with a CAA `accounturi` record that account is the only one that can issue. Still open: nauth has no command to roll the account key over, and `reset-secret` deletes the record without deactivating the account at the authority.

## References
- https://letsencrypt.org/2026/02/18/dns-persist-01
