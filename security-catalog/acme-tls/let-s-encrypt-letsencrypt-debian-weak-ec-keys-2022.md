---
id: letsencrypt-debian-weak-ec-keys-2022
project: Let's Encrypt / Boulder
category: acme-tls
published: 2022-09-06
severity: unknown
cvss: unknown
affected: 2 certificates issued 2022-07-07 with elliptic curve keys from the Debian weak key set (CVE-2008-0166)
fixed: 598,824 keys blocked by 2022-09-03; the two certificates revoked 2022-09-02
class: weak key generation
relevance: medium
summary: "Let's Encrypt issued two certificates for elliptic curve keys produced by the broken Debian OpenSSL, because its existing tooling could not block EC keys."
---

# letsencrypt-debian-weak-ec-keys-2022: Let's Encrypt issued two certificates for elliptic curve keys produced by the broken Debian OpenSSL, because its existing tooling could not block EC keys.

## What happened
Hanno Boeck posted on 2022-07-08 that the Debian OpenSSL weakness (CVE-2008-0166) also affects EC keys on the P-256 and P-384 curves. Boulder's existing tooling could not block EC keys, and an internal ticket was not prioritised as urgent. Let's Encrypt then added 598,824 keys to its blocked-keys table, found the two certificates issued to such keys and revoked them. What a client can do: Generate keys with a maintained cryptographic library and the operating system's random source, fail closed if that source is unavailable, and never derive a certificate key from a seed, a password or the account key.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Order::finalize` of `instant-acme` makes a new key pair for every order with rcgen on aws-lc-rs, inside nauth, and only the CSR leaves the process. The key is never reused for a renewal, and no third party holds it. `acme::check_issued` checks that the certificate returned is for that key.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1789521
