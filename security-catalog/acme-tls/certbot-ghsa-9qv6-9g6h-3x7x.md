---
id: GHSA-9qv6-9g6h-3x7x
project: Certbot (used by Nginx Proxy Manager and others)
category: acme-tls
published: 2026-11-20
severity: high
cvss: 7.3
affected: certbot < 5.10.0
fixed: "5.10.0"
class: symlink race in the webroot HTTP-01 plugin
relevance: low
summary: "Certbot running as root could be made to chown and chmod an arbitrary file by the unprivileged owner of the webroot."
---

# GHSA-9qv6-9g6h-3x7x: Certbot running as root could be made to chown and chmod an arbitrary file by the unprivileged owner of the webroot.

## What happened
The webroot authenticator creates each missing component of .well-known/acme-challenge with mkdir and then calls copy_ownership_and_apply_mode on the same path. Both calls work by path and follow symbolic links, which leaves a window between them. An account that can write to the webroot swaps the new directory for a symlink in that window, and root then gives the link's target to the webroot's owner with mode 0755. The reporter won the race in 75 of 300 trials. The 7.3 score is CVSS v4.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth has no webroot, no challenge directory and no certificate files, and changes no ownership or mode. It needs no root except what binding port 80 and 443 needs.

## References
- https://github.com/certbot/certbot/security/advisories/GHSA-9qv6-9g6h-3x7x
