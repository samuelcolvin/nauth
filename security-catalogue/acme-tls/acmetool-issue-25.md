---
id: acmetool-issue-25
project: acmetool
category: acme-tls
published: 2015-12-07
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown (issue closed 2016-02-12)
class: symlink following in challenge directory
relevance: low
summary: "The author questioned whether storing challenge files under /var/run/acme/acme-challenge as root is safe against symlink attacks."
---

# acmetool-issue-25: The author questioned whether storing challenge files under /var/run/acme/acme-challenge as root is safe against symlink attacks.

## What happened
The issue notes that an attacker who could place a symlink in the path could cause another file to be overwritten as root, or serve data under .well-known/acme-challenge. The redirector and the webroot depositor refuse to follow symlinks using O_NOFOLLOW, but that flag only restricts the last path component, so the check is not complete. A commenter replied that /var/run is writable only by root in a default setup.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth has no webroot, no challenge directory and no certificate files, and changes no ownership or mode. It needs no root except what binding port 80 and 443 needs.

## References
- https://github.com/hlandau/acmetool/issues/25
