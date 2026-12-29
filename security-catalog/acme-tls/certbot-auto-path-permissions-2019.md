---
id: certbot-auto-path-permissions-2019
project: certbot (certbot-auto script)
category: acme-tls
published: 2019-04-24
severity: unknown
cvss: unknown
affected: certbot-auto installed in a path writable by a low-privileged user
fixed: 0.34.0 (2019-05-01) prints a warning; the documentation was revised
class: root-run script in a writable path
relevance: low
summary: "The documented certbot-auto setup could leave the script, which a root cron job runs, in a location that an unprivileged user can modify."
---

# certbot-auto-path-permissions-2019: The documented certbot-auto setup could leave the script, which a root cron job runs, in a location that an unprivileged user can modify.

## What happened
After a report about the configuration suggested at certbot.eff.org, the Certbot team published a checklist: every directory on the path to certbot-auto must be root-owned and not writable by others, and the script must be owned by root with mode 0755. Otherwise a compromised low-privileged account could change the script between scheduled renewals and have its code run as root. Certbot 0.34.0 made certbot-auto warn when it runs as root with insecure file system permissions, with --no-permissions-check to silence it.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth has no webroot, no challenge directory and no certificate files, and changes no ownership or mode. It needs no root except what binding port 80 and 443 needs.

## References
- https://community.letsencrypt.org/t/certbot-auto-deployment-best-practices/91979
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
