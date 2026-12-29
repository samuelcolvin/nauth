---
id: certbot-issue-6985
project: certbot (apache plugin)
category: acme-tls
published: 2019-04-23
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown (issue closed 2020-06-13)
class: service started as a side effect of renewal
relevance: low
summary: "certbot renew started Apache when an administrator had deliberately stopped it."
---

# certbot-issue-6985: certbot renew started Apache when an administrator had deliberately stopped it.

## What happened
The reporter observed that renewing a certificate whose lineage uses the apache plugin starts Apache even if it was not running beforehand. An administrator who stopped Apache because of a security problem would have it brought back by the scheduled renewal. A maintainer explained that the plugin needs a running Apache to answer the challenge and install the certificate, and that the --apache and --standalone flags have no effect on renew.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth has no feature of this kind: no web page or API for certificates, no import or download of a certificate, no plugin and no bundled ACME client image. The `[tls]` settings come from the configuration file only.

## References
- https://github.com/certbot/certbot/issues/6985
