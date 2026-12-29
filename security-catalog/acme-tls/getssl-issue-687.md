---
id: getssl-issue-687
project: getssl
category: acme-tls
published: 2021-07-27
severity: unknown
cvss: unknown
affected: before 2.39
fixed: "2.39"
class: TLS verification disabled
relevance: medium
summary: "Uploads over ftpes:// ran curl with --insecure, so the FTP server's certificate was never verified."
---

# getssl-issue-687: Uploads over ftpes:// ran curl with --insecure, so the FTP server's certificate was never verified.

## What happened
getssl can copy challenge tokens and certificates to a remote host over FTP with explicit TLS. Its implementation passed --insecure to curl, presumably to tolerate self-signed certificates, which removes server authentication from a channel presented as secure. Version 2.39 added ftps://, an FTPS_OPTIONS setting and removed the default --insecure from ftpes.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `config::resolve_tls` refuses a `tls.directory` that is not `https`, except `http` on loopback for a test authority (unit test `tls_settings`). Every request to the authority goes through `tls::http_client`: the operating system's certificate verifier, no redirects followed, a 15 second timeout. nauth has no option that turns verification off.

## References
- https://github.com/srvrco/getssl/issues/687
- https://github.com/srvrco/getssl/blob/master/getssl
