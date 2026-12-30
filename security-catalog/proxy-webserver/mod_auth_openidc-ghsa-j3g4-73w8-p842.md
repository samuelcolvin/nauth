---
id: GHSA-j3g4-73w8-p842
project: mod_auth_openidc
category: proxy-webserver
published: 2026-11-01
severity: medium
cvss: unknown
affected: ">= 2.4.16, <= 2.4.20.3"
fixed: "2.4.20.4"
class: remote code execution (untrusted metadata treated as config)
relevance: medium
summary: "mod_auth_openidc: Provider-metadata-driven command execution via exec: passphrase in mod_auth_openidc"
---

# GHSA-j3g4-73w8-p842: Provider-metadata-driven command execution via exec: passphrase

## What happened
The `exec:` convention (run a command and use its output as the secret) was honored not only in admin configuration but also for client_secret and token_endpoint_tls_client_key_pwd values taken from provider/client metadata at request time. A malicious or impersonated OP answering Dynamic Client Registration with `client_secret: "exec:..."` could run commands as the httpd user. It needs the multi-provider OIDCMetadataDir setup with dynamic registration and no OIDCDiscoverIssuersAllowed.

## Relevance to nauth
nauth's upstream providers are fixed in config (src/config.rs, provider() in src/gateway/login.rs), so it never ingests provider metadata. It is itself a Dynamic Client Registration server, though: register() in src/gateway/oauth.rs stores fields from anonymous clients, which must stay inert data (escaped on the consent page, redirect_uri checked by redirect_uri_ok, never interpreted). Medium as a reminder of that boundary.

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-j3g4-73w8-p842
- https://github.com/OpenIDC/mod_auth_openidc/commit/0fc4dad8813294edc2b285fbaa0f03448446ad56
