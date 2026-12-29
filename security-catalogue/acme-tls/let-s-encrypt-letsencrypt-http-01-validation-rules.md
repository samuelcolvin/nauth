---
id: letsencrypt-http-01-validation-rules
project: Let's Encrypt / Boulder
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: HTTP-01 validation as Let's Encrypt performs it
fixed: Not applicable (documented behaviour; page last updated 2026-02-12)
class: validation behaviour, redirects
relevance: medium
summary: "Let's Encrypt starts HTTP-01 on port 80, follows up to 10 redirects, accepts only http: and https: targets on ports 80 and 443, and does not validate the certificate of an HTTPS redirect target."
---

# letsencrypt-http-01-validation-rules: Let's Encrypt starts HTTP-01 on port 80, follows up to 10 redirects, accepts only http: and https: targets on ports 80 and 443, and does not validate the certificate of an HTTPS redirect target.

## What happened
The CA fetches /.well-known/acme-challenge/TOKEN from the name over port 80. It follows redirects up to 10 deep, only to http: or https: URLs and only to ports 80 and 443. A redirect to HTTPS is followed without validating the certificate, which may be self-signed or expired. HTTP-01 cannot be used for wildcard names. What a client can do: Serve the challenge directly over plain HTTP on port 80 without redirecting it, and remember that whatever answers port 80 for the hostname, or any host a redirect on that path points to, can obtain the certificate.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The challenge path is special only on the plain HTTP listener, and `server::plain_request` never forwards a request to the application. On the HTTPS listener `/.well-known/acme-challenge/` is an ordinary path: it goes through `path::check` and needs a credential unless the operator made it public. A `GET` for a token nauth does not hold gets a 404, not a redirect, so the authority is not sent on to another listener.

## References
- https://letsencrypt.org/docs/challenge-types/
