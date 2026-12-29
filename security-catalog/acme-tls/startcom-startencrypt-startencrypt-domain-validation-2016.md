---
id: startencrypt-domain-validation-2016
project: StartCom StartEncrypt (ACME-like client and CA API)
category: acme-tls
published: 2016-06-30
severity: unknown
cvss: unknown
affected: StartEncrypt client and StartCom validation API as launched in 2016
fixed: StartCom withdrew the client and said a new version would be based on ACME
class: domain validation bypass, attacker-chosen validation URL, redirects
relevance: medium
summary: "StartCom's validation let the requester choose the URL that proved control and followed redirects, so certificates could be obtained for domains the requester did not control."
---

# startencrypt-domain-validation-2016: StartCom's validation let the requester choose the URL that proved control and followed redirects, so certificates could be obtained for domains the requester did not control.

## What happened
Computest researchers found that StartEncrypt validated domain control over a URL given by the certificate requester, which allowed certificates for any site that accepts arbitrary file uploads, such as GitHub or Dropbox. The Let's Encrypt forum thread lists the design flaw as allowing the user to specify the path, and the implementation flaws as following redirects and static linking against a vulnerable library. The thread says certificates were reportedly obtainable for names such as google.com and dropbox.com. StartCom stopped the client and planned to move to ACME. What a client can do: Answer the challenge only at the fixed /.well-known/acme-challenge/ path, and never let user-controlled content, uploads or open redirects be reachable under that prefix.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The challenge path is special only on the plain HTTP listener, and `server::plain_request` never forwards a request to the application. On the HTTPS listener `/.well-known/acme-challenge/` is an ordinary path: it goes through `path::check` and needs a credential unless the operator made it public. A `GET` for a token nauth does not hold gets a 404, not a redirect, so the authority is not sent on to another listener.

## References
- https://community.letsencrypt.org/t/vulnerable-startencrypt-enabled-mis-issued-startssl-certs/17500
- https://www.feistyduck.com/bulletproof-tls-newsletter/issue18_version_intolerance_tls_google_uses_post_quantum_cryptography
