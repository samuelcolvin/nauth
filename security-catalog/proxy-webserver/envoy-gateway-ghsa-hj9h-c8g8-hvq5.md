---
id: GHSA-hj9h-c8g8-hvq5
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: high
cvss: 7.4
affected: ">= 0.3.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: missing TLS hostname verification (JWKS)
relevance: high
summary: "For an HTTPS remoteJWKS.uri without backendRefs, Envoy Gateway configured Envoy to verify the chain but not the hostname, so a diverted fetch could serve attacker keys"
---

# GHSA-hj9h-c8g8-hvq5: Improper Validation of Certificate with Host Mismatch in Envoy Gateway

## What happened
When a SecurityPolicy gave an HTTPS remoteJWKS.uri without backendRefs, Envoy Gateway set up the fetch cluster to verify the certificate chain but not that the certificate matched the hostname. An attacker able to divert the key fetch could present a valid certificate for their own domain, serve their own JWKS, and have Envoy accept JWTs they signed for the configured issuer and audience. The project's own JWT example used the affected configuration.

## Relevance to nauth
nauth fetches Google's JWKS with reqwest (src/tls.rs http_client, src/gateway/login.rs GoogleKeys::find), which verifies both chain and hostname by default through the system verifier; nothing in tls.rs disables hostname checks. Worth a test that a certificate for another name is rejected on the JWKS and token endpoints.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-hj9h-c8g8-hvq5
