---
id: acme-rfc8555-pem-chain-key-substitution
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: ACME clients that write the downloaded chain into a file that software also reads a private key from
fixed: Client must reject a chain containing anything other than certificates
class: malicious CA response, key replacement
relevance: high
summary: "RFC 8555 section 11.4 warns that a malicious ACME server can put a private key in the PEM certificate response, and software that reads key and certificate from one file would then use the server's key."
---

# acme-rfc8555-pem-chain-key-substitution: RFC 8555 section 11.4 warns that a malicious ACME server can put a private key in the PEM certificate response, and software that reads key and certificate from one file would then use the server's key.

## What happened
Some software accepts a private key and a certificate concatenated in one PEM file. A malicious ACME server could include a private key of its choosing in the application/pem-certificate-chain response, causing such a client to use that key. The RFC says a client should verify the file contains only encoded certificates and must reject it if the string -----BEGIN is ever followed by anything other than CERTIFICATE. What a client can do: Parse the downloaded chain strictly, reject any PEM block that is not a CERTIFICATE, check that the leaf's public key matches the key the client generated and that its names match the order, and store the key and the chain as separate objects.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This was open until this review. `acme::check_issued` now checks what the authority sends before `Acme::issue` stores it: the first certificate must be for the key nauth made for that order (`CertifiedKey::keys_match`), must name `tls.host` in a DNS subject alternative name, and must not have expired. Only `CERTIFICATE` blocks are kept, eight at most, re-encoded by nauth, so a private key or other text in the response does not reach `tls/state.json`. The test is `issued_certificates_are_checked` in tests/tls.rs.

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
