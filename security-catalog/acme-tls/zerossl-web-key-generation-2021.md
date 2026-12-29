---
id: zerossl-web-key-generation-2021
project: ZeroSSL (Sectigo reseller)
category: acme-tls
published: 2021-03-19
severity: unknown
cvss: unknown
affected: ZeroSSL web interface certificate orders
fixed: Bug closed as invalid; ZeroSSL updated its terms to disclose that it stores the encrypted private key
class: private key custody by the CA reseller
relevance: medium
summary: "ZeroSSL's web interface generated subscribers' private keys in the browser and stored an encrypted copy on its backend, which a root programme representative questioned."
---

# zerossl-web-key-generation-2021: ZeroSSL's web interface generated subscribers' private keys in the browser and stored an encrypted copy on its backend, which a root programme representative questioned.

## What happened
Ben Wilson of Mozilla reported receiving an unencrypted private key in a ZIP download from ZeroSSL. ZeroSSL's CTO explained that keys are generated in the browser with a JavaScript library, encrypted with AES-256 under a key derived from the user's password, kept in local storage, and saved encrypted on ZeroSSL's backend so the browser can build the download. A commenter argued that archiving the key without the subscriber's authorization conflicts with Baseline Requirements section 6.1.2. The bug was resolved as invalid after ZeroSSL changed its terms. What a client can do: Use ACME with a key generated locally by the client so that no CA, reseller or web console ever holds the certificate key.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Order::finalize` of `instant-acme` makes a new key pair for every order with rcgen on aws-lc-rs, inside nauth, and only the CSR leaves the process. The key is never reused for a renewal, and no third party holds it. `acme::check_issued` checks that the certificate returned is for that key.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1699756
