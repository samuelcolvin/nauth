---
id: acme-duplicate-signature-key-selection-2015
project: ACME protocol (pre-RFC draft) / Let's Encrypt
category: acme-tls
published: 2015-12-02
severity: unknown
cvss: unknown
affected: Early ACME draft DNS challenge (and other challenges that published a signature made with the account key)
fixed: Let's Encrypt mitigated shortly after the 2015-08-11 report and disabled the old challenges on 2015-11-19; ACME now publishes a hash of the account public key with a random token
class: signature misuse, key substitution
relevance: low
summary: "An attacker could pick an account key under which the victim's published challenge signature also verified for the attacker's own validation object."
---

# acme-duplicate-signature-key-selection-2015: An attacker could pick an account key under which the victim's published challenge signature also verified for the attacker's own validation object.

## What happened
Andrew Ayer reported to the IETF ACME list on 2015-08-11 that the draft DNS challenge had the client sign a validation object with its account key and publish the signature in a TXT record. Signatures do not bind to one public key: an attacker could construct an account key for which the same signature was valid over her own validation object, so the server accepted it as proof of control of the victim's domain. Let's Encrypt first stopped letting a challenge begun with one account key be completed with another. ACME was then redesigned so the published value is a random token plus a hash of the account public key (the key authorization). What a client can do: Compute the key authorization as token plus account-key thumbprint exactly as RFC 8555 defines, serve only that value, and never design a scheme where a signature alone identifies the signer.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `instant-acme` signs nauth's requests with aws-lc-rs, and nauth verifies no JWS from the authority. Key authorizations include the account key's thumbprint, as RFC 8555 requires.

## References
- https://www.agwa.name/blog/post/duplicate_signature_key_selection_attack_in_lets_encrypt
