---
id: acme-rfc8555-token-entropy-naive-responder
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: HTTP-01 and DNS-01 challenge tokens
fixed: "Not applicable (protocol requirement: at least 128 bits of entropy)"
class: challenge response reuse, stateless responder
relevance: high
summary: "RFC 8555 section 11.3 requires 128 bits of entropy in the token so a client cannot influence it and so a responder that answers every challenge without per-challenge configuration is harder to build."
---

# acme-rfc8555-token-entropy-naive-responder: RFC 8555 section 11.3 requires 128 bits of entropy in the token so a client cannot influence it and so a responder that answers every challenge without per-challenge configuration is harder to build.

## What happened
If a client could influence the server's choice of token, an attacker could reuse a domain owner's previous challenge responses for a new validation request. The entropy requirement also makes it more difficult to implement a naive validation server that replies automatically to challenges without being configured per challenge. A responder that returns token plus thumbprint for any token gives up the second property: it confirms that account for any hostname routed to it. What a client can do: Keep a table of pending tokens and answer only those, for the hostnames the client itself ordered, and delete each entry when its authorization is finished.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Acme::challenge` answers only a token whose answer nauth sealed for its own open order: the record holds each answer encrypted under a key derived from `NAUTH_SECRET`, and a token nauth did not seal gets a 404, as the forged-challenge part of `failed_order_is_recorded_and_not_repeated` checks. nauth never builds an answer from the request. `server::plain_request` sends the answer as `application/octet-stream` with `X-Content-Type-Options: nosniff` (added in this review) and `Cache-Control: no-store`, so a browser does not render it.

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
