---
id: acme-http-01-reflected-xss-2018
project: ACME HTTP-01 responders (hosting providers, stateless responders)
category: acme-tls
published: 2018-09-04
severity: unknown
cvss: unknown
affected: HTTP-01 responders that reflect the requested token instead of looking it up; two unnamed large hosting providers were shown
fixed: Serve a response only when the requested token exactly matches a pending challenge
class: reflected XSS, content sniffing, stateless challenge responder
relevance: high
summary: "Hosting providers answered /.well-known/acme-challenge/KEY1 with KEY1.KEY2 for any KEY1, which reflected attacker input on every customer domain and gave cross-site scripting."
---

# acme-http-01-reflected-xss-2018: Hosting providers answered /.well-known/acme-challenge/KEY1 with KEY1.KEY2 for any KEY1, which reflected attacker input on every customer domain and gave cross-site scripting.

## What happened
Frans Rosen and Linus Sarud of Detectify found providers whose HTTP-01 handler ignored whether a challenge existed and echoed the path segment followed by a fixed second key. One host answered as text/plain but applied content sniffing and returned text/html for input that looked like HTML; on the other the payload could be delivered through Internet Explorer behaviours. The result was reflected XSS on domains served by the provider. The Let's Encrypt forum thread notes that acme.sh stateless mode restricts the reflected value to base64url characters. What a client can do: Answer only tokens the client has stored for a pending order, return 404 for everything else, validate the token as base64url, and send a non-HTML Content-Type with X-Content-Type-Options: nosniff.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Acme::challenge` answers only a token whose answer nauth sealed for its own open order: the record holds each answer encrypted under a key derived from `NAUTH_SECRET`, and a token nauth did not seal gets a 404, as the forged-challenge part of `failed_order_is_recorded_and_not_repeated` checks. nauth never builds an answer from the request. `server::plain_request` sends the answer as `application/octet-stream` with `X-Content-Type-Options: nosniff` (added in this review) and `Cache-Control: no-store`, so a browser does not render it.

## References
- https://detectify.com/blog/labs/2018/09/04/xss-using-quirky-implementations-of-acme-http-01
- https://community.letsencrypt.org/t/xss-via-acme-implementations/72295
