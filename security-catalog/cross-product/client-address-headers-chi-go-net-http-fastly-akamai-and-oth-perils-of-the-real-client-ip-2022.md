---
id: perils-of-the-real-client-ip-2022
project: "Client address headers: chi, Go net/http, Fastly, Akamai and others"
category: cross-product
published: 2022-03-04
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: wrong entry of a forwarded header read
relevance: high
summary: "A survey of projects that read the first X-Forwarded-For entry, one line of several, or a header a client can set."
---

# perils-of-the-real-client-ip-2022: Which address of which header is the client's

## What happened
The leftmost entry of `X-Forwarded-For` is the client's to choose. Go's `Header.Get` returns only the first of several lines, so the last entry of it can be the client's too. `Fastly-Client-IP` can be set by the client by default, and so can Akamai's `True-Client-IP` in some configurations.

Mechanism: Two `X-Forwarded-For` lines, or the CDN's own header sent by the client.

## Relevance to nauth
With `behind_proxy = "x-forwarded-for"`, which needs `upstream.proxy_addresses`, `front::BehindProxy::client` takes the last address of the last `X-Forwarded-For` line. The application gets that one address, or the address of the connection if the header is missing or its last entry is not an address. An earlier address or line, `Forwarded` and `X_Forwarded_For` had no effect. This is right for a proxy that adds one address at the end. Google Cloud's Application Load Balancer adds the client's address and then its own: `"gcp-application-lb"` (commit f186396), which needs `proxy_addresses` too, takes the address before the last, and falls back to the address of the connection if the last line does not end with two addresses. An AWS Application Load Balancer in `preserve` mode adds nothing, so the application gets the last address that the client sent, if it is a valid one. `known-security-issues.md` says what a wrong setting does. `Front::admits` checks the peer first, so a client that connects directly cannot send the header, but a proxy can pass on what a client sent. `"x-forwarded-for"` was checked on a running nauth at commit 11a6420, and `"gcp-application-lb"` at f186396.

## References
- https://adam-p.ca/blog/2022/03/x-forwarded-for/
