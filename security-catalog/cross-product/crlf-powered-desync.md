---
id: crlf-powered-desync
project: CRLF-Powered Desync Attacks (PortSwigger / TurtleSec); nginx-based proxies
category: cross-product
published: 2026-08-05
severity: high
cvss: unknown
affected: nginx (and OpenResty, Tengine) configs using $uri/$document_uri in proxy_pass or return, regex variables matching whitespace; some CDNs
fixed: n/a (configuration technique)
class: CRLF header injection to request smuggling
relevance: low
summary: "Decoded CRLF in a proxied path or header turns header injection into CL.TE desync, request splitting and response queue poisoning, even on RFC-compliant chains"
---

# CRLF-Powered Desync Attacks: Beheading HTTP Streams

## What happened
Tom Stacey (PortSwigger) and Tobia Righi (TurtleSec) showed that HTTP header injection can be turned into request smuggling. The main root cause is nginx: using `$uri` in `proxy_pass` URL-decodes the path, including `%0d%0a`, so an attacker can add lines to the upstream request. Injecting a Transfer-Encoding header gives a CL.TE desync, and a double CRLF splits the request in two, enabling response queue poisoning. Injection points also include cookies or custom headers copied into the upstream request, and browser-powered variants allow self-replicating "desync worms". Response-side injection via `return` with `$uri` enables cookie tossing. The paper was presented at Black Hat USA 2026 and DEF CON 34 and lists no CVEs.

## Relevance to nauth
nauth never decodes or rewrites the path (path.rs refuses encoded control characters, `%2F`, `%2E` and `%5C`, and forwards the raw path as-is), and hyper's HeaderValue rejects CR/LF, so the classic primitive should not exist inside nauth. Worth a regression test that `%0d%0a` in the path, in the `auth` query value (headers.rs `split_auth_param` decodes it), in cookies and in the `next` login parameter can never reach an upstream header or a Location header. The residual risk is an nginx in front of nauth configured with `$uri`, which is a deployment note for the README.

## References
- https://portswigger.net/research/crlf-powered-desync-attacks
- https://turtlesec.io/blog-content/posts/crlf-powered-desync-attacks/
- https://defcon.org/html/defcon-34/dc-34-speakers.html
