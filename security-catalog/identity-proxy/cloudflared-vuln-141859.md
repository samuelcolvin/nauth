---
id: VULN-141859
project: cloudflared
category: identity-proxy
published: 2026-10-05
severity: unknown
cvss: unknown
affected: "< 2026.10.0"
fixed: 2026.10.0 (opt-in, disabled by default); a first fix in 2026.8.0 was reverted in 2026.8.2
class: auth bypass
relevance: high
summary: "cloudflared selected ingress and Access rules on the raw path, so dot segments could reach a protected path through a rule for an unprotected one."
---

# VULN-141859: Un-normalised request paths in ingress rule selection

## What happened
cloudflared matched ingress rules against the request path without resolving ./ and ../ segments, so a request could be classified under one rule while the origin resolved it to a different, protected path. The first fix in 2026.8.0 rewrote req.URL.Path with an RFC 3986 clean, which broke WordPress trailing slashes and Next.js route groups and was reverted in 2026.8.2. The 2026.10.0 fix computes a cleaned path only for rule selection and forwards the original request untouched; it ships disabled by default because it can change routing.

## Relevance to nauth
nauth takes the stricter approach the cloudflared commits describe as hard to retrofit: src/path.rs check() refuses dot segments, encoded separators, backslashes and empty segments with a 400 instead of normalising, and never rewrites the path, so the matched path and the forwarded path are the same bytes. Keep it that way; the remaining gap is the matrix-parameter case in VULN-170057.

## References
- https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES
- https://github.com/cloudflare/cloudflared/commit/b4f47e2ab538ab6e31d3dc6adc5489455ad446de
- https://github.com/cloudflare/cloudflared/commit/f5270f99592369d6fc621bbdf723a9aea36f27c0
- https://github.com/cloudflare/cloudflared/commit/059f86a8ddde4f0d71fc97e85dc58522d8baa43a
