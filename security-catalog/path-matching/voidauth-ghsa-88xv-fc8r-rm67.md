---
id: GHSA-88xv-fc8r-rm67
project: VoidAuth (ProxyAuth with NGINX)
category: path-matching
published: 2026-11-24
severity: high
cvss: unknown
affected: voidauth <= 1.19.1
fixed: ">= 1.19.2"
class: raw URI in self-URL boundary check
relevance: medium
summary: "VoidAuth tested its self-URL path boundary on the raw URI while NGINX routed the normalized one, returning 200 without authentication."
---

# GHSA-88xv-fc8r-rm67: Raw URI in self-URL boundary check in VoidAuth (ProxyAuth with NGINX)

## What happened
The fix for GHSA-2rjv-5h78-8xfg added a path-boundary test to the request-to-self-URL branch of proxyAuth. The test uses the raw request URI from the proxy header. NGINX routes on the normalized URI, so a request that looks like a VoidAuth path gets 200 from the auth-request endpoint and NGINX serves the protected app.

Path form: A request whose raw URI stays under the VoidAuth path while its normalized form does not; the advisory title names encoded path separators.

## Relevance to nauth
nauth never rewrites a path. `path::check` accepts the path as it is or answers 400, `site.access` (the `access-rules` branch (pull request 34)) is matched on that same string, and that string is forwarded. There is no prefix to strip, no base path and no rewrite step, so nauth has no second form of the path to check. What is left is the upstream reading the forwarded path differently. The `auth:` matcher allows for letter case, percent-encoding, `;params`, an encoded `?` or `#`, and spaces and dots at the end of a segment, and `known-security-issues.md` lists what it does not allow for.

## References
- https://github.com/voidauth/voidauth/security/advisories/GHSA-88xv-fc8r-rm67
