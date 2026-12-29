---
id: GHSA-rhhp-7488-3qwf
project: Nitro (Nuxt server)
category: js-web
published: 2026-11-02
severity: medium
cvss: 6.5 (CVSS v3)
affected: nitropack < 2.13.6
fixed: nitropack 2.13.6
class: auth bypass
relevance: high
summary: "Proxy route rule scope bypass via empty `//` segment and prefix re-entry"
---

# GHSA-rhhp-7488-3qwf: Proxy route rule scope bypass via empty `//` segment and prefix re-entry

## What happened
The fix for CVE-2026-44373 (GHSA-5w89-w975-hf9q) added isPathInScope() so a proxy route rule with a / target rejects requests whose canonical path leaves the rule's base. The check validates a canonicalized form of the incoming request path. Nitro then forwards a different value: the raw path with the base stripped by withoutBase() and joined under the target base. Two payload shapes pass the check while the forwarded path still contains a ..%2F that an upstream resolves outside the configured target prefix: 1.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalise case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/nitrojs/nitro/security/advisories/GHSA-rhhp-7488-3qwf
- https://github.com/advisories/GHSA-rhhp-7488-3qwf
