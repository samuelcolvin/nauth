---
id: GHSA-5gqf-g35x-qxgp
project: heimdall
category: path-matching
published: 2026-11-04
severity: high
cvss: 7 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: github.com/dadrus/heimdall <= 0.17.27
fixed: "0.17.28"
class: leading double slash read as authority
relevance: high
summary: "heimdall parsed an X-Forwarded-Uri starting with // as host plus path, losing the first segment and bypassing path rules."
---

# GHSA-5gqf-g35x-qxgp: Leading double slash read as authority in heimdall

## What happened
In decision mode heimdall parses X-Forwarded-Uri with Go's url.Parse. A URI that starts with // is read as a network-path reference. The first path segment becomes the host, so rules are matched against a different path. Only integrations where a trusted proxy forwards an unnormalized URI in this header are affected.

Path form: X-Forwarded-Uri: //admin/settings is parsed with url.Parse as a network-path reference, so admin becomes the host and the path loses its first segment.

## Relevance to nauth
nauth never takes the path, the method or the host from a request header. It reads the request line and compares the authority with `site.url`. Before forwarding it removes `Forwarded`, every `X-Forwarded-*` header (so `X-Forwarded-Uri` and `X-Forwarded-Prefix`), `X-Original-URL`, `X-Original-URI`, `X-Rewrite-URL`, the method override headers and every name with an underscore (`headers::to_upstream`). Checked on a running nauth on the `access-rules` branch (pull request 34): none of those reaches the upstream. Open: the removal is a list. `X-Astro-Path`, `X-Script-Name`, `X-Invoke-Path`, `X-Matched-Path`, `X-Middleware-Subrequest`, `X-Envoy-Original-Path` and `X-Waws-Unencoded-Url` reach the upstream as the client sent them. With `open:` entries in `site.access`, an application that takes its route from one of them serves a private page to a request for an open path. `known-security-issues.md` has this under the headers removed from a list.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-5gqf-g35x-qxgp
