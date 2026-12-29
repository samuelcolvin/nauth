---
id: GHSA-35vc-8j7v-h2qg
project: heimdall
category: path-matching
published: 2026-11-26
severity: high
cvss: 7 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: github.com/dadrus/heimdall >= 0.17.28, <= 0.17.29
fixed: "0.17.30"
class: fragment in X-Forwarded-Uri
relevance: high
summary: "heimdall read a # in X-Forwarded-Uri as part of the path, so a rule for a static path missed and a less restrictive rule applied."
---

# GHSA-35vc-8j7v-h2qg: Fragment in X-Forwarded-Uri in heimdall

## What happened
In decision mode heimdall parses X-Forwarded-Uri with url.ParseRequestURI, which does not split off a fragment. The rule for the static path does not match the resulting path. heimdall applies a less restrictive overlapping rule or the default rule. Only setups where a trusted proxy forwards such a value are affected.

Path form: A # in X-Forwarded-Uri is not treated as the start of a fragment by url.ParseRequestURI, so /metrics# is evaluated as the path /metrics%23 and misses the rule for /metrics.

## Relevance to nauth
nauth never takes the path, the method or the host from a request header. It reads the request line and compares the authority with `site.url`. Before forwarding it removes `Forwarded`, every `X-Forwarded-*` header (so `X-Forwarded-Uri` and `X-Forwarded-Prefix`), `X-Original-URL`, `X-Original-URI`, `X-Rewrite-URL`, the method override headers and every name with an underscore (`headers::to_upstream`). Checked on a running nauth on the `access-rules` branch (pull request 34): none of those reaches the upstream. Open: the removal is a list. `X-Astro-Path`, `X-Script-Name`, `X-Invoke-Path`, `X-Matched-Path`, `X-Middleware-Subrequest`, `X-Envoy-Original-Path` and `X-Waws-Unencoded-Url` reach the upstream as the client sent them. With `open:` entries in `site.access`, an application that takes its route from one of them serves a private page to a request for an open path. `known-security-issues.md` has this under the headers removed from a list.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-35vc-8j7v-h2qg
