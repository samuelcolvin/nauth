---
id: GHSA-r382-jfx6-4jcg
project: heimdall
category: path-matching
published: 2026-11-23
severity: high
cvss: 7 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: github.com/dadrus/heimdall <= v0.17.28
fixed: v0.17.29
class: unparseable X-Forwarded-Uri discarded
relevance: high
summary: "heimdall dropped an unparseable X-Forwarded-Uri silently and authorised its own subrequest path in place of the original request."
---

# GHSA-r382-jfx6-4jcg: Unparseable X-Forwarded-Uri discarded in heimdall

## What happened
In HTTP decision mode heimdall takes the original request path from X-Forwarded-Uri. If the value cannot be parsed, it is ignored without an error. Rules are then evaluated against the path of the auth subrequest itself, which under some configurations lets unauthenticated clients reach protected upstream resources.

Path form: A malformed request target forwarded in X-Forwarded-Uri is discarded without an error, so heimdall evaluates rules against its own subrequest path (/_auth) and not the original path.

## Relevance to nauth
nauth never takes the path, the method or the host from a request header. It reads the request line and compares the authority with `site.url`. Before forwarding it removes `Forwarded`, every `X-Forwarded-*` header (so `X-Forwarded-Uri` and `X-Forwarded-Prefix`), `X-Original-URL`, `X-Original-URI`, `X-Rewrite-URL`, the method override headers and every name with an underscore (`headers::to_upstream`). Checked on a running nauth on the `access-rules` branch (pull request 34): none of those reaches the upstream. Open: the removal is a list. `X-Astro-Path`, `X-Script-Name`, `X-Invoke-Path`, `X-Matched-Path`, `X-Middleware-Subrequest`, `X-Envoy-Original-Path` and `X-Waws-Unencoded-Url` reach the upstream as the client sent them. With `open:` entries in `site.access`, an application that takes its route from one of them serves a private page to a request for an open path. `known-security-issues.md` has this under the headers removed from a list.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-r382-jfx6-4jcg
