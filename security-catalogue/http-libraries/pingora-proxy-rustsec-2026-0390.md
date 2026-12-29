---
id: RUSTSEC-2026-0390, CVE-2026-105299, GHSA-vx4q-2c55-cvmg
project: pingora-proxy
category: http-libraries
published: 2026-10-20
severity: unknown
cvss: unknown
affected: "<0.9.0"
fixed: "0.9.0"
class: authentication / authorization bypass
relevance: low
summary: "pingora-proxy: Pingora forwards client-nominated Connection headers to HTTP/1 upstreams, allowing ACL bypass in specific chained deployments (CVE-2026-105299); fixed in 0.9.0"
---

# RUSTSEC-2026-0390: Pingora forwards client-nominated Connection headers to HTTP/1 upstreams, allowing ACL bypass in specific chained deployments

## What happened
The pingora-proxy crate was found to have this flaw: pingora forwards client-nominated Connection headers to HTTP/1 upstreams, allowing ACL bypass in specific chained deployments. Affected versions: <0.9.0; fixed in 0.9.0. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0390.html
- https://github.com/advisories/GHSA-vx4q-2c55-cvmg
- https://crates.io/crates/pingora-proxy
- https://github.com/cloudflare/pingora/commit/28c18e6b6b04dd0bd937234e5950049e6d74cded
- https://github.com/cloudflare/pingora/commit/ca23f1668eca8e78be7ba62ef0edbd458b40eeee
- https://osv.dev/vulnerability/RUSTSEC-2026-0390
