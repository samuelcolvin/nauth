---
id: GHSA-5fhj-4377-xc89
project: Pangolin
category: identity-proxy
published: 2026-11-30
severity: critical
cvss: unknown
affected: "< 1.27.2"
fixed: "1.27.2"
class: privilege escalation
relevance: low
summary: "Prototype pollution via Newt Docker labels lets a site agent become admin of other organisations"
---

# GHSA-5fhj-4377-xc89: Prototype pollution through Newt Docker labels lets any site agent act as an admin of other organizations

## What happened

Pangolin parsed Docker labels from site agents into plain JS objects, allowing __proto__ keys to pollute shared prototypes. Polluting membership and action fields made access middlewares treat the attacker as an admin of other orgs and let them mint persistent API keys there.

## Relevance to nauth

nauth is Rust with typed serde deserialisation and has no agent-supplied label parsing. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-5fhj-4377-xc89
