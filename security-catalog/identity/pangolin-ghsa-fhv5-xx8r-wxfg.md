---
id: GHSA-fhv5-xx8r-wxfg
project: Pangolin
category: identity
published: 2026-11-16
severity: critical
cvss: 9.6
affected: ">= 1.0.0-beta.9, < 1.26.0"
fixed: "1.26.0"
class: auth bypass
relevance: medium
summary: "Resource-session cache key omitted the resource id, so a session for one resource was accepted on all for 5 seconds"
---

# GHSA-fhv5-xx8r-wxfg: Authentication bypass: the Badger resource-session cache key omits the resource id, so a session valid for one resource is accepted on every other resource for 5 seconds after each validation

## What happened

Pangolin's Badger ForwardAuth cached validated resource sessions by token alone. The check binding a session to its resource ran only on a cache miss, so for five seconds after each validation the token passed on every other resource, including other orgs'.

## Relevance to nauth

nauth's src/store.rs cache stores raw records keyed by object path, and src/gateway/auth.rs Auth::check() runs Token::allows() and Source::accepts() on every call, so scoping is not skipped on a cache hit. Keep it that way if a verified-identity cache is ever added.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-fhv5-xx8r-wxfg
