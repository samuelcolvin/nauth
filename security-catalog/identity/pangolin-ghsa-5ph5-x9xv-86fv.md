---
id: GHSA-5ph5-x9xv-86fv
project: Pangolin
category: identity
published: 2026-11-19
severity: critical
cvss: 9.6
affected: "< 1.22.0"
fixed: "1.22.0"
class: auth bypass
relevance: high
summary: "Share-link access tokens were not bound to their resource, authenticating to any resource across organizations"
---

# GHSA-5ph5-x9xv-86fv: Pangolin: a share-link access token authenticates to any resource on the instance, across organizations

## What happened

A Pangolin share-link access token is meant to grant one resource. Before 1.22.0 the session minted from it was not tied to the token's own resource, so it worked on every resource on the instance. The fix had shipped only in a pre-release when this advisory was requested.

## Relevance to nauth

Same concern as nauth's temporary links: src/gateway/model.rs Token::allows() must run on every request carrying a link credential, and identities from Via::Link must not be upgraded into a session cookie that drops the path scope. Check that src/server.rs never converts ?auth= into a broader session.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-5ph5-x9xv-86fv
