---
id: GHSA-pcj4-r7vg-3jvw
project: tinyauth
category: identity-proxy
published: 2026-05-21
severity: high
cvss: 8.4
affected: nightly build at commit ca06099466ba587a5e2381c95804e040bad5fa73 (no stable release)
fixed: unknown
class: access control bypass
relevance: low
summary: "Tinyauth Kubernetes label provider let any Ingress set access rules for unrelated domains"
---

# GHSA-pcj4-r7vg-3jvw: Kubernetes Ingress ACL hijacking via unvalidated domain annotations (development)

## What happened
In nightly builds, Tinyauth's Kubernetes label provider read access rules from Ingress annotations without checking that the annotated domain belonged to that Ingress. Anyone able to create Ingresses could override the rules for other apps, potentially removing authentication. No stable release was affected.

## Relevance to nauth
nauth has no Kubernetes integration and reads configuration only from its own config file and environment. Not applicable.

## References
- https://github.com/tinyauthapp/tinyauth/security/advisories/GHSA-pcj4-r7vg-3jvw
