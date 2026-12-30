---
id: teleport-18-10-1-kube-url-encoding-rbac-bypass
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: auth bypass
relevance: medium
summary: "Teleport misclassified URL-encoded Kubernetes subresource paths, so exec, attach or port-forward requests could skip RBAC checks in some proxy paths."
---

# teleport-18-10-1-kube-url-encoding-rbac-bypass: Kubernetes Access URL-encoding RBAC bypass

## What happened
Teleport decides which RBAC rule applies to a Kubernetes API request by classifying its path. Percent-encoded forms of subresource paths were not classified the same way the Kubernetes API server later interpreted them, so requests for exec, attach or port-forward could pass through without the intended checks. Fixed in private release 18.10.1, announced in 18.10.7.

## Relevance to nauth
This is a path-normalization mismatch between the proxy and the backend, the main risk for nauth's public paths. src/path.rs check() refuses encoded slash, dot and backslash and dot segments, and src/access.rs Access::is_open() and src/gateway/model.rs Token::allows() compare the raw path; nauth never decodes other escapes, so an upstream that decodes %61dmin to admin would see a different path than the one matched. Consider whether public path and link prefixes should be compared after decoding unreserved escapes, or whether escapes of unreserved characters should be refused.

## References
- https://goteleport.com/docs/changelog/
