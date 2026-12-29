---
id: GHSA-fchq-xxfc-3c5m
project: Hono
category: js-web
published: 2026-12-12
severity: low
cvss: 3.7 (CVSS v3)
affected: "@hono/aws-lambda <= 1.0.2; @hono/lambda-edge <= 1.0.2; hono < 4.13.26"
fixed: "@hono/aws-lambda 1.0.3; @hono/lambda-edge 1.0.3; hono 4.13.26"
class: DoS
relevance: low
summary: "AWS Lambda adapters put the `Host` header into the request URL without a check, leading to path confusion behind an Application Load Balancer"
---

# GHSA-fchq-xxfc-3c5m: AWS Lambda adapters put the `Host` header into the request URL without a check, leading to path confusion behind an Application Load Balancer

## What happened
The AWS Lambda adapter joined the Host header and the path as text to build the request URL, and did not check the Host value. A value such as x/admin# changed the path that Hono routes on.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/honojs/hono/security/advisories/GHSA-fchq-xxfc-3c5m
- https://github.com/advisories/GHSA-fchq-xxfc-3c5m
