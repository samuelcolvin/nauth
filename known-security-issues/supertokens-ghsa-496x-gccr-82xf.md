---
id: GHSA-496x-gccr-82xf
project: SuperTokens
category: identity-proxy
published: 2026-10-22
severity: high
cvss: 7.5
affected: >= 24.0.0, < 24.0.4; >= 23.0.0, < 23.1.1; >= 14.1.3, < 22.1.2
fixed: 24.0.4, 23.1.1, 22.1.2
class: DoS
relevance: medium
summary: "supertokens-node decompressed gzip and deflate request bodies on unauthenticated auth routes with no size limit, allowing memory exhaustion"
---

# GHSA-496x-gccr-82xf: Compressed request bodies are decompressed without a size limit

## What happened

supertokens-node's body helpers inflated gzip and deflate request bodies fully into memory with no cap, and read uncompressed bodies without a limit too. They ran on SuperTokens' own routes, including unauthenticated sign-in and sign-up, under Koa and under Express/Loopback when no earlier body parser ran. A few small compressed requests could expand to gigabytes and kill the process.

## Relevance to nauth

nauth does not decompress request bodies anywhere (no gzip/deflate handling in src/) and streams proxied bodies in src/proxy.rs. Its own pre-auth endpoints that buffer whole bodies, token, register and revoke in src/oauth.rs (axum Bytes extractor), rely on axum's default body limit since DefaultBodyLimit is never set; an explicit small limit there and on SCIM/admin would make this deliberate.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-496x-gccr-82xf
