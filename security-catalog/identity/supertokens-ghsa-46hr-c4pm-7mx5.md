---
id: GHSA-46hr-c4pm-7mx5
project: SuperTokens
category: identity
published: 2026-10-22
severity: medium
cvss: 5.3
affected: ">= 24.0.0, < 24.0.4; >= 23.0.0, < 23.1.1; < 22.1.2"
fixed: 24.0.4, 23.1.1, 22.1.2
class: auth bypass
relevance: medium
summary: "supertokens-node AWS Lambda adapter stripped the API Gateway stage as a bare string prefix, so /prodXYZ/auth/... reached auth routes past path-based controls"
---

# GHSA-46hr-c4pm-7mx5: AWS Lambda framework strips the API Gateway stage as a string prefix, so paths such as /prodXYZ/auth/... reach SuperTokens endpoints

## What happened

supertokens-node's AWS Lambda adapter removed the stage prefix from the path after a startsWith check without confirming the next character was a slash, then reparsed the rest as a URL. With stage prod, paths like /prodXYZ/auth/signin or /prod@evil.com/auth/signin were served as /prod/auth/signin. WAF rules, authorizers, CDN rules or rate limiters written for /prod/auth/* saw a different path from the one SuperTokens acted on.

## Relevance to nauth

nauth never strips or rewrites prefixes: src/path.rs check() accepts a path only if it is already normal and the same string is used for the auth decision and forwarded upstream. The prefix-boundary bug is the same one Access::is_open() in src/config.rs and Token::allows() in src/gateway/auth.rs guard against by requiring the remainder to start with '/', which their tests cover.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-46hr-c4pm-7mx5
