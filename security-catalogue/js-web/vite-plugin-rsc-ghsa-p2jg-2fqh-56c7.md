---
id: GHSA-p2jg-2fqh-56c7
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-12-01
severity: medium
cvss: 6.9 (CVSS v4)
affected: "@vitejs/plugin-rsc <= 0.5.40"
fixed: "@vitejs/plugin-rsc 0.5.41"
class: other
relevance: low
summary: "Server function requests can return the source code of inline server functions"
---

# GHSA-p2jg-2fqh-56c7: Server function requests can return the source code of inline server functions

## What happened
@vitejs/plugin-rsc registers an inline server function, one declared with "use server" inside another function such as a component, only when that enclosing function runs. Until then, a client can pass the unregistered function as an argument to a server function call. In production builds, server reference lookups follow the prototype chain, so loadServerAction("toString#constructor") returns String. A framework that calls the result with the request's arguments returns the inline server function's source code.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-p2jg-2fqh-56c7
- https://github.com/advisories/GHSA-p2jg-2fqh-56c7
