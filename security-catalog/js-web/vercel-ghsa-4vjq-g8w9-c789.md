---
id: GHSA-4vjq-g8w9-c789
project: Vercel
category: js-web
published: 2026-12-17
severity: medium
cvss: 6.9 (CVSS v4)
affected: vercel < 69.4.0
fixed: vercel 69.4.0
class: auth bypass
relevance: high
summary: "Authentication bypass in Next.js Proxy root route protection"
---

# GHSA-4vjq-g8w9-c789: Authentication bypass in Next.js Proxy root route protection

## What happened
Vercel-hosted Next.js App Router applications that protect the root route with a Proxy (formerly middleware) root matcher can have that authorization guard bypassed by an unauthenticated network request, exposing the protected root endpoint. Applications with an independent authorization check in the destination handler, and self-hosted Next.js deployments, are not affected. Re-deploying your application on Vercel will use a patched version of the build adapter, and ensure this route match bypass does not affect your production applications.

## Relevance to nauth
nauth answers 400 to any request whose Host or `:authority` is not `site.host` (src/server.rs `route`) and sets `X-Forwarded-Host`/`X-Forwarded-Proto` from config, which removes Host-header-driven variants before they reach the app. The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/vercel/vercel/security/advisories/GHSA-4vjq-g8w9-c789
- https://github.com/advisories/GHSA-4vjq-g8w9-c789
