---
id: VERCEL-2026-10-EMUDHRA (Vercel bulletin; Qualys associates CVE-2026-111943 and CVE-2026-111944)
project: Vercel platform
category: cloud-platforms
published: 2026-10-27
severity: unknown
cvss: unknown
affected: "TLS clients trusting the affected eMudhra (emSign) roots: AAA Certificate Services, emSign Root TLS CA - G3, emSign ECC Root CA - G3"
fixed: Vercel platform updated; Node.js 22.23.4, 24.22.1, 26.12.1; certifi 2026.10.19 (per Vercel)
class: TLS trust (compromised CA keys)
relevance: medium
summary: "Recoverable private keys for eight eMudhra intermediate CAs let anyone issue trusted certificates; Vercel removed trust platform-wide"
---

# VERCEL-2026-10-EMUDHRA: eMudhra intermediate CA key compromise (Vercel advisory)

## What happened
Researchers found on 2026-10-17 that the private keys of eight eMudhra (emSign) intermediate certificate authorities could be recovered, so anyone could mint certificates trusted for any website. eMudhra revoked the intermediates the next day, but revocation does not protect most non-browser clients. Vercel stopped trusting the affected roots across its edge, builds, managed Node.js runtimes, Sandbox and Image Optimization, and told customers to update self-managed runtimes, images and pinned CA bundles. Related advisories in scope: Bun GHSA-26q8-h657-pf84 and Next.js GHSA-ccxq-p9j9-rxm5 (Turbopack font fetching).

## Relevance to nauth
Directly relevant to nauth's deployment: nauth makes outbound TLS calls to Google, GitHub and the object store using reqwest with rustls and rustls-native-certs (Cargo.toml), i.e. the host's system root store. A host or container image that still trusts the affected roots would let a network attacker impersonate an identity provider, so nauth images need an updated ca-certificates package.

## References
- https://vercel.com/kb/bulletin/emudhra-security-advisory-compromised-intermediate-ca-keys
- https://blog.qualys.com/product-tech/2026/10/23/how-to-identify-compromised-emudhra-certificates-with-qualys-cve-2026-111943-and-cve-2026-111944
- https://github.com/oven-sh/bun/security/advisories/GHSA-26q8-h657-pf84
