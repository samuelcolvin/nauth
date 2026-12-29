---
id: GHSA-vcvr-r3jv-pc5j
project: Next.js
category: js-web
published: 2026-09-30
severity: critical
cvss: 9.5 (CVSS v4)
affected: next >= 16.2.0, < 16.3.6
fixed: next 16.3.6
class: RCE / code injection
relevance: low
summary: "Next.js: Remote Code Execution in next/og ImageResponse"
---

# GHSA-vcvr-r3jv-pc5j: Next.js: Remote Code Execution in next/og ImageResponse

## What happened
The Node.js ImageResponse implementation from next/og is affected by an upstream vulnerability. This can lead to remote code execution. Affected applications pass attacker-controlled values into SVG content, attributes, or styles during image generation: Applications using the Edge ImageResponse implementation, or applications that do not pass attacker-controlled values into SVG content, attributes, or styles, are not affected.

## Relevance to nauth
nauth cannot filter request bodies, so a pre-auth RCE in the app is reduced to an authenticated one behind nauth (or stays pre-auth on the `open:` paths of `site.access`); patching the upstream remains essential.

## References
- https://github.com/advisories/GHSA-vcvr-r3jv-pc5j
- https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j
- https://github.com/vercel/satori/security/advisories/GHSA-wx4j-mvgx-mqwp
- https://github.com/vercel/next.js/commit/868fad38690d72088868f299fa2bef339b26838e
- https://github.com/vercel/next.js/releases/tag/v16.3.6
