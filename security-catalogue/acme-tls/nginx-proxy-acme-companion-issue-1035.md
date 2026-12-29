---
id: acme-companion-issue-1035
project: nginx-proxy/acme-companion (Docker image)
category: acme-tls
published: 2023-06-10
severity: unknown
cvss: unknown
affected: images bundling acme.sh 2.9.0
fixed: unknown
class: vulnerable bundled dependency
relevance: low
summary: "The image shipped acme.sh 2.9.0, which predates the fix for the HiCA remote code execution (CVE-2023-38198)."
---

# acme-companion-issue-1035: The image shipped acme.sh 2.9.0, which predates the fix for the HiCA remote code execution (CVE-2023-38198).

## What happened
A user checked the acme.sh copy inside the running container and found VER=2.9.0, two days after acme.sh issue 4659 was published. Because the companion runs acme.sh on behalf of every proxied container, the image inherits that flaw until its bundled copy reaches 3.0.6. The reporter had not tested whether the code path was reachable in the image.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth has no feature of this kind: no web page or API for certificates, no import or download of a certificate, no plugin and no bundled ACME client image. The `[tls]` settings come from the configuration file only.

## References
- https://github.com/nginx-proxy/acme-companion/issues/1035
- https://github.com/acmesh-official/acme.sh/issues/4659
