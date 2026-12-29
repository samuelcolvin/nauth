---
id: GHSA-qp5x-j6fp-gwmw
project: Janssen Project
category: identity-proxy
published: 2026-07-30
severity: high
cvss: 8.5
affected: "< 2.3.0"
fixed: ">= 2.3.0"
class: SSRF
relevance: low
summary: "Janssen Agama download endpoint fetched any URL, including file://, for a read-only scope holder"
---

# GHSA-qp5x-j6fp-gwmw: Agama Repository Download Endpoint SSRF and Local File Read via Unvalidated `downloadLink` URL

## What happened
The Config API's agama-repo download endpoint passed the downloadLink parameter straight to Java's URL opener. A caller with only a read-only scope could request file:// URLs to read local files, or internal http:// addresses such as cloud metadata, and receive the result base64-encoded in the response.

## Relevance to nauth
nauth has no endpoint that downloads a caller-supplied URL. Not applicable.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-qp5x-j6fp-gwmw
