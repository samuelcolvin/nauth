---
id: GHSA-p3r8-9mfh-25p7
project: tornado
category: python-web
published: 2026-11-09
severity: medium
cvss: 5.3
affected: "<=6.6.0"
fixed: "6.6.1"
class: information disclosure (NTFS ADS)
relevance: low
summary: "NTFS Alternate Data Stream (ADS) disclosure in StaticFileHandler on Windows"
---

# GHSA-p3r8-9mfh-25p7: NTFS Alternate Data Stream (ADS) disclosure in StaticFileHandler on Windows

## What happened
On Windows, appending :streamname to a static file path let clients read NTFS alternate data streams, bypassing path checks.

## Relevance to nauth
Windows-only file-serving bug in the upstream; nauth runs on Linux/macOS and does not serve static files, so the impact depends only on how the upstream is hosted.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-p3r8-9mfh-25p7
