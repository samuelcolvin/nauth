---
id: GHSA-jqgg-295g-hxxc
project: multipart
category: python-web
published: 2026-11-28
severity: medium
cvss: 5.3
affected: "<= 1.3.1, <= 2.0.1"
fixed: 1.3.2, 2.0.2
class: DoS (client-chosen codec)
relevance: medium
summary: "Denial of service via computationally expensive charsets"
---

# GHSA-jqgg-295g-hxxc: Denial of service via computationally expensive charsets

## What happened
The multipart library decoded part headers, text fields and urlencoded data using a charset named by the client. Some codecs are very slow, so a crafted request could tie up a worker thread for a long time.

## Relevance to nauth
nauth forwards request bodies to the upstream without a size cap of its own (the limits in src/config.rs cover header bytes, concurrency and timeouts), so it does not shield an upstream from this; only authenticated users reach non-public paths, which narrows who can trigger it.

## References
- https://github.com/defnull/multipart/security/advisories/GHSA-jqgg-295g-hxxc
