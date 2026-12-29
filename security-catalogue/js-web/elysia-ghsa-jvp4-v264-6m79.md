---
id: GHSA-jvp4-v264-6m79
project: Elysia
category: js-web
published: 2026-11-24
severity: medium
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: header / response injection
relevance: low
summary: "tee() charges a flat 64 bytes per object chunk, so the 4 MiB stream backpressure cap never engages"
---

# GHSA-jvp4-v264-6m79: tee() charges a flat 64 bytes per object chunk, so the 4 MiB stream backpressure cap never engages

## What happened
tee() splits a streamed response so onAfterResponse, defer() and derive-dispose can observe it. Its doc comment states the bound: *"Producer backpressures whenever the window hits cap ENTRIES or capBytes bytes, whichever comes first"*. cap = 64, capBytes = 4 MiB. teeChunkCost charges a flat 64 bytes for any object without byteLength or size. A plain object has neither, so windowBytes tops out at 64 × 64 = 4096 Three orders of magnitude under the cap, and the byte gate can never fire. The window is then bounded only by 64 *entries of arbitrary size*.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-jvp4-v264-6m79
- https://github.com/advisories/GHSA-jvp4-v264-6m79
