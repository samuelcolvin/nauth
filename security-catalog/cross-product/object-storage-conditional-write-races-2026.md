---
id: seaweedfs-issue-12210
project: "S3-compatible conditional writes (If-Match / If-None-Match) on non-AWS backends: SeaweedFS"
category: cross-product
published: 2026-10-29
severity: unknown
cvss: unknown
affected: SeaweedFS S3 gateway (non-reducible conditions with owner-routed writers); other S3-compatible stores not verified
fixed: unknown (tracked in issue 12210, follow-up to PR 12209)
class: Compare-and-swap race (TOCTOU) in object storage
relevance: medium
summary: "An S3-compatible store checked write conditions outside the commit lock, so a conditional PUT could succeed although its If-Match condition was false at commit"
---

# Conditional-write races in S3-compatible object stores

## What happened
A SeaweedFS issue opened 2026-10-29 records that for "non-reducible" conditions (time-based headers, combined conditions, ETag lists, weak ETags) the S3 gateway evaluated the condition under a distributed lock that owner-routed writers bypass, so a competing write could land between the check and the commit and the conditional write would still succeed. A companion PR (12209) made reducible multipart-completion conditions atomic under the owner's object-path lock. The general lesson is that S3 API compatibility does not guarantee AWS's strong conditional-write semantics, and that `If-None-Match: *` and `If-Match` must be atomic with the write for compare-and-swap designs to be safe.

## Relevance to nauth
store.rs builds nauth's one-time and race-sensitive records (refresh-token rotation, single-use codes and links, create-if-absent markers) on `PutMode::Create` and `PutMode::Update` from object_store, and it even detects a store where create-if-absent succeeds twice ("unsafe store"). That self-check is the right defense against stores like this; worth extending it to an `Update`-with-stale-ETag check at startup, documenting which S3-compatible backends (MinIO, R2, SeaweedFS, LocalStack) are supported, and noting that the local directory backend uses `PutMode::Overwrite` for `update`, so it has no compare-and-swap and must not be used with more than one nauth process.

## References
- https://github.com/seaweedfs/seaweedfs/issues/12210
