---
id: GHSA-5784-6qcr-48fq
project: SpiceDB
category: trusted-headers
published: 2026-12-16
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: IPv4-mapped or IPv6 spelling of a client address
relevance: medium
summary: "A caveat that denies an IPv4 range did not match the same address in IPv6 form."
---

# GHSA-5784-6qcr-48fq: in_cidr treated mapped addresses as IPv6

## What happened
`ParseIPAddress` did not convert IPv4-mapped IPv6 addresses. A schema that denies a range with `in_cidr` could be passed with the mapped form.

Mechanism: `::ffff:a.b.c.d` for an address in the denied range.

## Relevance to nauth
nauth has no rate limits and no rule by the client's address. It sends the application the address in `X-Forwarded-For` as `IpAddr` writes it, so the spellings of one IPv6 address become one there. `CF-Connecting-IP` keeps the spelling that the proxy sent. By default a single valid one is forwarded with `"cloudflare"`, and it is removed with any other setting; `upstream.allow_headers` or `upstream.block_known_headers = false` forwards it there too, and `upstream.block_headers` removes it in every case. It does not convert an IPv4-mapped address: `X-Forwarded-For: ::ffff:203.0.113.7` from the proxy reached the application in that form. A proxy with a dual-stack listener may send it. An application that compares addresses or cuts IPv6 to a prefix should convert it first. Whether to group the addresses of a /64 is for the application. Checked on a running nauth at commit 11a6420.

## References
- https://github.com/authzed/spicedb/security/advisories/GHSA-5784-6qcr-48fq
- https://github.com/authzed/spicedb/commit/4bb1d7b3e1029e94551cda04f217029e2f987c97
- https://github.com/authzed/spicedb/pull/3184
- https://github.com/authzed/spicedb/releases/tag/v1.56.0
