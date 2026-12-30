---
id: GHSA-g5c8-w9fp-h5vm
project: convex-helpers
category: admin-api
published: 2026-10-13
severity: high
cvss: 8.8
affected: ">= 0.1.64, < 0.1.127"
fixed: "0.1.127"
class: listing returns more than it should
relevance: medium
summary: "The cursor was an index key the client could write, so a list limited to one user returned the documents of others."
---

# GHSA-g5c8-w9fp-h5vm: convex-helpers cursor moved a list outside the range of its owner

## What happened
A query limited an index to the id of the signed-in user, and the cursor gave the position to continue from. The cursor is plain JSON of an index key and was not checked against the declared range. A cursor that named another user, or an empty one, made the helper read rows outside the range.

Mechanism: paginationOpts.cursor set to ["<other user id>", 0], or to [], in a query that uses q.eq("userId", me) with stream or paginator.

## Relevance to nauth
Listings are built from named fields (`admin::user_json`, `admin::client_json`, `manage::TokenInfo`), so hashes, sessions and the providers' tokens are not in them. `admin::ListQuery` refuses an unknown parameter, a `limit` outside 1 to 500, and `page` with `after`. The cursor is a record's id, and is only compared with ids: `../../x`, a NUL byte and an emoji gave an ordinary page. There is no filter or sort but `user`. Every caller of a listing is an admin, who may see all records. Checked with requests to a running nauth. Checked at commit 5312b6e. nauth has since removed service clients, client secrets, scopes and the methods of a link, and `client_json` with them.

## References
- https://github.com/get-convex/convex-helpers/security/advisories/GHSA-g5c8-w9fp-h5vm
