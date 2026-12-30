---
id: GHSA-vhvq-fv9f-wh4q, GO-2026-4465
project: SpiceDB
category: admin-api
published: 2026-02-06
severity: low
cvss: unknown
affected: "1.29.3 (the only version the advisory names)"
fixed: "1.49.1"
class: listing returns more than it should
relevance: medium
summary: "A cursor changed to hold an invalid relationship string reached a parser that panics and ended the process."
---

# GHSA-vhvq-fv9f-wh4q: SpiceDB process panicked on an altered list cursor

## What happened
The LookupResources call returns a cursor that the client sends back for the next page. The server did not validate its Sections field and parsed it with a function that panics on bad input. A caller with a valid token, or an application that passes on cursors from its users, could stop the server.

Mechanism: A LookupResources optional_cursor decoded, its Sections field changed to an invalid relationship string, and sent back; tuple.MustParse panics.

## Relevance to nauth
Listings are built from named fields (`admin::user_json`, `admin::client_json`, `manage::TokenInfo`), so hashes, sessions and the providers' tokens are not in them. `admin::ListQuery` refuses an unknown parameter, a `limit` outside 1 to 500, and `page` with `after`. The cursor is a record's id, and is only compared with ids: `../../x`, a NUL byte and an emoji gave an ordinary page. There is no filter or sort but `user`. Every caller of a listing is an admin, who may see all records. Checked with requests to a running nauth. Checked at commit 5312b6e. nauth has since removed service clients, client secrets, scopes and the methods of a link, and `client_json` with them.

## References
- https://github.com/authzed/spicedb/security/advisories/GHSA-vhvq-fv9f-wh4q
- https://github.com/authzed/spicedb/pull/2878
