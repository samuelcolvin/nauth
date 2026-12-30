---
id: GHSA-p7mm-r948-4q3q
project: Paperclip
category: admin-api
published: 2026-04-16
severity: medium
cvss: 4.3
affected: "<= 2026.410.0-canary.1"
fixed: "2026.416.0"
class: change half made or not recorded
relevance: high
summary: "The server recorded the deciding user from a field of the request body, so a caller could attribute an approval to someone else."
---

# GHSA-p7mm-r948-4q3q: The client names who made the change

## What happened
The endpoints that resolve an approval accepted the id of the deciding user in the body and stored it without comparing it with the signed-in user. Any board user with access to the approval could record the decision as made by another person. The same value was written to budget policy records.

Mechanism: POST /approvals/:id/approve, /reject or /request-revision with decidedByUserId in the JSON body.

## Relevance to nauth
`admin::authenticate` runs each change in its own task, so a client that disconnects does not stop it, and the event is still logged. A change that the store stops part way is logged by `admin::log_failure`, and a second try finishes it, because `Ops::delete_keys` removes the index markers last. `tests/admin_log.rs` checks both. Events hold ids and not text that a caller chose. They are the only record: without a place to export traces there is none, and `nauth admins add` and `remove` log nothing to the server's traces. From reading the code and the tests. Checked at commit 5312b6e.

## References
- https://github.com/paperclipai/paperclip/security/advisories/GHSA-p7mm-r948-4q3q
