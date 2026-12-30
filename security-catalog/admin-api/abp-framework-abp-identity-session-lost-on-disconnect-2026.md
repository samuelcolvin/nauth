---
id: abp-identity-session-lost-on-disconnect-2026
project: ABP Framework
category: admin-api
published: unknown
severity: unknown
cvss: unknown
affected: "10.6.1 (the version in the report)"
fixed: unknown
class: change half made or not recorded
relevance: high
summary: "The commit ran after the response with the request's cancellation token, so a client that closed the connection rolled it back."
---

# abp-identity-session-lost-on-disconnect-2026: A client that disconnects after the response cancels the commit

## What happened
A user reported that the token endpoint sent its response before it saved the session. The commit then used a token that is cancelled when the client disconnects. If the client closed the connection after it read the response, the session and token rows were never saved, although the security log recorded a successful login. The effect reported is a failed sign-in and not a bypass.

Mechanism: POST /connect/token, read the 200 response and close the connection; AbpUnitOfWorkMiddleware commits with HttpContext.RequestAborted. A workaround runs the request with CancellationToken.None.

## Relevance to nauth
`admin::authenticate` runs each change in its own task, so a client that disconnects does not stop it, and the event is still logged. A change that the store stops part way is logged by `admin::log_failure`, and a second try finishes it, because `Ops::delete_keys` removes the index markers last. `tests/admin_log.rs` checks both. Events hold ids and not text that a caller chose. They are the only record: without a place to export traces there is none, and `nauth admins add` and `remove` log nothing to the server's traces. From reading the code and the tests. Checked at commit 5312b6e.

## References
- https://abp.io/support/questions/10957/1061-identity-session-never-saved-when-the-client-disconnects-after-connecttoken-related-to-10853
- https://github.com/abpframework/abp/pull/26017
