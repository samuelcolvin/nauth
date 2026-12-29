---
id: GHSA-gwfq-86j8-7qhv
project: rclone
category: unauthenticated-requests
published: 2026-08-05
severity: low
cvss: 2.7 CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N
affected: github.com/rclone/rclone <= 1.74.4
fixed: "1.75.0"
class: refusal reveals reason
relevance: medium
summary: "When an RC API call panics, rclone returns the full stack trace in the JSON error."
---

# GHSA-gwfq-86j8-7qhv: RC API error responses include the Go stack trace of a recovered panic

## What happened
The job runner recovers a panic and stores the output of debug.Stack() in the job error, which is returned in the HTTP response JSON. The caller sees file paths, module versions and goroutine state.

Mechanism: The error field of the RC API JSON response.

## Relevance to nauth
Every 401 from nauth's proxy has the same body, `pages.unauthorized_message`, whether the credential is absent, expired, revoked, of the wrong kind or for an inactive person. The `WWW-Authenticate` challenge adds `error="invalid_token"` when a credential was presented, as RFC 6750 asks, which tells the caller only what it already knows. Checked on a running nauth on the `unauthorized-text` branch (pull request 36) at commit 4390f23, by the test `unauthorized_text_from_config`. A 400 does say what is wrong with a path, which is not a credential. The log has the reason.

## References
- https://github.com/advisories/GHSA-gwfq-86j8-7qhv
- https://github.com/rclone/rclone/security/advisories/GHSA-gwfq-86j8-7qhv
- https://github.com/rclone/rclone/commit/ff43a1e3ae17627c80e523a0ca7445f96516d199
- https://github.com/rclone/rclone/releases/tag/v1.75.0
