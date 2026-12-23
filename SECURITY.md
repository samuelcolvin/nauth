# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem.
Report it privately: open this repository's **Security** tab and click **Report a vulnerability**.

Include the nauth version, the relevant parts of `nauth.toml`, a minimal reproduction and what an attacker gains.
Leave every secret out of the report: the `NAUTH_*` environment variables and any credential nauth issued.

## What counts as a vulnerability

nauth signs people in before they reach an application that trusts every request it receives.
A report is a vulnerability when it shows one of these:

- a request reaches the upstream without a valid credential, on a path that is not public
- a person signs in whom `signup.mode` does not admit: someone new, or a user that an earlier sign-in created who
  no longer passes the rule, such as one who has left the GitHub organisation or the Google Workspace domain
- nauth and the upstream read the same path, query, header or cookie differently
- a client sets a header that only nauth may set: the identity JWT, `X-Forwarded-*`, method and URL overrides
- a credential of one kind is accepted where only another is allowed, such as a link used as a bearer token
- a secret appears in a log line, a span attribute, an error message or the environment of the upstream process
- nauth redirects to another site, from `next` or an OAuth redirect URI
- a single-use code or refresh token is accepted twice, including by two instances at once
- a response tells a caller why a credential was refused
- a request holds a concurrency permit or memory without limit

If you are not sure, report privately.

## Fixes

Only the latest release is supported.
A fix is released in a new version and is not backported.
