---
id: acme.sh-issue-4971
project: acme.sh
category: acme-tls
published: 2024-01-29
severity: unknown
cvss: unknown
affected: versions before dev commit 988afd0f
fixed: dev commit 988afd0f (maintainer comment of 2026-07-04)
class: shell glob expansion in identifier validation
relevance: medium
summary: "The _isIPv4 check split its argument unquoted, so a name such as *.*.*.* was glob-expanded against files in the working directory and could be classified as an IPv4 address."
---

# acme.sh-issue-4971: The _isIPv4 check split its argument unquoted, so a name such as *.*.*.* was glob-expanded against files in the working directory and could be classified as an IPv4 address.

## What happened
The issue reproduces the bug by creating a file named 1 in /acme.sh and requesting *.*.*.*: each * segment expands to the file name and passes the numeric test. A commenter added that the function also returned success for 1 or 1.1. The maintainer fixed it in dev by splitting under set -f, requiring exactly four octets of one to three digits no greater than 255, and adding a regression test that runs in a directory containing a file named 1.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth runs no command and no hook for a certificate, so nothing the authority sends is interpreted. The token is checked by `acme::valid_token`, the certificate by `acme::check_issued`, an error from the authority is stored and logged as at most 500 characters of text, and every response is read to at most 1 MiB. `tls.directory` is the operator's choice of authority; nauth does not treat that authority as trusted input beyond issuing for the site's own name.

## References
- https://github.com/acmesh-official/acme.sh/issues/4971
- https://github.com/acmesh-official/acme.sh/pull/4974
