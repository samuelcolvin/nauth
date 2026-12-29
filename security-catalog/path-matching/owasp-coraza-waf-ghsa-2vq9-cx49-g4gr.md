---
id: GHSA-2vq9-cx49-g4gr
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.0.0, <= 3.8.1
fixed: "3.8.2"
class: unanchored path template regex
relevance: low
summary: "Coraza's @restpath matched its path template anywhere in the value, so a rule could match a request to a different path."
---

# GHSA-2vq9-cx49-g4gr: Unanchored path template regex in OWASP Coraza WAF

## What happened
newRESTPath builds a regular expression without a start anchor and Evaluate searches the whole value. On REQUEST_URI the template can match text in the query string, and on REQUEST_FILENAME a segment deeper in the path. A client can make a @restpath rule match a request for a different resource.

Path form: @restpath compiles its path template into a regex with no start anchor, so the template can match in the query string of REQUEST_URI or at a deeper segment of REQUEST_FILENAME.

## Relevance to nauth
`site.access` (the `access-rules` branch (pull request 34)) has no regular expressions and no globs. An entry is an exact path, or a path with one `*` at its end, and it is compared from the start of the request path. A `*` anywhere else is refused at start, and so is an entry that an earlier one makes unreachable. So there is no anchor to leave out, no metacharacter to escape, and no substring match.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-2vq9-cx49-g4gr
