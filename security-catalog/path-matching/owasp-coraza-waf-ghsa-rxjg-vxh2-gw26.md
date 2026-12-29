---
id: GHSA-rxjg-vxh2-gw26
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.0.0, <= 3.8.1
fixed: "3.8.2"
class: regex metacharacters in path template
relevance: low
summary: "Coraza's @restpath passed template text to the regex compiler unescaped, so some routes never matched and their path parameters went unchecked."
---

# GHSA-rxjg-vxh2-gw26: Regex metacharacters in path template in OWASP Coraza WAF

## What happened
newRESTPath escapes only / in the fixed text of a template and sends the rest to regexp.Compile unchanged. A template containing a metacharacter loads without error but never matches. Values in path parameters of that route pass every rule on ARGS_PATH or ARGS.

Path form: A @restpath template whose fixed text contains a regex metacharacter such as $ compiles but never matches, so ARGS_PATH is never filled for that route.

## Relevance to nauth
`site.access` (the `access-rules` branch (pull request 34)) has no regular expressions and no globs. An entry is an exact path, or a path with one `*` at its end, and it is compared from the start of the request path. A `*` anywhere else is refused at start, and so is an entry that an earlier one makes unreachable. So there is no anchor to leave out, no metacharacter to escape, and no substring match.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-rxjg-vxh2-gw26
