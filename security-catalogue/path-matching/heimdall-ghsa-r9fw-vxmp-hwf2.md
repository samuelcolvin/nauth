---
id: GHSA-r9fw-vxmp-hwf2
project: heimdall
category: path-matching
published: 2026-08-13
severity: high
cvss: 7.8 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N
affected: "<= 0.17.19"
fixed: "0.17.20"
class: path re-encoding loses encoded dot segments and slashes
relevance: medium
summary: "heimdall's use of EscapedPath() could rebuild a path from its decoded form, changing %2e and %2f into real dot segments and slashes."
---

# GHSA-r9fw-vxmp-hwf2: Path re-encoding loses encoded dot segments and slashes in heimdall

## What happened
heimdall derives the encoded form of a path with url.URL.EscapedPath(). When the URL also contains a byte that Go would escape, the function discards RawPath and re-encodes the decoded path. Encoded dot segments and separators are lost in the rebuilt path, which can bypass path guards in decision mode.

Path form: A path that has both encoded octets such as %2e or %2f and a literal byte Go would escape (a space or non-ASCII byte) makes EscapedPath() rebuild the encoded path from the decoded Path, turning the encoded dots and separators into real ones.

## Relevance to nauth
nauth answers 400 for a path with an encoded slash or backslash, encoded once or twice (`%2f`, `%5c`, `%252f`), and for a raw backslash (`path::check`). A segment boundary is therefore the same for nauth and for an upstream that decodes once or twice, and `site.access` on the `access-rules` branch (pull request 34) never sees such a path. Checked: `/account%2fx`, `/account%5cx`, `/public%2f..%2fadmin` and `/account\x` are refused. An application that needs `%2F` inside a segment cannot be put behind nauth. Open: three levels of encoding (`%25252f`) pass the check and are forwarded as sent.

## References
- https://github.com/dadrus/heimdall/security/advisories/GHSA-r9fw-vxmp-hwf2
