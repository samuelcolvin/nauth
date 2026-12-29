---
id: bonita-badbonita-blackhat-2026
project: Bonita BPM
category: path-matching
published: 2026-08-05
severity: unknown
cvss: unknown
affected: 10.4.3 (tested version; no range given)
fixed: unknown
class: semicolon path parameter bypass
relevance: high
summary: "Novee's Black Hat 2026 write-up shows Bonita's auth filter reading ..; as a literal segment while Tomcat resolves it to /serverAPI/."
---

# bonita-badbonita-blackhat-2026: Semicolon path parameter bypass in Bonita BPM

## What happened
The authentication filter normalised the URI with a function that treats ..; as an ordinary segment, so the path still appeared to be under /API/. Tomcat removed the path parameter and resolved the dot-dot to the /serverAPI/ servlet. The filter's pattern was also a partial regex match, so a made-up app name passed. The write-up chains this into pre-authentication remote code execution and gives no CVE id for it.

Path form: /API/system/session/..;/..;/..;/serverAPI/... and the %3b form under /bonita/apps/FAKE/API/: the filter's URI.normalize() keeps ..; as a literal segment while Tomcat strips the path parameter and resolves the dot-dot; the filter also uses Matcher.find() on apps/.+/API/.

## Relevance to nauth
`site.access` on the `access-rules` branch (pull request 34) has to get this right. An `auth:` entry drops `;params` from each segment before it compares, so `auth:/account/*` covers `/account;a=1/x` and `/;x/account/x`. `path::check` answers 400 for a dot segment followed by `;`, plain or as `%3B` (`/public/..;/admin`, `/a/.;x/b`). An `open:` entry matches only the path as written, so `/public;x/admin` is not open under `open:/public/*`. Checking this class found one bypass on the branch, fixed in commit dcd716f: `/a;%3F/b/x` was open under `auth:/a/b/*` followed by `open:/*`. The matcher ended the path at the encoded `?` before it dropped the `;params`, and Tomcat, Jetty and Spring drop them first. `tests/properties.rs` and the fuzz target now have an `auth:` entry two segments below an `open:` one, which the earlier entries could not show.

## References
- https://novee.security/blog/pre-auth-rce-in-enterprise-java/
