---
id: GHSA-f42p-ffpq-jh5c
project: d9 (Directus fork, @wbce-d9/api)
category: unauthenticated-requests
published: 2026-12-08
severity: medium
cvss: 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N
affected: "@wbce-d9/api <= 12.5.10"
fixed: "12.5.11"
class: return url parser differential
relevance: high
summary: "The login redirect validator rejects only a leading //, so /\\host passes as a relative path and browsers read it as //host."
---

# GHSA-f42p-ffpq-jh5c: d9: isRedirectAllowedOnLogin accepts backslash-prefixed targets as relative and ignores the port

## What happened
For a value that does not parse as a URL the validator only checks that it does not start with two slashes, and treats everything else as a relative path. A target that starts with a slash and a backslash, or a backslash and a slash, passes and is written to Location, where browsers turn the backslash into a slash and leave the site. The comparison with PUBLIC_URL also ignores the port, so the same host on another port is allowed. The validator is the only guard on the SSO start routes.

Mechanism: ?redirect=/\evil.example or \/evil.example; also https://cms.example.com:8443 when PUBLIC_URL is https://cms.example.com.

## Relevance to nauth
`login::safe_next` does not parse `next` as a URL and compare hosts, which is where these findings went wrong. It accepts only a value that starts with one `/`, and refuses `//` and `/\` at the start, a backslash or control character anywhere (tab, CR and LF included), and any path that `path::check` refuses: an empty segment, a dot segment, and `%2F`, `%5C` and `%2E` encoded once or twice. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23 with every form the 2026 findings name, now in the unit test `next_only_local_paths`: `///host`, `\/host`, `/%5Chost/`, `/../\host`, `/.//host`, `/.;//host`, `/<TAB>/host`, `/%09/host`, `http:host`, `http:///host`, `/%252Fhost/`, userinfo forms and `javascript:` all become `/`. A request path of those forms gets a 400 before any redirect is built, and the `next` in the 302 is percent-encoded whole, so the `Location` cannot be read as another host.

## References
- https://github.com/LaWebcapsule/d9/security/advisories/GHSA-f42p-ffpq-jh5c
- https://github.com/LaWebcapsule/d9/commit/e0655b1bf7b332620e22022d116deff1b163977b
- https://github.com/advisories/GHSA-f42p-ffpq-jh5c
