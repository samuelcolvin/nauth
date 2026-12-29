---
id: GHSA-fwpx-m3q8-w5hg
project: Incus
category: unauthenticated-requests
published: 2026-12-18
severity: high
cvss: 8.3 CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H
affected: github.com/lxc/incus/v7/cmd/incusd < v7.8.0
fixed: v7.8.0
class: fetch metadata misread
relevance: high
summary: "Incus rejected only some Sec-Fetch-Site values, so a cross-site request from Firefox with an accepted value ran with the admin client certificate."
---

# GHSA-fwpx-m3q8-w5hg: Incus API rejects only some Sec-Fetch-Site values

## What happened
Incus uses Sec-Fetch-Site to reject browser requests made on behalf of another website. Only some values were rejected, and at least one browser can be made to send a cross-site request with a value Incus accepts. It was demonstrated with Firefox: one click on the attacker's page created an instance running a command as root on the host. The browser must hold a trusted client certificate and present it without prompting.

Mechanism: A cross-site request from Firefox after one click, with a Sec-Fetch-Site value outside the rejected set; the exact value is not published.

## Relevance to nauth
nauth reads fetch metadata in two places, checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23. `auth::is_navigation` sends a request with no credential to the login page only for a `GET` whose first `Sec-Fetch-Mode` is exactly `navigate` and whose first `Sec-Fetch-Dest` is exactly `document`; any other value, another letter case, an `iframe` or a missing header gets the plain text 401. That choice is between two refusals, so a client that forges the headers gains nothing. For a request signed in by the session cookie with a method other than `GET`, `HEAD` and `OPTIONS`, or a WebSocket upgrade, `Sec-Fetch-Site` must be exactly `same-origin`: `same-site`, `cross-site` and `none` get a 403, and `Sec-Fetch-Mode` is not consulted. Open: a cross-site `GET` navigation carries the `SameSite=Lax` cookie and is forwarded, so an application that changes state on `GET` is not protected by nauth.

## References
- https://github.com/lxc/incus/security/advisories/GHSA-fwpx-m3q8-w5hg
