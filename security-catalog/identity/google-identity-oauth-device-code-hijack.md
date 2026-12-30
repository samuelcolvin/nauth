---
id: google-oauth-device-code-flow-hijack
project: Google Identity (OAuth 2.0 device authorization grant)
category: identity
published: 2026-07-15
severity: unknown
cvss: unknown
affected: Google authorization server before 2026-03-28
fixed: Fixed by Google by 2026-03-28
class: OAuth confused deputy / account takeover
relevance: high
exploited: unknown
summary: "Google did not bind client_id and scope to the device_code and let the sign-in session move between browsers, so one link could yield a token for an arbitrary client."
---

# google-oauth-device-code-flow-hijack: Device code flow lets a link silently hand over tokens for any client

## What happened
A researcher found two stacked flaws in Google's RFC 8628 device authorization grant. The browser session that completes a device sign-in could be copied to another browser and still satisfy the original device poll, and the authorization server did not bind client_id and scope to the device_code, so both could be swapped in the URL. With prompt=none, a victim who had used Sign in with Google before could be made to silently grant an access token for an attacker-chosen client. It was reported on 2026-02-25, fixed by 2026-03-28 and published on 2026-07-15.

## Relevance to nauth
nauth relies on Google as an identity provider and runs its own OAuth 2.1 authorization server for MCP clients (src/gateway/oauth.rs). Check that authorization codes, PKCE verifiers and consent decisions are bound server-side to the client_id, redirect_uri, scope and resource they were issued for, and that nothing in the authorize request can be changed after the user approves.

## References
- https://weirdmachine64.github.io/research/google-oauth-device-code-hijacking.html
