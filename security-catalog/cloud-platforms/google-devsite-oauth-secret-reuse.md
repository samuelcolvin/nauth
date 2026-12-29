---
id: google-devsite-oauth-secret-reuse-2026
project: Google DevSite (developers.google.com and related documentation sites)
category: cloud-platforms
published: 2026-10-12
severity: critical
cvss: unknown
affected: Google DevSite platform (Google-hosted service)
fixed: Fixed by Google on 2026-10-07
class: Key reuse + signed-not-encrypted session + unsafe deserialisation
relevance: medium
summary: "An OAuth client secret leaked in a signed-but-readable Flask session cookie was also the session signing key, letting attackers forge sessions carrying pickle payloads for RCE"
---

# Google DevSite: OAuth client secret reused as the session signing key

## What happened
Researcher Simon Köck reported on 2026-08-06 that Google's DevSite `/oauth2/authorize` endpoint returned a Flask session cookie containing a serialised OAuth flow object, including the OAuth client ID and secret; Flask cookies are signed, not encrypted, so the secret was readable. The same secret was the Flask `SECRET_KEY`, so anyone could forge sessions, and the callback passed session data to `pickle.loads()`, giving unauthenticated code execution across seven Google documentation domains. Google fixed it on 2026-10-07 and paid a $90,000 VRP reward. No CVE was assigned (hosted service).

## Relevance to nauth
nauth derives all keys from NAUTH_SECRET; crypto.rs derives separate keys per purpose (e.g. "nauth sign-in state") and seals sign-in state and consent requests with AEAD bound to a context, which is the opposite of the DevSite design. Worth confirming: the Google/GitHub client secrets never appear in any cookie, sealed blob, page or log; no derived key is reused across purposes (session MAC vs sealing vs JWT signing); and nothing deserialises into executable types (serde into plain structs only).

## References
- https://gbhackers.com/critical-google-devsite-flaw/
- https://www.cryptika.com/google-devsite-flaw-let-attackers-execute-remote-code-through-forged-flask-sessions/
