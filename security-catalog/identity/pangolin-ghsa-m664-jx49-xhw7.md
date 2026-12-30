---
id: GHSA-m664-jx49-xhw7
project: Pangolin
category: identity
published: 2026-11-19
severity: medium
cvss: 6.8
affected: ">= 1.0.0-beta.9, < 1.25.0"
fixed: "1.25.0"
class: token replay
relevance: high
summary: "Short-lived request token never consumed because the delete hit the wrong table, allowing unlimited 30-day sessions"
---

# GHSA-m664-jx49-xhw7: Resource Request Token Is Never Consumed, Allowing Unlimited Replay Into Independent 30-Day Sessions

## What happened

After resource authentication, Pangolin issued a 30-second request token meant to be exchanged once for a session. The exchange deleted from the wrong table using the unhashed value, so the token stayed valid and each replay minted a new independent 30-day session.

## Relevance to nauth

nauth's single-use authorization codes and refresh tokens go through src/gateway/oauth.rs use_once(), which marks the record used via store.consume() and treats a second use as reuse (revoke_family for refresh). Check that consume() is atomic on every backend in src/store.rs and that tests cover a second redemption failing.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-m664-jx49-xhw7
