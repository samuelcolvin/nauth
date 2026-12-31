---
id: GHSA-hr7j-63v7-vj7g
project: Pterodactyl Panel
category: accounts
published: 2026-02-17
severity: high
cvss: unknown
affected: ">= 0, < 1.12.1"
fixed: "1.12.1"
class: keys work after the user is deactivated or deleted
relevance: high
summary: "SFTP sessions that were open stayed open when the user was deleted."
---

# GHSA-hr7j-63v7-vj7g: SFTP sessions that were open stayed open when the user was deleted

## What happened
Deleting a user account with SFTP access or changing the user's password does not immediately terminate existing SFTP sessions, allowing continued filesystem access after credentials are revoked. This can result in unintended and unauthorized access to server files even after administrators believe access has been fully invalidated. When a user with SFTP access is deleted from the Pterodactyl Panel or when the user's password is changed while one or more SFTP connections are active, those existing connections remain fully functional.

## Relevance to nauth
Deactivating and deleting are one write to the user's record, which ends the sessions in it and gives it a new `User::record`, so every token and grant stops working with it (`Ops::write_user`, `Ops::delete_user`). `Auth::confirm` refuses an inactive user for every kind of key. The token endpoint calls `Auth::holder` with a read of the store itself for a code and for a refresh token. `recheck` asks Google or GitHub about the person again after `lifetimes.recheck` (5 minutes). Open, in `known-security-issues.md`: another instance accepts the key for up to `lifetimes.cache` (30 s), an open stream is checked once a minute, and a deactivation can fail while the user keeps writing their record. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://github.com/advisories/GHSA-hr7j-63v7-vj7g
- https://github.com/pterodactyl/panel/security/advisories/GHSA-hr7j-63v7-vj7g
- https://github.com/pterodactyl/panel/commit/0e74f3aadec89405751ec602c77fc1d030a417c0
- https://github.com/pterodactyl/panel
