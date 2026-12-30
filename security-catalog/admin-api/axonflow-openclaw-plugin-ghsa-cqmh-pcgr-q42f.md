---
id: GHSA-cqmh-pcgr-q42f
project: AxonFlow OpenClaw plugin
category: admin-api
published: 2026-04-29
severity: medium
cvss: 5.5
affected: "@axonflow/openclaw < 2.0.0"
fixed: "2.0.0"
class: admin credential readable on disk
relevance: high
summary: "The plugin silently used a credential file that other users could read, and created its directories with umask permissions."
---

# GHSA-cqmh-pcgr-q42f: AxonFlow plugin loaded a credential file without checking its mode

## What happened
The plugin loaded try-registration.json without checking that its mode was 0600, so a file that was copied, restored from a backup or written by another tool could be world-readable without any notice. Its configuration and cache directories were created with the umask default, often 0755, and were not checked again. The fix refuses a credential file with another mode and restores 0700 on the directories at every run.

Mechanism: try-registration.json is read whatever its mode is; directories under ~/.config/axonflow and ~/.cache/axonflow are created at 0755.

## Relevance to nauth
`client::NewKeyFile::create` makes the file of an admin's or a client's private key with `create_new` and mode 0600, so it never passes through a wider mode, and an existing file or a symbolic link is refused. `client::KeyFile::read` warns, and goes on, when the group or others can read an admin's file, and does not check the write bits. The file is read from the working directory by default. A planted `.nauth_key.json` sends commands to its author's server, but holds no key of the user. A changed URL in the file, or one that `nauth admins add` took from a planted `nauth.toml` and prints, gives the other server the admin's commands and their data, and an assertion for itself, which `assertion::verify` refuses at the real site: `a_wrong_server_gets_nothing_to_use` in `tests/client.rs`. Checked at the commit that gave admins keys, after 24441c6.

## References
- https://github.com/getaxonflow/axonflow-openclaw-plugin/security/advisories/GHSA-cqmh-pcgr-q42f
- https://github.com/advisories/GHSA-cqmh-pcgr-q42f
