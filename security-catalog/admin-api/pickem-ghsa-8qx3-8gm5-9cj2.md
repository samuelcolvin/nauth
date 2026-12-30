---
id: GHSA-8qx3-8gm5-9cj2
project: pickem
category: admin-api
published: 2026-06-14
severity: high
cvss: unknown
affected: before 1.0.7
fixed: "1.0.7"
class: control characters printed to a terminal
relevance: high
summary: "pickem stripped ANSI sequences from the active row alone, and printed every other row and the summary raw."
---

# GHSA-8qx3-8gm5-9cj2: Only the selected row of a menu was sanitized

## What happened
The menu library cleaned a label only when its row was selected. Inactive rows, the public `createFormatter` and the summary lines printed labels as they were. The stripping also missed bare control characters.

Mechanism: OSC 52 to load a command into the clipboard, `ESC[1A` and `ESC[2K` to overwrite lines already printed, and BEL and other C0 characters. The fix removes every sequence except SGR, and all C0, C1 and DEL characters, where the text is rendered.

## Relevance to nauth
nauth had this fault: the CLI printed an error of the server, the `kid` of a new signing key and the name of a removed admin with an OSC 52 sequence in them. Now `client::Client::send` passes the error through `table::printable`, `cli::say` does so for lines that have a name or an id, and `cli::error_text` filters every error. Tables and JSON were safe: `table::printable` replaces C0 and C1 controls, bidirectional controls and most invisible characters, and `table::json` escapes them. Characters that are invisible and have no effect on the terminal pass, such as U+00AD, U+3164 and the tag characters from U+E0000, so two client names can look the same. `answers_cannot_control_the_terminal` in `tests/client.rs` checks it. Checked at the commit that gave admins keys, after 24441c6.

## References
- https://github.com/calebogden/pickem-oss/security/advisories/GHSA-8qx3-8gm5-9cj2
