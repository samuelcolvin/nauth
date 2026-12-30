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
nauth has this fault in three places. `client::Client::send` returns the `error` text of the server's answer, and `cli::main` prints it with the control characters in it; so does `nauth keys rotate` with the `kid` of the answer, and `nauth admins remove` with the admin's name. A server that answered with an OSC 52 sequence had it printed as it was. Someone who controls the server, or who plants a `nauth_key.json` in the working directory, can use it. Tables and JSON are safe: `table::printable` replaces C0 and C1 controls, bidirectional controls and most invisible characters, and `table::json` escapes them. Characters that are invisible and have no effect on the terminal pass, such as U+00AD, U+3164 and the tag characters from U+E0000, so two client names can look the same. Checked with requests to a running nauth and to a fake server. Checked at commit 5312b6e.

## References
- https://github.com/calebogden/pickem-oss/security/advisories/GHSA-8qx3-8gm5-9cj2
