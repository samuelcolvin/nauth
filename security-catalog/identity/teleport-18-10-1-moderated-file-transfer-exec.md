---
id: teleport-18-10-1-moderated-file-transfer-exec
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: auth bypass
relevance: low
summary: "An approved Teleport moderated file-transfer request could be consumed by a non-interactive SSH exec, running commands without a moderator."
---

# teleport-18-10-1-moderated-file-transfer-exec: Moderated file-transfer approval could authorize unsupervised exec sessions

## What happened
Teleport moderated sessions can require a moderator to approve file transfers. The approval was not bound tightly to file-transfer use, so a non-interactive SSH exec request could consume it, letting a user with an approved transfer run arbitrary commands without oversight. Fixed in private release 18.10.1, announced in 18.10.7.

## Relevance to nauth
nauth has no SSH or moderated sessions. The general point (a one-time approval must be bound to the action it approved) matches nauth temporary links, which src/gateway/model.rs Token::allows() binds to a path prefix and method; that check already applies.

## References
- https://goteleport.com/docs/changelog/
