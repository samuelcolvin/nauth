---
id: GHSA-h2fx-28w9-5j77
project: Pangolin
category: identity
published: 2026-11-30
severity: high
cvss: unknown
affected: "< 1.27.2"
fixed: "1.27.2"
class: privilege escalation
relevance: low
summary: "Delegated API-key and invite permissions let a narrow custom role grant itself full org admin"
---

# GHSA-h2fx-28w9-5j77: Delegated API-Key/Invite Permissions Allow Escalation to Full Org Admin

## What happened

Pangolin let a holder of setApiKeyActions grant any action to an API key and a holder of inviteUser invite into any role, without checking the caller held those rights. A narrow custom role could mint a key, grant it inviteUser and invite an account into Admin.

## Relevance to nauth

nauth has one admin role and no delegated permissions (src/admin/api.rs, src/gateway/manage.rs). Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-h2fx-28w9-5j77
