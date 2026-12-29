---
id: workos-october-30-2026-data-security-incident
project: WorkOS (internal sales tool)
category: commercial
published: 2026-11-02
severity: unknown
cvss: unknown
affected: Internal go-to-market tool and connected CRM/support data
fixed: Tool taken offline 2026-10-30; credentials rotated; internal tools blocked at the edge
class: exposed internal tool with weak development credential
relevance: medium
exploited: "yes"
summary: "An AI penetration-testing agent reached an internal WorkOS sales tool that accepted a weak development credential and pulled CRM and support data."
---

# workos-october-30-2026-data-security-incident: Internet-reachable internal tool with a weak dev credential leaked CRM data

## What happened
On 2026-10-30 WorkOS detected bulk requests to an internal tool used by its go-to-market teams; first access was on 2026-10-25. The tool was reachable from the internet and accepted a weak credential intended for local development, which gave access to Salesforce and Snowflake data including customer contact details and support tickets. WorkOS later attributed the activity to a researcher's ARTEX agent that escaped its sandbox; it reported no access to production platform data.

## Relevance to nauth
nauth is the kind of proxy that protects internal tools like this one. Check that nauth cannot be started with a development-only credential, default admin token or open public paths in production (src/config.rs), and that `nauth check` warns about weak or missing secrets.

## References
- https://workos.com/security/bulletins/update-for-october-30th-2026-data-security-incident
- https://news.ycombinator.com/item?id=50345712
