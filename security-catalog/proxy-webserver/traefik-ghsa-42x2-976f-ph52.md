---
id: GHSA-42x2-976f-ph52
project: traefik
category: proxy-webserver
published: 2026-11-24
severity: medium
cvss: 5.6
affected: v3 >= v3.0.0, <= v3.7.19; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.3
fixed: v3.7.20, v3.8.0
class: credential leak in logs
relevance: medium
summary: "Docker/Swarm password, Knative token and HTTP provider headers not redacted in debug logs, support dumps and usage statistics"
---

# GHSA-42x2-976f-ph52: Provider credentials exposed in debug logs, support dumps and anonymous usage statistics

## What happened
Traefik's static-configuration redaction missed the Docker and Swarm provider password, the Knative provider token and the HTTP provider headers option. These were written in clear when the static configuration was logged at DEBUG, and the HTTP provider headers also went into support dumps and anonymous usage statistics. Anyone with access to those outputs could recover the credentials.

## Relevance to nauth
Same class as nauth logging its config or request data. src/crypto.rs gives Secrets a redacting Debug impl and src/config.rs has a hand-written Debug for the config; check that every secret-bearing field (store credentials, OIDC client secrets, keys) is redacted there, and that tracing spans in src/server.rs never record Authorization, cookies or ?auth= values.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-42x2-976f-ph52
- https://github.com/advisories/GHSA-42x2-976f-ph52
- https://github.com/traefik/traefik/releases/tag/v3.7.20
- https://github.com/traefik/traefik/releases/tag/v3.8.0
