---
id: GHSA-gwhx-68r6-qm37
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 7.7
affected: ">= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: info disclosure
relevance: medium
summary: "SuperTokens Core OpenTelemetry method spans exported every traced argument, including the full config with database credentials and API keys"
---

# GHSA-gwhx-68r6-qm37: OpenTelemetry method spans export the core configuration, including database credentials and API keys, when the core runs with the Java agent

## What happened

Core 11.2.0 added AspectJ-based OpenTelemetry method spans that recorded the string value of every argument and return value. One traced method received the tenant's full configuration, so database passwords and connection URIs, API keys and the SaaS secret were exported as span attributes whenever the Java agent or another global OpenTelemetry SDK was active.

## Relevance to nauth

nauth exports traces (src/telemetry.rs, Logfire token in config). Check that spans created in src/server.rs and src/gateway/auth.rs record only method, path and ids, never the query string with ?auth= link secrets, Authorization or Cookie headers, and that #[instrument] is not used on functions taking Config, Key or secrets without skip.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-gwhx-68r6-qm37
