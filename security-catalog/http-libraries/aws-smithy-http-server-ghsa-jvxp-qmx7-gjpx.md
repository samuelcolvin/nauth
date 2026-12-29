---
id: GHSA-jvxp-qmx7-gjpx, CVE-2026-16756
project: aws-smithy-http-server
category: http-libraries
published: 2026-07-24
severity: high
cvss: 7.5
affected: "<0.66.5"
fixed: "0.66.5"
class: authentication / authorization bypass
relevance: low
summary: "aws-smithy-http-server: Allocation of resources without limits in the default aws-smithy-http-server serve() path allows unauthenticated Slowloris denial of service (CVE-2026-16756); fixed in 0.66.5"
---

# GHSA-jvxp-qmx7-gjpx: Smithy-RS: Allocation of resources without limits in the default aws-smithy-http-server serve() path allows unauthenticated Slowloris denial of service

## What happened
The aws-smithy-http-server crate was found to have this flaw: allocation of resources without limits in the default aws-smithy-http-server serve() path allows unauthenticated Slowloris denial of service. Affected versions: <0.66.5; fixed in 0.66.5. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://github.com/advisories/GHSA-jvxp-qmx7-gjpx
- https://github.com/smithy-lang/smithy-rs/security/advisories/GHSA-jvxp-qmx7-gjpx
- https://nvd.nist.gov/vuln/detail/CVE-2026-16756
- https://aws.amazon.com/security/security-bulletins/2026-064-aws
- https://crates.io/crates/aws-smithy-http-server/0.66.5
- https://osv.dev/vulnerability/GHSA-jvxp-qmx7-gjpx
