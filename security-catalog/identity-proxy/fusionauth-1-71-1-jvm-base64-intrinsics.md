---
id: fusionauth-1-71-1-jvm-base64-intrinsics
project: fusionauth
category: identity-proxy
published: 2026-11-19
severity: unknown
cvss: unknown
affected: 1.71.0 and earlier on x86-64
fixed: 1.71.1 (mitigation); 1.72.0 (Java runtime update)
class: memory corruption
relevance: low
summary: "FusionAuth 1.71.1 disabled JVM Base64 intrinsics on x86-64 to mitigate a Java runtime security issue, later fixed by the runtime update in 1.72.0."
---

# fusionauth-1-71-1-jvm-base64-intrinsics: Mitigation for a Java runtime Base64 intrinsics vulnerability on x86-64

## What happened
FusionAuth 1.71.1 mitigated a Java runtime vulnerability on x86-64 by having its startup scripts pass -XX:-UseBASE64Intrinsics to the JVM; installs started without those scripts must add the flag themselves. The release notes give no further detail. 1.72.0 updated the bundled Java runtime to 25.0.5.1, which fixes the underlying issue.

## Relevance to nauth
Not applicable: nauth is Rust and does not run on a JVM. Base64 decoding of credentials and JWT segments uses Rust crates.

## References
- https://fusionauth.io/docs/release-notes
