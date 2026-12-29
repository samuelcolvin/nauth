---
id: TS-2026-001
project: Tailscale
category: identity-proxy
published: 2026-01-15
severity: unknown
cvss: unknown
affected: 1.84.0 - 1.92.3 (standalone macOS, MDM AlwaysOn.Enabled)
fixed: "1.94.0"
class: privilege escalation
relevance: low
summary: "Tailscale macOS tssentineld built a sudo shell command with the username interpolated, allowing local root command injection"
---

# TS-2026-001: Arbitrary command execution as root in tssentineld on macOS

## What happened

tssentineld, a root launchd helper that relaunches the standalone macOS Tailscale app, built a shell command passed to sudo by inserting the username into a string. A local user able to set a malicious username, or tamper with the memory holding it, could inject commands that ran as root. Only MDM-managed installs with AlwaysOn.Enabled were exposed.

## Relevance to nauth

nauth runs no shell commands built from user data. src/upstream.rs spawns the configured upstream command as an argument vector from the operator's config, not via a shell, which avoids this class.

## References

- https://tailscale.com/security-bulletins#ts-2026-001
