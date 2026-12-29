---
id: VULN-176088
project: cloudflared
category: identity-proxy
published: 2026-10-26
severity: unknown
cvss: unknown
affected: "< 2026.10.4"
fixed: "2026.10.4"
class: token leak
relevance: medium
summary: "cloudflared mounted all of Go http.DefaultServeMux under /debug/ on its metrics server, so expvar /debug/vars exposed the command line including --token."
---

# VULN-176088: Tunnel token exposed through /debug/vars on the metrics server

## What happened
The cloudflared metrics server served everything registered on Go's default mux under /debug/ and blocked only /debug/pprof/cmdline. The expvar package, pulled in by the Prometheus client, registers /debug/vars, which includes a cmdline variable with os.Args, so a tunnel token or credentials passed on the command line could be read by anyone who could reach the metrics port. 2026.10.4 replaces the blocklist with an explicit allowlist of debug handlers.

## Relevance to nauth
nauth does not appear to run a metrics or debug listener (src/telemetry.rs exports traces), and it is Rust so expvar does not apply. If one is added, use an explicit allowlist and do not put secrets in argv; see also how nauth receives its own secrets (config file or environment) in src/config.rs.

## References
- https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES
- https://github.com/cloudflare/cloudflared/commit/8cc81c7fcc524a2b1ebec51506685180652ea25d
