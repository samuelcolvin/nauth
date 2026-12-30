---
id: GHSA-ww7c-q3mv-xx22
project: traefik
category: proxy-webserver
published: 2026-10-16
severity: high
cvss: 8.2
affected: v3 >= v3.2.0, <= v3.7.14
fixed: v3.7.15
class: DoS (data race / panic)
relevance: low
summary: "FastProxy: data race on the shared bufio.Reader after an HTTP/1 upgrade lets clients panic the process"
---

# GHSA-ww7c-q3mv-xx22: Data race on the shared bufio.Reader after an HTTP/1 upgrade in FastProxy panics the whole process

## What happened
After a backend answered 101 Switching Protocols in the experimental FastProxy, the pool kept reading from the backend connection while the tunnel copier read the same buffered reader, unsynchronized. A client repeatedly opening and aborting upgraded connections could corrupt the reader and trigger an unrecovered panic that killed Traefik. Only deployments enabling experimental.fastProxy were affected.

## Relevance to nauth
nauth splices upgrades with hyper::upgrade::on and tokio copy_bidirectional (splice in src/gateway/proxy.rs); Rust ownership rules out this kind of shared-reader race. A panic in a spawned task would not take the process down.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-ww7c-q3mv-xx22
- https://github.com/advisories/GHSA-ww7c-q3mv-xx22
- https://github.com/traefik/traefik/releases/tag/v3.7.15
