---
id: acme-dns-01-credential-exposure-2018
project: ACME clients using DNS-01
category: acme-tls
published: 2018-02-26
severity: unknown
cvss: unknown
affected: Any deployment that stores DNS provider API credentials on the host that runs the ACME client
fixed: No fix; mitigations are scoped credentials, a CNAME of _acme-challenge to a throwaway zone, or acme-dns
class: over-privileged credential on the web host
relevance: low
summary: "DNS-01 automation puts DNS API credentials on the machine that renews certificates, and those credentials usually allow changing every record in the zone."
---

# acme-dns-01-credential-exposure-2018: DNS-01 automation puts DNS API credentials on the machine that renews certificates, and those credentials usually allow changing every record in the zone.

## What happened
The EFF post by Joona Hoikkala explains that an attacker who compromises the automation host gets the DNS provider credentials stored there. With them the attacker can change DNS, obtain certificates of their own, redirect traffic and terminate TLS, and alter mail records such as SPF, DKIM and DMARC. The post recommends credentials limited to TXT updates, delegating _acme-challenge by CNAME to a separate validation zone, provider permissions scoped to a subdomain, or acme-dns, whose credentials can only update specific challenge records. What a client can do: Prefer HTTP-01 when no wildcard is needed, because it needs no DNS credential on the server; if DNS-01 is added later, hold only a credential that can write the one challenge record.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth supports only the `http-01` challenge and holds no DNS credential, so it cannot get a wildcard certificate and nothing on the host can change the zone.

## References
- https://www.eff.org/deeplinks/2018/02/technical-deep-dive-securing-automation-acme-dns-challenge-validation
