---
id: fortibleed-2026
project: Fortinet FortiGate SSL VPN (customer devices)
category: network-appliances
published: 2026-06-18
severity: unknown
cvss: unknown
affected: FortiGate SSL VPN deployments targeted by credential attacks
fixed: n/a (campaign)
class: credential brute force and hash cracking campaign
relevance: low
exploited: "yes"
summary: "A researcher found an attacker server with FortiGate SSL VPN usernames and plaintext passwords for 73,932 firewall URLs."
---

# fortibleed-2026: FortiBleed: exposed server held credentials for about 74,000 FortiGate VPNs

## What happened
Researcher Bob Diachenko found an exposed server holding what appeared to be valid FortiGate SSL VPN credentials, with plaintext passwords, for organisations worldwide. He reported that the operators ran over a billion login attempts against FortiGate targets, cracked captured VPN authentication hashes on a GPU cluster and used the results to move into internal networks. This is a credential campaign, not a single software bug.

## Relevance to nauth
Check nauth's sign-in and token endpoints give the same response and timing for unknown and known users, and that rate limiting covers credential-guessing endpoints.

## References
- https://www.bleepingcomputer.com/news/security/fortibleed-leak-exposes-fortinet-vpn-credentials-for-73-000-devices/
