---
id: letsencrypt-zombie-clients-rate-limits-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-01-30
severity: unknown
cvss: unknown
affected: ACME clients that retry failing orders indefinitely
fixed: Failure-based pausing of account and hostname pairs deployed late 2024
class: rate limiting, misbehaving clients
relevance: high
summary: "About half of all order attempts at Let's Encrypt came from clients that almost never succeeded, so the CA now pauses issuance for an account and hostname after sustained consecutive failures."
---

# letsencrypt-zombie-clients-rate-limits-2025: About half of all order attempts at Let's Encrypt came from clients that almost never succeeded, so the CA now pauses issuance for an account and hostname after sustained consecutive failures.

## What happened
Let's Encrypt replaced its database-backed limits with Redis and the Generic Cell Rate Algorithm, and added tracking of consecutive challenge failures per account and hostname. Documented limits include 5 authorization failures per identifier per hour, 300 new orders per account per 3 hours, 50 certificates per registered domain per 7 days, 5 certificates per exact set of identifiers per 7 days, and 10 registrations per IPv4 address per 3 hours. The consecutive-failure limit is 1,152 per identifier, refilled at one per day and reset by a success, after which issuance is paused until the account unpauses it in a self-service portal. Per-IP endpoint limits answer 503 with Retry-After, and ARI renewals are exempt from all limits. What a client can do: Back off exponentially with jitter after a failed validation, honour Retry-After, check that the challenge is reachable before asking the CA to validate, reuse the stored account rather than registering again, and stop retrying a hostname that keeps failing.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `acme::backoff` waits 5 minutes after the first failed order and doubles to a limit of 6 hours; the shift is capped and the unit test `backoffs` covers `u32::MAX` failures, so the wait cannot overflow into a short one. A certificate is not replaced within one `tls.check` of its issue (`acme::renew_at`), one instance orders at a time (`acme::claim_order`), and since this review the renewal question waits for the authority's `Retry-After`, up to a day (`acme::ask_after`). If the store refuses the write that follows a successful order, `Acme::keep` tries again every 2 seconds, ten times in all (test `certificate_kept_when_the_store_refuses_the_first_write`). Still open: the backoff has no jitter.

## References
- https://letsencrypt.org/2025/01/30/scaling-rate-limits/
- https://letsencrypt.org/docs/rate-limits/
