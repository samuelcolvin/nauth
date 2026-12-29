---
id: cabf-sc-067-mpic-2024
project: CA/Browser Forum Baseline Requirements
category: acme-tls
published: 2024-07
severity: unknown
cvss: unknown
affected: All publicly trusted TLS CAs
fixed: Ballot SC-067 v3 voting period 2024-07-15 to 2024-07-22; listed as passed
class: multi-perspective issuance corroboration
relevance: medium
summary: "Ballot SC-067 requires publicly trusted CAs to perform domain validation and CAA checks from multiple network perspectives, to counter equally-specific-prefix BGP attacks."
---

# cabf-sc-067-mpic-2024: Ballot SC-067 requires publicly trusted CAs to perform domain validation and CAA checks from multiple network perspectives, to counter equally-specific-prefix BGP attacks.

## What happened
The ballot, proposed by Chris Clements and Ryan Dickson of Google and endorsed by Aaron Gable and Wayne Thayer, adds Multi-Perspective Issuance Corroboration to the TLS Baseline Requirements. Domain validation and CAA checks run from multiple network perspectives before issuance, citing the Princeton research and existing deployments that handle millions of certificates a day. Not every validation method in sections 3.2.2.4 and 3.2.2.5 requires it. The message read gives the voting dates; it does not give the number of perspectives or the phase-in dates. What a client can do: CAs fetch the HTTP-01 challenge from several places, so the responder must be reachable from the whole Internet on port 80 during validation, with no geographic or address filtering on the challenge path.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://www.mail-archive.com/servercert-wg@cabforum.org/msg00822.html
- https://cabforum.org/ballots/
