---
id: account-pre-hijacking-2022
project: Services with both password and federated sign-in
category: accounts
published: 2022-05-20
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: invitation accepted for somebody else
relevance: high
summary: "An attacker who prepares an account for a victim's address keeps access once the victim signs up or signs in there."
---

# account-pre-hijacking-2022: An attacker who prepares an account for a victim's address keeps access once the victim signs up or signs in there

## What happened
Sudhodanan and Paverd describe attacks in which the attacker acts before the victim has an account at a service, and gets access to the account after the victim has made it. They tested 75 popular services, and at least 35 were open to one or more of these attacks. Microsoft names the cause: the service lets an account be used before it has verified that the person owns the address.

## Relevance to nauth
An invitation is for no address and gives nobody an existing account: `login::admit` finds the user by the id of the provider account that has just signed in, and makes the session for that user only. The provider must report the address as verified. No part of the code looks an invitation up by an address, and `take_use` always needs the whole key. The key is kept in the encrypted sign-in cookie for 10 minutes. Open, and by design: whoever has the link can use it, as `known-security-issues.md` says under "Anyone who has an invitation's link can use it". Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://arxiv.org/abs/2205.10174
- https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan
- https://www.microsoft.com/en-us/msrc/blog/2022/05/pre-hijacking-attacks
