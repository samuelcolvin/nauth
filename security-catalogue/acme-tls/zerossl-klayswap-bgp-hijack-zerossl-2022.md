---
id: klayswap-bgp-hijack-zerossl-2022
project: ZeroSSL / domain validation in practice
category: acme-tls
published: 2022-03-09
severity: unknown
cvss: unknown
affected: developers.kakao.com, which served a JavaScript file used by KLAYswap; attack on 2022-02-03
fixed: unknown
class: BGP hijack used to obtain a certificate
relevance: medium
summary: "Attackers hijacked the IP prefixes of a host with BGP, passed HTTP-based domain validation at ZeroSSL, and served malicious JavaScript under a valid certificate to steal cryptocurrency."
---

# klayswap-bgp-hijack-zerossl-2022: Attackers hijacked the IP prefixes of a host with BGP, passed HTTP-based domain validation at ZeroSSL, and served malicious JavaScript under a valid certificate to steal cryptocurrency.

## What happened
On 2022-02-03 an attacker announced two IP prefixes covering the addresses of developers.kakao.com. With the traffic diverted for several hours, the attacker completed HTTP-based domain control validation, obtained a certificate for the name from ZeroSSL, and served a malicious kakao.min.js over TLS to KLAYswap users. The Princeton authors of the post credit the security firm S2W with the report. The post's title gives the loss as 2 million dollars, and elsewhere it gives about 1 million. What a client can do: Publish CAA naming only the CA in use, with accounturi, so that a certificate from another CA or account cannot be issued after a routing hijack, and monitor certificate transparency for the deployment's names.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is a property of the `http-01` challenge and nauth cannot close it: an authority issues to whoever answers on port 80 of the address the name resolves to. known-security-issues.md has it as "The certificate authority decides who holds the site's name". Since this review nauth records its account's URL (`account_url` in `tls/state.json`, and in the log), and the README shows the CAA record with `accounturi` and `validationmethods=http-01` that limits issuance to that account. nauth does not check that such a record exists.

## References
- https://blog.citp.princeton.edu/2022/03/09/attackers-exploit-fundamental-flaw-in-the-webs-security-to-steal-2-million-in-cryptocurrency/
