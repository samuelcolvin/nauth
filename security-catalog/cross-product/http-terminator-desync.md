---
id: http-terminator
project: HTTP Terminator desync research (PortSwigger); front-end/back-end HTTP/1.1 chains
category: cross-product
published: 2026-08-05
severity: high
cvss: unknown
affected: Many HTTP/1.1 front-end/back-end chains (incl. a Meta SSO server, Citrix NetScaler, F5 BIG-IP, Azure Application Gateway behind Akamai, BeyondTrust, Apache Traffic Server)
fixed: n/a (technique); ATS patched per PortSwigger
class: HTTP request smuggling / desync
relevance: medium
summary: "AI-assisted research found new HTTP/1.1 desync triggers, shared-parser confusion and a dangling-byte response-queue-poisoning trick, ~700 vulnerable targets"
---

# HTTP Terminator: AI-assisted discovery of new HTTP desync techniques

## What happened
James Kettle (PortSwigger) built an AI-assisted pipeline that read 138 RFCs, generated about 30,000 candidate desync vectors and tested them against authorised bug-bounty targets, confirming roughly 700 vulnerable sites. Novel findings include dual identical Content-Length headers treated as a zero-length body, HTTP/1.0 with `Transfer-Encoding: gzip` as a CL.0 trigger, a response-only `multipart/byteranges` Content-Type acting as a CL.0 trigger on 200+ sites, a stray `Early-Data` header trigger, CONNECT-based desync, and an Apache Traffic Server Content-Location/DELETE cache-poisoning desync. It also names a new class, "shared-parser confusion", where servers that share parsing code between requests and responses apply response rules to requests. For exploitation it describes a "dangling byte" technique that removes the race from response queue poisoning. PortSwigger lists CVE-2026-63078 for the ATS bug, but that id was not found in the CVE.org API when checked on 2026-12-20. The recommended defence is HTTP/2 (or higher) between front-end and back-end, or a method allow-list on both sides.

## Relevance to nauth
nauth terminates HTTP/1.1 and HTTP/2 and always speaks HTTP/1.1 to the upstream (proxy.rs sets `Version::HTTP_11`), so nauth->upstream is exactly the downgrade chain this research targets, with hyper on the front and whatever HTTP parser the child application uses on the back. Worth testing: duplicate identical Content-Length, `Transfer-Encoding: gzip` with HTTP/1.0, `Content-Type: multipart/byteranges` on requests, `Early-Data`, OPTIONS `*` and CONNECT, checking that hyper either rejects them or re-frames the body so the upstream cannot see a different message boundary. The open-sourced HTTP Terminator / Param Miner "protocol ruler" could be pointed at a nauth + Python/Node upstream pair. Also consider whether nauth should drop `Early-Data` and reject request bodies on methods that do not take one.

## References
- https://portswigger.net/research/http-terminator
- https://portswigger.net/blog/can-ai-invent-new-attack-techniques-new-research-from-james-kettle-and-portswigger-research
- https://github.com/PortSwigger/http-terminator
- https://thehackernews.com/2026/08/ai-assisted-http-terminator-finds-novel.html
- https://defcon.org/html/defcon-34/dc-34-speakers.html
