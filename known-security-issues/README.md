# Known security issues in related projects (2026)

Security findings published in 2026 for projects that do what nauth does, or that nauth sits in front of or is built
on. Each finding has its own file in this directory, giving what happened, how it relates to nauth, and references.

3640 findings: 313 critical, 1287 high, 1362 medium, 405 low and 273
with no published severity. Against nauth, 540 are rated high relevance, 1100 medium and 2000 low.

The 193 findings in the category `acme-tls` are from every year, not only 2026: ACME clients, servers that get
their own certificates, certificate authorities and TLS termination. They were added when nauth gained `tls.acme`.

The 292 findings in the category `path-matching` are from 2026, in any product: a request path was matched,
normalised or decoded wrongly, so that an access rule, a route or an authentication requirement was bypassed.
They were added when nauth gained `site.access`.

## How this was gathered

Research agents searched, per group of projects:

- the GitHub advisory database (reviewed and unreviewed) and repositories' own security advisories;
- OSV, NVD, cve.org and RustSec;
- the CISA Known Exploited Vulnerabilities feed;
- vendor bulletins, release notes and changelogs;
- Hacker News (Algolia search), blogs and conference write-ups.

The `acme-tls` findings were gathered the same way by four research agents: ACME clients; servers, proxies and
libraries with a built-in ACME client; the ACME protocol, domain validation and certificate authority incidents; and
the Rust TLS stack with TLS termination in other proxies.
Each agent was told to record only what a page it fetched says, and to write `unknown` for a value the page does not
give. Findings with neither a CVE nor an advisory id have a slug, and many of those are issue reports, RFC sections or
incident write-ups, not confirmed vulnerabilities.
Their "Relevance to nauth" notes describe the `tls-acme` branch (pull request 24), one note per vulnerability class,
written after checking that branch for the class.

The `path-matching` findings were gathered by four research agents: reverse proxies, gateways and WAFs;
identity-aware proxies, authentication middleware and MCP gateways; web servers, routers and URL libraries; and a
sweep of every product by weakness class (CWE-647, CWE-41, CWE-289, CWE-178, CWE-177, CWE-174 and related ones),
with published research and the 2026 additions to CISA KEV.
Their main source was the GitHub advisory database through its API, reviewed and unreviewed: about 125,000
advisories for 2026, filtered by CWE and by keyword.
One agent also filtered every 2026 NVD record by keyword; the NVD API refused the others.
OSV, cve.org and vendor bulletin sites were not searched separately, so a finding that no keyword describes is
missing, and so is a vendor bulletin with no CVE.
A finding whose id was already in this directory was skipped, and one agent alone skipped 252 for that reason.
Those earlier path findings keep their category and their notes, which describe `main`.
Each `path-matching` file has a "Path form" line with the path that got through, where the advisory gives one.
Their "Relevance to nauth" notes describe the `access-rules` branch (pull request 34) at commit dcd716f.
There are 24 notes, one per path form, each written after checking the branch for that form with
`access::Access::is_open`, `path::check` and a running nauth. 81 are rated high, 136 medium and 75 low.

Caveats:

- Many 2026 CVE ids are six digits (for example CVE-2026-145494). They are recorded as the sources give them; the
  cross-cutting research agent checked its ids against cve.org, the others did not check every one.
- Much of the "What happened" text was condensed from advisory text by script, and many "Relevance to nauth"
  paragraphs were chosen by vulnerability class. Treat relevance ratings as pointers to read, not as verified findings.
  The high-relevance items were read more closely.
- Findings without a CVE or GHSA (vendor release notes, incident reports) use a slug as their id.
- A few 2025 CVEs are included because they were published, disclosed or added to KEV in 2026.
- Coverage of some commercial vendors (Entra Application Proxy, Duo, Stytch, Google IAP, Fastly) is thin: web search
  quota ran out and NVD had little.

The frontmatter of each file has `id`, `project`, `category`, `published`, `severity`, `cvss`, `affected`, `fixed`,
`class`, `relevance` and `summary`, so the set can be filtered with grep.

## What matters most for nauth

These classes recur across the high-relevance findings.
The "Relevance to nauth" notes describe nauth as it is on `main` at the time of this commit; where a note says a gap
is closed, the code named in the note closes it.
What is still open is in [`known-security-issues.md`](../known-security-issues.md).

- **Path parsing differentials.** `;` matrix parameters, encoded and dot segments, case. A public or allowed prefix
  that the backend resolves differently: Keycloak CVE-2026-0976 and CVE-2026-3872, cloudflared VULN-170057, Ory
  Oathkeeper CVE-2026-33494, Pangolin CVE-2026-136132, oauth2-proxy GHSA-63jm-59jj-478j.
  The `path-matching` findings add the forms that recur in 2026: an encoded `?` or `#` (Coraza, Nuxt, Cua), a
  percent-encoded ordinary letter (heimdall, VoidAuth, Mailpit), letter case (Shiro, Wiki.js, nginxWebUI), a trailing
  slash (Vault, Tomcat, Vaadin), a prefix with no segment boundary (SciTokens, SeaweedFS, Rack::Static), a route
  taken from the query or a header (Anubis, FUXA, Budibase), and Windows file names (Caddy, FrankenPHP).
  Checking the `access-rules` branch against them found one bypass, fixed there in commit dcd716f: `/a;%3F/b/x` was
  open under `auth:/a/b/*` followed by `open:/*`.
  Open after the check, when `open:/*` is the last entry: a second address for a page (`/account.json`,
  `/index.php/account`), three levels of percent-encoding, Unicode normalisation, white space other than a space at
  the end of a segment, Windows short names and data streams, and route override headers outside nauth's list
  (`X-Astro-Path`, `X-Script-Name`, `X-Invoke-Path`, `X-Matched-Path`).
- **Client-controlled identity and routing headers.** Underscore and hyphen conflation, `X-Original-URL`,
  `X-Forwarded-*`, hop-by-hop abuse: Django CVE-2026-3902, oauth2-proxy CVE-2026-40575, tinyauth CVE-2026-137182,
  authentik GHSA-5wcc-hf24-rf5h and GHSA-hp5v-fgcf-jhrh, Okta Access Gateway CVE-2026-78560.
- **Request smuggling and upgrades.** h2c and WebSocket upgrade tunnels, TE/CL, chunk-extension parsing.
- **OAuth and MCP authorization server logic.** Dynamic client registration abuse, redirect URI validation and open
  redirects, code and refresh-token races, audience and resource binding, consent bypass.
- **Account linking by email.** Linking by unverified or stale email, IdP confusion: Casdoor CVE-2026-9092, Logto
  CVE-2026-15611 and CVE-2026-55216, Zitadel CVE-2026-56666, GoTrue CVE-2026-155626.
- **JWT verification.** Algorithm confusion, claim type confusion (jsonwebtoken GHSA-4gj5-m54m-9gq6), empty HMAC keys,
  unknown `crit`.
  nauth verifies Google ID tokens with its own `src/jwt.rs` and no longer depends on jsonwebtoken.
- **ACME and TLS termination** (`acme-tls`). The classes that recur: a challenge token used as a file path or passed
  to a shell (lego CVE-2026-40611, acme.sh CVE-2023-38198); a responder that answers any token (the 2018 HTTP-01 XSS);
  issuance for a name a request chose (autocert without a `HostPolicy`, Caddy on-demand TLS); private keys in readable
  files or logs; no timeout on the challenge responder or the TLS handshake (Traefik CVE-2023-47124, tls-listener
  RUSTSEC-2024-0341); a retry loop with no backoff (mod_md CVE-2025-55753, Let's Encrypt's "zombie clients"); trusting
  what the authority sends (RFC 8555 section 11.4); and a redirect built from the `Host` header.
  Checking the `tls-acme` branch against them led to these changes there: the certificate an authority sends is
  checked before it is stored, responses from the authority are limited to 1 MiB, the renewal question honours
  `Retry-After`, the challenge answer has `nosniff`, and the account URL is recorded for a CAA `accounturi` record.
  A refused write of a new certificate is now tried again, and a test checks the log for the TLS keys.
  Open after the check: no jitter in the backoff, no account key rollover, and the items under HTTPS in
  `known-security-issues.md`.
- **Unbounded resource use.** Body, session, registration and rate-limit exhaustion, especially in MCP transports and
  gateways.

## High-relevance findings

| Finding | Project | Published | Severity | Class | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-68548, GHSA-vm84-8c4p-64hx](algernon-web-server-cve-2026-68548.md) | Algernon web server | 2026-11-12 | critical | case-sensitive prefix gate on case-insensitive filesystem | Algernon matched protected URL prefixes case-sensitively, so /Admin/... bypassed the gate on case-insensitiv… |
| [CVE-2026-31908](apisix-cve-2026-31908.md) | Apache APISIX | 2026-04-14 | critical | header injection | forward-auth plugin configuration lets an attacker inject headers into the request sent upstream |
| [CVE-2026-138046, GHSA-xhpq-cqmw-j4v8](apache-tomcat-cve-2026-138046.md) | Apache Tomcat | 2026-12-15 | critical | trailing slash security constraint bypass | Tomcat WebDAV PUT/DELETE/PROPPATCH requests with a trailing slash bypass exact-path and extension constraint… |
| [CVE-2026-126755, GHSA-pvg4-7m6q-pqg3](arangodb-cve-2026-126755.md) | ArangoDB | 2026-11-18 | critical | percent-encoded character auth gate differential | ArangoDB authenticates on the raw path and dispatches on the decoded one, so /%5fapi/... reaches /_api actio… |
| [CVE-2026-73420, GHSA-7rqj-j65f-68wh](authjs-cve-2026-73420.md) | Auth.js / next-auth | 2026-07-23 | critical | header / response injection | Auth.js: Email normalizer validates the address before Unicode normalization, allowing a homoglyph @ bypass |
| [CVE-2026-73421, GHSA-8fpg-xm3f-6cx3](authjs-cve-2026-73421.md) | Auth.js / next-auth | 2026-07-23 | critical | auth bypass | Auth.js: Configuration errors can cause existence-based auth checks to fail open (auth object populated with… |
| [CVE-2026-34236](auth0-php-sdk-cve-2026-34236.md) | Auth0 PHP SDK | 2026-04-01 | critical | weak session cookie encryption | Auth0-PHP encrypted session cookies with too little entropy, so attackers could brute-force the key and forge… |
| [GHSA-55mc-jpww-xm3p](authentik-ghsa-55mc-jpww-xm3p.md) | authentik | 2026-11-25 | critical | auth bypass | In authentik nginx forward-auth mode, nginx and the outpost resolved paths differently, so a crafted path cou… |
| [GHSA-hp5v-fgcf-jhrh](authentik-ghsa-hp5v-fgcf-jhrh.md) | authentik | 2026-11-25 | critical | request smuggling | authentik forwarded hop-by-hop headers so one request could be parsed as two, and clients could send headers… |
| [CVE-2026-152803](aws-media-resource-manager-cve-2026-152803.md) | AWS Media Resource Manager | 2026-12-15 | critical | JWT signature not verified | The Media Resource Manager API authorizer did not verify Cognito token signatures, so forged tokens gave admi… |
| [CVE-2026-6911](aws-ops-wheel-cve-2026-6911.md) | AWS Ops Wheel | 2026-04-24 | critical | JWT signature not verified | AWS Ops Wheel v2 did not enforce JWT signature verification, so a forged token gave administrative access acr… |
| [CVE-2026-114607, GHSA-965c-763c-88jm](better-auth-cve-2026-114607.md) | Better Auth | 2026-10-27 | critical | authentication / authorization logic | better-auth: OAuth state can be used as a Magic Link to sign in as another user |
| [CVE-2026-53512, GHSA-pw9m-5jxm-xr6h](better-auth-cve-2026-53512.md) | Better Auth | 2026-07-07 | critical | authentication / authorization logic | Better Auth: OAuth refresh-token replay via missing client authentication on oidc-provider and mcp plugins |
| [CVE-2026-53513, GHSA-5rr4-8452-hf4v](better-auth-cve-2026-53513.md) | Better Auth | 2026-07-07 | critical | SSRF | @better-auth/sso provider registration has server-side request forgery via unvalidated OIDC endpoints |
| [CVE-2026-67330, GHSA-rjg6-39jm-rgg4](better-auth-cve-2026-67330.md) | Better Auth | 2026-07-24 | critical | authentication / authorization logic | @better-auth/scim: account takeover and stale access via SCIM provider-id collision |
| [CVE-2026-67337, GHSA-xg6x-h9c9-2m83](better-auth-cve-2026-67337.md) | Better Auth | 2026-04-03 | critical | auth bypass | Better Auth Has Two-Factor Authentication Bypass via Premature Session Caching (session.cookieCache) |
| [GHSA-4wq4-2ppv-q3hg](better-auth-ghsa-4wq4-2ppv-q3hg.md) | Better Auth | 2026-11-03 | critical | open redirect | @better-auth/expo: Authorization proxy can sign values it did not issue |
| [CVE-2026-9092](casdoor-cve-2026-9092.md) | Casdoor | 2026-05-28 | critical | account takeover | Casdoor matched upstream identities to local users by email without checking email_verified, enabling account… |
| [CVE-2026-129519](cisa-malcolm-cve-2026-129519.md) | CISA Malcolm (nginx reverse proxy) | 2026-12-10 | critical | nginx regex location overmatch leading to SSRF | A Malcolm nginx regex location treated dotted suffixes after /extracted-files as the upstream host, sending… |
| [CVE-2026-76504, GHSA-xqjc-v467-8fvf](cisco-catalyst-sd-wan-manager-cve-2026-76504.md) | Cisco Catalyst SD-WAN Manager | 2026-09-30 | critical | encoded path auth bypass | Cisco Catalyst SD-WAN Manager mishandles URI encoding, letting a request bypass the authentication rule for… |
| [CVE-2026-76460](cisco-ise-cve-2026-76460.md) | Cisco Identity Services Engine (ISE) | 2026-09-16 | critical | missing authentication on API endpoint | Insufficient authentication on a Cisco ISE API endpoint let unauthenticated attackers bypass authentication;… |
| [CVE-2026-131524](cisco-asa-ftd-cve-2026-131524.md) | Cisco Secure Firewall ASA / FTD | 2026-12-16 | critical | buffer handling flaw in VPN web server (RCE) | Crafted HTTP requests to the ASA/FTD VPN web server could run code as root; Cisco reported exploitation and i… |
| [CVE-2026-107406](citrix-netscaler-cve-2026-107406.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-10-08 | critical | memory overflow in SAML SP/IdP | NetScaler configured as a SAML SP or IdP had a memory overflow leading to RCE or DoS. |
| [CVE-2026-19490](citrix-netscaler-cve-2026-19490.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-08-19 | critical | authentication bypass via alternate path | An alternate-path authentication bypass in NetScaler ADC and Gateway was exploited and added to CISA KEV. |
| [CVE-2026-3055](citrix-netscaler-cve-2026-3055.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-03-23 | critical | memory overread in SAML IdP | Insufficient input validation in NetScaler configured as a SAML IdP leaked memory; it was exploited within da… |
| [CVE-2026-8452](citrix-netscaler-cve-2026-8452.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | critical | memory overflow on Gateway/AAA vserver | A memory overflow in NetScaler Gateway and AAA virtual servers was exploited for pre-auth RCE and added to CI… |
| [CVE-2026-88771](citrix-netscaler-cve-2026-88771.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | improper input validation leading to pre-auth command injection | Improper input validation let unauthenticated attackers run commands on NetScaler ADC and Gateway; it was mas… |
| [CVE-2026-88773](citrix-netscaler-cve-2026-88773.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | HTTP request/response smuggling | NetScaler ADC and Gateway interpreted HTTP requests inconsistently, enabling request and response smuggling. |
| [CVE-2026-41248](clerk-javascript-sdk-cve-2026-41248.md) | Clerk JavaScript SDKs (@clerk/nextjs, @clerk/nuxt, @clerk/astro) | 2026-04-24 | critical | route matcher bypass | Crafted requests bypassed Clerk's createRouteMatcher, so protected routes were reached without the middleware… |
| [CVE-2026-41248, GHSA-vqx2-fgx2-5wq9](clerk-cve-2026-41248.md) | Clerk SDKs | 2026-04-16 | critical | auth bypass | Official Clerk JavaScript SDKs: Middleware-based route protection bypass |
| [CVE-2026-33805, CVE-2026-71849, CVE-2026-55458](research-connection-header-hop-by-hop-abuse.md) | Connection-header / hop-by-hop handling in proxies: @fastify/reply-from and @fastify/http-proxy, Hono proxy helper, Caddy | 2026-04-15 | critical | Hop-by-hop header abuse | Clients listed proxy-added headers in Connection so the proxy stripped them after adding them; other proxies… |
| [CVE-2026-76092, GHSA-g879-4j4f-6vj7](docker-mcp-gateway-cve-2026-76092.md) | Docker MCP Gateway | 2026-07-09 | critical | auth bypass | In container mode the gateway never installed its bearer-token middleware, so proxied MCP tools were reachabl… |
| [CVE-2026-15704, GHSA-86p5-cmgc-c94w](eclipse-basyx-go-components-cve-2026-15704.md) | Eclipse BaSyx Go Components | 2026-07-24 | critical | trailing slash middleware/router mismatch | The BaSyx ABAC middleware evaluated the path with its trailing slash while the chi router stripped it, so pr… |
| [CVE-2026-90711, GHSA-jqcg-44mw-7w3h](proxy-addr-cve-2026-90711.md) | Express ecosystem (proxy-addr) | 2026-10-05 | critical | IP / header spoofing | proxy-addr vulnerable to IP spoofing via IPv4-mapped IPv6 trust subnet |
| [CVE-2026-120718](f5-big-ip-cve-2026-120718.md) | F5 BIG-IP (iControl REST) | 2026-11-18 | critical | tokens do not expire as expected | BIG-IP iControl REST tokens might not expire in all cases, letting an attacker who has one extend its lifetim… |
| [CVE-2026-94127](f5-big-ip-cve-2026-94127.md) | F5 BIG-IP APM | 2026-09-22 | critical | RCE in APM OAuth authorization server | Malicious traffic to BIG-IP APM configured as an OAuth authorization server led to remote code execution; it… |
| [CVE-2026-112362, GHSA-6h42-57hq-9746](fastify-express-cve-2026-112362.md) | Fastify (@fastify/express) | 2026-10-27 | critical | auth bypass | @fastify/express vulnerable to path-scoped middleware bypass via absolute-form request targets |
| [CVE-2026-124626, GHSA-662w-h4p6-jq4p](fastify-express-cve-2026-124626.md) | Fastify (@fastify/express) | 2026-11-20 | critical | auth bypass | @fastify/express vulnerable to middleware bypass via empty route parameters and wildcards |
| [CVE-2026-129504, GHSA-f44m-4qwg-5587](fastify-express-cve-2026-129504.md) | Fastify (@fastify/express) | 2026-11-20 | critical | auth bypass | @fastify/express vulnerable to path-scoped middleware bypass via prefix and mount path join mismatch |
| [CVE-2026-133120, GHSA-w877-hjcp-88rc](fastify-express-cve-2026-133120.md) | Fastify (@fastify/express) | 2026-11-20 | critical | auth bypass | @fastify/express vulnerable to path-scoped middleware bypass via request URL decoding and normalization misma… |
| [CVE-2026-133867, GHSA-84w6-xrf3-f8q8](fastify-express-cve-2026-133867.md) | Fastify (@fastify/express) | 2026-11-20 | critical | auth bypass | @fastify/express vulnerable to middleware bypass via RegExp mount paths under parameterized prefixes |
| [CVE-2026-135279, GHSA-f9qf-hfc5-7xpj](fastify-express-cve-2026-135279.md) | Fastify (@fastify/express) | 2026-11-26 | critical | auth bypass | @fastify/express vulnerable to middleware bypass via empty route parameters in Express routers and sub-applic… |
| [CVE-2026-33807, GHSA-hrwm-hgmj-7p9c](fastify-express-cve-2026-33807.md) | Fastify (@fastify/express) | 2026-04-16 | critical | auth bypass | @fastify/express's middleware path doubling causes authentication bypass in child plugin scopes |
| [CVE-2026-33808, GHSA-6hw5-45gm-fj88](fastify-express-cve-2026-33808.md) | Fastify (@fastify/express) | 2026-04-16 | critical | auth bypass | @fastify/express has a middleware authentication bypass via URL normalization gaps (duplicate slashes and sem… |
| [CVE-2026-6556, GHSA-3wf5-7852-vcfq](fastify-express-cve-2026-6556.md) | Fastify (@fastify/express) | 2026-06-29 | critical | auth bypass | @fastify/express vulnerable to middleware bypass via non-string mount paths in prefixed plugins |
| [CVE-2026-120213, GHSA-h3vp-4jfr-v364](fastify-http-proxy-cve-2026-120213.md) | Fastify (@fastify/http-proxy) | 2026-11-02 | critical | auth bypass | @fastify/http-proxy vulnerable to prefix escape via decoded route parameters |
| [CVE-2026-16117, GHSA-mx7v-qhg9-2mvv](fastify-http-proxy-cve-2026-16117.md) | Fastify (@fastify/http-proxy) | 2026-07-18 | critical | auth bypass | @fastify/http-proxy vulnerable to prefix escape via URL-encoded characters |
| [CVE-2026-112712, GHSA-5p92-8765-9fv8](fastify-middie-cve-2026-112712.md) | Fastify (@fastify/middie) | 2026-10-20 | critical | auth bypass | @fastify/middie vulnerable to path-scoped middleware bypass via scope prefix mismatch |
| [CVE-2026-133250, GHSA-gcf6-j9m3-p97x](fastify-middie-cve-2026-133250.md) | Fastify (@fastify/middie) | 2026-11-20 | critical | auth bypass | @fastify/middie vulnerable to path-scoped middleware bypass via request path matching mismatches |
| [CVE-2026-14198, GHSA-2v46-jxjm-7q3v](fastify-middie-cve-2026-14198.md) | Fastify (@fastify/middie) | 2026-06-30 | critical | auth bypass | @fastify/middie vulnerable to authorization bypass via encoded slash in path parameter values |
| [CVE-2026-6270, GHSA-72c6-fx6q-fr5w](fastify-middie-cve-2026-6270.md) | Fastify (@fastify/middie) | 2026-04-16 | critical | auth bypass | @fastify/middie vulnerable to middleware authentication bypass in child plugin scopes |
| [CVE-2026-85184, GHSA-hx87-8wv7-pjv8](fastify-middie-cve-2026-85184.md) | Fastify (@fastify/middie) | 2026-09-04 | critical | auth bypass | @fastify/middie vulnerable to path-scoped middleware bypass via absolute-form request target |
| [CVE-2026-133212, GHSA-mx78-9mrq-rfm5](fastify-reply-from-cve-2026-133212.md) | Fastify (@fastify/reply-from) | 2026-11-20 | critical | request smuggling | @fastify/reply-from vulnerable to request smuggling via an unsatisfied forwarded Content-Length |
| [CVE-2026-33805, GHSA-gwhp-pf74-vj37](fastify-reply-from-cve-2026-33805.md) | Fastify (@fastify/reply-from) | 2026-04-16 | critical | header / response injection | Fastify's connection header abuse enables stripping of proxy-added headers |
| [CVE-2026-126251](fortinet-fortiauthenticator-cve-2026-126251.md) | Fortinet FortiAuthenticator | 2026-11-11 | critical | incorrect authorization / authentication bypass | An incorrect authorization flaw let an attacker bypass FortiAuthenticator authentication and gain access. |
| [CVE-2026-126257](fortinet-fortiauthenticator-cve-2026-126257.md) | Fortinet FortiAuthenticator | 2026-11-11 | critical | hard-coded password | A hard-coded password in FortiAuthenticator could let an unauthenticated attacker bypass credential validatio… |
| [CVE-2026-24858](fortinet-forticloud-sso-cve-2026-24858.md) | Fortinet FortiOS / FortiManager / FortiAnalyzer (FortiCloud SSO) | 2026-01-27 | critical | authentication bypass via alternate channel (FortiCloud SSO) | An alternate-path authentication bypass in FortiCloud SSO let attackers log in to Fortinet devices; it was ex… |
| [CVE-2026-142383](fortinet-fortiweb-cve-2026-142383.md) | Fortinet FortiWeb | 2026-12-09 | critical | path traversal to authentication bypass | A path traversal in the FortiWeb GUI let unauthenticated attackers run requests as administrator; it was expl… |
| [CVE-2026-26035](fortinet-fortiweb-cve-2026-26035.md) | Fortinet FortiWeb | 2026-08-12 | critical | improper authentication | An unauthenticated attacker could log in to the FortiWeb GUI or CLI with an arbitrary username and password. |
| [CVE-2026-109575](haproxy-cve-2026-109575.md) | HAProxy Data Plane API | 2026-10-12 | critical | auth bypass (fail-open across listeners) | Configuring tls_ca and tls_port made Data Plane API disable Basic auth globally, leaving its HTTP and UNIX li… |
| [CVE-2026-17409, GHSA-82w4-f9hp-qfh6](ibm-api-connect-cve-2026-17409.md) | IBM API Connect | 2026-11-07 | critical | case-sensitivity rule bypass | IBM API Connect does not apply access controls to all case variations of a request, exposing restricted admi… |
| [CVE-2026-152637, CVE-2026-113703, CVE-2026-80349, CVE-2026-30975](research-underscore-and-forwarded-header-spoofing.md) | Identity/forwarding header spoofing: GoDoxy ForwardAuth, SuggestArr, TarsWeb, Sonarr | 2026-03-25 | critical | Authentication bypass by header spoofing | Auth proxies that strip X-Forwarded-For / Remote-User by exact hyphenated name were bypassed with underscore… |
| [CVE-2026-142245, GHSA-x45w-3qcq-682f](kin-openapi-cve-2026-142245.md) | kin-openapi | 2026-12-02 | critical | percent-encoded path security requirement bypass | kin-openapi matches percent-encoded paths to a public operation while the router serves a protected one, ski… |
| [GHSA-78g3-5m3v-3pq3](koa-router-ghsa-78g3-5m3v-3pq3.md) | Koa (@koa/router) | 2026-11-24 | critical | auth bypass | Authentication bypass: pathless router.use() middleware matches case-sensitively on prefixed routers while ro… |
| [CVE-2025-67039, GHSA-cfv5-944v-wgjm](lantronix-eds3000ps-cve-2025-67039.md) | Lantronix EDS3000PS | 2026-03-11 | critical | path suffix auth bypass | Lantronix EDS3000PS management page authentication is bypassed by appending a specific suffix to the URL. |
| [CVE-2026-159159, GHSA-mxp4-47hq-3j5x](libopenapi-validator-cve-2026-159159.md) | libopenapi-validator | 2026-12-24 | critical | percent-encoded path operation mismatch | libopenapi-validator matches undecoded path segments, so percent-encoded paths validate as a public operatio… |
| [CVE-2026-35030, GHSA-jjhc-v7c2-5hh6](litellm-cve-2026-35030.md) | LiteLLM | 2026-04-03 | critical | auth bypass via cache key collision | The OIDC userinfo cache was keyed on the first 20 characters of the token, which are identical across JWTs. |
| [CVE-2026-49468, GHSA-4xpc-pv4p-pm3w](litellm-cve-2026-49468.md) | LiteLLM | 2026-05-28 | critical | auth bypass via Host header | A Host header parsing flaw let unauthenticated requests reach protected management routes. |
| [CVE-2026-93903, GHSA-8x5w-4247-99g6](litespeed-web-server-cve-2026-93903.md) | LiteSpeed Web Server | 2026-09-30 | critical | double decoding in internal redirect URL validation | LiteSpeed Web Server double-decoded %252e%252e when validating internal redirect URLs, letting one tenant ru… |
| [CVE-2026-15611](logto-cve-2026-15611.md) | Logto | 2026-07-23 | critical | account takeover | Logto linked enterprise SSO identities to existing accounts by unverified email, allowing takeover via a perm… |
| [CVE-2026-15612](logto-cve-2026-15612.md) | Logto | 2026-07-23 | critical | token replay | Logto skipped OIDC nonce validation when the id_token had no nonce claim, allowing id_token replay. |
| [GHSA-gfg4-7mg4-wpm2](logto-ghsa-gfg4-7mg4-wpm2.md) | Logto | 2026-11-09 | critical | account takeover | Logto Apple connector took the email from an unsigned form field instead of the signed ID token, allowing acc… |
| [CVE-2026-103956](aws-loom-cve-2026-103956.md) | Loom for AWS (AWS Labs agent orchestration) | 2026-10-02 | critical | missing authentication when no IdP configured | Loom for AWS gave any network client super-admin authority when deployed without an identity provider. |
| [CVE-2026-77244, GHSA-wrhw-j3f9-8vc6](mcp-atlassian-cve-2026-77244.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | critical | auth bypass (token not verified) | The HTTP transport's opaque token verifier accepted any non-empty token and fell back to the operator's crede… |
| [CVE-2026-77254, GHSA-vc8m-84rp-53hx](mcp-atlassian-cve-2026-77254.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | critical | missing authentication (credential fallback) | POST requests without an Authorization header used the globally configured Jira and Confluence credentials. |
| [GHSA-5j8j-256g-vvp5](mcp-atlassian-ghsa-5j8j-256g-vvp5.md) | mcp-atlassian (remote MCP server) | 2026-08-19 | critical | auth bypass | Under --transport sse the user token middleware never matched SSE paths, so anyone could run tools as the ope… |
| [CVE-2026-136266, GHSA-8353-5qhw-8hfw](meta-ads-mcp-cve-2026-136266.md) | Meta Ads MCP | 2026-07-31 | critical | auth bypass (middleware on wrong app) | With --sse-response the auth middleware was installed on an app that was never served, exposing tools and the… |
| [CVE-2026-48039, GHSA-9gw6-46qc-99vr](meta-ads-mcp-cve-2026-48039.md) | Meta Ads MCP | 2026-05-20 | critical | missing authentication | Unauthenticated HTTP MCP requests could run tools and leak the operator's Meta access token. |
| [CVE-2026-96252](microsoft-ad-fs-cve-2026-96252.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | critical | improper signature verification | AD FS did not properly verify a cryptographic signature, letting an unauthenticated attacker spoof identities. |
| [CVE-2026-139934](microsoft-azure-api-management-cve-2026-139934.md) | Microsoft Azure API Management | 2026-12-04 | critical | incorrect authorization | Azure API Management had an authorization flaw that let unauthenticated attackers elevate privileges; it is i… |
| [CVE-2026-109469](microsoft-entra-device-registration-cve-2026-109469.md) | Microsoft Entra Device Registration | 2026-11-06 | critical | authorization bypass via user-controlled key | Entra Device Registration trusted a user-controlled key, letting an unauthorised attacker elevate privileges. |
| [CVE-2026-42901](microsoft-entra-id-cve-2026-42901.md) | Microsoft Entra ID | 2026-05-22 | critical | origin validation error | Entra ID failed to validate the origin of some requests, letting an unauthenticated attacker elevate privileg… |
| [CVE-2026-62916](microsoft-entra-id-cve-2026-62916.md) | Microsoft Entra ID | 2026-09-03 | critical | authentication bypass (alternate path) | An alternate path in Entra ID allowed an unauthenticated attacker to bypass authentication and elevate privil… |
| [CVE-2026-59115](microsoft-entra-provisioning-cve-2026-59115.md) | Microsoft Entra Provisioning Service (SyncFabric) | 2026-08-07 | critical | path traversal | A .../...// path traversal in the Entra provisioning service let an authenticated attacker elevate privileges. |
| [CVE-2023-54419, GHSA-m5x6-fgfq-47j7](nginxwebui-cve-2023-54419.md) | nginxWebUI | 2026-11-18 | critical | case-sensitive path filter auth bypass | nginxWebUI login filter matched /adminPage/ case-sensitively, so /AdminPage/conf/runCmd was reachable withou… |
| [CVE-2026-40575, GHSA-7x63-xv5r-3p2x](oauth2-proxy-cve-2026-40575.md) | oauth2-proxy | 2026-04-14 | critical | auth bypass | oauth2-proxy in reverse-proxy mode trusted a client-supplied X-Forwarded-Uri when evaluating skip-auth rules,… |
| [GHSA-63jm-59jj-478j](oauth2-proxy-ghsa-63jm-59jj-478j.md) | oauth2-proxy | 2026-10-01 | critical | auth bypass | oauth2-proxy skip-auth path exemptions could be bypassed when downstream components interpreted dot segments,… |
| [GHSA-wr5q-7wxw-x568](oauth2-proxy-ghsa-wr5q-7wxw-x568.md) | oauth2-proxy | 2026-10-01 | critical | auth bypass | Trusted-IP exemption bypassed by spoofing the real-client-IP header or abusing leftmost X-Forwarded-For selec… |
| [CVE-2026-55075, CVE-2026-55076, CVE-2026-138408, CVE-2026-68551, CVE-2026-143989, CVE-2026-59208, CVE-2026-0953, CVE-2026-114617](research-oidc-email-verified-account-linking-2026.md) | OIDC/OAuth identity linking: Coder, Forgejo (as IdP), Budget Board, WordPress OpenID Connect Generic, n8n, Tutor LMS Pro, Authlib | 2026-03-10 | critical | Account takeover via identity-claim handling | Relying parties linked accounts by email without strict email_verified, let a non-boolean claim fail open, ig… |
| [CVE-2026-33494, GHSA-p224-6x5r-fjpm](ory-oathkeeper-cve-2026-33494.md) | Ory Oathkeeper | 2026-03-20 | critical | auth bypass | Rules matched against the raw un-normalised path, so /public/../admin reaches protected paths through a permi… |
| [CVE-2026-42882, GHSA-rfgq-wgg8-662p](oxyno-zeta-s3-proxy-cve-2026-42882.md) | oxyno-zeta/s3-proxy | 2026-05-11 | critical | encoded versus decoded path between auth middleware and handler | s3-proxy matched auth rules on the encoded URI and served the decoded path, and its glob * crossed slashes,… |
| [CVE-2026-0257](paloalto-panos-cve-2026-0257.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-05-13 | critical | authentication bypass | Authentication bypass flaws in the GlobalProtect portal and gateway let attackers set up unauthorised VPN ses… |
| [CVE-2026-136132, GHSA-5h3v-3645-78xj](pangolin-cve-2026-136132.md) | Pangolin | 2026-11-19 | critical | auth bypass | Path-based bypass rules ignored encoded slashes, so %2F paths passed the access rules and backends decoded th… |
| [GHSA-5ph5-x9xv-86fv](pangolin-ghsa-5ph5-x9xv-86fv.md) | Pangolin | 2026-11-19 | critical | auth bypass | Share-link access tokens were not bound to their resource, authenticating to any resource across organisations |
| [CVE-2026-21391](ping-identity-pingam-cve-2026-21391.md) | Ping Identity PingAM | 2026-09-14 | critical | ID token claim injection | A crafted request to PingAM could set or override arbitrary or protected claims in the issued ID token, enabl… |
| [CVE-2026-133146](ping-identity-pingam-cve-2026-133146.md) | Ping Identity PingAM (self-hosted) | 2026-12-17 | critical | reserved identity collision in self-registration | In default self-hosted PingAM with self-service registration in the top-level realm, registering a username t… |
| [CVE-2026-2833, GHSA-xq2h-p299-vjwv, GHSA-f9v3-j2m7-4hpg](pingora-cve-2026-2833.md) | Pingora | 2026-03-05 | critical | request smuggling (premature upgrade) | Pingora forwarded bytes after an Upgrade request to the backend before the backend answered 101, enabling req… |
| [CVE-2026-2835, GHSA-hj7x-879w-vrp7, GHSA-262p-vjx5-45xh](pingora-cve-2026-2835.md) | Pingora | 2026-03-05 | critical | request smuggling | Pingora allowed close-delimited HTTP/1.0 request bodies and mishandled multiple Transfer-Encoding values, ena… |
| [CVE-2026-135300, GHSA-2hj6-2qpj-pqj2](pomerium-cve-2026-135300.md) | Pomerium | 2026-11-23 | critical | client authentication bypass at token endpoint | Pomerium's MCP token endpoint skipped client secret checks for client_secret_basic clients. |
| [CVE-2026-121844, GHSA-35q5-8wj7-cjg7](quarkus-cve-2026-121844.md) | Quarkus | 2026-12-11 | critical | encoded slash and matrix parameter security bypass | Quarkus HTTP security and the router read encoded slashes and matrix parameters differently, giving unauthen… |
| [CVE-2026-156145, CVE-2026-153384, CVE-2026-109758, CVE-2026-61834, CVE-2026-67330, CVE-2026-67331, CVE-2026-121454](research-scim-provisioning-2026.md) | SCIM provisioning endpoints: Snipe-IT, Octopus Server, Perforce Helix Authentication Service (+ scim-patch), better-auth SCIM plugin, Padloc | 2026-08-01 | critical | SCIM authentication/authorization bypass | SCIM APIs accepted any bearer token, any user API key, default shipped tokens or deactivated admins; one let… |
| [CVE-2026-59414, GHSA-qrf8-rpgm-gx6r](spring-boot-cve-2026-59414.md) | Spring Boot | 2026-12-02 | critical | trailing slash differential | Spring Boot EndpointRequest and PathRequest matchers can miss paths with a trailing slash. |
| [CVE-2026-137182, GHSA-vx8c-f5hh-c8pf](tinyauth-cve-2026-137182.md) | tinyauth | 2026-09-07 | critical | auth bypass | Tinyauth nginx forward-auth trusted client X-Original-URL to pick which app and path rules to enforce |
| [GHSA-gc9p-rmpx-vv9j](toolhive-ghsa-gc9p-rmpx-vv9j.md) | ToolHive (Stacklok) | 2026-09-08 | critical | auth bypass (nil middleware) | Workloads created through the API with OIDC configured ran unauthenticated because the auth middleware receiv… |
| [CVE-2026-138658, GHSA-frpq-wxv6-fhj4](zenitel-vsft-cve-2026-138658.md) | Zenitel VSFT (ipstweb) | 2026-12-15 | critical | trailing slash or extra segment access-limit bypass | Zenitel VSFT looks up access limits after stripping the trailing delimiter and last segment, so a trailing s… |
| [GHSA-vrqm-3x52-5334](1mcp-agent-ghsa-vrqm-3x52-5334.md) | 1MCP agent | 2026-11-18 | high | auth bypass via loopback trust behind reverse proxy | The runtime issued full-scope tokens to loopback callers, and a same-host reverse proxy made remote callers l… |
| [CVE-2026-111064, GHSA-5wr8-gcqf-gqf3](aiohttp-cve-2026-111064.md) | aiohttp | 2026-10-19 | high | DoS (missing initial request timeout) | aiohttp server lacks an initial request/header timeout |
| [CVE-2026-128130, GHSA-28qf-cpwq-vmc2](aiohttp-cve-2026-128130.md) | aiohttp | 2026-11-16 | high | request replay / smuggling (pure-Python parser) | AIOHTTP: Pure-Python parser request replay and buffer growth behind a declined upgrade |
| [CVE-2026-124679](apisix-cve-2026-124679.md) | Apache APISIX | 2026-11-13 | high | identity header spoofing / fail-open | jwe-decrypt (strict: false) and forward-auth (allow_degradation) could pass a client-supplied identity header… |
| [CVE-2026-124680](apisix-cve-2026-124680.md) | Apache APISIX | 2026-11-13 | high | path normalisation auth bypass | encoded dot segments route to an unauthenticated route while the upstream serves a protected path |
| [CVE-2026-39999](apisix-cve-2026-39999.md) | Apache APISIX | 2026-06-19 | high | JWT algorithm confusion | jwt-auth algorithm confusion lets an attacker bypass authentication in some configurations |
| [CVE-2026-80343, GHSA-pvjg-pwh7-34pj](apache-camel-cve-2026-80343.md) | Apache Camel (camel-netty-http) | 2026-10-19 | high | case-sensitive security constraint versus routing | camel-netty-http matched its security constraint case-sensitively but routed case-insensitively, so a case-c… |
| [CVE-2026-73577, GHSA-qrqw-hm9g-pvrw](apache-ofbiz-cve-2026-73577.md) | Apache OFBiz | 2026-11-05 | high | protected view appended as path suffix | OFBiz authorizes on the public request name and renders a protected view appended as a path suffix, as in /c… |
| [CVE-2026-136829, GHSA-wx8w-cppj-rqwr](apache-ofbiz-cve-2026-136829.md) | Apache OFBiz | 2026-12-03 | high | path suffix selects another view | Apache OFBiz's password-reset session check lets a reset-token holder render other views by appending a view… |
| [CVE-2026-59731, GHSA-vj59-8hwv-xxmv](astro-cve-2026-59731.md) | Astro | 2026-07-20 | high | auth bypass | Astro: Authorization Bypass via Decode Iteration Limit and Rewrite Path Canonicalization Mismatch |
| [CVE-2026-73418, GHSA-xmf8-cvqr-rfgj](authjs-cve-2026-73418.md) | Auth.js / next-auth | 2026-07-23 | high | authentication / authorization logic | Auth.js: getToken() throws an uncaught exception on malformed Bearer authorization headers |
| [CVE-2026-126129](auth0-aspnetcore-sdk-cve-2026-126129.md) | Auth0 ASP.NET Core Authentication SDK | 2026-11-10 | high | logout not enforced (back-channel logout) | The Auth0 ASP.NET Core SDK misjudged back-channel logout status, so a logged-out session could still reach pr… |
| [CVE-2026-130236](auth0-authorization-extension-cve-2026-130236.md) | Auth0 Authorization Extension | 2026-11-19 | high | claims accepted from query parameters | The Auth0 Authorization Extension could process claims from query parameters independently of header validati… |
| [CVE-2026-25748, GHSA-fj56-5763-j8pp](authentik-cve-2026-25748.md) | authentik | 2026-02-12 | high | auth bypass | A malformed authentik session cookie made forward-auth with Traefik or Caddy pass the request without setting… |
| [GHSA-5wcc-hf24-rf5h](authentik-ghsa-5wcc-hf24-rf5h.md) | authentik | 2026-05-12 | high | auth bypass | authentik nginx forward-auth trusted a client-supplied X-Original-URI header, so attackers could point it at… |
| [GHSA-j3px-vjgh-6p6f](authentik-ghsa-j3px-vjgh-6p6f.md) | authentik | 2026-11-25 | high | auth bypass | authentik proxy providers matched Unauthenticated Paths without normalising the path as the protected app doe… |
| [CVE-2026-115413, GHSA-4prq-p2x5-w9fh](aws-api-mcp-server-cve-2026-115413.md) | AWS API MCP Server | 2026-10-27 | high | token audience validation bypass | The AWS API MCP Server did not properly validate the audience of OAuth tokens. |
| [CVE-2026-109346, GHSA-q84f-53jg-9ppm](better-auth-cve-2026-109346.md) | Better Auth | 2026-10-27 | high | authentication / authorization logic | better-auth: Device login approval does not show the requesting client or permissions |
| [CVE-2026-110864, GHSA-r4xp-prcw-77qf](better-auth-cve-2026-110864.md) | Better Auth | 2026-10-27 | high | authentication / authorization logic | better-auth: OAuth Proxy lets an attacker sign in as another user |
| [CVE-2026-41427, GHSA-xr8f-h2gw-9xh6](better-auth-cve-2026-41427.md) | Better Auth | 2026-04-16 | high | authentication / authorization logic | OAuth 2.1 Provider: Unprivileged users can register OAuth clients |
| [CVE-2026-45337, GHSA-cq3f-vc6p-68fh](better-auth-cve-2026-45337.md) | Better Auth | 2026-06-04 | high | authentication / authorization logic | Better Auth: Device authorization approve and deny accept any authenticated session while the user code is pe… |
| [CVE-2026-45364, GHSA-p6v2-xcpg-h6xw](better-auth-cve-2026-45364.md) | Better Auth | 2026-05-15 | high | auth bypass | Better Auth: Rate limiter keys IPv6 addresses individually and is bypassable via prefix rotation |
| [CVE-2026-53514, GHSA-fmh4-wcc4-5jm3](better-auth-cve-2026-53514.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | Better Auth vulnerable to unauthorized invitation acceptance via unverified email match in organization plugin |
| [CVE-2026-53515, GHSA-gv74-j8m3-fg5f](better-auth-cve-2026-53515.md) | Better Auth | 2026-07-20 | high | authentication / authorization logic | @better-auth/sso: SSO provider may allow registration for any org member without a checking their role |
| [CVE-2026-53516, GHSA-g38m-r43w-p2q7](better-auth-cve-2026-53516.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | Better Auth has an account takeover issue via OAuth auto-link to unverified pre-registered email |
| [CVE-2026-53517, GHSA-392p-2q2v-4372](better-auth-cve-2026-53517.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | Better Auth: OAuth refresh-token rotation forks the token family on concurrent redemption |
| [CVE-2026-53518, GHSA-7w99-5wm4-3g79](better-auth-cve-2026-53518.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | @better-auth/oauth-provider's OAuth authorization-code grant allows concurrent redemption when two token requ… |
| [CVE-2026-67327, GHSA-qq9h-g4jm-xgf3](better-auth-cve-2026-67327.md) | Better Auth | 2026-07-24 | high | authentication / authorization logic | Better Auth: Account takeover via pre-account hijacking on magic-link and email-OTP sign-in |
| [CVE-2026-67329, GHSA-h3rm-78g3-j7cp](better-auth-cve-2026-67329.md) | Better Auth | 2026-07-24 | high | authentication / authorization logic | @better-auth/stripe: cross-organization billing tampering in organization subscription actions |
| [CVE-2026-67331, GHSA-j8v8-g9cx-5qf4](better-auth-cve-2026-67331.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | @better-auth/scim: Account/provider takeover via missing owner binding on non-org SCIM providers |
| [CVE-2026-67333, GHSA-86j7-9j95-vpqj](better-auth-cve-2026-67333.md) | Better Auth | 2026-07-07 | high | XSS | Better Auth has stored XSS in the auth-server origin via javascript: redirect_uri in oidc-provider and mcp |
| [CVE-2026-67336, GHSA-9h47-pqcx-hjr4](better-auth-cve-2026-67336.md) | Better Auth | 2026-07-07 | high | authentication / authorization logic | Better Auth has insecure cryptographic defaults in oidcProvider: alg=none advertised and plain PKCE accepted… |
| [GHSA-8c5h-wx78-2cfg](better-auth-ghsa-8c5h-wx78-2cfg.md) | Better Auth | 2026-08-11 | high | authentication / authorization logic | @better-auth/sso: Unproven domain claims can allow account takeover or organization joins |
| [GHSA-9p5w-h4pr-fcrc](better-auth-ghsa-9p5w-h4pr-fcrc.md) | Better Auth | 2026-11-03 | high | authentication / authorization logic | @better-auth/electron: Desktop sign-in can return the server secret and skip two-factor |
| [GHSA-mx9r-x6ww-qjw9](better-auth-ghsa-mx9r-x6ww-qjw9.md) | Better Auth | 2026-09-29 | high | authentication / authorization logic | @better-auth/sso: Personal SSO providers can sign in as another provider's users |
| [GHSA-prpr-5gj3-qqhg](better-auth-ghsa-prpr-5gj3-qqhg.md) | Better Auth | 2026-06-26 | high | authentication / authorization logic | @better-auth/sso: Four SSO flaws let an attacker sign in as another user |
| [GHSA-q747-mqgr-4gh7](better-auth-ghsa-q747-mqgr-4gh7.md) | Better Auth | 2026-11-03 | high | authentication / authorization logic | better-auth: Phone numbers can be claimed before they are verified |
| [CVE-2026-41427, GHSA-xr8f-h2gw-9xh6](better-auth-oauth-provider-cve-2026-41427.md) | Better Auth OAuth provider | 2026-04-16 | high | dynamic client registration | OAuth 2.1 Provider: Unprivileged users can register OAuth clients |
| [CVE-2026-53517, GHSA-392p-2q2v-4372](better-auth-oauth-provider-cve-2026-53517.md) | Better Auth OAuth provider | 2026-07-07 | high | single-use code / refresh token race | Better Auth: OAuth refresh-token rotation forks the token family on concurrent redemption |
| [CVE-2026-53518, GHSA-7w99-5wm4-3g79](better-auth-oauth-provider-cve-2026-53518.md) | Better Auth OAuth provider | 2026-07-07 | high | single-use code / refresh token race | @better-auth/oauth-provider's OAuth authorization-code grant allows concurrent redemption when two token requ… |
| [CVE-2026-27586, GHSA-hffm-g8v7-wrv7](caddy-cve-2026-27586.md) | Caddy | 2026-02-23 | high | auth fail-open on config error (mTLS) | Two swallowed errors made Caddy mTLS accept any system-trusted client cert when the configured CA file was mi… |
| [CVE-2026-30851, GHSA-7r4p-vjf4-gxv4](caddy-cve-2026-30851.md) | Caddy | 2026-03-06 | high | identity header injection | forward_auth copy_headers only set headers the auth service returned and never removed client-supplied ones,… |
| [CVE-2026-52844, GHSA-qrp7-cvwr-j2c6](caddy-cve-2026-52844.md) | Caddy | 2026-06-08 | high | path normalisation auth bypass (encoded backslash) | On Windows, /private%5csecret.txt missed /private/* path rules but file_server opened private\secret.txt |
| [CVE-2026-52845, GHSA-f59h-q822-g45g](caddy-cve-2026-52845.md) | Caddy | 2026-06-08 | high | identity header injection (underscore alias) | forward_auth copy_headers deleted Remote-User but not Remote_User, which FastCGI maps to the same HTTP_REMOTE… |
| [CVE-2026-8100, GHSA-36qg-x8h8-59g2](chef-360-cve-2026-8100.md) | Chef 360 | 2026-06-19 | high | URL-encoded path authorization bypass | Chef 360 handled URL-encoded paths wrongly, letting an authenticated request reach API endpoints reserved fo… |
| [CVE-2026-140180](cisa-malcolm-cve-2026-140180.md) | CISA Malcolm (nginx gateway with Lua RBAC) | 2026-12-10 | high | URI fragment handling mismatch in RBAC normalisation | Malcolm's Lua RBAC handled a # fragment in the URI differently from nginx, letting a signed-in user bypass r… |
| [CVE-2026-107413](citrix-netscaler-cve-2026-107413.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | memory overflow in SAML authentication | A memory overflow in NetScaler SAML authentication could cause erroneous behaviour or DoS. |
| [CVE-2026-4368](citrix-netscaler-cve-2026-4368.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-03-23 | high | race condition causing user session mixup | A race condition in NetScaler Gateway and AAA virtual servers could hand one user's session to another. |
| [CVE-2026-8451](citrix-netscaler-cve-2026-8451.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | high | memory overread in SAML IdP | Another input validation flaw in NetScaler as a SAML IdP led to memory overread. |
| [CVE-2026-88772](citrix-netscaler-cve-2026-88772.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | memory corruption | A memory corruption flaw in NetScaler ADC and Gateway allowed RCE or DoS and was exploited alongside CVE-2026… |
| [CVE-2026-88774](citrix-netscaler-cve-2026-88774.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | policy bypass via URL-based expressions | Improper use of HTTP URL based policy expressions let requests bypass NetScaler feature policies. |
| [CVE-2026-88778](citrix-netscaler-cve-2026-88778.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | predictable value from previous values | NetScaler generated a value that could be predicted from previous values, a weakness typically affecting sess… |
| [CVE-2026-42349, GHSA-w24r-5266-9c3c](clerk-cve-2026-42349.md) | Clerk SDKs | 2026-04-30 | high | auth bypass | Clerk has an authorization bypass when combining organization, billing, or reverification checks |
| [CVE-2026-59335, GHSA-m647-7qf2-2rmg](cloud-foundry-uaa-cve-2026-59335.md) | Cloud Foundry UAA | 2026-08-25 | high | case-sensitivity rule bypass | UAA compares the system zone id case-sensitively, so a zones.write holder can address it as UAA and modify t… |
| [CVE-2026-22689, CVE-2026-27977, CVE-2026-34403, CVE-2026-44985, CVE-2026-74802, CVE-2026-33252](research-cross-site-websocket-hijacking-2026.md) | Cross-site WebSocket hijacking / missing Origin checks: Mailpit, Next.js dev, nginx-ui, Dozzle, SiYuan, MCP Go SDK | 2026-01-10 | high | Cross-site WebSocket hijacking (CSWSH) / missing Origin validation | Many 2026 CSWSH bugs: upgraders accepting any Origin (or Origin: null), with cookie auth; Dozzle notes SameSi… |
| [CVE-2026-3902, GHSA-mvfq-ggxm-9mc5](django-cve-2026-3902.md) | django | 2026-04-07 | high | header spoofing (underscore/hyphen conflation) | Django vulnerable to ASGI header spoofing via underscore/hyphen conflation |
| [CVE-2026-80515, GHSA-3hpw-g5v5-5p77](eclipse-arrowhead-cve-2026-80515.md) | Eclipse Arrowhead | 2026-09-03 | high | percent-encoded letter defeats substring gate | Arrowhead gates management endpoints by an undecoded "/mgmt/" substring test, so /%6Dgmt/ skips the check an… |
| [GHSA-mx4m-hmpr-4w39](elysia-ghsa-mx4m-hmpr-4w39.md) | Elysia | 2026-11-24 | high | auth bypass | Bun native static routes bypass onRequest authorization and route schema validation |
| [GHSA-wc83-j7p2-6rv9](elysia-ghsa-wc83-j7p2-6rv9.md) | Elysia | 2026-11-24 | high | auth bypass | Hooks are skipped for a route registered with `mount()` when `aot` is false, so an `onBeforeHandle` guard doe… |
| [CVE-2026-26308, GHSA-ghc4-35x6-crw5](envoy-cve-2026-26308.md) | envoy | 2026-03-10 | high | auth bypass (duplicate headers) | RBAC Header Validation Bypass via Multi-Value Header Concatenation |
| [CVE-2026-48743, GHSA-8phg-2h2q-jgxf](envoy-cve-2026-48743.md) | envoy | 2026-06-23 | high | request smuggling (HTTP/3 to HTTP/1) | HTTP/3 to HTTP/1 request smuggling via headers-only request with nonzero Content-Length |
| [CVE-2026-73548, GHSA-3vhp-c83q-jqc2](envoy-cve-2026-73548.md) | envoy | 2026-08-26 | high | request smuggling / response poisoning (upgrade) | Cross-user response poisoning via a generic (non-WebSocket) HTTP upgrade on Envoy's shared backend pool |
| [CVE-2026-73553, GHSA-77x5-xqjg-hprq](envoy-cve-2026-73553.md) | envoy | 2026-08-26 | high | path confusion / auth bypass | Path Parameter Canonicalization Bypasses Path-Based Security Rules |
| [GHSA-953h-535j-jg2v](envoy-ai-gateway-ghsa-953h-535j-jg2v.md) | Envoy AI Gateway | 2026-10-07 | high | session hijack | Session resume did not check the subject embedded in the MCP session id, and the default Helm seed made sessi… |
| [GHSA-mgwh-j6v5-5mf8](envoy-ai-gateway-ghsa-mgwh-j6v5-5mf8.md) | Envoy AI Gateway | 2026-11-06 | high | trusted-header bypass | The MCP proxy listened on all interfaces, so callers could skip Envoy and send the trusted identity headers t… |
| [GHSA-hj9h-c8g8-hvq5](envoy-gateway-ghsa-hj9h-c8g8-hvq5.md) | Envoy Gateway | 2026-12-16 | high | missing TLS hostname verification (JWKS) | For an HTTPS remoteJWKS.uri without backendRefs, Envoy Gateway configured Envoy to verify the chain but not t… |
| [CVE-2026-73270, GHSA-mh78-93cr-jx8f](erlang-otp-inets-httpd-cve-2026-73270.md) | Erlang/OTP inets httpd (mod_auth) | 2026-09-01 | high | case-sensitive directory match on case-insensitive filesystem | Erlang inets httpd matched protected directories case-sensitively, so a case variant bypassed mod_auth on ca… |
| [CVE-2026-104939, GHSA-qcp7-h72p-6whw](nginx-ingress-controller-cve-2026-104939.md) | F5 NGINX Ingress Controller | 2026-10-14 | high | auth bypass | ExternalAuth policy grants access before the IdP response is properly handled (F5 NGINX Ingress Controller) |
| [CVE-2026-94197, GHSA-5m5m-935w-8wj6](nginx-ingress-controller-cve-2026-94197.md) | F5 NGINX Ingress Controller | 2026-10-14 | high | auth bypass (header spoofing) | Client X-Forwarded-*/X-Original-URI headers reach the external auth subrequest (F5 NGINX Ingress Controller) |
| [CVE-2026-133326, GHSA-xf8g-mcp2-r5vm](fastify-cve-2026-133326.md) | Fastify | 2026-12-11 | high | auth bypass | fastify vulnerable to authentication bypass via an early client disconnect during an async hook |
| [CVE-2026-76169, GHSA-p68q-wchp-6fh7](fastify-cve-2026-76169.md) | Fastify | 2026-09-30 | high | auth bypass | fastify vulnerable to authentication bypass via malformed URLs reaching encapsulated not-found handlers |
| [CVE-2026-84504, GHSA-667r-xxjv-c9mm](fastify-cve-2026-84504.md) | Fastify | 2026-09-30 | high | request smuggling | fastify vulnerable to request body replacement via an async validation result collision |
| [CVE-2026-129850, GHSA-6rmc-f24g-hmp6](fastify-express-cve-2026-129850.md) | Fastify (@fastify/express) | 2026-11-20 | high | auth bypass | @fastify/express vulnerable to path-scoped middleware bypass via Unicode case folding |
| [CVE-2026-135230, GHSA-x6w9-3qcm-vp2j](fastify-express-cve-2026-135230.md) | Fastify (@fastify/express) | 2026-11-26 | high | auth bypass | @fastify/express vulnerable to RegExp middleware bypass via encoded line terminators |
| [CVE-2026-135264, GHSA-wjm9-696x-9549](fastify-express-cve-2026-135264.md) | Fastify (@fastify/express) | 2026-11-26 | high | auth bypass | @fastify/express vulnerable to middleware bypass via nested arrays of mount paths |
| [CVE-2026-135270, GHSA-j373-fcw4-2ccv](fastify-express-cve-2026-135270.md) | Fastify (@fastify/express) | 2026-11-26 | high | auth bypass | @fastify/express vulnerable to middleware bypass via mount paths starting with an optional group |
| [CVE-2026-135280, GHSA-f446-h93m-fvr5](fastify-express-cve-2026-135280.md) | Fastify (@fastify/express) | 2026-11-26 | high | auth bypass | @fastify/express vulnerable to middleware bypass with case-insensitive routing via Unicode mount paths and ca… |
| [CVE-2026-22037, GHSA-g6q3-96cp-5r5m](fastify-express-cve-2026-22037.md) | Fastify (@fastify/express) | 2026-01-20 | high | auth bypass | @fastify/express vulnerable to Improper Handling of URL Encoding (Hex Encoding) |
| [CVE-2026-129500, GHSA-q659-79j2-32h5](fastify-http-proxy-cve-2026-129500.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | DoS | @fastify/http-proxy vulnerable to Denial of Service via unhandled error on the WebSocket upgrade socket |
| [CVE-2026-129502, GHSA-29w6-p7r8-xmf9](fastify-http-proxy-cve-2026-129502.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | DoS | @fastify/http-proxy vulnerable to Denial of Service via a URL fragment in a WebSocket upgrade |
| [CVE-2026-130647, GHSA-6fhg-8r33-fcww](fastify-http-proxy-cve-2026-130647.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | DoS | @fastify/http-proxy vulnerable to Denial of Service via a pipelined WebSocket upgrade |
| [CVE-2026-15631, GHSA-7hrw-592w-9wh2](fastify-http-proxy-cve-2026-15631.md) | Fastify (@fastify/http-proxy) | 2026-07-18 | high | auth bypass | @fastify/http-proxy vulnerable to prefix escape via WebSocket path traversal |
| [CVE-2026-85124, GHSA-qv33-689p-2xq5](fastify-http-proxy-cve-2026-85124.md) | Fastify (@fastify/http-proxy) | 2026-09-03 | high | auth bypass | @fastify/http-proxy vulnerable to prefix escape via backslash dot-segments |
| [CVE-2026-132128, GHSA-r5h5-r25j-5vhr](fastify-middie-cve-2026-132128.md) | Fastify (@fastify/middie) | 2026-11-18 | high | auth bypass | @fastify/middie vulnerable to path-scoped middleware bypass via Unicode case folding |
| [CVE-2026-132131, GHSA-hfwp-44m5-9364](fastify-middie-cve-2026-132131.md) | Fastify (@fastify/middie) | 2026-11-18 | high | auth bypass | @fastify/middie vulnerable to path-scoped middleware bypass via array mount-path type confusion |
| [CVE-2026-135205, GHSA-4c7f-6888-3vrh](fastify-middie-cve-2026-135205.md) | Fastify (@fastify/middie) | 2026-11-26 | high | auth bypass | @fastify/middie vulnerable to middleware bypass via mount paths without a leading slash in prefixed plugins |
| [CVE-2026-22031, GHSA-cxrg-g7r8-w69p](fastify-middie-cve-2026-22031.md) | Fastify (@fastify/middie) | 2026-01-20 | high | auth bypass | Fastify Middie Middleware Path Bypass |
| [CVE-2026-2880, GHSA-8p85-9qpw-fwgw](fastify-middie-cve-2026-2880.md) | Fastify (@fastify/middie) | 2026-02-28 | high | auth bypass | @fastify/middie has Improper Path Normalization when Using Path-Scoped Middleware |
| [CVE-2026-33804, GHSA-v9ww-2j6r-98q6](fastify-middie-cve-2026-33804.md) | Fastify (@fastify/middie) | 2026-04-16 | high | auth bypass | @fastify/middie vulnerable to middleware bypass via deprecated ignoreDuplicateSlashes option |
| [CVE-2026-107318, GHSA-j425-jw94-m29r](fastify-reply-from-cve-2026-107318.md) | Fastify (@fastify/reply-from) | 2026-10-08 | high | TLS / certificate validation | @fastify/reply-from vulnerable to improper certificate validation in built-in HTTPS transports |
| [CVE-2026-117518, GHSA-vp2r-3vgv-32g9](fastify-reply-from-cve-2026-117518.md) | Fastify (@fastify/reply-from) | 2026-11-02 | high | auth bypass | @fastify/reply-from vulnerable to path traversal via backslash dot-segment prefix escape |
| [CVE-2026-127064, GHSA-6mph-mjg3-f943](fastify-reply-from-cve-2026-127064.md) | Fastify (@fastify/reply-from) | 2026-11-19 | high | path traversal / file disclosure | @fastify/reply-from vulnerable to path traversal via semicolon path-parameter dot-segments |
| [CVE-2026-130886, GHSA-2ccw-8rvh-6cmg](fastify-reply-from-cve-2026-130886.md) | Fastify (@fastify/reply-from) | 2026-11-19 | high | path traversal / file disclosure | @fastify/reply-from vulnerable to path traversal via scheme-prefixed encoded dot-segments |
| [CVE-2026-16158, GHSA-v574-6498-x57v](fastify-reply-from-cve-2026-16158.md) | Fastify (@fastify/reply-from) | 2026-07-18 | high | cache poisoning / cache confusion | @fastify/reply-from vulnerable to cross-upstream request routing via URL cache key collision |
| [CVE-2026-15074, GHSA-83w8-p2f5-377r](fastify-static-cve-2026-15074.md) | Fastify (@fastify/static) | 2026-07-24 | high | auth bypass | @fastify/static vulnerable to route guard bypass via path traversal |
| [CVE-2026-18427, GHSA-423g-23ch-w7c6](fastify-static-cve-2026-18427.md) | Fastify (@fastify/static) | 2026-08-06 | high | auth bypass | @fastify/static vulnerable to route guard bypass via non-canonical path segments |
| [CVE-2026-27124, GHSA-rww4-4w9c-7733](fastmcp-cve-2026-27124.md) | FastMCP | 2026-03-31 | high | confused deputy (consent bypass) | OAuthProxy's callback did not verify consent, enabling the confused deputy attack with a static upstream clie… |
| [GHSA-97m6-p7v2-w9h7](fastmcp-ghsa-97m6-p7v2-w9h7.md) | FastMCP | 2026-12-12 | high | token passthrough | Authenticated FastMCP proxies forwarded the client's bearer token to the backend server by default. |
| [CVE-2026-72835, GHSA-8jx5-5rq8-69m2](file-browser-cve-2026-72835.md) | File Browser | 2026-08-14 | high | path normalisation auth bypass | File Browser before v2.63.21 does not canonicalise paths before evaluating access rules, so case or backslas… |
| [CVE-2026-126238](fortinet-fortiauthenticator-cve-2026-126238.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | incorrect authorization | An incorrect authorization check let unauthenticated attackers reach restricted FortiAuthenticator functional… |
| [CVE-2026-126242](fortinet-fortiauthenticator-cve-2026-126242.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | incorrect authorization / authentication bypass | A FortiAuthenticator authorization flaw allowed authentication bypass; full impersonation needs an id and dat… |
| [CVE-2026-126243](fortinet-fortiauthenticator-cve-2026-126243.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | incorrect authorization / authentication bypass | Another FortiAuthenticator authorization flaw allowed authentication bypass when prerequisite data is known. |
| [CVE-2026-22153](fortinet-fortios-cve-2026-22153.md) | Fortinet FortiOS (Agentless VPN / FSSO LDAP) | 2026-02-10 | high | authentication bypass by primary weakness | An unauthenticated attacker could bypass LDAP authentication of FortiOS Agentless VPN or FSSO policy with som… |
| [CVE-2026-159177, GHSA-53h4-wjv8-jfhv, GHSA-5pqf-4ghr-v979](godoxy-cve-2026-159177.md) | GoDoxy | 2026-12-22 | high | semicolon and ambiguous paths in middleware exemption | GoDoxy's path-dependent middleware exemptions could disagree with upstream routing, exposing protected infor… |
| [CVE-2026-62230, GHSA-5mv9-76r9-rprq](grav-cve-2026-62230.md) | Grav | 2026-07-17 | high | case-sensitivity rule bypass | Grav's default .htaccess blocks sensitive extensions case-sensitively, so .YAML or .PHP variants are served… |
| [CVE-2026-100669, GHSA-cxcx-pfx3-w4vx, GHSA-pg8v-xw58-frq8](grav-cve-2026-100669.md) | Grav (shipped IIS web.config) | 2026-09-26 | high | case-sensitive deny rule bypass | Grav's sample IIS configuration matched its deny rules case-sensitively, so a case variant of a protected pa… |
| [CVE-2026-23527, GHSA-mp2g-9vg9-f4cg](h3-cve-2026-23527.md) | h3 (Nuxt server) | 2026-01-15 | high | request smuggling | h3 v1 has Request Smuggling (TE.TE) issue |
| [CVE-2026-33131, GHSA-3vj8-jmxq-cgj5](h3-cve-2026-33131.md) | h3 (Nuxt server) | 2026-03-18 | high | auth bypass | h3 has a middleware bypass with one gadget |
| [CVE-2026-158307, GHSA-9q28-xj2j-qpv8](heimdall-cve-2026-158307.md) | heimdall | 2026-08-03 | high | semicolon path parameter mismatch with backend | heimdall treated ..; as an ordinary segment while servlet containers strip the parameter and resolve .., so… |
| [GHSA-j7gq-v6c3-938j](heimdall-ghsa-j7gq-v6c3-938j.md) | heimdall | 2026-08-05 | high | percent-encoded unreserved characters not canonicalised | heimdall matched routes on paths with percent-encoded unreserved characters as sent, so /%61dmin-style paths… |
| [GHSA-5gqf-g35x-qxgp](heimdall-ghsa-5gqf-g35x-qxgp.md) | heimdall | 2026-11-04 | high | leading double slash read as authority | heimdall parsed an X-Forwarded-Uri starting with // as host plus path, losing the first segment and bypassin… |
| [GHSA-r382-jfx6-4jcg](heimdall-ghsa-r382-jfx6-4jcg.md) | heimdall | 2026-11-23 | high | unparseable X-Forwarded-Uri discarded | heimdall dropped an unparseable X-Forwarded-Uri silently and authorised its own subrequest path in place of… |
| [GHSA-35vc-8j7v-h2qg](heimdall-ghsa-35vc-8j7v-h2qg.md) | heimdall | 2026-11-26 | high | fragment in X-Forwarded-Uri | heimdall read a # in X-Forwarded-Uri as part of the path, so a rule for a static path missed and a less rest… |
| [GHSA-4jx5-gxj3-xx54](higress-ghsa-4jx5-gxj3-xx54.md) | Higress | 2026-11-30 | high | identity header spoofing | Shipped basic-auth, hmac-auth and oauth plugins could keep a caller-supplied consumer identity header alongsi… |
| [GHSA-m4wc-gcm6-7m94](higress-ghsa-m4wc-gcm6-7m94.md) | Higress | 2026-11-06 | high | identity header spoofing | A consumer could impersonate another when a downstream policy trusted the first X-Mse-Consumer value. |
| [CVE-2026-22817, GHSA-f67f-6cw9-8mq4](hono-cve-2026-22817.md) | Hono | 2026-01-13 | high | auth bypass | Hono JWT Middleware's JWT Algorithm Confusion via Unsafe Default (HS256) Allows Token Forgery and Auth Bypass |
| [CVE-2026-27700, GHSA-xh87-mx6m-69f3](hono-cve-2026-27700.md) | Hono | 2026-02-25 | high | auth bypass | Hono is Vulnerable to Authentication Bypass by IP Spoofing in AWS Lambda ALB conninfo |
| [CVE-2026-29045, GHSA-q5qw-h33p-qvwr](hono-cve-2026-29045.md) | Hono | 2026-03-04 | high | auth bypass | Hono vulnerable to arbitrary file access via serveStatic vulnerability |
| [CVE-2026-29087, GHSA-wc8c-qw6v-h7f6](hono-node-server-cve-2026-29087.md) | Hono (@hono/node-server) | 2026-03-04 | high | auth bypass | @hono/node-server has authorization bypass for protected static paths via encoded slashes in Serve Static Mid… |
| [CVE-2026-140102, GHSA-hvp5-3mrg-q5hg](http-proxy-middleware-cve-2026-140102.md) | http-proxy-middleware | 2026-12-01 | high | DoS | http-proxy-middleware: Unauthenticated remote gateway crash via an `Upgrade` request to a path outside `pathF… |
| [CVE-2026-55603, GHSA-gcq2-9pq2-cxqm](http-proxy-middleware-cve-2026-55603.md) | http-proxy-middleware | 2026-06-18 | high | header / response injection | http-proxy-middleware: multipart/form-data field injection via unescaped CRLF in `fixRequestBody` |
| [CVE-2026-49975, CVE-2026-47774, CVE-2026-49160](research-http2-bomb-hpack-window-stall.md) | HTTP/2 Bomb (Calif): nginx, Apache httpd, Microsoft IIS/HTTP.sys, Envoy, Cloudflare Pingora | 2026-06-02 | high | HTTP/2 memory exhaustion DoS (HPACK amplification + flow-control stall) | 1-byte HPACK indexed references plus a zero flow-control window pin 70-4000 bytes of server memory per wire b… |
| [CVE-2026-110278](mcp-context-forge-cve-2026-110278.md) | IBM ContextForge MCP Gateway | 2026-11-13 | high | identity propagation leak / signature replay | ContextForge ignored per-server identity propagation settings and used static signature payloads that could b… |
| [GHSA-vgf8-3685-66j9](mcp-context-forge-ghsa-vgf8-3685-66j9.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | token audience / environment isolation | OAuth tokens minted in a lower (DEV) environment were accepted by higher (UAT/PROD) environments. |
| [CVE-2026-144419, GHSA-w44g-8m76-8gc5](istio-cve-2026-144419.md) | Istio | 2026-10-16 | high | authorization bypass (method case) | AuthorizationPolicy method rules compiled to case-sensitive :method matchers, so over HTTP/2 a lowercase meth… |
| [CVE-2026-31837, GHSA-v75c-crr9-733c](istio-cve-2026-31837.md) | Istio | 2026-03-10 | high | auth bypass (JWKS fail-open) | When a JWKS fetch failed, istiod fell back to hardcoded, publicly known default keys, letting attackers forge… |
| [CVE-2026-104935](ivanti-connect-secure-cve-2026-104935.md) | Ivanti Connect Secure | 2026-10-13 | high | authentication bypass by spoofing + RCE | An authentication bypass by spoofing in Ivanti Connect Secure let unauthenticated attackers run commands; it… |
| [CVE-2026-15573, GHSA-2888-g6qc-w4mj](keycloak-cve-2026-15573.md) | Keycloak | 2026-08-06 | high | auth bypass | PathMatcher compared unnormalised URIs, so trailing slashes or matrix parameters selected a weaker policy |
| [CVE-2026-3872, GHSA-cjm2-j6cm-6p6m](keycloak-cve-2026-3872.md) | Keycloak | 2026-04-02 | high | open redirect | Wildcard redirect URI matching could be escaped with a ..;/ segment, letting an attacker on the same host ste… |
| [CVE-2026-4282, GHSA-hj93-h7pg-fh6v](keycloak-cve-2026-4282.md) | Keycloak | 2026-04-02 | high | privilege escalation | SingleUseObjectProvider lacked type and namespace separation, letting unauthenticated attackers forge authori… |
| [CVE-2026-74909](keycloak-cve-2026-74909.md) | Keycloak | 2026-09-16 | high | auth bypass | Policy enforcer did not normalise percent-encoded semicolons and dot segments, matching a weaker path policy. |
| [CVE-2026-7504, GHSA-rp95-xpg9-c2cq](keycloak-cve-2026-7504.md) | Keycloak | 2026-05-19 | high | open redirect | Redirect URI with several @ signs in userinfo defeated host parsing and fell back to a wildcard match. |
| [CVE-2026-7507, GHSA-hf67-5vvq-fm3r](keycloak-cve-2026-7507.md) | Keycloak | 2026-05-19 | high | session fixation | login-actions restart endpoint lacked CSRF and cookie-ownership checks, letting an attacker pre-create a sess… |
| [CVE-2026-97175](keycloak-cve-2026-97175.md) | Keycloak | 2026-11-05 | high | account takeover | Keycloak idp-auto-link authenticator linked brokered identities to local accounts by unverified email, enabli… |
| [CVE-2026-9800, GHSA-f5p5-6xmx-p252](keycloak-cve-2026-9800.md) | Keycloak | 2026-06-26 | high | auth bypass | Keycloak Policy Enforcer skipped all authorisation when the access-denied page path appeared anywhere in the… |
| [GHSA-cqcx-fqf2-6364](koa-router-ghsa-cqcx-fqf2-6364.md) | Koa (@koa/router) | 2026-12-16 | high | auth bypass | Router middleware can be skipped by a prefix, a route path, the case or the encoding of a request (authorizat… |
| [CVE-2026-14916](kong-cve-2026-14916.md) | Kong Gateway Enterprise | 2026-08-10 | high | JWT algorithm confusion | MCP OAuth2 / DataKit JWT validation in Kong Enterprise accepts forged JWTs via algorithm and key-type mismatch |
| [CVE-2026-125092](kong-cve-2026-125092.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | path parsing auth bypass (fragment) | Kong matched routes on the raw request target including a # fragment, so a request can skip route auth while… |
| [CVE-2026-92439](kong-cve-2026-92439.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | token audience not validated | Kong SAML plugin ignores AudienceRestriction, so an assertion issued for another SP can be replayed to log in |
| [CVE-2026-92441](kong-cve-2026-92441.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | header injection / request smuggling | Decoded CR/LF from the path end up unescaped in X-Forwarded-Prefix on regex routes, enabling upstream header… |
| [CVE-2026-8446, GHSA-5238-72vg-52vh](langflow-cve-2026-8446.md) | Langflow MCP Composer | 2026-08-01 | high | auth bypass | With MCP Composer enabled and project auth_type oauth, unauthenticated requests reached the project's streama… |
| [CVE-2026-59822, GHSA-7488-6r32-c95q](litellm-cve-2026-59822.md) | LiteLLM | 2026-06-30 | high | auth bypass (fail-open fallback) | The MCP Streamable HTTP endpoint accepted any bearer token by falling back to an empty auth object on validat… |
| [CVE-2026-93355, GHSA-w5h5-479w-p5hx](litellm-cve-2026-93355.md) | LiteLLM | 2026-11-24 | high | account takeover via email fallback | JWT and SSO sign-in fell back to matching users by email, letting someone with a chosen email address sign in… |
| [CVE-2026-55216, GHSA-gc94-xqg8-v8r7](logto-cve-2026-55216.md) | Logto | 2026-11-05 | high | account takeover | Logto linked a social identity to an existing account by email without checking that the provider asserted th… |
| [CVE-2026-54547, GHSA-2v2f-mvfg-ph56](meta-ads-mcp-cve-2026-54547.md) | Meta Ads MCP | 2026-06-05 | high | auth bypass | Any X-Pipeboard-Token header value satisfied the auth check and reused the operator's Meta token. |
| [CVE-2026-109489](microsoft-entra-id-cve-2026-109489.md) | Microsoft Entra ID | 2026-12-17 | high | reliance on untrusted input in security decision | Entra ID based a security decision on input an authenticated attacker could control, allowing privilege escal… |
| [CVE-2026-62869](microsoft-entra-id-cve-2026-62869.md) | Microsoft Entra ID | 2026-08-11 | high | insufficient verification of data authenticity | Entra ID did not sufficiently verify the authenticity of some data, letting an authenticated attacker spoof i… |
| [GHSA-6c2f-rc7q-c43c](mod_auth_openidc-ghsa-6c2f-rc7q-c43c.md) | mod_auth_openidc | 2026-11-23 | high | header injection / identity spoofing | mod_auth_openidc: Request headers named by OIDCAuthNHeader, OIDCWhiteListedClaims or OIDCPassUserInfoAs are s… |
| [CVE-2026-2293, GHSA-r4wm-x892-vjmx](nestjs-cve-2026-2293.md) | NestJS | 2026-03-02 | high | auth bypass | Nest has a Fastify URL Encoding Middleware Bypass |
| [CVE-2026-33011, GHSA-wf42-42fg-fg84](nestjs-cve-2026-33011.md) | NestJS | 2026-03-17 | high | auth bypass | Nest Fastify HEAD Request Middleware Bypass |
| [CVE-2026-54281, GHSA-6v32-fjc9-9qf6](nestjs-cve-2026-54281.md) | NestJS | 2026-06-15 | high | auth bypass | Nest: Middleware Bypass on Fastify via Trailing Slash |
| [GHSA-9c5c-9qcx-q35q](nestjs-ghsa-9c5c-9qcx-q35q.md) | NestJS | 2026-09-30 | high | auth bypass | @nestjs/platform-fastify: Path-scoped middleware bypass via absolute-form request targets |
| [GHSA-c987-fv5x-hmpg](nestjs-ghsa-c987-fv5x-hmpg.md) | NestJS | 2026-11-12 | high | auth bypass | Path-scoped middleware bypass on Fastify via an empty route parameter |
| [GHSA-fvjq-6m4v-mw3m](nestjs-ghsa-fvjq-6m4v-mw3m.md) | NestJS | 2026-11-12 | high | auth bypass | Path-scoped middleware bypass on Fastify via absolute-form request targets with a query before the path |
| [CVE-2026-44573, GHSA-36qx-fr4f-26g5](nextjs-cve-2026-44573.md) | Next.js | 2026-05-11 | high | auth bypass | Next.js has a Middleware / Proxy bypass in Pages Router applications using i18n |
| [CVE-2026-44574, GHSA-492v-c6pp-mqqv](nextjs-cve-2026-44574.md) | Next.js | 2026-05-11 | high | auth bypass | Next.js has a Middleware / Proxy bypass through dynamic route parameter injection |
| [CVE-2026-44575, GHSA-267c-6grr-h53f](nextjs-cve-2026-44575.md) | Next.js | 2026-05-11 | high | auth bypass | Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes |
| [CVE-2026-45109, GHSA-26hh-7cqf-hhc6](nextjs-cve-2026-45109.md) | Next.js | 2026-05-11 | high | auth bypass | Next.js has a Middleware / Proxy bypass in App Router applications via segment-prefetch routes - Incomplete F… |
| [CVE-2026-64642, GHSA-6gpp-xcg3-4w24](nextjs-cve-2026-64642.md) | Next.js | 2026-07-22 | high | auth bypass | Next.js: Middleware / Proxy bypass in App Router applications using Turbopack and single locale |
| [CVE-2026-18329, GHSA-jm9r-m8jm-j2hr](njs-cve-2026-18329.md) | njs (NGINX JavaScript) | 2026-09-02 | high | auth bypass (fail-open) | js_access fails open when async body processing throws (njs (NGINX JavaScript)) |
| [CVE-2026-21710](nodejs-cve-2026-21710.md) | Node.js | 2026-03-24 | high | DoS | Denial of Service via __proto__ header name in req.headersDistinct (Uncaught TypeError crashes Node.js proces… |
| [CVE-2026-41059, GHSA-pxq7-h93f-9jrg](oauth2-proxy-cve-2026-41059.md) | oauth2-proxy | 2026-04-14 | high | auth bypass | oauth2-proxy skip-auth patterns could be widened with a # or %23 in the path, matching a public rule while th… |
| [CVE-2026-118669, GHSA-7984-qgvg-3j9c](oauthlib-cve-2026-118669.md) | OAuthLib | 2026-10-30 | high | client authentication / client binding | OAuthLib: Token grants can use attacker-supplied client_id for authorization after authenticating a different… |
| [CVE-2026-49272, GHSA-3jp2-3mrg-2vxc](oauthlib-cve-2026-49272.md) | OAuthLib | 2026-10-27 | high | client authentication / client binding | OAuthLib: Bearer token can be retrieved as long as client knows a valid client ID for device workflow |
| [GHSA-2qcm-3gv6-2mfc](obot-ghsa-2qcm-3gv6-2mfc.md) | Obot MCP Gateway | 2026-10-06 | high | login CSRF / credential phishing | An attacker could start a CLI login, send the link to a signed-in user, and collect the API key created when… |
| [GHSA-gjv5-3gxw-g748](obot-ghsa-gjv5-3gxw-g748.md) | Obot MCP Gateway | 2026-11-20 | high | OAuth login CSRF / session fixation | A user could capture another user's upstream MCP OAuth sign-in because the flow was not bound to the user who… |
| [GHSA-jwgp-hqmv-m4p6](obot-ghsa-jwgp-hqmv-m4p6.md) | Obot MCP Gateway | 2026-11-20 | high | CSRF from same-site origins | State-changing API requests authenticated by cookie were accepted from other origins on the same site. |
| [GHSA-xwmw-prc4-v3cr](obot-ghsa-xwmw-prc4-v3cr.md) | Obot MCP Gateway | 2026-06-22 | high | DCR without consent / token theft | Anyone could register an OAuth client with an external redirect URI and the authorization flow auto-completed… |
| [CVE-2026-115546](okta-access-gateway-cve-2026-115546.md) | Okta Access Gateway | 2026-10-23 | high | unvalidated authentication source parameter | Okta Access Gateway did not validate the selected authentication source at sign-on, so a signed-in user could… |
| [CVE-2026-59221, GHSA-frvj-c5qp-xj4w](open-webui-cve-2026-59221.md) | Open WebUI | 2026-07-24 | high | encoded path auth bypass | Open WebUI's terminal proxy path guard stops decoding after eight passes, so a 9x-encoded ../ path gets thro… |
| [CVE-2026-32004, GHSA-v865-p3gq-hw6m](openclaw-cve-2026-32004.md) | OpenClaw | 2026-03-03 | high | encoded path auth bypass | OpenClaw plugin route auth for /api/channels/* could be skipped with deeply encoded slash variants that the… |
| [CVE-2026-100409, GHSA-2vc4-c4r6-p6v6](opennext-cve-2026-100409.md) | OpenNext (Next.js adapters) | 2026-10-15 | high | cache poisoning / cache confusion | OpenNext Cloudflare: Cache interception can bypass middleware protection for encoded paths |
| [CVE-2026-3125, GHSA-c7mq-gh6q-6q7c](opennext-cve-2026-3125.md) | OpenNext (Next.js adapters) | 2026-03-05 | high | SSRF | opennextjs-cloudflare has SSRF vulnerability via /cdn-cgi/ path normalization bypass |
| [CVE-2026-0265](paloalto-panos-cve-2026-0265.md) | Palo Alto Networks PAN-OS | 2026-05-13 | high | authentication bypass (Cloud Authentication Service) | With CAS enabled, an unauthenticated attacker could bypass PAN-OS authentication, worst on the management int… |
| [CVE-2026-0342](paloalto-panos-cve-2026-0342.md) | Palo Alto Networks PAN-OS (SAML authentication) | 2026-12-09 | high | improper SAML response validation | An improper validation flaw in PAN-OS SAML authentication let an unauthenticated user crash the firewall or m… |
| [CVE-2026-72001](pangolin-cve-2026-72001.md) | Pangolin | 2026-08-31 | high | auth bypass | Share-link authentication omitted the resource id from token verification, so one share link unlocked any res… |
| [GHSA-9784-q2hc-2qqq](pangolin-ghsa-9784-q2hc-2qqq.md) | Pangolin | 2026-11-19 | high | token leak | AI gateway forwards the caller's Cookie header, including dashboard session, to an attacker-configurable upst… |
| [CVE-2026-57920, GHSA-69xh-mqwf-cxv2](peplink-incontrol-2-cve-2026-57920.md) | Peplink InControl 2 | 2026-06-26 | high | semicolon path parameter access-control bypass | A semicolon in the path bypasses access-control rules on some /rest/o/{orgId} endpoints of Peplink InControl… |
| [CVE-2026-105299, GHSA-vx4q-2c55-cvmg](pingora-cve-2026-105299.md) | Pingora | 2026-10-20 | high | hop-by-hop header handling / ACL bypass | Pingora forwarded the client Connection header and the headers it nominated to HTTP/1 upstreams, letting a cl… |
| [GHSA-fr88-cxv8-762p](pomerium-ghsa-fr88-cxv8-762p.md) | Pomerium | 2026-12-16 | high | auth bypass (email parsing) | A quoted email address such as 'eve@corp.example@'@attacker.tld passed Pomerium's domain restriction. |
| [CVE-2026-39852, GHSA-rc95-pcm8-65v9](quarkus-cve-2026-39852.md) | Quarkus | 2026-05-04 | high | semicolon path parameter differential | Appending ;text to a path bypasses Quarkus HTTP path-based authorization while routing still reaches the end… |
| [GHSA-8mcj-74f6-xg72](skipper-ghsa-8mcj-74f6-xg72.md) | Skipper | 2026-12-07 | high | path-parameter dot segment not cleaned | Skipper's route matching did not treat ..;x as a dot segment, so such paths matched one route and reached a… |
| [CVE-2026-19868](sonicwall-sonicos-sslvpn-cve-2026-19868.md) | SonicWall SonicOS SSLVPN | 2026-11-06 | high | SAML/MFA enforcement bypass via alternate auth method | A user with valid credentials for an alternate authentication method could bypass SAML authentication, and SA… |
| [CVE-2026-59316, GHSA-5pc3-v4c3-6pv4](spring-authorization-server-cve-2026-59316.md) | Spring Authorization Server | 2026-08-27 | high | XSS on OAuth consent page | Spring Authorization Server's default consent page renders user-controlled values without HTML entity encodin… |
| [CVE-2026-123799, GHSA-w9fp-wv6g-pqv8](supertokens-cve-2026-123799.md) | SuperTokens | 2026-10-16 | high | session expiry bypass | Dashboard sessions never checked for expiry, so expired admin sessions kept authenticating until a cleanup cr… |
| [CVE-2026-146633, GHSA-gqxr-rwq8-hvrq](supertokens-cve-2026-146633.md) | SuperTokens | 2026-10-22 | high | account takeover | supertokens-golang verified id_token signatures but not aud or iss, so an id_token issued to another OAuth cl… |
| [CVE-2026-146634, GHSA-j9qp-rxcc-p53p](supertokens-cve-2026-146634.md) | SuperTokens | 2026-10-22 | high | open redirect | supertokens-node: Apple form_post callback redirected to a frontendRedirectURI taken from unsigned client sta… |
| [CVE-2026-146635, GHSA-3vrp-2rj4-wvw6](supertokens-cve-2026-146635.md) | SuperTokens | 2026-10-22 | high | open redirect | supertokens-python: Apple form_post callback redirected to a frontendRedirectURI taken from unsigned client s… |
| [CVE-2026-146636, GHSA-4wv9-8h92-4cg8](supertokens-cve-2026-146636.md) | SuperTokens | 2026-10-22 | high | open redirect | supertokens-golang: Apple form_post callback redirected to a frontendRedirectURI taken from unsigned client s… |
| [GHSA-43xx-6crf-23mc](supertokens-ghsa-43xx-6crf-23mc.md) | SuperTokens | 2026-10-22 | high | privilege escalation | supertokens-python: dashboard write restriction checked whether the raw URL including query string ended with… |
| [GHSA-cwq8-r97g-9cvh](supertokens-ghsa-cwq8-r97g-9cvh.md) | SuperTokens | 2026-10-22 | high | privilege escalation | supertokens-node: dashboard write restriction checked whether the raw URL including query string ended with t… |
| [GHSA-hqq3-8w38-vh5v](supertokens-ghsa-hqq3-8w38-vh5v.md) | SuperTokens | 2026-10-22 | high | privilege escalation | supertokens-golang: dashboard write restriction checked whether the raw URL including query string ended with… |
| [CVE-2026-33544, GHSA-9q5m-jfc4-wc92](tinyauth-cve-2026-33544.md) | tinyauth | 2026-04-01 | high | account takeover | Tinyauth kept OAuth login state in shared memory so concurrent logins could receive other users sessions |
| [CVE-2026-97736, GHSA-r27r-rr9v-vv37](tinyauth-cve-2026-97736.md) | tinyauth | 2026-07-30 | high | auth bypass | Tinyauth path allow/block rules were unanchored regexes over the full URI including the query |
| [GHSA-2gjv-f568-6cxp](toolhive-ghsa-2gjv-f568-6cxp.md) | ToolHive (Stacklok) | 2026-09-26 | high | login CSRF / session fixation | The OAuth callback accepted an upstream login completed by a browser that did not start the flow. |
| [GHSA-f2r8-76jf-vprh](toolhive-ghsa-f2r8-76jf-vprh.md) | ToolHive (Stacklok) | 2026-10-14 | high | missing consent for DCR clients | The embedded authorization server issued codes and tokens to any self-registered client with no consent step. |
| [GHSA-h4mf-84xq-q2fc](toolhive-ghsa-h4mf-84xq-q2fc.md) | ToolHive (Stacklok) | 2026-09-08 | high | authorization bypass (path suffix) | Any POST to a path ending in /sse bypassed the authorization middleware on the transparent proxy. |
| [GHSA-wm2j-ch74-276r](toolhive-ghsa-wm2j-ch74-276r.md) | ToolHive (Stacklok) | 2026-09-22 | high | response broadcast across sessions | The legacy HTTP+SSE proxy broadcast backend JSON-RPC responses to every connected session. |
| [CVE-2026-29054, GHSA-92mv-8f8w-wq52](traefik-cve-2026-29054.md) | traefik | 2026-03-04 | high | header removal via Connection (hop-by-hop abuse) | Case-Sensitive Bypass in Connection Header Allows Removal of X-Forwarded Headers |
| [CVE-2026-33186, GHSA-46wh-3698-f2cx](traefik-cve-2026-33186.md) | traefik | 2026-03-27 | high | authorization bypass (non-canonical :path) | Path-based authorisation bypass via gRPC-Go dependency (CVE-2026-33186) |
| [CVE-2026-35051, GHSA-6384-m2mw-rf54](traefik-cve-2026-35051.md) | traefik | 2026-04-24 | high | auth bypass (X-Forwarded-Prefix spoofing) | ForwardAuth trustForwardHeader=false allows spoofed X-Forwarded-Prefix to bypass auth |
| [CVE-2026-39858, GHSA-5m6w-wvh7-57vm](traefik-cve-2026-39858.md) | traefik | 2026-04-24 | high | auth bypass (forwarded header alias spoofing) | Forwarded alias spoofing top pre-auth decision bypass |
| [CVE-2026-40912, GHSA-6jwx-7vp4-9847](traefik-cve-2026-40912.md) | traefik | 2026-04-24 | high | auth bypass (Path/RawPath desync) | StripPrefixRegex auth bypass via Path/RawPath desync |
| [CVE-2026-48020, GHSA-xf64-8mw2-4gr2](traefik-cve-2026-48020.md) | traefik | 2026-06-05 | high | auth bypass (path normalisation) | Traefik StripPrefix Route-Level Auth Bypass via Path Normalization |
| [CVE-2026-54763, GHSA-x677-9fxg-v5c5](traefik-cve-2026-54763.md) | traefik | 2026-07-01 | high | header injection (identity spoofing) | Incomplete fix for CVE-2026-33433 + CVE-2026-39858 cross-cohort: headerField underscore-variant identity spoo… |
| [CVE-2026-65600, GHSA-cxjq-mrr5-89rv](traefik-cve-2026-65600.md) | traefik | 2026-07-09 | high | auth bypass (path traversal after rewrite) | Authentication Bypass via Path Traversal in ReplacePathRegex Middleware |
| [CVE-2026-88004, GHSA-v67p-phpq-fc8x](traefik-cve-2026-88004.md) | traefik | 2026-09-07 | high | header injection via trailers | Entrypoint header sanitisation (aliasing names, X-Forwarded-*) scans headers only, so the same names sent as… |
| [CVE-2026-88008, GHSA-w4v4-9rw7-5326](traefik-cve-2026-88008.md) | traefik | 2026-09-07 | high | request smuggling (h2c upgrade tunnel) | Client Upgrade: h2c and HTTP2-Settings are forwarded; a backend answering 101 gives a raw tunnel that bypasse… |
| [CVE-2026-88009, GHSA-f52w-8j3h-j724](traefik-cve-2026-88009.md) | traefik | 2026-09-07 | high | routing/auth bypass (request-target parsing differential) | Rootless HTTP/1 request-target (e.g. http:http://vhost/admin) is routed as '/' but forwarded verbatim, bypass… |
| [GHSA-cp28-5662-543f](traefik-ghsa-cp28-5662-543f.md) | traefik | 2026-11-12 | high | path normalisation auth bypass | sanitizePath leaves dot-segments with path parameters (/..;x/) unresolved, so Servlet/Spring backends resolve… |
| [GHSA-h7j7-gm2j-mq6j](traefik-ghsa-h7j7-gm2j-mq6j.md) | traefik | 2026-12-18 | high | auth bypass (client-supplied trusted headers) | Ingress NGINX provider forwards client X-Original-URL/X-Original-Method/X-Real-IP etc. to the auth-url servic… |
| [CVE-2026-137481, GHSA-chc6-2c37-rh77](traefik-cve-2026-137481.md) | Traefik | 2026-11-26 | high | dot segment with path parameter left unresolved | Traefik sanitizePath leaves /..;x/ unresolved, so /public/..;x/admin matches a public router and a parameter… |
| [CVE-2026-147838, GHSA-4grf-mr92-pg7v](velociraptor-cve-2026-147838.md) | Velociraptor (product not named on the page) | 2026-12-18 | high | case-sensitivity rule bypass | A deny list for the fs accessors is checked case-sensitively, then a retry resolves the path ignoring case a… |
| [GHSA-43j8-4vp9-fx78](voidauth-ghsa-43j8-4vp9-fx78.md) | VoidAuth (ProxyAuth) | 2026-12-20 | high | percent-encoded ordinary character in rule match | VoidAuth compared the raw path with ProxyAuth rules, so /%61dmin matched the wider rule and the backend serv… |
| [CVE-2026-145189, GHSA-9559-r998-c35x](wiki-js-cve-2026-145189.md) | Wiki.js | 2026-12-04 | high | case-varied path authorization bypass | Wiki.js asset API applies case-sensitive START rules, so a folder path with altered casing writes into denie… |
| [CVE-2026-138660, GHSA-r9g8-3gmc-mjjh](zenitel-vsft-cve-2026-138660.md) | Zenitel VSFT (ipstweb) | 2026-12-15 | high | raw path access check versus decoded file path | Zenitel VSFT checks access limits on the raw path and serves the decoded one, so dot segments, backslashes o… |
| [CVE-2026-144969, GHSA-8cr2-7rvm-hxq5](zitadel-cve-2026-144969.md) | Zitadel | 2026-12-01 | high | host header injection / account takeover | Account takeover via host header in the identity provider flow of Login V2 |
| [CVE-2026-32130, GHSA-83pv-4xxp-rm2x](zitadel-cve-2026-32130.md) | Zitadel | 2026-03-11 | high | auth bypass (URL encoding) | SCIM Authentication Bypass via URL Encoding |
| [CVE-2026-55672, GHSA-xqxv-4jc2-x56x](zitadel-cve-2026-55672.md) | Zitadel | 2026-06-17 | high | OAuth code / refresh token client binding | Missing client_id binding in OIDC authorization code exchange and refresh token flows (RFC 6749 Section 4.1.3… |
| [CVE-2026-101914, GHSA-88h9-xgvx-hvf2](grpc-grpc-js-xds-cve-2026-101914.md) | @grpc/grpc-js-xds | 2026-09-28 | medium | exact path matcher applies prefix match | grpc-js-xds RBAC exact path matcher did a prefix match when case-insensitive, confusing methods where one na… |
| [CVE-2026-41213, GHSA-jhm7-29pj-4xvf](node-oauth2-server-cve-2026-41213.md) | @node-oauth/oauth2-server | 2026-04-16 | medium | PKCE validation | @node-oauth/oauth2-server: PKCE code_verifier ABNF not enforced in token exchange allows brute-force redempti… |
| [GHSA-6gqg-32mr-c5mr](1mcp-agent-ghsa-6gqg-32mr-c5mr.md) | 1MCP agent | 2026-11-18 | medium | stored XSS on consent page | A malicious OAuth client display name executed script on the consent page. |
| [GHSA-cr93-4jfr-5pxr](1mcp-agent-ghsa-cr93-4jfr-5pxr.md) | 1MCP agent | 2026-11-18 | medium | consent bypass (self-approval) | Inbound OAuth clients could approve their own authorization requests. |
| [CVE-2026-111748, GHSA-f9xw-jh8m-3mwq](aiohttp-cve-2026-111748.md) | aiohttp | 2026-10-20 | medium | scheme spoofing (absolute-form target) | AIOHTTP: Absolute-form request targets can spoof Request.scheme |
| [CVE-2026-111750, GHSA-pqxq-w44r-73xw](aiohttp-cve-2026-111750.md) | aiohttp | 2026-10-20 | medium | request smuggling (pure-Python parser) | AIOHTTP: Pure-Python parser request smuggling |
| [CVE-2026-34525, GHSA-c427-h43c-vf67](aiohttp-cve-2026-34525.md) | aiohttp | 2026-04-01 | medium | host confusion (duplicate Host) | AIOHTTP accepts duplicate Host headers |
| [CVE-2026-69243, GHSA-mfx4-hv73-q22v](aiohttp-cve-2026-69243.md) | aiohttp | 2026-08-03 | medium | request smuggling (WebSocket upgrade) | AIOHTTP: HTTP request smuggling via WebSocket upgrade |
| [CVE-2026-26365](akamai-ghost-cve-2026-26365.md) | Akamai Ghost (CDN edge servers) | 2026-02-23 | medium | request smuggling via hop-by-hop header handling | Akamai edge servers mishandled custom hop-by-hop headers; a Connection: Transfer-Encoding header could produc… |
| [CVE-2026-27738, GHSA-xh43-g2fq-wjrj](angular-ssr-cve-2026-27738.md) | Angular SSR (@angular/ssr) | 2026-02-25 | medium | redirect open redirect | Angular SSR builds redirects from X-Forwarded-Prefix and turns ///host into a protocol-relative URL. |
| [CVE-2026-33397, GHSA-vfx2-hv2g-xj5f](angular-ssr-cve-2026-33397.md) | Angular SSR (@angular/ssr) | 2026-03-19 | medium | redirect open redirect | Incomplete fix: a single backslash in X-Forwarded-Prefix still gives Angular SSR an off-site redirect. |
| [CVE-2026-44437, GHSA-69xr-m8h6-h664](angular-ssr-cve-2026-44437.md) | Angular SSR (@angular/ssr) | 2026-05-06 | medium | percent-encoding validation bypass | Encoded dot segments in X-Forwarded-Prefix pass Angular SSR validation, giving open redirect and request ste… |
| [CVE-2026-62314, GHSA-6wcg-mqvh-fcvg](anubis-cve-2026-62314.md) | Anubis | 2026-06-26 | medium | path taken from client-controlled header | Anubis matched path policy against a client-controlled X-Original-URI header, so one header bypassed the bot… |
| [CVE-2026-124666](apisix-cve-2026-124666.md) | Apache APISIX | 2026-11-13 | medium | identity header spoofing | multi-auth falling back from wolf-rbac kept client-supplied Wolf identity headers in the request |
| [CVE-2026-39998](apisix-cve-2026-39998.md) | Apache APISIX | 2026-06-19 | medium | identity header spoofing | forward-auth did not remove client-supplied copies of the identity headers it forwards upstream |
| [CVE-2026-44087](apisix-cve-2026-44087.md) | Apache APISIX | 2026-06-19 | medium | identity header spoofing | openid-connect plugin under default config let clients spoof the identity headers sent to the upstream |
| [CVE-2026-49230](apisix-cve-2026-49230.md) | Apache APISIX | 2026-06-19 | medium | auth bypass (integrity check) | jwe-decrypt did not validate the integrity tag under default config, allowing authentication bypass |
| [CVE-2026-63041](apisix-cve-2026-63041.md) | Apache APISIX | 2026-08-26 | medium | identity header spoofing | attach-consumer-label did not strip client-supplied consumer-label headers, enabling privilege escalation ups… |
| [CVE-2026-94269](apisix-cve-2026-94269.md) | Apache APISIX | 2026-10-01 | medium | path normalisation auth bypass | servlet-style path normalisation mismatch lets an encoded path reach a protected upstream endpoint via a perm… |
| [CVE-2026-94276](apisix-cve-2026-94276.md) | Apache APISIX | 2026-10-01 | medium | token validation (issuer) | openid-connect introspection accepted a token active for one issuer on a route restricted to another |
| [CVE-2026-78214, GHSA-68pc-ppw3-f56j](apache-dolphinscheduler-cve-2026-78214.md) | Apache DolphinScheduler | 2026-09-29 | medium | percent-encoded path auth bypass | DolphinScheduler matches protected Actuator paths on the undecoded path, so a percent-encoded path reaches A… |
| [CVE-2026-23903, GHSA-c244-p6m5-vqj6](apache-shiro-cve-2026-23903.md) | Apache Shiro | 2026-02-09 | medium | case sensitivity differential | Changing letter case in a static file path bypasses Shiro filters on case-insensitive filesystems. |
| [CVE-2026-33768, GHSA-mr6q-rp88-fx84](astro-cve-2026-33768.md) | Astro | 2026-03-26 | medium | auth bypass | Astro: Unauthenticated Path Override via `x-astro-path` / `x_astro_path` |
| [CVE-2026-84376, GHSA-376h-93r7-7g6f](astro-cve-2026-84376.md) | Astro | 2026-09-08 | medium | auth bypass | Astro: Authorization bypass from missing path-segment boundary check when stripping the configured base |
| [GHSA-3285-4h5r-3q5x](astro-ghsa-3285-4h5r-3q5x.md) | Astro | 2026-12-02 | medium | auth bypass | Authorization bypass in middleware via double-encoded action names |
| [CVE-2026-73419, GHSA-x445-f3h2-j279](authjs-cve-2026-73419.md) | Auth.js / next-auth | 2026-07-23 | medium | authentication / authorization logic | Auth.js: OAuth state, nonce, and PKCE check cookies are not bound to the provider that created them |
| [CVE-2026-67332, GHSA-p2fr-6hmx-4528](better-auth-cve-2026-67332.md) | Better Auth | 2026-07-07 | medium | authentication / authorization logic | @better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicat… |
| [CVE-2026-67335, GHSA-wxw3-q3m9-c3jr](better-auth-cve-2026-67335.md) | Better Auth | 2026-05-15 | medium | authentication / authorization logic | Better Auth: OAuth callback accepts mismatched `state` when cookie-backed state storage is used without PKCE |
| [GHSA-2f9c-7xj7-gh55](better-auth-ghsa-2f9c-7xj7-gh55.md) | Better Auth | 2026-11-03 | medium | header / response injection | better-auth: Email OTP attempt limit can be raced and codes are loosely bound to addresses |
| [GHSA-9hm7-xhfp-cx58](better-auth-ghsa-9hm7-xhfp-cx58.md) | Better Auth | 2026-11-03 | medium | authentication / authorization logic | better-auth: OAuth sign-in can treat an unverified provider email as verified |
| [GHSA-fvxx-76fc-893x](better-auth-ghsa-fvxx-76fc-893x.md) | Better Auth | 2026-11-03 | medium | authentication / authorization logic | better-auth: Revoked sessions can stay valid with secondary storage or the cookie cache |
| [GHSA-g95c-wqvr-8c3j](better-auth-ghsa-g95c-wqvr-8c3j.md) | Better Auth | 2026-11-03 | medium | authentication / authorization logic | better-auth: Admin roles with user:update can change another user's phone number |
| [GHSA-hwq2-v29r-p69r](better-auth-ghsa-hwq2-v29r-p69r.md) | Better Auth | 2026-11-03 | medium | DoS | better-auth: Email-change links stay valid after the address changes hands |
| [GHSA-p2fr-6hmx-4528](better-auth-oauth-provider-ghsa-p2fr-6hmx-4528.md) | Better Auth OAuth provider | 2026-07-07 | medium | token audience / resource binding | @better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicat… |
| [GHSA-f278-mgc7-46j3](caddy-ghsa-f278-mgc7-46j3.md) | Caddy | 2026-11-04 | medium | path normalisation auth bypass | Caddy matchers saw the cleaned path while php_fastcgi derived SCRIPT_FILENAME from the raw path, so /admin.ph… |
| [CVE-2026-19670, GHSA-4887-2gc3-6j9r, GHSA-f2v6-8cj4-mhr6](cisa-malcolm-cve-2026-19670.md) | CISA Malcolm (nginx reverse proxy with Lua RBAC) | 2026-08-18 | medium | percent-encoding not decoded before RBAC match | Malcolm's Lua RBAC matched the raw percent-encoded URI while nginx routed on the decoded one, letting low-pr… |
| [CVE-2026-107334, GHSA-rgrh-q687-4gc8, GHSA-jr6p-63pg-hr6g](cisa-malcolm-cve-2026-107334.md) | CISA Malcolm (nginx reverse proxy with Lua RBAC) | 2026-10-08 | medium | percent-encoding not decoded before RBAC match | Malcolm's Lua RBAC matched the raw percent-encoded URI while nginx routed on the decoded one, so /%68tadmin.… |
| [CVE-2026-107336, GHSA-c366-pv2g-9685, GHSA-7j32-cf27-cp6h](cisa-malcolm-cve-2026-107336.md) | CISA Malcolm (nginx reverse proxy) | 2026-10-08 | medium | case-insensitive location with case-sensitive rewrite | A Malcolm nginx location matched case-insensitively but rewrote case-sensitively, so /IDDASH2ARK/ reached Ar… |
| [GHSA-wpqf-h9rq-rg73](clerk-ghsa-wpqf-h9rq-rg73.md) | Clerk SDKs | 2026-11-12 | medium | authentication / authorization logic | @clerk/backend: OIDC ID tokens accepted as session tokens |
| [CVE-2026-161351, GHSA-gh86-63p2-4qv8](cua-cve-2026-161351.md) | Cua (cua-daemon) | 2026-12-29 | medium | percent-encoded question mark denylist bypass | Cua daemon denylist check is evaded by %3F appended to the method path, dispatching host-only RPCs to descen… |
| [CVE-2026-153070, GHSA-835r-rjpx-fjwc](cyberwatch-vulnerability-manager-and-compliance-manager-cve-2026-153070.md) | Cyberwatch Vulnerability Manager and Compliance Manager (bundled nginx configuration) | 2026-12-15 | medium | missing trailing slash not covered by auth rule | Cyberwatch's nginx auth rule did not cover /admin/sidekiq without a trailing slash, exposing the Sidekiq das… |
| [CVE-2026-123991, GHSA-847p-g7jh-6x59](dataease-cve-2026-123991.md) | DataEase | 2026-11-07 | medium | path suffix whitelist bypass | DataEase's authentication filter exempts URIs by suffix, which left a static-resource upload endpoint reacha… |
| [CVE-2026-18047, GHSA-5xgg-8pvj-x39g](dogtag-pki-acme-responder-cve-2026-18047.md) | Dogtag PKI ACME responder | 2026-07-28 | medium | trailing slash rule bypass | Dogtag PKI's ACME admin endpoints are protected by exact-match constraints that a trailing slash bypasses. |
| [CVE-2026-44476, GHSA-m6vc-f87m-cc2h](doorkeeper-openid-connect-cve-2026-44476.md) | doorkeeper-openid_connect | 2026-06-04 | medium | dynamic client registration | Doorkeeper Openid Connect: Dynamic Client Registration feature creates public clients with client_secret |
| [CVE-2026-126094, GHSA-rj66-q3rc-f56g](dotcms-cve-2026-126094.md) | dotCMS | 2026-12-04 | medium | path normalisation auth bypass | dotCMS's back-end login interceptor matched protected paths against the raw URI, so an encoded path reached… |
| [CVE-2026-118655, GHSA-xwq5-6cqp-vx96](echo-cve-2026-118655.md) | Echo (labstack/echo) | 2026-10-28 | medium | double decoding traversal | Echo static middleware decoded the path twice, rebuilding ../ from double-encoded input. |
| [GHSA-pxh4-839p-c8c8](elysia-ghsa-pxh4-839p-c8c8.md) | Elysia | 2026-11-24 | medium | request smuggling | Dynamic route params can smuggle a literal '/' via percent-encoding, enabling directory traversal |
| [CVE-2026-47775, GHSA-396h-jpq4-vc7p](envoy-cve-2026-47775.md) | envoy | 2026-06-23 | medium | padding oracle (OAuth cookie encryption) | OAuth2 Filter: Padding Oracle via AES-256-CBC Cookie Decryption |
| [CVE-2026-73511, GHSA-m745-gh6x-349x](envoy-cve-2026-73511.md) | envoy | 2026-08-26 | medium | path confusion / auth bypass | Potential path-matching/authentication bypass when using Envoy in combination with a backend stripping per-se… |
| [CVE-2026-73551, GHSA-2w8w-rfw7-8gg4](envoy-cve-2026-73551.md) | envoy | 2026-08-26 | medium | path normalisation / auth bypass | Path normalization does not handle dot and dotdot segments with parameters |
| [GHSA-q522-4f3c-h4g8](envoy-ai-gateway-ghsa-q522-4f3c-h4g8.md) | Envoy AI Gateway | 2026-10-07 | medium | auth bypass (unverified JWT) | The MCP authorization filter evaluated scopes and claims from unverified JWTs when token validation was not c… |
| [CVE-2026-16732, GHSA-3m5p-2c4r-xxw2](fastify-cve-2026-16732.md) | Fastify | 2026-09-02 | medium | IP / header spoofing | fastify vulnerable to X-Forwarded-* spoofing under trustProxy hop-count |
| [CVE-2026-3635, GHSA-444r-cwp2-x5xf](fastify-cve-2026-3635.md) | Fastify | 2026-03-25 | medium | IP / header spoofing | fastify: request.protocol and request.host Spoofable via X-Forwarded-Proto/Host from Untrusted Connections |
| [CVE-2026-120214, GHSA-hr26-gmr2-pwcv](fastify-http-proxy-cve-2026-120214.md) | Fastify (@fastify/http-proxy) | 2026-11-02 | medium | auth bypass | @fastify/http-proxy vulnerable to prefix escape via percent-encoded backslash dot-segments |
| [CVE-2026-127060, GHSA-7mjf-mp6r-87p8](fastify-http-proxy-cve-2026-127060.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | medium | auth bypass | @fastify/http-proxy vulnerable to prefix escape via semicolon path-parameter dot-segments |
| [CVE-2026-133111, GHSA-w3r4-6w5h-3vrc](fastify-http-proxy-cve-2026-133111.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | medium | CSRF / cross-origin | @fastify/http-proxy vulnerable to Cross-Site WebSocket Hijacking via dropped Origin header |
| [CVE-2026-147723, GHSA-9cp3-677p-wg6w](fastify-session-cve-2026-147723.md) | Fastify (@fastify/session) | 2026-12-11 | medium | authentication / authorization logic | @fastify/session vulnerable to session cookie exposure via a missing Secure attribute with secure 'auto' |
| [CVE-2026-115515, GHSA-p497-qc9q-9hgx](fastify-static-cve-2026-115515.md) | Fastify (@fastify/static) | 2026-11-19 | medium | auth bypass | @fastify/static vulnerable to route guard bypass via default index and extension resolution |
| [CVE-2026-6414, GHSA-x428-ghpx-8j92](fastify-static-cve-2026-6414.md) | Fastify (@fastify/static) | 2026-04-16 | medium | auth bypass | @fastify/static vulnerable to route guard bypass via encoded path separators |
| [CVE-2026-7120, GHSA-8pvw-jcv7-9cmj](fastify-static-cve-2026-7120.md) | Fastify (@fastify/static) | 2026-07-24 | medium | auth bypass | @fastify/static vulnerable to Authorization Bypass via Non-Canonical URL Paths |
| [CVE-2026-90982, GHSA-r799-r9gc-m956](fastify-static-cve-2026-90982.md) | Fastify (@fastify/static) | 2026-09-17 | medium | auth bypass | @fastify/static vulnerable to route guard bypass via path case-folding |
| [CVE-2025-69196, GHSA-5h2m-4q8j-pqpj](fastmcp-cve-2025-69196.md) | FastMCP | 2026-03-15 | medium | token audience / resource indicator | OAuthProxy ignored the resource parameter, so tokens could be reused across MCP servers. |
| [GHSA-78c8-3jhx-5mg7](fastmcp-ghsa-78c8-3jhx-5mg7.md) | FastMCP | 2026-11-21 | medium | authorization code replay (race) | OAuthProxy could redeem one authorization code twice under concurrency. |
| [GHSA-vffx-9cmr-hjmx](ferron-ghsa-vffx-9cmr-hjmx.md) | Ferron | 2026-12-24 | medium | conditional matcher on raw encoded path | Ferron's conditional matchers read the raw encoded path while file serving decoded it, so percent-encoding a… |
| [CVE-2025-55018](fortinet-fortios-cve-2025-55018.md) | Fortinet FortiOS | 2026-02-10 | medium | HTTP request smuggling | A crafted header let an unauthenticated attacker smuggle an unlogged HTTP request through FortiOS firewall po… |
| [CVE-2025-48840](fortinet-fortiweb-cve-2025-48840.md) | Fortinet FortiWeb | 2026-03-10 | medium | authentication bypass by spoofing (hostname restriction) | A crafted request let an unauthenticated attacker bypass FortiWeb hostname restrictions. |
| [CVE-2026-128025, GHSA-xxjp-cjxr-2x6m, GHSA-xwc7-ppx8-9c7r](frankenphp-cve-2026-128025.md) | FrankenPHP | 2026-10-04 | medium | split string matched without segment boundary | FrankenPHP split CGI paths at .php inside a file name, disagreeing with Caddy's file matcher and running pro… |
| [GHSA-hg2f-3j3f-v3r3](frankenphp-ghsa-hg2f-3j3f-v3r3.md) | FrankenPHP | 2026-12-03 | medium | PATH_INFO taken after non-existent script segment | A FrankenPHP worker with a match rule took PATH_INFO after any .php segment, so /x.php/admin bypassed Caddy… |
| [CVE-2026-103276, GHSA-v575-g66p-vj84](ghost-cve-2026-103276.md) | Ghost | 2026-10-01 | medium | encoded path auth bypass | Ghost's theme file extension filter is bypassed with URL encoding, exposing theme templates and metadata. |
| [CVE-2026-66064, GHSA-964w-f6gj-5236](goshs-cve-2026-66064.md) | goshs | 2026-07-28 | medium | trailing slash defeats name-based deny rules | goshs derived the file name from the raw path, so a trailing slash emptied it and defeated the ACL-file and… |
| [GHSA-vxg4-47v8-5phf](granian-ghsa-vxg4-47v8-5phf.md) | granian | 2026-10-28 | medium | path traversal (prefix match) | Windows static file serving exposes sibling directories sharing the mount prefix |
| [CVE-2026-71554, GHSA-6hr6-w5qg-qmwg](h2-cve-2026-71554.md) | h2 | 2026-08-06 | medium | request smuggling (duplicate Host) | h2: Duplicate Host header could facilitate request smuggling |
| [GHSA-pcqq-8h5m-8gmc](h3-ghsa-pcqq-8h5m-8gmc.md) | h3 (Nuxt server) | 2026-12-10 | medium | IP / header spoofing | bodyLimit bypass via spoofed Content-Length header allows memory exhaustion DoS |
| [CVE-2026-93335, GHSA-fr98-98p8-3mxf](hashicorp-vault-cve-2026-93335.md) | HashiCorp Vault | 2026-11-13 | medium | trailing slash ACL deny rule bypass | Vault did not apply explicit ACL deny rules to paths differing only by a trailing slash, letting a user dele… |
| [CVE-2026-111757, GHSA-5r4p-p66f-jhc7](hono-cve-2026-111757.md) | Hono | 2026-10-20 | medium | auth bypass | Hono: `serveStatic` decodes the request path a second time, leading to bypass of middleware on static paths |
| [CVE-2026-126357, GHSA-4m76-xfj5-7975](hono-cve-2026-126357.md) | Hono | 2026-11-12 | medium | auth bypass | Hono: `mount()` and `app.mount()` can forward a path that bypasses middleware scoped inside the mount prefix |
| [CVE-2026-126358, GHSA-h7mg-cq63-vhpq](hono-cve-2026-126358.md) | Hono | 2026-11-12 | medium | auth bypass | Hono: RegExpRouter skips wildcard middleware for some route sets and for paths with an encoded line terminator |
| [CVE-2026-24398, GHSA-r354-f388-2fhh](hono-cve-2026-24398.md) | Hono | 2026-01-27 | medium | auth bypass | Hono IPv4 address validation bypass in IP Restriction Middleware allows IP spoofing |
| [CVE-2026-39407, GHSA-wmmm-f939-6g9c](hono-cve-2026-39407.md) | Hono | 2026-04-08 | medium | auth bypass | Hono: Middleware bypass via repeated slashes in serveStatic |
| [CVE-2026-54289, GHSA-wgpf-jwqj-8h8p](hono-cve-2026-54289.md) | Hono | 2026-06-16 | medium | IP / header spoofing | hono: Lambda@Edge adapter keeps only the last value of a repeated request header, dropping the rest |
| [GHSA-35wx-x9pq-979x](hono-ghsa-35wx-x9pq-979x.md) | Hono | 2026-12-14 | medium | auth bypass | `app.mount()` with a trailing `/*` can forward a path that bypasses middleware scoped inside the mount prefix |
| [GHSA-4g8q-x826-x59j](hono-ghsa-4g8q-x826-x59j.md) | Hono | 2026-12-14 | medium | auth bypass | TrieRouter does not match a constrained parameter followed by a trailing slash, leading to middleware bypass |
| [GHSA-586x-c76g-h528](hono-ghsa-586x-c76g-h528.md) | Hono | 2026-11-26 | medium | auth bypass | TrieRouter matches a path that only starts or ends with an alternative of a constrained parameter, leading to… |
| [GHSA-74fm-fwc7-3fwp](hono-ghsa-74fm-fwc7-3fwp.md) | Hono | 2026-11-11 | medium | auth bypass | `serveStatic` with `allowPercentInPath` still decodes the path a second time, bypassing middleware on static… |
| [GHSA-h25j-2p75-qj33](hono-ghsa-h25j-2p75-qj33.md) | Hono | 2026-11-11 | medium | auth bypass | `mount()` and `app.mount()` forward a wrong path when a custom `getPath` adds a prefix, bypassing middleware… |
| [GHSA-w7f3-43qv-6mx9](hono-ghsa-w7f3-43qv-6mx9.md) | Hono | 2026-12-14 | medium | auth bypass | TrieRouter matches an empty segment at a wildcard in the middle of a path, leading to middleware bypass in `e… |
| [GHSA-wc4m-2pcm-27j4](hono-ghsa-wc4m-2pcm-27j4.md) | Hono | 2026-12-14 | medium | auth bypass | LinearRouter does not try a longer match of a constrained parameter, leading to middleware bypass in `hono/qu… |
| [CVE-2026-109955, GHSA-3g9q-qwv8-cxpf](hono-cve-2026-109955.md) | Hono | 2026-10-13 | medium | double decoding middleware bypass | Hono serveStatic decodes the path a second time, so encoded paths skip prefix middleware and still reach sta… |
| [CVE-2026-137483, GHSA-8844-p97h-2mrg](hono-cve-2026-137483.md) | Hono | 2026-11-26 | medium | double decoding middleware bypass | Hono serveStatic with allowPercentInPath decodes the path a second time, so encoded paths skip prefix middle… |
| [CVE-2026-118663, GHSA-rmxm-3fg6-px4f](hono-node-server-cve-2026-118663.md) | Hono (@hono/node-server) | 2026-10-28 | medium | auth bypass | @hono/node-server: `serveStatic` decodes the request path a second time, leading to bypass of middleware on s… |
| [CVE-2026-39406, GHSA-92pp-h63x-v22m](hono-node-server-cve-2026-39406.md) | Hono (@hono/node-server) | 2026-04-08 | medium | auth bypass | @hono/node-server: Middleware bypass via repeated slashes in serveStatic |
| [GHSA-fj57-4f93-cfw6](hono-node-server-ghsa-fj57-4f93-cfw6.md) | Hono (@hono/node-server) | 2026-11-11 | medium | auth bypass | `serveStatic` with `allowPercentInPath` decodes the request path a second time, leading to bypass of middlewa… |
| [GHSA-6833-cxmv-fqjf](hono-oauth-providers-ghsa-6833-cxmv-fqjf.md) | Hono (@hono/oauth-providers) | 2026-08-04 | medium | authentication / authorization logic | OAuth state and PKCE code verifier are generated with Math.random() |
| [CVE-2026-140103, GHSA-vp89-2qrg-8fwc](http-proxy-middleware-cve-2026-140103.md) | http-proxy-middleware | 2026-12-01 | medium | request smuggling | http-proxy-middleware smuggles a second request when fixRequestBody runs before body arrival |
| [CVE-2026-55602, GHSA-64mm-vxmg-q3vj](http-proxy-middleware-cve-2026-55602.md) | http-proxy-middleware | 2026-06-18 | medium | auth bypass | http-proxy-middleware `router` host+path substring matching allows Host-header-driven backend routing bypass |
| [CVE-2026-145494, CVE-2026-145494](hypercorn-cve-2026-145494.md) | hypercorn | 2026-12-05 | medium | header spoofing (underscore/hyphen conflation) | Hypercorn through 0.18.0 WSGI header spoofing via underscore header names |
| [CVE-2026-156564, GHSA-cvvj-vrq9-pc2p](hyvor-relay-cve-2026-156564.md) | Hyvor Relay | 2026-12-21 | medium | encoded path auth bypass | Hyvor Relay's rate-limit and idempotency listeners validate the raw path, so /api/%63onsole/... skips them. |
| [GHSA-hxq2-5h3j-jqjv](mcp-context-forge-ghsa-hxq2-5h3j-jqjv.md) | IBM ContextForge MCP Gateway | 2026-08-25 | medium | session / token expiry | Cached session auth contexts ignored the JWT exp claim, so expired tokens were accepted within the reuse TTL. |
| [GHSA-w8vq-gj3v-h664](mcp-context-forge-ghsa-w8vq-gj3v-h664.md) | IBM ContextForge MCP Gateway | 2026-09-02 | medium | dynamic client registration | Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose global registered clients |
| [CVE-2026-145236, GHSA-7m6f-j3gp-2r53](istio-cve-2026-145236.md) | Istio | 2026-11-06 | medium | authorization bypass (host case) | AuthorizationPolicy conditions on request.headers[:authority] or [host] were matched case-sensitively while E… |
| [CVE-2026-25537, GHSA-h395-gr6q-cpjc](jsonwebtoken-rust-cve-2026-25537.md) | jsonwebtoken (Rust crate) | 2026-02-03 | medium | JWT claim validation bypass | jsonwebtoken has Type Confusion that leads to potential authorization bypass |
| [GHSA-4gj5-m54m-9gq6](jsonwebtoken-rust-ghsa-4gj5-m54m-9gq6.md) | jsonwebtoken (Rust crate) | 2026-11-13 | medium | JWT claim validation bypass | Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix) |
| [CVE-2026-9495, GHSA-47p6-69vm-vw6v](koa-router-cve-2026-9495.md) | Koa (@koa/router) | 2026-05-26 | medium | auth bypass | @koa/router has an Access Control Bypass |
| [CVE-2026-6338](kong-cve-2026-6338.md) | Kong Gateway Enterprise | 2026-06-05 | medium | request smuggling | HTTP/1.1 parsing flaw in Kong Gateway Enterprise lets requests be smuggled past a front proxy path ACL |
| [CVE-2026-95811, GHSA-3rh3-f3vh-mgjh](lemonldap-ng-handler-cve-2026-95811.md) | LemonLDAP::NG Handler | 2026-09-25 | medium | raw URI rule matching versus decoded routing | LemonLDAP::NG matches locationRules on the raw request URI, so percent-encoded, dot-segment or double-slash… |
| [CVE-2026-10730, INCIBE-2026-1042](lighttpd-cve-2026-10730.md) | lighttpd | 2026-12-17 | medium | header injection (header-name to CGI variable collision) | lighttpd mapped different valid header names to the same HTTP_* CGI variable, letting a client override value… |
| [CVE-2026-48061, GHSA-3qmc-cj7q-62hv](litestar-cve-2026-48061.md) | litestar | 2026-06-10 | medium | host header injection (trusting X-Forwarded-Host) | Litestar: AllowedHostsMiddleware bypasses host validation via client-controlled X-Forwarded-Host header |
| [GHSA-2pq4-jqvf-f7qj](logto-ghsa-2pq4-jqvf-f7qj.md) | Logto | 2026-11-09 | medium | race condition | Concurrent token requests could redeem one Logto authorization code, or one pushed request_uri, more than onc… |
| [GHSA-3xj6-982x-2r3g](logto-ghsa-3xj6-982x-2r3g.md) | Logto | 2026-11-09 | medium | race condition | Logto one-time tokens could be verified twice concurrently because the consuming UPDATE did not require the s… |
| [GHSA-xvgc-x6cg-965m](logto-ghsa-xvgc-x6cg-965m.md) | Logto | 2026-12-07 | medium | auth bypass | Logto accepted emails with more than one @ or comma lists, so domain checks read a different domain than the… |
| [CVE-2026-67448, GHSA-8r62-w5wh-fc5m](mailpit-cve-2026-67448.md) | Mailpit | 2026-08-20 | medium | encoded path check bypass | Mailpit's WebSocket origin check was gated on a raw-URI prefix test, so a percent-encoded letter in /api/ sk… |
| [mcp-dcr-deprecation-2026-07-28, CVE-2026-32235](research-mcp-dcr-deprecation-and-client-impersonation.md) | MCP Dynamic Client Registration abuse and deprecation (MCP spec 2026-07-28); Backstage experimental OIDC provider | 2026-03-12 | medium | Client impersonation / consent phishing / redirect_uri allowlist bypass | Open DCR lets anyone register a client named like a trusted app with an attacker redirect URI; MCP 2026-07-28… |
| [CVE-2026-116684, GHSA-w4fh-qvv9-3v23](mcp-python-sdk-cve-2026-116684.md) | MCP Python SDK | 2026-10-27 | medium | token audience / resource binding | Model Context Protocol Python SDK: Server bearer-token authentication accepts tokens issued for a different r… |
| [CVE-2026-111771, GHSA-rvq5-wwqv-78pq](mcp-typescript-sdk-cve-2026-111771.md) | MCP TypeScript SDK | 2026-10-20 | medium | token audience / resource binding | MCP TypeScript SDK: Server bearer authentication accepted tokens issued for another service |
| [GHSA-2w5r-h8v2-c9cx](mcp-atlassian-ghsa-2w5r-h8v2-c9cx.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | medium | auth bypass (incomplete fix, path matching) | The SSE auth gate added in 0.23.1 matched exact paths and missed most of the mounted message endpoint. |
| [GHSA-gcc4-wwpg-r8q8](mod_auth_openidc-ghsa-gcc4-wwpg-r8q8.md) | mod_auth_openidc | 2026-08-09 | medium | header injection / session fixation / XSS / CSRF / credential logging (8 issues) | mod_auth_openidc: multiple security fixes in mod_auth_openidc 2.4.20.1 |
| [CVE-2026-119348, GHSA-pc58-hwjq-p385](nextjs-cve-2026-119348.md) | Next.js | 2026-11-19 | medium | request smuggling | Next.js: Cross-client response injection and disclosure in self-hosted Next.js applications forwarding fetche… |
| [CVE-2026-154809, GHSA-v3w4-h9c5-whmh](nextjs-cve-2026-154809.md) | Next.js | 2026-12-15 | medium | auth bypass | Authorization bypass in Next.js middleware (proxy) via duplicate query parameters |
| [CVE-2026-29057, GHSA-ggv3-7p47-pfv8](nextjs-cve-2026-29057.md) | Next.js | 2026-03-17 | medium | request smuggling | Next.js: HTTP request smuggling in rewrites |
| [CVE-2026-44373, GHSA-5w89-w975-hf9q](nitro-cve-2026-44373.md) | Nitro (Nuxt server) | 2026-05-06 | medium | auth bypass | Nitro has a proxy scope bypass via percent-encoded path traversal in `routeRules` |
| [GHSA-g68v-xwhh-ccp5](nitro-ghsa-g68v-xwhh-ccp5.md) | Nitro (Nuxt server) | 2026-10-29 | medium | auth bypass | Global and route-scoped middleware is skipped for routes matched by a `cache`/`swr` route rule |
| [GHSA-rhhp-7488-3qwf](nitro-ghsa-rhhp-7488-3qwf.md) | Nitro (Nuxt server) | 2026-11-02 | medium | auth bypass | Proxy route rule scope bypass via empty `//` segment and prefix re-entry |
| [CVE-2026-114131, GHSA-6gq8-jgmh-3ffp](nuxt-cve-2026-114131.md) | Nuxt | 2026-10-22 | medium | auth bypass | Nuxt: Route rules are matched against the raw request path, so a percent-encoded segment can bypass `appMiddl… |
| [CVE-2026-114132, GHSA-vjh5-4x84-xrqp](nuxt-cve-2026-114132.md) | Nuxt | 2026-10-22 | medium | auth bypass | Nuxt: Server-side route rules (`redirect`, `headers`, `proxy`, `ssr`) are skipped for case-variant paths when… |
| [CVE-2026-119200, GHSA-9v7c-q64q-vv33](nuxt-cve-2026-119200.md) | Nuxt | 2026-10-30 | medium | auth bypass | Nuxt: Dot segments in the request path bypass `server/middleware` path checks and server route rules on page… |
| [CVE-2026-128077, GHSA-r99w-jh2x-3mg9](nuxt-cve-2026-128077.md) | Nuxt | 2026-11-02 | medium | auth bypass | Incomplete fix for GHSA-9v7c-q64q-vv33: a leading `//` in the request path bypasses `server/middleware` path… |
| [CVE-2026-47200, GHSA-hg3f-28rg-4jxj](nuxt-cve-2026-47200.md) | Nuxt | 2026-05-29 | medium | auth bypass | Nuxt's route middleware is not enforced when rendering `.server.vue` pages via `/__nuxt_island/page_*` |
| [GHSA-jxc9-w3j6-pwp2](nuxt-ghsa-jxc9-w3j6-pwp2.md) | Nuxt | 2026-11-24 | medium | auth bypass | Nuxt route rules for a page are not applied to its `_payload.json`, so redirects, proxies, headers and cache… |
| [CVE-2026-120309, GHSA-r8g5-gwcc-5r5r](nuxt-cve-2026-120309.md) | Nuxt | 2026-11-02 | medium | encoded question mark differential | An encoded ? in the path makes Nuxt getRouterParam disagree with the parameters h3 matched. |
| [CVE-2026-40574, GHSA-c5c4-8r6x-56w3](oauth2-proxy-cve-2026-40574.md) | oauth2-proxy | 2026-04-14 | medium | auth bypass | oauth2-proxy email_domain check accepted multi-@ email claims such as attacker@evil.com@company.com as belong… |
| [GHSA-hhqp-vx7f-5c6m](oauth2-proxy-ghsa-hhqp-vx7f-5c6m.md) | oauth2-proxy | 2026-10-01 | medium | token leak | oauth2-proxy logged the complete HTTP request, including cookies and Authorization headers, when an OAuth cal… |
| [CVE-2026-49265, GHSA-xpv3-w29h-x7cv](oauthlib-cve-2026-49265.md) | OAuthLib | 2026-09-29 | medium | PKCE validation | Oauthlib: Timing Attack Vulnerability in PKCE code_verifier Comparison (CWE-208) |
| [CVE-2026-78560](okta-access-gateway-cve-2026-78560.md) | Okta Access Gateway | 2026-09-08 | medium | trusted identity header without validation | An optional Okta Access Gateway auth source accepted the user identity from a client HTTP header with no cryp… |
| [CVE-2026-78626](okta-access-gateway-cve-2026-78626.md) | Okta Access Gateway | 2026-09-08 | medium | authorization bypass (regex / input sanitization) | Okta Access Gateway mishandled input sanitization and regex evaluation in Protected Rule checks, letting assi… |
| [GHSA-mx2h-372h-vvhr](owasp-coraza-waf-ghsa-mx2h-372h-vvhr.md) | OWASP Coraza WAF | 2026-12-16 | medium | path parameter cut at encoded question mark | Coraza's @restpath cut a path parameter at a decoded %3F, hiding the rest of the segment from rules while th… |
| [CVE-2026-0319](paloalto-panos-cve-2026-0319.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-10-14 | medium | session established as another user | An authenticated GlobalProtect user could establish a session using the identity of another user. |
| [GHSA-m664-jx49-xhw7](pangolin-ghsa-m664-jx49-xhw7.md) | Pangolin | 2026-11-19 | medium | token replay | Short-lived request token never consumed because the delete hit the wrong table, allowing unlimited 30-day se… |
| [CVE-2026-105298, GHSA-mgg9-6xw2-jfgp](pingora-cve-2026-105298.md) | Pingora | 2026-10-20 | medium | HTTP/2 :authority vs Host mismatch / host-based ACL bypass, cache poisoning | Pingora accepted HTTP/2 requests whose Host differed from :authority; filters saw :authority while the upstre… |
| [CVE-2026-34786, GHSA-q4qf-9j86-f5mh](rack-cve-2026-34786.md) | Rack (Rack::Static) | 2026-04-02 | medium | percent-encoding differential | A percent-encoded variant of a static path is served by Rack::Static without the headers its header_rules ad… |
| [CVE-2026-85078, GHSA-wmj6-g64g-j7q5](sanic-cve-2026-85078.md) | sanic | 2026-09-17 | medium | request smuggling (chunked trailers) | sanic chunked trailer request smuggling allows hidden second request execution |
| [CVE-2026-59355, GHSA-mhfq-9687-g8m3](spring-authorization-server-cve-2026-59355.md) | Spring Authorization Server | 2026-08-27 | medium | redirect URI / open redirect | In versions of Spring Authorization Server 1.5.0 through 1.5.7, the authorization endpoint performs insuffici… |
| [CVE-2026-41706, GHSA-x2r2-rvhq-2mqv](spring-security-cve-2026-41706.md) | Spring Security | 2026-06-10 | medium | redirect URI / open redirect | Spring Security: Open Redirect via Unvalidated Post-Login Redirect URL Stored in CookieRequestCache |
| [CVE-2026-155940, GHSA-r9ph-x68w-rx5r](starlette-cve-2026-155940.md) | starlette | 2026-12-18 | medium | path normalisation differential | Route matcher accepts trailing newline in request paths |
| [CVE-2026-48710, GHSA-86qp-5c8j-p5mr](starlette-cve-2026-48710.md) | starlette | 2026-06-04 | medium | host header injection / path confusion | Starlette has missing Host header validation that poisons request.url.path, bypassing path-based security che… |
| [CVE-2026-123977, GHSA-vhpg-whvh-x2f6](strapi-plugin-oidc-cve-2026-123977.md) | strapi-plugin-oidc | 2026-12-10 | medium | case-sensitive middleware path match | strapi-plugin-oidc blocks native admin auth routes by case-sensitive path match, but Strapi routes case-vari… |
| [CVE-2026-31813, GHSA-v36f-qvww-8w8m](supabase-auth-cve-2026-31813.md) | Supabase Auth (GoTrue) | 2026-03-11 | medium | account takeover | Apple and Azure ID-token flow accepted tokens from attacker-controlled OIDC issuers and linked them to victim… |
| [CVE-2026-32245, GHSA-xg2q-62g2-cvcm](tinyauth-cve-2026-32245.md) | tinyauth | 2026-03-11 | medium | auth bypass | Tinyauth OIDC token endpoint did not check that an authorization code belonged to the exchanging client |
| [GHSA-6mhr-q7v5-2vvh](toolhive-ghsa-6mhr-q7v5-2vvh.md) | ToolHive (Stacklok) | 2026-12-14 | medium | WWW-Authenticate relay / metadata confusion | A proxy acting as the OAuth protected resource relayed the backend's WWW-Authenticate challenge to clients. |
| [GHSA-7qm5-mcvg-c27h](toolhive-ghsa-7qm5-mcvg-c27h.md) | ToolHive (Stacklok) | 2026-11-04 | medium | hop-by-hop header abuse | A client Connection header could make the proxy drop tokens and headers ToolHive injected. |
| [GHSA-p75j-74x4-x786](toolhive-ghsa-p75j-74x4-x786.md) | ToolHive (Stacklok) | 2026-12-03 | medium | refresh token reuse not detected | The embedded authorization server rotated refresh tokens but never detected reuse of a retired one. |
| [CVE-2026-33433, GHSA-qr99-7898-vr7c](traefik-cve-2026-33433.md) | traefik | 2026-03-27 | medium | header injection (identity spoofing) | BasicAuth/DigestAuth Identity Spoofing via Non-Canonical headerField |
| [CVE-2026-54762, GHSA-4mr2-fg2p-w63c](traefik-cve-2026-54762.md) | traefik | 2026-06-19 | medium | auth fail-open on configuration error | Traefik Kubernetes Ingress NGINX provider fails open when auth-secret resolution fails |
| [CVE-2026-54764, GHSA-3q9r-p662-5j8m](traefik-cve-2026-54764.md) | traefik | 2026-07-01 | medium | header spoofing (X-Forwarded-Port) | ForwardAuth middleware leaks X-Forwarded-Port spoofing via untrusted X-Forwarded-Proto when trustForwardHeade… |
| [CVE-2026-88011, GHSA-rf44-j88r-hh8c](traefik-cve-2026-88011.md) | traefik | 2026-08-27 | medium | header injection (identity spoofing) | ForwardAuth identity spoofing via dot-form header alias |
| [CVE-2026-144952, GHSA-w4w6-4ccc-9rjq](unleash-cve-2026-144952.md) | Unleash | 2026-12-04 | medium | case-sensitivity rule bypass | Unleash rate limits are evaded with case-variant paths such as /AUTH/SIMPLE/login, which Express still route… |
| [CVE-2026-2742, GHSA-rjgh-wgc7-m37j](vaadin-cve-2026-2742.md) | Vaadin | 2026-03-10 | medium | trailing slash differential | Requesting /VAADIN without the trailing slash bypasses Spring Security filters in Vaadin applications. |
| [CVE-2026-34475, VSV00018](varnish-cve-2026-34475.md) | Varnish Cache | 2026-03-16 | medium | absolute-form URI parsing / cache poisoning, auth bypass | Varnish mishandled absolute-form request targets with path /, so an unchecked req.url could reach backends as… |
| [GHSA-4vjq-g8w9-c789](vercel-ghsa-4vjq-g8w9-c789.md) | Vercel | 2026-12-17 | medium | auth bypass | Authentication bypass in Next.js Proxy root route protection |
| [CVE-2026-145190, GHSA-5q7j-cp69-5qqr](wiki-js-cve-2026-145190.md) | Wiki.js | 2026-12-04 | medium | case-varied path authorization bypass | Wiki.js checks page rules case-sensitively before lower-casing the path, so a move to HR/Announcement lands… |
| [CVE-2026-145192, GHSA-m338-9768-373h](wiki-js-cve-2026-145192.md) | Wiki.js | 2026-12-04 | medium | case-varied path authorization bypass | Wiki.js normalises page paths after the case-sensitive write:pages check, so case-varied paths create pages… |
| [CVE-2026-42565](workos-authkit-session-cve-2026-42565.md) | WorkOS AuthKit (@workos/authkit-session) | 2026-05-11 | medium | open redirect in OAuth callback | AuthKit's handleCallback returned an attacker-influenced returnPathname from the OAuth state without checking… |
| [CVE-2026-140411, GHSA-fphg-99ff-7qrp](zitadel-cve-2026-140411.md) | Zitadel | 2026-11-13 | medium | login CSRF / session swapping | Login V2: external IdP sign-in callback not bound to the initiating browser (login CSRF / session swapping) |
| [CVE-2026-55669, GHSA-g5h5-m4hm-xjrr](zitadel-cve-2026-55669.md) | Zitadel | 2026-06-17 | medium | token validation (missing aud) | Missing Token Audience Validation (`aud`) in JWT IdP Provider |
| [CVE-2026-56665, GHSA-v77h-2w3m-94hx](zitadel-cve-2026-56665.md) | Zitadel | 2026-06-22 | medium | token validation (missing exp) | Missing Token Expiration (`exp`) Validation in JWT IdP Provider |
| [CVE-2026-56666, GHSA-992q-9gwp-7r79](zitadel-cve-2026-56666.md) | Zitadel | 2026-06-22 | medium | account takeover (email auto-link) | Auto-linking by email: IdP-side email verification is not checked |
| [GHSA-865q-jmwq-g7g3](agentgateway-ghsa-865q-jmwq-g7g3.md) | agentgateway | 2026-12-01 | low | request smuggling via h2c upgrade | agentgateway forwarded Upgrade: h2c to backends, so a non-compliant backend could turn the connection into a… |
| [CVE-2025-69224, GHSA-69f9-5gxw-wvc2](aiohttp-cve-2025-69224.md) | aiohttp | 2026-01-05 | low | request smuggling (Unicode header processing) | AIOHTTP's unicode processing of header values could cause parsing discrepancies |
| [CVE-2026-34520, GHSA-63hf-3vf5-4wqf](aiohttp-cve-2026-34520.md) | aiohttp | 2026-04-01 | low | header injection (control characters) | AIOHTTP's C parser (llhttp) accepts null bytes and control characters in response header values - header inje… |
| [CVE-2026-124719](apisix-cve-2026-124719.md) | Apache APISIX | 2026-11-13 | low | identity spoofing (header collision) | In openapi-to-mcp, a caller could override a route-configured identity header when the OpenAPI document decla… |
| [CVE-2026-44915](apisix-cve-2026-44915.md) | Apache APISIX | 2026-06-19 | low | open redirect | cas-auth open redirect via an unsanitized cookie value, usable for phishing and credential theft |
| [CVE-2026-48895](apisix-cve-2026-48895.md) | Apache APISIX | 2026-06-19 | low | open redirect (Host header) | cas-auth built the CAS service URL from client headers, enabling open redirect and session token exposure |
| [CVE-2026-49871](apisix-cve-2026-49871.md) | Apache APISIX | 2026-06-19 | low | login CSRF | cas-auth login CSRF lets an attacker sign a victim in as the attacker |
| [CVE-2026-94220](apisix-cve-2026-94220.md) | Apache APISIX | 2026-10-01 | low | login CSRF / session fixation | feishu-auth and dingtalk-auth login CSRF could establish a victim session under the attacker identity |
| [CVE-2026-114737, GHSA-x34h-946r-fv4v](apache-shiro-cve-2026-114737.md) | Apache Shiro | 2026-11-16 | low | case sensitivity differential | Incomplete fix: a manually created ShiroFilterFactoryBean still matches paths case-sensitively. |
| [CVE-2026-67334, GHSA-2vg6-77g8-24mp](better-auth-cve-2026-67334.md) | Better Auth | 2026-07-07 | low | authentication / authorization logic | Better Auth: Stale sessions persist after user deletion across admin, anonymous, and SCIM flows |
| [GHSA-qpp5-c9f6-ph52](bunkerweb-web-ui-ghsa-qpp5-c9f6-ph52.md) | BunkerWeb web UI | 2026-11-09 | low | path suffix match for authorisation | BunkerWeb's web UI classified POST requests as read-only by path suffix, so a reader passed the check on a c… |
| [CVE-2026-55458, GHSA-8qx7-j2v2-x6q5](caddy-cve-2026-55458.md) | Caddy | 2026-10-13 | low | hop-by-hop headers leaked on 101 upgrade | Caddy stripped hop-by-hop headers from normal responses but not from 101 Switching Protocols responses |
| [CVE-2026-44546, GHSA-xh68-hfp5-5x5m](daphne-cve-2026-44546.md) | daphne | 2026-06-03 | low | header smuggling (parser differential) | daphne: WebSocket handshake header smuggling through autobahn splitlines() mishandling of non-standard line s… |
| [GHSA-mmpm-xfx6-v8p7](elysia-ghsa-mmpm-xfx6-v8p7.md) | Elysia | 2026-11-24 | low | auth bypass | Unauthenticated request-data prototype hijack in compiled route handlers (context forging + schema validation… |
| [CVE-2026-117499, GHSA-2hw7-jxfh-4rm3](fastify-session-cve-2026-117499.md) | Fastify (@fastify/session) | 2026-10-27 | low | authentication / authorization logic | @fastify/session vulnerable to session revocation bypass via a logout race condition |
| [CVE-2026-47360](httpd-cve-2026-47360.md) | httpd | 2026-10-01 | low | information disclosure (session cookie forwarded to backend) | mod_session_cookie may still forward the session cookie to the backend when SessionCookieRemove changes acros… |
| [CVE-2026-24513, GHSA-4g2f-xcph-2335](ingress-nginx-cve-2026-24513.md) | ingress-nginx (Kubernetes) | 2026-02-04 | low | auth bypass (fail-open) | auth-url protection bypass with a broken custom-errors backend (ingress-nginx (Kubernetes)) |
| [GHSA-x8cg-3c8h-gw55](kanidm-ghsa-x8cg-3c8h-gw55.md) | Kanidm | 2026-05-27 | low | account takeover | kanidm's OAuth2 trust login did not check the upstream subject matched the account the login was started for |
| [CVE-2026-0976, GHSA-v897-pv23-r8cw](keycloak-cve-2026-0976.md) | Keycloak | 2026-01-15 | low | auth bypass | Keycloak honours ;matrix parameters in path segments, letting requests slip past proxy path filters. |
| [CVE-2026-1035, GHSA-m2w5-7xhv-w6fh](keycloak-cve-2026-1035.md) | Keycloak | 2026-01-21 | low | race condition | Keycloak checked and updated refresh token use non-atomically, so concurrent refreshes beat single-use rotati… |
| [GHSA-wcvh-g65p-v576](mod_auth_openidc-ghsa-wcvh-g65p-v576.md) | mod_auth_openidc | 2026-07-28 | low | JWT validation (missing audience/issuer check) | mod_auth_openidc: OAuth 2.0 RS: local JWT Access Token skips audience validation when using 'Require valid-us… |
| [CVE-2026-58044](nodejs-cve-2026-58044.md) | Node.js | 2026-07-29 | low | request smuggling / response desync | HTTP parser header truncation can enable request smuggling |
| [GHSA-2fxj-c3j7-rr69](nuxt-ghsa-2fxj-c3j7-rr69.md) | Nuxt | 2026-10-27 | low | auth bypass | Server island endpoint does not apply `redirect` route rules to `.server.vue` pages |
| [CVE-2026-50052, VSV00019](varnish-cve-2026-50052.md) | Varnish Cache / Vinyl Cache | 2026-05-18 | low | request smuggling (HTTP/2 to HTTP/1 desync) | An HTTP/2 request parsing flaw in Varnish/Vinyl let clients inject invalid header lines and desync backend HT… |
| [CVE-2026-145493](authjs-cve-2026-145493.md) | Auth.js / next-auth | 2026-12-05 | unknown | auth bypass | next-auth 4.x withAuth middleware skips session checks for paths that merely start with its own page prefixes |
| [bonita-badbonita-blackhat-2026](bonita-bpm-bonita-badbonita-blackhat-2026.md) | Bonita BPM | 2026-08-05 | unknown | semicolon path parameter bypass | Novee's Black Hat 2026 write-up shows Bonita's auth filter reading ..; as a literal segment while Tomcat res… |
| [RUSTSEC-2026-0543](chrono-rustsec-2026-0543.md) | chrono | 2026-09-14 | unknown | unmaintained crate (informational) | RustSec marks chrono as unmaintained (all versions); locked chrono 0.4.46 is pulled in by object_store |
| [cloudflare-access-temporary-auth-approval-bypass](cloudflare-access-temporary-auth-approval-bypass.md) | Cloudflare Access (Temporary Auth approvals) | 2026-04-06 | unknown | self-XSS + cookie tossing + CSRF chain | A researcher chained a self-XSS in the SAML ACS setup, cookie tossing and a predictable anti-CSRF token to ap… |
| [cloudflare-acme-path-waf-bypass](cloudflare-waf-acme-path-waf-bypass.md) | Cloudflare WAF / edge (ACME HTTP-01 handling) | 2026-01-19 | unknown | security control bypass via special path | Requests to the ACME challenge path skipped customer WAF rules and reached the origin when the token belonged… |
| [VULN-141859](cloudflared-vuln-141859.md) | cloudflared | 2026-10-05 | unknown | auth bypass | cloudflared selected ingress and Access rules on the raw path, so dot segments could reach a protected path t… |
| [VULN-170057](cloudflared-vuln-170057.md) | cloudflared | 2026-11-12 | unknown | auth bypass | cloudflared path normalisation for ingress rules ignored semicolon matrix parameters, so /public/.;x/../admin… |
| [fusionauth-1-69-0-authorization-code-reuse](fusionauth-1-69-0-authorization-code-reuse.md) | fusionauth | 2026-08-18 | unknown | auth bypass | FusionAuth 1.69.0 fixed an issue where an OAuth authorization code could be redeemed more than once in limite… |
| [fusionauth-1-72-0-idp-token-validation](fusionauth-1-72-0-idp-token-validation.md) | fusionauth | 2026-12-08 | unknown | auth bypass | FusionAuth accepted Google id_tokens with a missing or wrong aud and Twitch or Epic tokens issued to other cl… |
| [google-oauth-device-code-flow-hijack](google-identity-oauth-device-code-hijack.md) | Google Identity (OAuth 2.0 device authorization grant) | 2026-07-15 | unknown | OAuth confused deputy / account takeover | Google did not bind client_id and scope to the device_code and let the sign-in session move between browsers,… |
| [CVE-2026-134820, CVE-2026-134820](gunicorn-cve-2026-134820.md) | gunicorn | 2026-11-22 | unknown | request smuggling | Gunicorn 25.2.0 before 27.0.0 HTTP request smuggling via ASGI Python parser |
| [draft-ietf-oauth-security-topics-update-03](research-oauth-security-bcp-update-03.md) | IETF OAuth WG: Updates to OAuth 2.0 Security BCP (RFC 9700) | 2026-07-06 | unknown | OAuth protocol attacks (audience injection, COAT, CORF, session fixation, shared consent) | Draft BCP update adds audience injection, cross-toolkit account takeover (COAT/CORF), cross-user session fixa… |
| [CVE-2026-155626](netlify-cve-2026-155626.md) | Netlify (GoTrue) | 2026-12-18 | unknown | account pre-hijacking | GoTrue confirms an attacker-pre-registered account on OAuth/SAML login without clearing the attacker's passwo… |
| [TS-2026-018](tailscale-ts-2026-018.md) | Tailscale | 2026-11-12 | unknown | auth bypass | Kubernetes API proxy fell back to client X-Forwarded-For when peer lookup failed allowing node impersonation |
| [teleport-18-9-2-aws-x-forwarded-host-ssrf](teleport-18-9-2-aws-x-forwarded-host-ssrf.md) | teleport | 2026-06-26 | unknown | SSRF | Teleport AWS app access trusted a client X-Forwarded-Host header, letting a crafted value send IAM-signed AWS… |
| [acme-http-01-reflected-xss-2018](acme-http-01-responders-acme-http-01-reflected-xss-2018.md) | ACME HTTP-01 responders (hosting providers, stateless responders) | 2018-09-04 | unknown | reflected XSS, content sniffing, stateless challenge responder | Hosting providers answered /.well-known/acme-challenge/KEY1 with KEY1.KEY2 for any KEY1, which reflected atta… |
| [acme-rfc8555-pem-chain-key-substitution](acme-protocol-acme-rfc8555-pem-chain-key-substitution.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | malicious CA response, key replacement | RFC 8555 section 11.4 warns that a malicious ACME server can put a private key in the PEM certificate respons… |
| [acme-rfc8555-token-entropy-naive-responder](acme-protocol-acme-rfc8555-token-entropy-naive-responder.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | challenge response reuse, stateless responder | RFC 8555 section 11.3 requires 128 bits of entropy in the token so a client cannot influence it and so a resp… |
| [acmetool-issue-157](acmetool-issue-157.md) | acmetool (hlandau/acme) | 2016-04-12 | unknown | unbounded response body read (memory exhaustion) | acmetool's OCSP checking had the same unbounded ioutil.ReadAll on an HTTP response body as lego issue 56. |
| [CVE-2025-55753](apache-mod-md-cve-2025-55753.md) | Apache mod_md | 2025-12-05 | high | integer overflow in the renewal backoff | After about 30 days of failed renewals the mod_md backoff timer overflowed to 0 and renewal was retried witho… |
| [certbot-nginx-redirect-host-header-2018](certbot-nginx-redirect-host-header-2018.md) | certbot (nginx plugin) | 2018-01-26 | unknown | redirect built from the Host header (cache poisoning) | The HTTP to HTTPS redirect that the nginx plugin wrote used $host, so a request with a forged Host header was… |
| [CVE-2021-39242](haproxy-cve-2021-39242.md) | HAProxy | 2021-08-17 | unknown | Host and :authority mismatch | A mismatch between Host and authority is mishandled, leading to an attacker-controlled HTTP Host header. |
| [hsts-absent-first-request-interception](http-strict-transport-security-hsts-absent-first-request-interception.md) | HTTP Strict Transport Security | unknown | unknown | plain-HTTP downgrade (SSL stripping) | A valid certificate does not protect a visitor whose first request goes over plain HTTP: a network attacker c… |
| [lego-issue-56](lego-issue-56.md) | lego (xenolf/lego) | 2015-12-18 | unknown | unbounded response body read (memory exhaustion) | GetOCSPForCert read the issuer certificate response with ioutil.ReadAll, so a network attacker could exhaust … |
| [letsencrypt-zombie-clients-rate-limits-2025](let-s-encrypt-letsencrypt-zombie-clients-rate-limits-2025.md) | Let's Encrypt / Boulder | 2025-01-30 | unknown | rate limiting, misbehaving clients | About half of all order attempts at Let's Encrypt came from clients that almost never succeeded, so the CA no… |
| [GHSA-7cq8-3jwj-3pcf](linkerd-ghsa-7cq8-3jwj-3pcf.md) | Linkerd | 2026-09-28 | high | case-sensitive host matching | HTTP route hostname matching is case-sensitive at runtime, so a mixed-case Host header misses a hostname-spec… |
| [CVE-2024-52003](traefik-cve-2024-52003.md) | Traefik | 2024-11-29 | low | open redirect from client-supplied forwarded header | A client-supplied X-Forwarded-Prefix header makes the dashboard redirect to an absolute URL. |

## All findings by category

- [Identity-aware proxies and identity providers](#identity-aware-proxies-and-identity-providers) (600)
- [MCP proxies and gateways](#mcp-proxies-and-gateways) (287)
- [MCP SDKs, OAuth servers and JWT/JOSE/SAML libraries](#mcp-sdks-oauth-servers-and-jwtjosesaml-libraries) (213)
- [Reverse proxies and web servers](#reverse-proxies-and-web-servers) (456)
- [Python web stack](#python-web-stack) (225)
- [JavaScript web stack](#javascript-web-stack) (771)
- [HTTP libraries and runtimes (Rust, Go, Java, .NET)](#http-libraries-and-runtimes-rust-go-java-net) (325)
- [Crates in nauth's Cargo.lock](#crates-in-nauths-cargolock) (49)
- [Commercial and closed-source products](#commercial-and-closed-source-products) (199)
- [Cross-cutting research](#cross-cutting-research) (30)
- [ACME, certificate authorities and TLS termination](#acme-certificate-authorities-and-tls-termination) (193)
- [Path matching and access rules](#path-matching-and-access-rules) (292)

### Identity-aware proxies and identity providers

600 findings: Authelia, authentik, oauth2-proxy, Pomerium, Pangolin, Keycloak, Zitadel, Logto, Casdoor, SuperTokens, Teleport, Tailscale, Cloudflare tunnel and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-47203, GHSA-hjj4-hfjm-fmrj](authelia-cve-2026-47203.md) | Authelia | 2026-05-26 | medium | low | Authelia passed the Basic auth username to its regulation (ban) system without… |
| [CVE-2026-33525, GHSA-gmfg-3v4q-9qr4](authelia-cve-2026-33525.md) | Authelia | 2026-03-21 | low | low | Authelia 4.39.15 rendered the language cookie value into its login page HTML wi… |
| [CVE-2026-48794, GHSA-j748-h363-wqj8](authelia-cve-2026-48794.md) | Authelia | 2026-05-26 | low | low | Authelia did not canonicalise host name case in an edge case, so a request with… |
| [GHSA-55mc-jpww-xm3p](authentik-ghsa-55mc-jpww-xm3p.md) | authentik | 2026-11-25 | critical | high | In authentik nginx forward-auth mode, nginx and the outpost resolved paths diff… |
| [GHSA-hp5v-fgcf-jhrh](authentik-ghsa-hp5v-fgcf-jhrh.md) | authentik | 2026-11-25 | critical | high | authentik forwarded hop-by-hop headers so one request could be parsed as two, a… |
| [CVE-2026-25748, GHSA-fj56-5763-j8pp](authentik-cve-2026-25748.md) | authentik | 2026-02-12 | high | high | A malformed authentik session cookie made forward-auth with Traefik or Caddy pa… |
| [GHSA-5wcc-hf24-rf5h](authentik-ghsa-5wcc-hf24-rf5h.md) | authentik | 2026-05-12 | high | high | authentik nginx forward-auth trusted a client-supplied X-Original-URI header, s… |
| [GHSA-j3px-vjgh-6p6f](authentik-ghsa-j3px-vjgh-6p6f.md) | authentik | 2026-11-25 | high | high | authentik proxy providers matched Unauthenticated Paths without normalising the… |
| [CVE-2026-42849, GHSA-pgff-5mx8-fqj3](authentik-cve-2026-42849.md) | authentik | 2026-05-12 | critical | medium | The authentik Simple Flow Executor used jQuery without sanitising, so redirect_… |
| [GHSA-jw8g-8f5p-9pwm](authentik-ghsa-jw8g-8f5p-9pwm.md) | authentik | 2026-11-25 | critical | medium | When a policy errored (e.g. database disk full), authentik skipped the policy-g… |
| [CVE-2026-72534](authentik-cve-2026-72534.md) | authentik | 2026-08-11 | high | medium | A source-scoped authentik SCIM token could provision a group with the same name… |
| [CVE-2026-72537](authentik-cve-2026-72537.md) | authentik | 2026-08-11 | high | medium | A source-scoped authentik SCIM token could provision a user matching an existin… |
| [GHSA-3wf5-rj6w-7527](authentik-ghsa-3wf5-rj6w-7527.md) | authentik | 2026-05-12 | high | medium | An authentik OAuth2 provider with no redirect URIs saved the first, unauthentic… |
| [GHSA-6v2c-352p-ghmw](authentik-ghsa-6v2c-352p-ghmw.md) | authentik | 2026-11-25 | high | medium | authentik matched JWTs from federated OIDC sources to existing users by the use… |
| [CVE-2026-41569, GHSA-995q-72cw-cfw3](authentik-cve-2026-41569.md) | authentik | 2026-05-12 | medium | medium | authentik validated the WS-Federation wreply URL with a string prefix check, so… |
| [CVE-2026-25227, GHSA-qvxx-mfm6-626f](authentik-cve-2026-25227.md) | authentik | 2026-02-12 | critical | low | authentik users with only view permission on property mappings or expression po… |
| [CVE-2026-49448, GHSA-xp7f-xjjx-gwm8](authentik-cve-2026-49448.md) | authentik | 2026-05-28 | critical | low | The authentik Source stage could be skipped by sending an empty POST, bypassing… |
| [CVE-2026-25922, GHSA-jh35-c4cc-wjm4](authentik-cve-2026-25922.md) | authentik | 2026-02-12 | high | low | authentik SAML sources that verified only the assertion signature could be fed… |
| [CVE-2026-40165, GHSA-9wj8-xv4r-qwrp](authentik-cve-2026-40165.md) | authentik | 2026-05-12 | high | low | An XML comment inside a signed SAML NameID made authentik read only the text be… |
| [CVE-2026-40166, GHSA-hhpc-rqgm-pxj4](authentik-cve-2026-40166.md) | authentik | 2026-05-12 | high | low | authentik returned confidential OAuth client secrets in the nested provider obj… |
| [CVE-2026-40172, GHSA-h6x7-hjjc-wjc9](authentik-cve-2026-40172.md) | authentik | 2026-05-12 | high | low | authentik users with change_user permission could add users to superuser groups… |
| [CVE-2026-47201, GHSA-c3m2-jqmq-pvp3](authentik-cve-2026-47201.md) | authentik | 2026-05-28 | high | low | authentik SAML Source ACS was vulnerable to XML Signature Wrapping, letting any… |
| [CVE-2026-49443, GHSA-wr38-7xg8-fqxr](authentik-cve-2026-49443.md) | authentik | 2026-05-28 | high | low | authentik allowed low-privilege users to change the linked user or group of a s… |
| [CVE-2026-54730, GHSA-3v9h-3hrm-29cx](authentik-cve-2026-54730.md) | authentik | 2026-07-15 | high | low | authentik enterprise Google Chrome device-trust stages advanced the flow withou… |
| [CVE-2026-57580, GHSA-35v6-hv2g-6992](authentik-cve-2026-57580.md) | authentik | 2026-07-15 | high | low | An XML comment in a signed SAML NameID truncated the matched value in authentik… |
| [CVE-2026-61574, GHSA-rv9x-92g6-9cpf](authentik-cve-2026-61574.md) | authentik | 2026-07-15 | high | low | authentik RAC endpoint list exposed all endpoints and stored credentials to any… |
| [CVE-2026-94606, GHSA-qgqp-xh8r-v73r](authentik-cve-2026-94606.md) | authentik | 2026-09-09 | high | low | During authentik email authenticator setup the code recipient came from the req… |
| [CVE-2026-94609, GHSA-h6c5-mpvq-j4jc](authentik-cve-2026-94609.md) | authentik | 2026-09-09 | high | low | authentik delegated managers of a single group or user could grant superuser vi… |
| [CVE-2026-94611, GHSA-m9h4-7j9c-55x9](authentik-cve-2026-94611.md) | authentik | 2026-09-09 | high | low | Several authentik configuration objects returned their stored credentials throu… |
| [CVE-2026-94612, GHSA-cqj8-fxxf-9pg7](authentik-cve-2026-94612.md) | authentik | 2026-09-09 | high | low | authentik SAML sources accepted assertions issued for other service providers a… |
| [CVE-2026-94613, GHSA-cxwx-9x59-28qm](authentik-cve-2026-94613.md) | authentik | 2026-09-09 | high | low | A malformed SAML message from an unauthenticated client could crash the authent… |
| [GHSA-9r9v-255q-7ffr](authentik-ghsa-9r9v-255q-7ffr.md) | authentik | 2026-11-25 | high | low | A kubeconfig on an authentik Kubernetes outpost integration could make the serv… |
| [GHSA-g9hc-mm35-wh9v](authentik-ghsa-g9hc-mm35-wh9v.md) | authentik | 2026-11-25 | high | low | authentik SMS authenticator setup sent the one-time code to a phone number chos… |
| [GHSA-p8h5-jjx3-27hf](authentik-ghsa-p8h5-jjx3-27hf.md) | authentik | 2026-11-25 | high | low | Opening a sent email in the authentik event log executed any script contained i… |
| [GHSA-pcqx-8jx6-68x4](authentik-ghsa-pcqx-8jx6-68x4.md) | authentik | 2026-11-25 | high | low | authentik inflated SAML messages from any client without a size limit, so small… |
| [GHSA-pvq8-8pj6-m4r4](authentik-ghsa-pvq8-8pj6-m4r4.md) | authentik | 2026-11-25 | high | low | Clicking a link in an authentik notification executed script embedded in the li… |
| [CVE-2026-41577, GHSA-4v4x-x5pr-8gp2](authentik-cve-2026-41577.md) | authentik | 2026-05-12 | medium | low | authentik SAML sources ignored NotBefore, NotOnOrAfter and AudienceRestriction,… |
| [CVE-2026-55106, GHSA-h8ff-c3h7-2gf8](authentik-cve-2026-55106.md) | authentik | 2026-07-15 | medium | low | An authentik LDAP Source diagnostic API action skipped the permission filter, l… |
| [GHSA-4x4c-384x-386f](authentik-ghsa-4x4c-384x-386f.md) | authentik | 2026-11-25 | medium | low | Testing an authentik webhook notification transport returned the target server… |
| [GHSA-hmrg-vpp4-gj88](authentik-ghsa-hmrg-vpp4-gj88.md) | authentik | 2026-07-15 | medium | low | authentik Shared Signals Framework checked permission only when creating a stre… |
| [CVE-2026-9092](casdoor-cve-2026-9092.md) | Casdoor | 2026-05-28 | critical | high | Casdoor matched upstream identities to local users by email without checking em… |
| [CVE-2026-9097, GHSA-339w-3hqm-9pjc](casdoor-cve-2026-9097.md) | Casdoor | 2026-05-28 | critical | medium | Casdoor token exchange accepted revoked JWTs because it never checked the token… |
| [CVE-2026-9098, GHSA-mfvp-7p3v-x9mh](casdoor-cve-2026-9098.md) | Casdoor | 2026-05-28 | critical | medium | Casdoor accepted unsolicited SAML responses at /api/acs with no link to an Auth… |
| [CVE-2026-5467, GHSA-mj24-pqx2-6788](casdoor-cve-2026-5467.md) | Casdoor | 2026-04-03 | low | medium | Casdoor OAuth authorization handler allowed an open redirect through the redire… |
| [CVE-2026-9090, GHSA-fwgq-j9r9-qjgr](casdoor-cve-2026-9090.md) | Casdoor | 2026-05-28 | critical | low | Casdoor verified SAML responses against the certificate embedded in the respons… |
| [CVE-2026-9093, GHSA-3w4h-g9f5-j84p](casdoor-cve-2026-9093.md) | Casdoor | 2026-05-28 | critical | low | Casdoor did not check the SAML AudienceRestriction, accepting assertions issued… |
| [CVE-2026-9094, GHSA-c9w5-qp6m-m395](casdoor-cve-2026-9094.md) | Casdoor | 2026-05-28 | critical | low | Casdoor token exchange accepted subject JWTs from another organization, allowin… |
| [CVE-2026-90942](casdoor-cve-2026-90942.md) | Casdoor | 2026-09-14 | critical | low | Casdoor's certificate endpoints returned the instance-wide JWT signing private… |
| [CVE-2026-91998](casdoor-cve-2026-91998.md) | Casdoor | 2026-09-15 | critical | low | Casdoor's /api/mcp endpoint gave any application's client credentials full user… |
| [CVE-2026-134830](casdoor-cve-2026-134830.md) | Casdoor | 2026-11-22 | high | low | Casdoor inflated DEFLATE-compressed SAML messages on its logout endpoint withou… |
| [CVE-2026-9095](casdoor-cve-2026-9095.md) | Casdoor | 2026-05-28 | high | low | Casdoor had no replay protection for SAML assertions, so a captured assertion c… |
| [CVE-2026-9096, GHSA-rgq2-93gj-ffxg](casdoor-cve-2026-9096.md) | Casdoor | 2026-05-28 | high | low | Casdoor ignored SAML NotBefore and NotOnOrAfter results, accepting expired asse… |
| [CVE-2026-105307](casdoor-cve-2026-105307.md) | Casdoor | 2026-10-05 | medium | low | Casdoor ApiFilter in routers/authz_filter.go could be manipulated to reach API… |
| [CVE-2026-108572](casdoor-cve-2026-108572.md) | Casdoor | 2026-10-11 | medium | low | Casdoor CAS proxy validation fetched the attacker-supplied pgtUrl server-side,… |
| [CVE-2026-5469, GHSA-p8c7-hjc4-gwf8](casdoor-cve-2026-5469.md) | Casdoor | 2026-04-03 | medium | low | Casdoor fetched attacker-chosen webhook URLs from the server, allowing server-s… |
| [CVE-2026-6815, GHSA-rmxx-v9rj-vpvg](casdoor-cve-2026-6815.md) | Casdoor | 2026-05-11 | medium | low | Admin-controlled file names in Casdoor's local file system storage provider all… |
| [CVE-2026-84423](casdoor-cve-2026-84423.md) | Casdoor | 2026-09-01 | medium | low | Casdoor's upload-resource API in controllers/resource.go could be called withou… |
| [CVE-2026-9091, GHSA-gv4m-v8c8-hr3g](casdoor-cve-2026-9091.md) | Casdoor | 2026-05-28 | medium | low | A Casdoor social-login binding path logged users in without running the MFA che… |
| [CVE-2026-5468, GHSA-w799-7525-rpr6](casdoor-cve-2026-5468.md) | Casdoor | 2026-04-03 | low | low | Casdoor rendered application formCss, formCssMobile and formSideHtml through da… |
| [cloudflare-2026-01-acme-path-waf-bypass](cloudflare-2026-01-acme-path-waf-bypass.md) | cloudflare | 2026-01-19 | unknown | medium | Requests to /.well-known/acme-challenge/ with a token from another zone made Cl… |
| [VULN-141859](cloudflared-vuln-141859.md) | cloudflared | 2026-10-05 | unknown | high | cloudflared selected ingress and Access rules on the raw path, so dot segments… |
| [VULN-170057](cloudflared-vuln-170057.md) | cloudflared | 2026-11-12 | unknown | high | cloudflared path normalisation for ingress rules ignored semicolon matrix param… |
| [VULN-176088](cloudflared-vuln-176088.md) | cloudflared | 2026-10-26 | unknown | medium | cloudflared mounted all of Go http.DefaultServeMux under /debug/ on its metrics… |
| [VULN-118896, VULN-143514](cloudflared-vuln-118896.md) | cloudflared | 2026-07-15 | unknown | low | cloudflared service install put the tunnel token on the --token command line, s… |
| [GHSA-7qjx-gp9h-65qj](dex-ghsa-7qjx-gp9h-65qj.md) | Dex | 2026-05-20 | high | low | Dex's token-exchange handler skipped the per-client AllowedConnectors check enf… |
| [fusionauth-1-69-0-authorization-code-reuse](fusionauth-1-69-0-authorization-code-reuse.md) | fusionauth | 2026-08-18 | unknown | high | FusionAuth 1.69.0 fixed an issue where an OAuth authorization code could be red… |
| [fusionauth-1-72-0-idp-token-validation](fusionauth-1-72-0-idp-token-validation.md) | fusionauth | 2026-12-08 | unknown | high | FusionAuth accepted Google id_tokens with a missing or wrong aud and Twitch or… |
| [fusionauth-1-67-1-refresh-token-dos](fusionauth-1-67-1-refresh-token-dos.md) | fusionauth | 2026-06-08 | unknown | medium | FusionAuth let refresh tokens pile up without limit for a user, eventually caus… |
| [fusionauth-1-71-0-security-fixes](fusionauth-1-71-0-security-fixes.md) | fusionauth | 2026-11-17 | unknown | medium | FusionAuth 1.71.0 fixed device grant client authentication and user_code approv… |
| [fusionauth-1-72-0-security-fixes](fusionauth-1-72-0-security-fixes.md) | fusionauth | 2026-12-08 | unknown | medium | FusionAuth 1.72.0 fixed XSS on hosted logout pages, an API key copy that skippe… |
| [fusionauth-1-69-2-account-takeover](fusionauth-1-69-2-account-takeover.md) | fusionauth | 2026-09-14 | critical | low | FusionAuth 1.69.2 fixed a critical, undisclosed security issue that could resul… |
| [fusionauth-1-65-0-security-fixes](fusionauth-1-65-0-security-fixes.md) | fusionauth | 2026-04-30 | unknown | low | FusionAuth 1.65.0 fixed tenant-scoped API key overreach, hidden global keys, a… |
| [fusionauth-1-66-0-webhook-tenant-api-keys](fusionauth-1-66-0-webhook-tenant-api-keys.md) | fusionauth | 2026-05-05 | unknown | low | FusionAuth webhook APIs accepted tenant-scoped API keys although webhooks affec… |
| [fusionauth-1-69-0-security-fixes](fusionauth-1-69-0-security-fixes.md) | fusionauth | 2026-08-18 | unknown | low | FusionAuth 1.69.0 restricted which keys verify JWTs and SAML, and fixed a theme… |
| [fusionauth-1-69-4-security-fixes](fusionauth-1-69-4-security-fixes.md) | fusionauth | 2026-10-14 | unknown | low | FusionAuth 1.69.4 fixed several undisclosed vulnerabilities that could lead to… |
| [fusionauth-1-70-0-security-fixes](fusionauth-1-70-0-security-fixes.md) | fusionauth | 2026-10-28 | unknown | low | FusionAuth 1.70.0 fixed a large number of unspecified security issues in SAML,… |
| [fusionauth-1-71-1-jvm-base64-intrinsics](fusionauth-1-71-1-jvm-base64-intrinsics.md) | fusionauth | 2026-11-19 | unknown | low | FusionAuth 1.71.1 disabled JVM Base64 intrinsics on x86-64 to mitigate a Java r… |
| [CVE-2026-155626](gotrue-cve-2026-155626.md) | GoTrue (netlify/gotrue) | 2026-12-18 | high | medium | GoTrue confirmed pre-registered accounts on external login without clearing the… |
| [CVE-2026-155627](gotrue-cve-2026-155627.md) | GoTrue (netlify/gotrue) | 2026-12-18 | high | low | GoTrue audience-scoped admins could read, edit or delete users of other audienc… |
| [CVE-2026-155628](gotrue-cve-2026-155628.md) | GoTrue (netlify/gotrue) | 2026-12-18 | medium | low | GoTrue's admin audit log endpoint returned entries for all audiences to audienc… |
| [CVE-2026-7776, GHSA-7x9r-wcgg-w86f](boundary-cve-2026-7776.md) | HashiCorp Boundary | 2026-05-05 | high | medium | Boundary workers blocked while an unauthenticated client stalled sending its ce… |
| [CVE-2026-13303](boundary-cve-2026-13303.md) | HashiCorp Boundary | 2026-10-29 | high | low | An authenticated Boundary user able to manage Vault credential stores could mak… |
| [CVE-2026-19194, HCSEC-2026-60](hashicorp-cap-cve-2026-19194.md) | hashicorp-cap (used by Boundary and Vault) | 2026-11-13 | medium | medium | HashiCorp cap/jwt could read registered claims differently when validating and… |
| [GHSA-ghcc-479c-r5fh](janssen-ghsa-ghcc-479c-r5fh.md) | Janssen Project | 2026-09-07 | high | medium | Janssen Config API kept honouring access tokens after the user's admin role was… |
| [CVE-2026-77291, GHSA-vxgw-mxhf-2m6f](janssen-cve-2026-77291.md) | Janssen Project | 2026-07-10 | critical | low | Janssen inserted the logout state parameter into an inline script, allowing ref… |
| [CVE-2026-77290, GHSA-9qw4-gwgf-3q27](janssen-cve-2026-77290.md) | Janssen Project | 2026-07-10 | high | low | Janssen fetched the client-supplied sector_identifier_uri during dynamic client… |
| [GHSA-jfvw-g6vg-jqvf](janssen-ghsa-jfvw-g6vg-jqvf.md) | Janssen Project | 2026-11-02 | high | low | Incomplete fix: Janssen Config API's JWT branch still skipped the external auth… |
| [GHSA-jxm6-79pf-q98c](janssen-ghsa-jxm6-79pf-q98c.md) | Janssen Project | 2026-09-07 | high | low | Janssen Config API let low-privileged users read other users' profiles and chan… |
| [GHSA-pcjv-8942-54r3](janssen-ghsa-pcjv-8942-54r3.md) | Janssen Project | 2026-09-07 | high | low | Janssen Config API called its external authorization script but ignored the res… |
| [GHSA-qp5x-j6fp-gwmw](janssen-ghsa-qp5x-j6fp-gwmw.md) | Janssen Project | 2026-07-30 | high | low | Janssen Agama download endpoint fetched any URL, including file://, for a read-… |
| [GHSA-r4cv-3m8p-43j8](janssen-ghsa-r4cv-3m8p-43j8.md) | Janssen Project | 2026-07-30 | high | low | Janssen's private-address filter missed IPv6 NAT64, 6to4 and Teredo forms that… |
| [GHSA-x5hm-3p7q-j79x](janssen-ghsa-x5hm-3p7q-j79x.md) | Janssen Project | 2026-07-30 | high | low | Janssen Config API wrote uploaded assets to a path built from an unsanitised fi… |
| [CVE-2026-45795, GHSA-r3gj-4pj2-9j3j](janssen-cve-2026-45795.md) | Janssen Project | 2026-05-13 | medium | low | Janssen accepted encrypted but unsigned JWE request objects, bypassing forceSig… |
| [CVE-2026-77292, GHSA-8gmm-83qv-w67g](janssen-cve-2026-77292.md) | Janssen Project | 2026-07-10 | medium | low | Janssen's consent page fetched request_uri without the validation applied by th… |
| [CVE-2026-77416, GHSA-4c5w-cgpc-9h7m](janssen-cve-2026-77416.md) | Janssen Project | 2026-07-30 | medium | low | Janssen's DCR validator fetched sector_identifier_uri for any host, and even wh… |
| [GHSA-x8cg-3c8h-gw55](kanidm-ghsa-x8cg-3c8h-gw55.md) | Kanidm | 2026-05-27 | low | high | kanidm's OAuth2 trust login did not check the upstream subject matched the acco… |
| [CVE-2026-46689, GHSA-r5fr-9gmv-jggh](kanidm-cve-2026-46689.md) | Kanidm | 2026-04-30 | high | medium | Deeply nested SCIM filter parentheses overflowed kanidm's stack and aborted the… |
| [GHSA-2pm5-6m23-h692](kanidm-ghsa-2pm5-6m23-h692.md) | Kanidm | 2026-08-02 | high | medium | kanidm's SCIM filter depth limit ran after recursion, so nested parentheses sti… |
| [GHSA-84jc-3hj2-hwc7](kanidm-ghsa-84jc-3hj2-hwc7.md) | Kanidm | 2026-04-30 | medium | medium | kanidm validated uploaded images before checking authorization, exposing a pani… |
| [GHSA-53hj-r94p-8c8f](kanidm-ghsa-53hj-r94p-8c8f.md) | Kanidm | 2026-04-30 | low | medium | kanidm compared OAuth2 client secrets with ordinary string equality, leaking ti… |
| [GHSA-hh34-7jqq-3f73](kanidm-ghsa-hh34-7jqq-3f73.md) | Kanidm | 2026-06-23 | low | medium | An OAuch scan of kanidm flagged reusable authorization codes, short PKCE verifi… |
| [GHSA-xxwr-vvr3-2g9f](kanidm-ghsa-xxwr-vvr3-2g9f.md) | Kanidm | 2026-05-14 | critical | low | kanidm's access check treated a Modify::Set-only request as touching no attribu… |
| [GHSA-qcrp-p3rq-pffr](kanidm-ghsa-qcrp-p3rq-pffr.md) | Kanidm | 2026-06-23 | high | low | A deeply nested LDAP filter overflowed kanidm's BER decoder stack and aborted t… |
| [GHSA-gpxg-fx2g-qxj2](kanidm-ghsa-gpxg-fx2g-qxj2.md) | Kanidm | 2026-04-30 | medium | low | A displayname containing a closing script tag broke out of kanidm's passkey enr… |
| [GHSA-j4gj-f54h-56j5](kanidm-ghsa-j4gj-f54h-56j5.md) | Kanidm | 2026-05-27 | low | low | kanidm's Python FreeRADIUS module logged RADIUS passwords, returned secrets and… |
| [CVE-2026-15573, GHSA-2888-g6qc-w4mj](keycloak-cve-2026-15573.md) | Keycloak | 2026-08-06 | high | high | PathMatcher compared unnormalised URIs, so trailing slashes or matrix parameter… |
| [CVE-2026-3872, GHSA-cjm2-j6cm-6p6m](keycloak-cve-2026-3872.md) | Keycloak | 2026-04-02 | high | high | Wildcard redirect URI matching could be escaped with a ..;/ segment, letting an… |
| [CVE-2026-4282, GHSA-hj93-h7pg-fh6v](keycloak-cve-2026-4282.md) | Keycloak | 2026-04-02 | high | high | SingleUseObjectProvider lacked type and namespace separation, letting unauthent… |
| [CVE-2026-74909](keycloak-cve-2026-74909.md) | Keycloak | 2026-09-16 | high | high | Policy enforcer did not normalise percent-encoded semicolons and dot segments,… |
| [CVE-2026-7504, GHSA-rp95-xpg9-c2cq](keycloak-cve-2026-7504.md) | Keycloak | 2026-05-19 | high | high | Redirect URI with several @ signs in userinfo defeated host parsing and fell ba… |
| [CVE-2026-7507, GHSA-hf67-5vvq-fm3r](keycloak-cve-2026-7507.md) | Keycloak | 2026-05-19 | high | high | login-actions restart endpoint lacked CSRF and cookie-ownership checks, letting… |
| [CVE-2026-97175](keycloak-cve-2026-97175.md) | Keycloak | 2026-11-05 | high | high | Keycloak idp-auto-link authenticator linked brokered identities to local accoun… |
| [CVE-2026-9800, GHSA-f5p5-6xmx-p252](keycloak-cve-2026-9800.md) | Keycloak | 2026-06-26 | high | high | Keycloak Policy Enforcer skipped all authorisation when the access-denied page… |
| [CVE-2026-0976, GHSA-v897-pv23-r8cw](keycloak-cve-2026-0976.md) | Keycloak | 2026-01-15 | low | high | Keycloak honours ;matrix parameters in path segments, letting requests slip pas… |
| [CVE-2026-1035, GHSA-m2w5-7xhv-w6fh](keycloak-cve-2026-1035.md) | Keycloak | 2026-01-21 | low | high | Keycloak checked and updated refresh token use non-atomically, so concurrent re… |
| [CVE-2026-127227, GHSA-rhfc-r2wr-85hh](keycloak-cve-2026-127227.md) | Keycloak | 2026-12-15 | critical | medium | Keycloak recorded broker login completion without the user, letting a brokered… |
| [CVE-2026-103112](keycloak-cve-2026-103112.md) | Keycloak | 2026-11-05 | high | medium | A race between the normal login and reset-credentials paths let an attacker bin… |
| [CVE-2026-110932](keycloak-cve-2026-110932.md) | Keycloak | 2026-11-05 | high | medium | Unauthenticated requests with invented theme names filled Keycloak's on-disk gz… |
| [CVE-2026-112206](keycloak-cve-2026-112206.md) | Keycloak | 2026-12-15 | high | medium | Keycloak's PAR endpoint cached whole raw request bodies for 31 minutes, letting… |
| [CVE-2026-11800, GHSA-j97h-3f8r-mrjr](keycloak-cve-2026-11800.md) | Keycloak | 2026-06-26 | high | medium | JWT algorithm confusion in Keycloak's JWT authorization grant let clients forge… |
| [CVE-2026-133434](keycloak-cve-2026-133434.md) | Keycloak | 2026-12-15 | high | medium | Client registration endpoints used a separate token check that ignored revocati… |
| [CVE-2026-16102, GHSA-95cx-vmr5-3cmr](keycloak-cve-2026-16102.md) | Keycloak | 2026-08-06 | high | medium | The default dynamic client registration policy let protocol mappers write into… |
| [CVE-2026-4634, GHSA-h4wv-g838-66g3](keycloak-cve-2026-4634.md) | Keycloak | 2026-04-02 | high | medium | An unauthenticated POST with a huge scope parameter to the token endpoint consu… |
| [CVE-2026-7571, GHSA-hq3p-w4xv-x7vp](keycloak-cve-2026-7571.md) | Keycloak | 2026-05-19 | high | medium | Manipulating client data during session restart let a user get an access token… |
| [CVE-2026-79651](keycloak-cve-2026-79651.md) | Keycloak | 2026-09-16 | high | medium | Theme localization endpoints cached any unauthenticated locale tag forever, all… |
| [CVE-2026-9086, GHSA-v3f7-2p4r-mwfw](keycloak-cve-2026-9086.md) | Keycloak | 2026-06-26 | high | medium | Client redirect URI validation was case-sensitive, so JAVASCRIPT: or Data: URIs… |
| [CVE-2026-90997, GHSA-xpwp-2pcm-8xq3](keycloak-cve-2026-90997.md) | Keycloak | 2026-09-16 | high | medium | In stateless mode with MySQL or MariaDB, row-count semantics let single-use art… |
| [CVE-2026-92857](keycloak-cve-2026-92857.md) | Keycloak | 2026-11-05 | high | medium | DCR accepted protocol mapper config, letting a holder of an initial access toke… |
| [CVE-2026-97847](keycloak-cve-2026-97847.md) | Keycloak | 2026-11-05 | high | medium | Keycloak client managers could use hardcoded-claim mappers on sessionless token… |
| [CVE-2025-11537, GHSA-gv3v-2cpp-3pmq](keycloak-cve-2025-11537.md) | Keycloak | 2026-02-10 | medium | medium | Keycloak's verbose log patterns wrote Authorization and Cookie headers to logs… |
| [CVE-2025-14559, GHSA-wv3h-x6c4-r867](keycloak-cve-2025-14559.md) | Keycloak | 2026-01-21 | medium | medium | Keycloak token exchange issued access and refresh tokens for disabled users |
| [CVE-2026-0707, GHSA-gv94-wp4h-vv8p](keycloak-cve-2026-0707.md) | Keycloak | 2026-01-08 | medium | medium | Keycloak's Authorization header parser accepted tabs and other non-standard Bea… |
| [CVE-2026-105306](keycloak-cve-2026-105306.md) | Keycloak | 2026-10-05 | medium | medium | Keycloak DCR accepted security-sensitive client attributes, letting a new clien… |
| [CVE-2026-107124](keycloak-cve-2026-107124.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak's OIDC logout set a session cookie from an unvalidated id_token_hint,… |
| [CVE-2026-118425](keycloak-cve-2026-118425.md) | Keycloak | 2026-10-29 | medium | medium | Keycloak resolved redirect URI hosts via DNS, so a name pointing to loopback by… |
| [CVE-2026-125652](keycloak-cve-2026-125652.md) | Keycloak | 2026-11-10 | medium | medium | Starting login after the password reset page made Keycloak skip client-mandated… |
| [CVE-2026-133225](keycloak-cve-2026-133225.md) | Keycloak | 2026-11-20 | medium | medium | UMA grant issued Requesting Party Tokens for resource-server clients an admin h… |
| [CVE-2026-133537](keycloak-cve-2026-133537.md) | Keycloak | 2026-11-20 | medium | medium | Authorization Services matched wildcard-extension resource paths by suffix only… |
| [CVE-2026-137431](keycloak-cve-2026-137431.md) | Keycloak | 2026-11-26 | medium | medium | A leading ? in a parameter name inside redirect_uri bypassed the forbidden-OIDC… |
| [CVE-2026-137435](keycloak-cve-2026-137435.md) | Keycloak | 2026-11-26 | medium | medium | With case-insensitive DB collation, a case-distinct SAML NameID matched and log… |
| [CVE-2026-140884](keycloak-cve-2026-140884.md) | Keycloak | 2026-12-01 | medium | medium | Submitting the first-broker-login review profile page twice cleared the email-e… |
| [CVE-2026-144906](keycloak-cve-2026-144906.md) | Keycloak | 2026-12-04 | medium | medium | UMA grant using an ID token claim issued RPTs for disabled users or expired ses… |
| [CVE-2026-14781](keycloak-cve-2026-14781.md) | Keycloak | 2026-07-05 | medium | medium | OIDC broker applied the id_token email_verified flag to a different email retur… |
| [CVE-2026-148844](keycloak-cve-2026-148844.md) | Keycloak | 2026-12-10 | medium | medium | Refresh token reuse detection only ended the client session, so silent re-autho… |
| [CVE-2026-16089](keycloak-cve-2026-16089.md) | Keycloak | 2026-07-17 | medium | medium | Authorization codes were not bound to the requesting client, so an intercepted… |
| [CVE-2026-18203](keycloak-cve-2026-18203.md) | Keycloak | 2026-07-31 | medium | medium | Group policy extendChildren used a plain string prefix check, so sibling groups… |
| [CVE-2026-18211](keycloak-cve-2026-18211.md) | Keycloak | 2026-07-31 | medium | medium | The secure-client-uris policy accepted http URIs whose host merely started with… |
| [CVE-2026-18214](keycloak-cve-2026-18214.md) | Keycloak | 2026-07-31 | medium | medium | External Google access-token exchange skipped the hosted-domain restriction, ad… |
| [CVE-2026-18218](keycloak-cve-2026-18218.md) | Keycloak | 2026-07-31 | medium | medium | A client not-before revocation was silently ignored if the realm had an older n… |
| [CVE-2026-19607](keycloak-cve-2026-19607.md) | Keycloak | 2026-09-16 | medium | medium | First-broker-login username collisions with an attacker-controlled external acc… |
| [CVE-2026-19688](keycloak-cve-2026-19688.md) | Keycloak | 2026-11-06 | medium | medium | The admin REST API accepted bearer tokens without checking their audience, so a… |
| [CVE-2026-37980, GHSA-m32f-8vh9-2hh3](keycloak-cve-2026-37980.md) | Keycloak | 2026-04-14 | medium | medium | Organization alias was placed into an inline onclick handler on the login page,… |
| [CVE-2026-4325, GHSA-rx66-hj7g-28h7](keycloak-cve-2026-4325.md) | Keycloak | 2026-04-02 | medium | medium | SingleUseObjectProvider lacked namespace separation, letting attackers delete u… |
| [CVE-2026-82968](keycloak-cve-2026-82968.md) | Keycloak | 2026-09-02 | medium | medium | First-broker-login verification proof was not bound to the upstream identity, l… |
| [CVE-2026-8922, GHSA-83c4-ffjp-mxp9](keycloak-cve-2026-8922.md) | Keycloak | 2026-05-19 | medium | medium | Introspection honoured the client-level notBefore but ignored the realm-level o… |
| [CVE-2026-9087, GHSA-m6qj-3mpp-57v8](keycloak-cve-2026-9087.md) | Keycloak | 2026-05-20 | medium | medium | Cross-session verification proof keyed only by user and IdP could be consumed b… |
| [CVE-2026-92358](keycloak-cve-2026-92358.md) | Keycloak | 2026-09-16 | medium | medium | Account-link proof was not cleared after linking or unlinking, letting the exte… |
| [CVE-2026-93999](keycloak-cve-2026-93999.md) | Keycloak | 2026-09-19 | medium | medium | Token refresh kept issuing access tokens with a disabled client as audience. |
| [CVE-2026-96445](keycloak-cve-2026-96445.md) | Keycloak | 2026-09-23 | medium | medium | Keycloak Conditional OTP skip-header policy trusted client-supplied headers, le… |
| [CVE-2026-96447](keycloak-cve-2026-96447.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak stateless token validation fell back to preferred_username when the su… |
| [CVE-2026-96460](keycloak-cve-2026-96460.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak Standard Token Exchange v2 issued tokens with fresh lifetimes, allowin… |
| [CVE-2026-96547](keycloak-cve-2026-96547.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak dynamic client registration let registrants map profile claims onto se… |
| [CVE-2026-9689, GHSA-wcvj-vpvw-9rr5](keycloak-cve-2026-9689.md) | Keycloak | 2026-05-27 | medium | medium | Keycloak HTTP parameter pollution with broad redirect URI patterns let attacker… |
| [CVE-2026-9704, GHSA-rr5q-3xwr-f323](keycloak-cve-2026-9704.md) | Keycloak | 2026-05-27 | medium | medium | Keycloak silently dropped oversized subject_token JWTs at the token endpoint an… |
| [CVE-2026-9705, GHSA-r7rc-c989-86g6](keycloak-cve-2026-9705.md) | Keycloak | 2026-06-26 | medium | medium | Keycloak registration access tokens could re-enable and take over clients that… |
| [CVE-2026-97367](keycloak-cve-2026-97367.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak Account REST API trusted azp and sid claims from client-shaped tokens,… |
| [CVE-2026-97848](keycloak-cve-2026-97848.md) | Keycloak | 2026-11-06 | medium | medium | Keycloak token sanitisation missed JSON-typed protocol mapper claims, allowing… |
| [CVE-2026-9802, GHSA-v5g5-wwmp-jppw](keycloak-cve-2026-9802.md) | Keycloak | 2026-05-28 | medium | medium | Keycloak with revokeRefreshToken and persistent sessions let revoked refresh to… |
| [CVE-2026-119605](keycloak-cve-2026-119605.md) | Keycloak | 2026-12-17 | low | medium | Keycloak treated an invalid authorization code as reuse and detached the client… |
| [CVE-2026-133435](keycloak-cve-2026-133435.md) | Keycloak | 2026-11-19 | low | medium | Case-insensitive DB collation made realm URLs resolve with any casing, bypassin… |
| [CVE-2026-18206](keycloak-cve-2026-18206.md) | Keycloak | 2026-07-31 | low | medium | The client policy source-host wildcard check accepted any hostname ending in th… |
| [CVE-2026-18209](keycloak-cve-2026-18209.md) | Keycloak | 2026-07-31 | low | medium | The redirect_uri parameter pollution check looked only at the query, so wildcar… |
| [CVE-2026-2733, GHSA-fjf4-6f34-w64q](keycloak-cve-2026-2733.md) | Keycloak | 2026-02-19 | low | medium | The Docker v2 auth endpoint kept issuing tokens for a client after it was disab… |
| [CVE-2026-117691](keycloak-cve-2026-117691.md) | Keycloak | 2026-11-05 | critical | low | Keycloak's SAML redirect binding processed percent-encoded parameter names its… |
| [CVE-2026-120984](keycloak-cve-2026-120984.md) | Keycloak | 2026-11-07 | critical | low | A Keycloak manage-clients admin could import an inline JavaScript policy that r… |
| [CVE-2026-18963, GHSA-6qm4-x97f-55fh, GHSA-4gv3-mc9p-5wqc](keycloak-cve-2026-18963.md) | Keycloak | 2026-11-19 | critical | low | The reset-credentials flow could be driven without the email link, letting an u… |
| [CVE-2026-107123](keycloak-cve-2026-107123.md) | Keycloak | 2026-11-05 | high | low | Unauthenticated SAML messages with huge dateTime/duration values burned Keycloa… |
| [CVE-2026-107602](keycloak-cve-2026-107602.md) | Keycloak | 2026-11-05 | high | low | A malformed KeyInfo element in SAML 1.1 sent Keycloak's parser into an infinite… |
| [CVE-2026-110931](keycloak-cve-2026-110931.md) | Keycloak | 2026-11-05 | high | low | An AuthorityBinding element in SAML 1.1 could loop Keycloak's parser until the… |
| [CVE-2026-112208](keycloak-cve-2026-112208.md) | Keycloak | 2026-11-05 | high | low | A stale sso_auth flag in Keycloak's organization identity-first login let an at… |
| [CVE-2026-114232](keycloak-cve-2026-114232.md) | Keycloak | 2026-11-05 | high | low | Keycloak's UMA Protection API accepted any resourceType, letting users write po… |
| [CVE-2026-114461](keycloak-cve-2026-114461.md) | Keycloak | 2026-12-15 | high | low | Keycloak's WebAuthn passwordless authenticator accepted a new username after id… |
| [CVE-2026-133222](keycloak-cve-2026-133222.md) | Keycloak | 2026-12-15 | high | low | Keycloak did not enforce link-only identity providers during token exchange, by… |
| [CVE-2026-133227](keycloak-cve-2026-133227.md) | Keycloak | 2026-12-15 | high | low | IDNA2003 mapping of Unicode email domains sent password-reset mail to a differe… |
| [CVE-2026-133431](keycloak-cve-2026-133431.md) | Keycloak | 2026-12-15 | high | low | Master-realm users with impersonation rights could impersonate delegated admins… |
| [CVE-2026-135100](keycloak-cve-2026-135100.md) | Keycloak | 2026-12-15 | high | low | Client registration endpoint let limited client managers modify the internal ad… |
| [CVE-2026-142136](keycloak-cve-2026-142136.md) | Keycloak | 2026-12-02 | high | low | Keycloak Operator encouraged secrets and private keys inside KeycloakRealmImpor… |
| [CVE-2026-1486, GHSA-37gf-gmxv-74wv](keycloak-cve-2026-1486.md) | Keycloak | 2026-02-09 | high | low | JWT authorization grant accepted assertions from an identity provider an admin… |
| [CVE-2026-1529, GHSA-hcvw-475w-8g7p](keycloak-cve-2026-1529.md) | Keycloak | 2026-02-09 | high | low | Organization invitation JWTs were not signature-checked, so edited invitations… |
| [CVE-2026-15571](keycloak-cve-2026-15571.md) | Keycloak | 2026-08-18 | high | low | Predictable hash in legacy client-initiated account linking let a malicious OID… |
| [CVE-2026-15572, GHSA-95rm-h7g9-rhcf](keycloak-cve-2026-15572.md) | Keycloak | 2026-08-06 | high | low | DCR mapper-type policy was not rechecked on update when config was unchanged, l… |
| [CVE-2026-1609](keycloak-cve-2026-1609.md) | Keycloak | 2026-07-16 | high | low | The JWT authorization grant preview feature issued tokens for disabled users wh… |
| [CVE-2026-16442, GHSA-fgq2-hxm5-8xg2](keycloak-cve-2026-16442.md) | Keycloak | 2026-08-06 | high | low | SAML IdP-initiated broker login ignored the link-only restriction on an identit… |
| [CVE-2026-16443, GHSA-f8m4-v488-rmrm](keycloak-cve-2026-16443.md) | Keycloak | 2026-08-06 | high | low | Importing SAML IdP metadata without key usage attributes turned off response si… |
| [CVE-2026-17526](keycloak-cve-2026-17526.md) | Keycloak | 2026-09-16 | high | low | A user with the impersonation role could impersonate realm administrators and t… |
| [CVE-2026-18212](keycloak-cve-2026-18212.md) | Keycloak | 2026-09-16 | high | low | SAML redirect-binding deflate helpers leaked native zlib memory, letting unauth… |
| [CVE-2026-2092, GHSA-794g-x443-36f7](keycloak-cve-2026-2092.md) | Keycloak | 2026-05-29 | high | low | The SAML broker did not properly validate encrypted assertions in unsigned resp… |
| [CVE-2026-2603, GHSA-x4p7-7chp-64hq](keycloak-cve-2026-2603.md) | Keycloak | 2026-03-18 | high | low | IdP-initiated SAML broker logins completed even when the SAML identity provider… |
| [CVE-2026-3009, GHSA-m297-3jv9-m927](keycloak-cve-2026-3009.md) | Keycloak | 2026-03-05 | high | low | IdentityBrokerService.performLogin let a previously generated login request con… |
| [CVE-2026-3047, GHSA-8cr3-vpxx-92cx](keycloak-cve-2026-3047.md) | Keycloak | 2026-03-05 | high | low | A disabled SAML client used as an IdP-initiated broker landing target could sti… |
| [CVE-2026-4636, GHSA-f2hx-5fx3-hmcv](keycloak-cve-2026-4636.md) | Keycloak | 2026-04-02 | high | low | UMA policy creation accepted resource IDs owned by other users, granting the at… |
| [CVE-2026-7307, GHSA-p5mv-gj8j-xqgf](keycloak-cve-2026-7307.md) | Keycloak | 2026-05-19 | high | low | Crafted XML sent to the SAML endpoint caused high CPU and worker starvation wit… |
| [CVE-2026-82965](keycloak-cve-2026-82965.md) | Keycloak | 2026-11-05 | high | low | SAML artifact resolution and ECP SOAP endpoints parsed unbounded XML, allowing… |
| [CVE-2026-9099, GHSA-2qxf-v3g6-73v9](keycloak-cve-2026-9099.md) | Keycloak | 2026-06-26 | high | low | GroupResource.addChild lacked an authorization check, letting a group admin rep… |
| [CVE-2026-92855](keycloak-cve-2026-92855.md) | Keycloak | 2026-11-05 | high | low | SAML broker accepted holder-of-key assertions without proof of key possession,… |
| [CVE-2026-93998](keycloak-cve-2026-93998.md) | Keycloak | 2026-11-05 | high | low | SAML adapter did not bind signed assertions to the configured issuer, so any Id… |
| [CVE-2026-96453](keycloak-cve-2026-96453.md) | Keycloak | 2026-11-05 | high | low | Keycloak kcadm accepted any self-signed certificate with a matching hostname wh… |
| [CVE-2026-96457](keycloak-cve-2026-96457.md) | Keycloak | 2026-11-23 | high | low | Keycloak group admin restrictions could be bypassed by moving a denied sub-grou… |
| [CVE-2026-9795, GHSA-32h4-44jj-c5vx](keycloak-cve-2026-9795.md) | Keycloak | 2026-06-26 | high | low | Keycloak FGAP v2 let a limited client manager add any realm role to a client sc… |
| [CVE-2025-14778, GHSA-fm6w-rrp3-2x4w](keycloak-cve-2025-14778.md) | Keycloak | 2026-02-09 | medium | low | Keycloak UMA policy updates checked ownership of only the first resource in the… |
| [CVE-2026-0871, GHSA-v4jw-m6rm-399h](keycloak-cve-2026-0871.md) | Keycloak | 2026-02-27 | medium | low | Keycloak admins with manage-users could edit unmanaged profile attributes marke… |
| [CVE-2026-103884](keycloak-cve-2026-103884.md) | Keycloak | 2026-10-01 | medium | low | Keycloak's X.509 authenticator read local files named in a client certificate's… |
| [CVE-2026-105302](keycloak-cve-2026-105302.md) | Keycloak | 2026-10-05 | medium | low | Keycloak's session note mapper let a client admin copy users' upstream IdP acce… |
| [CVE-2026-105305](keycloak-cve-2026-105305.md) | Keycloak | 2026-10-06 | medium | low | Keycloak's device authorization grant skipped per-client minimum ACR checks, si… |
| [CVE-2026-107121](keycloak-cve-2026-107121.md) | Keycloak | 2026-10-07 | medium | low | Keycloak's SMTP STARTTLS setting could silently fall back to plaintext, exposin… |
| [CVE-2026-107604](keycloak-cve-2026-107604.md) | Keycloak | 2026-10-08 | medium | low | Keycloak's read-only view-clients role could fetch confidential clients' active… |
| [CVE-2026-107623](keycloak-cve-2026-107623.md) | Keycloak | 2026-10-08 | medium | low | Keycloak DCR responses omitted a revocation flag, so a read-modify-write update… |
| [CVE-2026-107889](keycloak-cve-2026-107889.md) | Keycloak | 2026-10-09 | medium | low | A realm admin could bypass Keycloak's kcSanitize filter and store script on the… |
| [CVE-2026-109081](keycloak-cve-2026-109081.md) | Keycloak | 2026-11-06 | medium | low | Keycloak DCR let a client registrant inject roles into the realm's default role… |
| [CVE-2026-109082](keycloak-cve-2026-109082.md) | Keycloak | 2026-10-12 | medium | low | Keycloak's CIBA flow did not require confidential clients, letting public clien… |
| [CVE-2026-112201](keycloak-cve-2026-112201.md) | Keycloak | 2026-11-11 | medium | low | On MySQL/MariaDB clusters, concurrent Keycloak login failures could lock a user… |
| [CVE-2026-114438](keycloak-cve-2026-114438.md) | Keycloak | 2026-10-21 | medium | low | When Update User Locale ran before Configure OTP, Keycloak skipped mandatory OT… |
| [CVE-2026-116468](keycloak-cve-2026-116468.md) | Keycloak | 2026-11-11 | medium | low | A Keycloak delegated admin could move a group under an admin group, granting it… |
| [CVE-2026-116470](keycloak-cve-2026-116470.md) | Keycloak | 2026-12-10 | medium | low | Keycloak's SCIM user listing returned full PII without per-user view authorisat… |
| [CVE-2026-117627](keycloak-cve-2026-117627.md) | Keycloak | 2026-10-29 | medium | low | Keycloak's JWT authorization grant skipped identity provider login restrictions… |
| [CVE-2026-117688](keycloak-cve-2026-117688.md) | Keycloak | 2026-10-29 | medium | low | A Keycloak client owner could point their client secret at a vault entry and re… |
| [CVE-2026-117859](keycloak-cve-2026-117859.md) | Keycloak | 2026-10-29 | medium | low | Restarting a Keycloak authentication flow cleared PAR consumption markers, lett… |
| [CVE-2026-1180, GHSA-7vw6-5q2f-7w5r](keycloak-cve-2026-1180.md) | Keycloak | 2026-01-20 | medium | low | Keycloak DCR fetched any client-supplied jwks_uri for private_key_jwt clients,… |
| [CVE-2026-118030](keycloak-cve-2026-118030.md) | Keycloak | 2026-10-29 | medium | low | Keycloak validated an HOTP code and bumped its counter separately, letting one… |
| [CVE-2026-118947](keycloak-cve-2026-118947.md) | Keycloak | 2026-10-30 | medium | low | Keycloak's UMA resource registration let users update resources they did not ow… |
| [CVE-2026-118959](keycloak-cve-2026-118959.md) | Keycloak | 2026-10-30 | medium | low | Passing kc_action for an already-pending required action made Keycloak skip it… |
| [CVE-2026-11986, GHSA-6w3v-mcfh-m3q7](keycloak-cve-2026-11986.md) | Keycloak | 2026-06-11 | medium | low | Keycloak admin UI bulk role-removal endpoints skipped granular permission check… |
| [CVE-2026-12388](keycloak-cve-2026-12388.md) | Keycloak | 2026-06-30 | medium | low | A Keycloak admin limited to identity providers could add a Hardcoded Role mappe… |
| [CVE-2026-133221](keycloak-cve-2026-133221.md) | Keycloak | 2026-11-19 | medium | low | Posting to Keycloak's login-actions/consent without a session code skipped pend… |
| [CVE-2026-133224](keycloak-cve-2026-133224.md) | Keycloak | 2026-11-20 | medium | low | UMA grant accepted ID tokens issued before a realm not-before revocation cutoff… |
| [CVE-2026-133226](keycloak-cve-2026-133226.md) | Keycloak | 2026-11-20 | medium | low | Account API resource sharing ignored whether owner-managed access was on and ac… |
| [CVE-2026-133228](keycloak-cve-2026-133228.md) | Keycloak | 2026-11-20 | medium | low | Client minimum ACR was not enforced when login began at the credential reset en… |
| [CVE-2026-133430](keycloak-cve-2026-133430.md) | Keycloak | 2026-11-19 | medium | low | SAML LogoutRequest without a root signature was accepted if any nested assertio… |
| [CVE-2026-133536](keycloak-cve-2026-133536.md) | Keycloak | 2026-11-20 | medium | low | OIDC logout honoured post-logout redirect URIs configured on disabled clients,… |
| [CVE-2026-135768](keycloak-cve-2026-135768.md) | Keycloak | 2026-11-25 | medium | low | Client policy requiring an OTP flow accepted an existing password-only SSO sess… |
| [CVE-2026-136451](keycloak-cve-2026-136451.md) | Keycloak | 2026-11-25 | medium | low | Keycloak Operator published deterministic hashes of Secret values in StatefulSe… |
| [CVE-2026-136703](keycloak-cve-2026-136703.md) | Keycloak | 2026-11-25 | medium | low | Admin API v2 client PUT validated the payload before authorisation, revealing w… |
| [CVE-2026-137602](keycloak-cve-2026-137602.md) | Keycloak | 2026-11-26 | medium | low | Parameterized-scope user property mapper skipped access checks, exposing other… |
| [CVE-2026-137944](keycloak-cve-2026-137944.md) | Keycloak | 2026-12-01 | medium | low | Keycloak Operator copied Secret-sourced proxy credentials as literal env values… |
| [CVE-2026-14209](keycloak-cve-2026-14209.md) | Keycloak | 2026-06-30 | medium | low | Admin UI brute-force-user endpoint returned full user profiles to admins lackin… |
| [CVE-2026-143801](keycloak-cve-2026-143801.md) | Keycloak | 2026-12-03 | medium | low | Admin users/count endpoint counted users the caller could not view, acting as a… |
| [CVE-2026-143804](keycloak-cve-2026-143804.md) | Keycloak | 2026-12-03 | medium | low | JWT authorization grant issued tokens to accounts locked by brute-force protect… |
| [CVE-2026-144907](keycloak-cve-2026-144907.md) | Keycloak | 2026-12-04 | medium | low | SAML brokering decrypted encrypted assertions before checking signatures, expos… |
| [CVE-2026-14613](keycloak-cve-2026-14613.md) | Keycloak | 2026-07-03 | medium | low | FGAP v2 role groups endpoint listed hidden groups to admins without group view… |
| [CVE-2026-14614](keycloak-cve-2026-14614.md) | Keycloak | 2026-07-03 | medium | low | FGAP v2 ClientResource let delegated admins attach or remove client scopes they… |
| [CVE-2026-14615](keycloak-cve-2026-14615.md) | Keycloak | 2026-07-03 | medium | low | FGAP v2 parent group children endpoint skipped per-child view permission filter… |
| [CVE-2026-147155](keycloak-cve-2026-147155.md) | Keycloak | 2026-12-10 | medium | low | Keycloak Operator wrote Secret-backed proxy URLs with credentials as literal St… |
| [CVE-2026-148842](keycloak-cve-2026-148842.md) | Keycloak | 2026-12-10 | medium | low | When several client policies applied, a later flow-changing policy kept the ear… |
| [CVE-2026-148848](keycloak-cve-2026-148848.md) | Keycloak | 2026-12-10 | medium | low | Client minimum ACR was not enforced at login completion for conditional OTP flo… |
| [CVE-2026-151442](keycloak-cve-2026-151442.md) | Keycloak | 2026-12-14 | medium | low | Approving or denying a device code made its action token cache entry never expi… |
| [CVE-2026-15943](keycloak-cve-2026-15943.md) | Keycloak | 2026-07-17 | medium | low | IdP update with the masked secret placeholder reused the real client secret aft… |
| [CVE-2026-15945](keycloak-cve-2026-15945.md) | Keycloak | 2026-07-16 | medium | low | Group search under FGAP v2 returned full details of parent groups the admin cou… |
| [CVE-2026-16071, GHSA-hmr6-pxx9-552p](keycloak-cve-2026-16071.md) | Keycloak | 2026-08-06 | medium | low | LDAP entry-DN user search let delegated admins look up and import users outside… |
| [CVE-2026-16072](keycloak-cve-2026-16072.md) | Keycloak | 2026-07-17 | medium | low | Delegated org admin can fetch invitation registration links via the API and cre… |
| [CVE-2026-16093](keycloak-cve-2026-16093.md) | Keycloak | 2026-07-17 | medium | low | A client policy requiring signed-JWT client authentication could be satisfied b… |
| [CVE-2026-16100, GHSA-3692-rrj9-24qw](keycloak-cve-2026-16100.md) | Keycloak | 2026-08-06 | medium | low | User-event metrics used raw error text containing user input as Prometheus labe… |
| [CVE-2026-16103](keycloak-cve-2026-16103.md) | Keycloak | 2026-07-17 | medium | low | Incomplete fix: CIBA token redemption skipped brute-force lockout checks, so lo… |
| [CVE-2026-16104](keycloak-cve-2026-16104.md) | Keycloak | 2026-07-17 | medium | low | The authenticator config endpoint returned unmasked reCAPTCHA secrets to view-o… |
| [CVE-2026-16105](keycloak-cve-2026-16105.md) | Keycloak | 2026-07-31 | medium | low | Name-based composite role endpoints lacked per-role authorization, letting mana… |
| [CVE-2026-16106](keycloak-cve-2026-16106.md) | Keycloak | 2026-07-17 | medium | low | Missing authorization on composite role child removal let delegated admins remo… |
| [CVE-2026-16108](keycloak-cve-2026-16108.md) | Keycloak | 2026-07-17 | medium | low | Default-group endpoints disclosed hidden groups to realm viewers under fine-gra… |
| [CVE-2026-17048](keycloak-cve-2026-17048.md) | Keycloak | 2026-07-24 | medium | low | View-only admins could read vault-resolved rotated client secrets through the a… |
| [CVE-2026-17059](keycloak-cve-2026-17059.md) | Keycloak | 2026-07-24 | medium | low | The role-users endpoint listed users without per-user view checks, leaking name… |
| [CVE-2026-18201](keycloak-cve-2026-18201.md) | Keycloak | 2026-07-29 | medium | low | An admin who could manage identity providers could bind a new provider to an or… |
| [CVE-2026-18207](keycloak-cve-2026-18207.md) | Keycloak | 2026-07-29 | medium | low | The client policy source-group condition matched group membership by name, so a… |
| [CVE-2026-18208](keycloak-cve-2026-18208.md) | Keycloak | 2026-07-31 | medium | low | Introspecting a token for a different audience reported it inactive but still r… |
| [CVE-2026-18215](keycloak-cve-2026-18215.md) | Keycloak | 2026-07-31 | medium | low | External Microsoft access-token exchange ignored the configured tenant restrict… |
| [CVE-2026-18570](keycloak-cve-2026-18570.md) | Keycloak | 2026-08-02 | medium | low | The full-scope-disabled client policy only checked fullScopeAllowed when presen… |
| [CVE-2026-18571](keycloak-cve-2026-18571.md) | Keycloak | 2026-08-02 | medium | low | Under FGAP v2, a sub-admin creating users could put them into any group. |
| [CVE-2026-18572](keycloak-cve-2026-18572.md) | Keycloak | 2026-08-02 | medium | low | A UMA claim token could override the time attributes used by time-based authori… |
| [CVE-2026-18573](keycloak-cve-2026-18573.md) | Keycloak | 2026-08-02 | medium | low | Client access-type policy conditions were evaluated on the old state during upd… |
| [CVE-2026-18967](keycloak-cve-2026-18967.md) | Keycloak | 2026-08-06 | medium | low | The SAML broker ignored OneTimeUse in IdP-initiated flows, so a captured assert… |
| [CVE-2026-19608](keycloak-cve-2026-19608.md) | Keycloak | 2026-08-18 | medium | low | Group policies evaluated against name-only group claims let a same-named group… |
| [CVE-2026-19729](keycloak-cve-2026-19729.md) | Keycloak | 2026-09-09 | medium | low | Incomplete fix: realm admins could still probe arbitrary filesystem paths throu… |
| [CVE-2026-2575, GHSA-xv6h-r36f-3gp5](keycloak-cve-2026-2575.md) | Keycloak | 2026-03-18 | medium | low | SAMLRequest DEFLATE decompression had no size limit, so a highly compressed req… |
| [CVE-2026-3121, GHSA-7xf9-4jfc-wgm4](keycloak-cve-2026-3121.md) | Keycloak | 2026-03-26 | medium | low | With realm admin permissions enabled, manage-clients was effectively equivalent… |
| [CVE-2026-3190, GHSA-q35r-vvhv-vx5h](keycloak-cve-2026-3190.md) | Keycloak | 2026-03-26 | medium | low | UMA permission ticket endpoint skipped the uma_protection role check, letting a… |
| [CVE-2026-3429, GHSA-8g9r-9wjw-37j4](keycloak-cve-2026-3429.md) | Keycloak | 2026-03-11 | medium | low | Account REST API let a lower-assurance session delete the user's OTP credential… |
| [CVE-2026-37978, GHSA-rrv7-3mqf-hxfr](keycloak-cve-2026-37978.md) | Keycloak | 2026-05-19 | medium | low | evaluate-scopes admin endpoints let a view-clients admin read data about arbitr… |
| [CVE-2026-37979, GHSA-4x37-hw65-52w8](keycloak-cve-2026-37979.md) | Keycloak | 2026-05-19 | medium | low | Token introspection did not enforce audience, so any confidential client could… |
| [CVE-2026-37981, GHSA-933f-rg6j-f46p](keycloak-cve-2026-37981.md) | Keycloak | 2026-05-19 | medium | low | Account resources user lookup returned full profiles of arbitrary realm users t… |
| [CVE-2026-37982, GHSA-w4p5-rfh6-cwrv](keycloak-cve-2026-37982.md) | Keycloak | 2026-05-19 | medium | low | Execute-actions tokens could be replayed in the WebAuthn registration flow, let… |
| [CVE-2026-4366](keycloak-cve-2026-4366.md) | Keycloak | 2026-03-18 | medium | low | Keycloak followed HTTP redirects when fetching URLs from client configuration,… |
| [CVE-2026-4628, GHSA-4pgc-gfrr-wcmg](keycloak-cve-2026-4628.md) | Keycloak | 2026-03-23 | medium | low | UMA resource_set PUT ignored allowRemoteResourceManagement=false, letting clien… |
| [CVE-2026-4629](keycloak-cve-2026-4629.md) | Keycloak | 2026-06-30 | medium | low | A manage-clients admin could add a hardcoded role mapper to any client and inje… |
| [CVE-2026-4630, GHSA-c739-f6xw-6pv2](keycloak-cve-2026-4630.md) | Keycloak | 2026-05-19 | medium | low | UMA Protection API allowed a client to read, change or delete resources owned b… |
| [CVE-2026-7500, GHSA-hm32-hfmw-rhvg](keycloak-cve-2026-7500.md) | Keycloak | 2026-04-30 | medium | low | Account REST API stayed partly usable when the account features were disabled,… |
| [CVE-2026-79652](keycloak-cve-2026-79652.md) | Keycloak | 2026-08-25 | medium | low | JWT bearer grant issued tokens without checking that the client required user c… |
| [CVE-2026-8830, GHSA-g8vr-x4qh-25qg](keycloak-cve-2026-8830.md) | Keycloak | 2026-05-19 | medium | low | WebAuthn registration did not re-check credential parameters against realm poli… |
| [CVE-2026-88770](keycloak-cve-2026-88770.md) | Keycloak | 2026-09-10 | medium | low | Device authorization grant issued tokens to accounts locked by brute-force prot… |
| [CVE-2026-89298](keycloak-cve-2026-89298.md) | Keycloak | 2026-09-11 | medium | low | Client registration GET returned confidential client secrets in cleartext to a… |
| [CVE-2026-9083, GHSA-9jrw-8xf7-xqhq](keycloak-cve-2026-9083.md) | Keycloak | 2026-06-26 | medium | low | A manage-realm admin could probe arbitrary filesystem paths through the keystor… |
| [CVE-2026-92856](keycloak-cve-2026-92856.md) | Keycloak | 2026-11-06 | medium | low | SAML broker ignored ProxyRestriction conditions, so logins forbidden from onwar… |
| [CVE-2026-94000](keycloak-cve-2026-94000.md) | Keycloak | 2026-09-19 | medium | low | Delegated admin with manage-users could add themselves to a group granting real… |
| [CVE-2026-94001](keycloak-cve-2026-94001.md) | Keycloak | 2026-09-19 | medium | low | Keycloak credential-delete endpoint skipped the fine-grained reset-password per… |
| [CVE-2026-94213](keycloak-cve-2026-94213.md) | Keycloak | 2026-09-21 | medium | low | Keycloak authorization services policy evaluation endpoint let a limited delega… |
| [CVE-2026-94215](keycloak-cve-2026-94215.md) | Keycloak | 2026-09-21 | medium | low | Keycloak admin API resolved clients from a per-request cache without checking r… |
| [CVE-2026-95503](keycloak-cve-2026-95503.md) | Keycloak | 2026-09-22 | medium | low | Keycloak Kerberos password authentication without SPNEGO did not verify the KDC… |
| [CVE-2026-96446](keycloak-cve-2026-96446.md) | Keycloak | 2026-09-23 | medium | low | Keycloak PAR request_uri single-use rule was not enforced on the prompt=none pa… |
| [CVE-2026-96448](keycloak-cve-2026-96448.md) | Keycloak | 2026-09-25 | medium | low | Keycloak FGAP v2 role-mapping check ignored composite roles, so a delegated adm… |
| [CVE-2026-97174](keycloak-cve-2026-97174.md) | Keycloak | 2026-11-05 | medium | low | Keycloak CIBA endpoint stored an unvalidated sub parameter that later overrode… |
| [CVE-2026-97176](keycloak-cve-2026-97176.md) | Keycloak | 2026-09-24 | medium | low | Keycloak issued tokens at a lower ACR when an existing session was reused via t… |
| [CVE-2026-97177](keycloak-cve-2026-97177.md) | Keycloak | 2026-09-24 | medium | low | Keycloak generic user update did not check the reset-password permission, letti… |
| [CVE-2026-97311](keycloak-cve-2026-97311.md) | Keycloak | 2026-09-24 | medium | low | Keycloak admin role-groups endpoints listed groups for a role without per-group… |
| [CVE-2026-97846](keycloak-cve-2026-97846.md) | Keycloak | 2026-09-25 | medium | low | Keycloak Standard Token Exchange v2 ignored mTLS holder-of-key binding, letting… |
| [CVE-2026-9791, GHSA-4q93-v92x-p89f](keycloak-cve-2026-9791.md) | Keycloak | 2026-05-28 | medium | low | Keycloak still emitted organization metadata in tokens and account APIs after t… |
| [CVE-2026-9792, GHSA-33j3-g875-37rp](keycloak-cve-2026-9792.md) | Keycloak | 2026-05-28 | medium | low | Keycloak client policies silently skipped the reject-ropc-grant executor under… |
| [CVE-2026-9793, GHSA-p3v8-fm5p-v84h](keycloak-cve-2026-9793.md) | Keycloak | 2026-05-28 | medium | low | Keycloak accepted unsigned claims inside JWE-encrypted request objects when the… |
| [CVE-2026-9794, GHSA-fqjh-8322-vgrv](keycloak-cve-2026-9794.md) | Keycloak | 2026-05-28 | medium | low | Keycloak SAML ECP endpoint returned distinct SOAP faults that revealed each cli… |
| [CVE-2026-9796, GHSA-pq65-77rc-7r8c](keycloak-cve-2026-9796.md) | Keycloak | 2026-05-28 | medium | low | Keycloak TOCTOU race in name-based admin role checks let a manage-clients admin… |
| [CVE-2026-9797](keycloak-cve-2026-9797.md) | Keycloak | 2026-11-06 | medium | low | Keycloak manage-clients admins could obtain realm-admin tokens by manipulating… |
| [CVE-2026-9798, GHSA-q6h7-xxp7-7429](keycloak-cve-2026-9798.md) | Keycloak | 2026-05-28 | medium | low | Keycloak CIBA flow ignored brute-force lockout, letting authentication continue… |
| [CVE-2026-9799, GHSA-w3p3-7cjg-vgfw](keycloak-cve-2026-9799.md) | Keycloak | 2026-06-26 | medium | low | Keycloak UMA permission requests with a type prefix bypassed per-resource check… |
| [CVE-2026-9801, GHSA-f6r7-6w34-x2gp](keycloak-cve-2026-9801.md) | Keycloak | 2026-05-28 | medium | low | Keycloak LDAP federation crashed with OutOfMemoryError on a malformed LDAP pass… |
| [CVE-2026-9803, GHSA-cpf7-j4cf-vqx4](keycloak-cve-2026-9803.md) | Keycloak | 2026-05-28 | medium | low | Keycloak client registration endpoints threw an out-of-bounds exception on a ma… |
| [CVE-2025-12150, GHSA-7g5x-9c4v-4w5r](keycloak-cve-2025-12150.md) | Keycloak | 2026-02-27 | low | low | Keycloak accepted WebAuthn attestation fmt none even when the realm required di… |
| [CVE-2025-13881, GHSA-g78x-7vwx-9f58](keycloak-cve-2025-13881.md) | Keycloak | 2026-02-02 | low | low | Keycloak's unmanagedAttributes admin endpoint exposed custom attributes hidden… |
| [CVE-2025-14083, GHSA-594w-2fwp-jwrc](keycloak-cve-2025-14083.md) | Keycloak | 2026-01-21 | low | low | Keycloak's Admin REST API exposed backend schema and rules to callers who shoul… |
| [CVE-2026-101333](keycloak-cve-2026-101333.md) | Keycloak | 2026-09-28 | low | low | Unauthenticated requests with made-up IdP aliases create unbounded Keycloak met… |
| [CVE-2026-1190, GHSA-63v5-26vq-m4vm](keycloak-cve-2026-1190.md) | Keycloak | 2026-01-26 | low | low | Keycloak as a SAML client ignored NotOnOrAfter in SubjectConfirmationData, exte… |
| [CVE-2026-151461](keycloak-cve-2026-151461.md) | Keycloak | 2026-12-14 | low | low | Unsigned SAML request carrying a signed assertion was accepted, allowing forced… |
| [CVE-2026-1518, GHSA-fwhw-chw4-gh37](keycloak-cve-2026-1518.md) | Keycloak | 2026-02-02 | low | low | CIBA backchannel notification endpoints were not validated enough, allowing bli… |
| [CVE-2026-153515](keycloak-cve-2026-153515.md) | Keycloak | 2026-12-16 | low | low | Back-channel logout with unverified tokens corrupted the IdP key cache, blockin… |
| [CVE-2026-155456](keycloak-cve-2026-155456.md) | Keycloak | 2026-12-18 | low | low | Admin events with representations stored the realm SMTP password in plaintext |
| [CVE-2026-18217](keycloak-cve-2026-18217.md) | Keycloak | 2026-07-31 | low | low | SAML HTTP-Redirect responses kept the request query string, letting attacker pa… |
| [CVE-2026-18569](keycloak-cve-2026-18569.md) | Keycloak | 2026-08-04 | low | low | OIDC backchannel logout accepted unsigned logout tokens when the IdP was set to… |
| [CVE-2026-2366, GHSA-r8jr-wg88-fq5c](keycloak-cve-2026-2366.md) | Keycloak | 2026-03-12 | low | low | Any authenticated user could enumerate another user's organization memberships… |
| [CVE-2026-37977, GHSA-5v8v-xvjv-57x7](keycloak-cve-2026-37977.md) | Keycloak | 2026-04-06 | low | low | UMA token endpoint reflected the azp claim of an unverified client JWT into Acc… |
| [CVE-2026-3911, GHSA-xh32-c9wx-phrp](keycloak-cve-2026-3911.md) | Keycloak | 2026-03-11 | low | low | UserResource admin endpoint returned user attributes configured as hidden to a… |
| [CVE-2026-4633, GHSA-rhgq-f8x5-j2jc](keycloak-cve-2026-4633.md) | Keycloak | 2026-03-23 | low | low | Identity-first login with Organizations returned different errors for existing… |
| [CVE-2026-4874, GHSA-22rm-wp4x-v5cx](keycloak-cve-2026-4874.md) | Keycloak | 2026-03-26 | low | low | client_session_host from a refresh request was substituted into backchannel log… |
| [CVE-2026-9088, GHSA-6g26-7cx5-mrrg](keycloak-cve-2026-9088.md) | Keycloak | 2026-06-05 | low | low | Group members endpoint returned user attributes that user-profile permissions s… |
| [CVE-2026-94217](keycloak-cve-2026-94217.md) | Keycloak | 2026-09-21 | low | low | Keycloak UMA token endpoint merged permissions across resource owners when two… |
| [CVE-2026-94218](keycloak-cve-2026-94218.md) | Keycloak | 2026-09-21 | low | low | Keycloak authentication-session restart endpoint cleared markers, letting a use… |
| [GHSA-qcxq-75wr-5cm8](ldap3-proto-ghsa-qcxq-75wr-5cm8.md) | ldap3_proto (used by lldap and kanidm) | 2026-05-06 | high | low | ldap3_proto did not limit LDAP filter nesting depth, so a deeply nested query e… |
| [CVE-2026-50889](lldap-cve-2026-50889.md) | LLDAP | 2026-06-15 | high | medium | LLDAP v0.6.2 refresh-token handling crashed on a crafted refresh-token header,… |
| [CVE-2026-156293](lldap-cve-2026-156293.md) | LLDAP | 2026-12-20 | medium | low | LLDAP kept the previous bind's authorization when a later bind on the same conn… |
| [CVE-2026-15611](logto-cve-2026-15611.md) | Logto | 2026-07-23 | critical | high | Logto linked enterprise SSO identities to existing accounts by unverified email… |
| [CVE-2026-15612](logto-cve-2026-15612.md) | Logto | 2026-07-23 | critical | high | Logto skipped OIDC nonce validation when the id_token had no nonce claim, allow… |
| [GHSA-gfg4-7mg4-wpm2](logto-ghsa-gfg4-7mg4-wpm2.md) | Logto | 2026-11-09 | critical | high | Logto Apple connector took the email from an unsigned form field instead of the… |
| [CVE-2026-55216, GHSA-gc94-xqg8-v8r7](logto-cve-2026-55216.md) | Logto | 2026-11-05 | high | high | Logto linked a social identity to an existing account by email without checking… |
| [GHSA-2pq4-jqvf-f7qj](logto-ghsa-2pq4-jqvf-f7qj.md) | Logto | 2026-11-09 | medium | high | Concurrent token requests could redeem one Logto authorization code, or one pus… |
| [GHSA-3xj6-982x-2r3g](logto-ghsa-3xj6-982x-2r3g.md) | Logto | 2026-11-09 | medium | high | Logto one-time tokens could be verified twice concurrently because the consumin… |
| [GHSA-xvgc-x6cg-965m](logto-ghsa-xvgc-x6cg-965m.md) | Logto | 2026-12-07 | medium | high | Logto accepted emails with more than one @ or comma lists, so domain checks rea… |
| [CVE-2026-15617](logto-cve-2026-15617.md) | Logto | 2026-07-23 | critical | medium | Logto looked up users by email and identifier without case or Unicode normalisa… |
| [CVE-2026-15614](logto-cve-2026-15614.md) | Logto | 2026-07-23 | high | medium | Logto silently failed to delete IdP-initiated SAML sessions, allowing them to b… |
| [GHSA-688q-3jc9-xcwj](logto-ghsa-688q-3jc9-xcwj.md) | Logto | 2026-12-07 | high | medium | With Client ID Metadata Documents on, Logto fetched sector_identifier_uri and j… |
| [GHSA-c475-vw46-2r98](logto-ghsa-c475-vw46-2r98.md) | Logto | 2026-11-09 | high | medium | Logto SAML SSO connector did not check the assertion audience, so an assertion… |
| [GHSA-p88q-p28c-j9jf](logto-ghsa-p88q-p28c-j9jf.md) | Logto | 2026-09-01 | high | medium | Logto social/SSO landing flow honoured an attacker-controlled native_callback p… |
| [GHSA-vrv3-3j98-vfpp](logto-ghsa-vrv3-3j98-vfpp.md) | Logto | 2026-09-01 | high | medium | Logto token exchange accepted an ID token as an access-token subject and ignore… |
| [GHSA-c5hj-jm58-pxh9](logto-ghsa-c5hj-jm58-pxh9.md) | Logto | 2026-11-09 | medium | medium | Logto Account API let third-party OAuth apps fetch a user's stored upstream soc… |
| [GHSA-x8h5-94m9-7jw4](logto-ghsa-x8h5-94m9-7jw4.md) | Logto | 2026-11-09 | medium | medium | Logto email/SMS connector credentials were returned in API responses and stored… |
| [CVE-2026-15616](logto-cve-2026-15616.md) | Logto | 2026-07-23 | critical | low | Logto did not enforce locally configured MFA on SSO sign-in, letting users skip… |
| [CVE-2026-15615](logto-cve-2026-15615.md) | Logto | 2026-07-23 | high | low | Logto did not validate SAML Conditions, so attackers could strip time and audie… |
| [CVE-2026-55377, GHSA-q4h3-38gc-4p4j](logto-cve-2026-55377.md) | Logto | 2026-07-01 | high | low | Logto Account Center treated a freshly verified WebAuthn registration record as… |
| [CVE-2026-55789, GHSA-vfpw-vq44-4p63](logto-cve-2026-55789.md) | Logto | 2026-07-01 | high | low | Logto SAML IdP inserted user-controlled profile attributes unescaped into signe… |
| [CVE-2026-56739, GHSA-3556-624q-c5w3](logto-cve-2026-56739.md) | Logto | 2026-09-01 | high | low | Logto webhooks and custom OAuth2 connector userinfo URLs were fetched with no I… |
| [CVE-2026-62317, GHSA-qp7j-c3q2-g739](logto-cve-2026-62317.md) | Logto | 2026-07-01 | high | low | Logto built a regular expression from the unescaped email domain when blocking… |
| [CVE-2026-63188, GHSA-rxjr-6c9q-h67x](logto-cve-2026-63188.md) | Logto | 2026-07-02 | high | low | logto-tunnel joined the raw request URL onto the experience directory, letting… |
| [CVE-2026-63203, GHSA-6g9q-qrx7-3jxf](logto-cve-2026-63203.md) | Logto | 2026-09-01 | high | low | Logto Account API returned stored third-party provider access tokens to callers… |
| [CVE-2026-82262](logto-cve-2026-82262.md) | Logto | 2026-08-28 | high | low | Logto webhook test endpoint let tenant admins make the server POST to internal… |
| [CVE-2026-82263](logto-cve-2026-82263.md) | Logto | 2026-08-28 | high | low | Logto OIDC SSO connector creation fetched an unvalidated issuer URL, letting te… |
| [GHSA-53xv-5vhj-8cp3](logto-ghsa-53xv-5vhj-8cp3.md) | Logto | 2026-12-07 | high | low | Logto Management API identity routes put the URL target into a SQL JSON path li… |
| [GHSA-59v6-83r4-9883](logto-ghsa-59v6-83r4-9883.md) | Logto | 2026-12-07 | high | low | Logto email format regex had cubic matching time, letting one unauthenticated r… |
| [GHSA-5wr4-942j-h43m](logto-ghsa-5wr4-942j-h43m.md) | Logto | 2026-09-01 | high | low | Logto JWT customizer scripts ran in node:vm with no effective timeout, letting… |
| [GHSA-7pwr-23v9-vqqq](logto-ghsa-7pwr-23v9-vqqq.md) | Logto | 2026-12-07 | high | low | Logto SMTP connector passed unvalidated config keys to nodemailer, letting Mana… |
| [GHSA-9j7f-vqr7-2w32](logto-ghsa-9j7f-vqr7-2w32.md) | Logto | 2026-12-07 | high | low | A small unauthenticated SAML AuthnRequest could make Logto spend quadratic time… |
| [GHSA-cr4j-qhrf-249w](logto-ghsa-cr4j-qhrf-249w.md) | Logto | 2026-11-09 | high | low | @logto/tunnel sized a read buffer from the unclamped Range end, so one unauthen… |
| [GHSA-crc8-q4hm-4564](logto-ghsa-crc8-q4hm-4564.md) | Logto | 2026-09-01 | high | low | A Logto third-party app with only the openid scope could set an initial passwor… |
| [GHSA-f78f-ghjf-hrx2](logto-ghsa-f78f-ghjf-hrx2.md) | Logto | 2026-11-09 | high | low | Logto skipped mandatory MFA when any verified enterprise-SSO or passkey record… |
| [GHSA-m7px-7mj4-gj53](logto-ghsa-m7px-7mj4-gj53.md) | Logto | 2026-11-09 | high | low | Switching a Logto interaction from sign-in to register after identification ski… |
| [GHSA-q2cp-fxqr-p6x9](logto-ghsa-q2cp-fxqr-p6x9.md) | Logto | 2026-12-07 | high | low | Logto SHA-crypt legacy password verification took quadratic time in password le… |
| [GHSA-rvvw-pm5j-56jp](logto-ghsa-rvvw-pm5j-56jp.md) | Logto | 2026-12-07 | high | low | Logto ran quadratic password-policy scans even on over-long passwords, letting… |
| [CVE-2026-144596](logto-cve-2026-144596.md) | Logto | 2026-12-04 | medium | low | Logto Management API built SQL with the social identity target unescaped, allow… |
| [CVE-2026-54714, GHSA-cpm5-w86q-w85f](logto-cve-2026-54714.md) | Logto | 2026-07-01 | medium | low | Logto echoed the SAML RelayState and response values into an auto-submitting HT… |
| [CVE-2026-55370, GHSA-6wj7-c66m-6c82](logto-cve-2026-55370.md) | Logto | 2026-07-01 | medium | low | Logto accepted a TOTP code a second time while it was still inside the acceptan… |
| [CVE-2026-63187, GHSA-869c-8mm3-w5cj](logto-cve-2026-63187.md) | Logto | 2026-08-14 | medium | low | Logto Commitlint GitHub Actions workflow interpolated the PR title into a shell… |
| [GHSA-25xg-rqq2-87gq](logto-ghsa-25xg-rqq2-87gq.md) | Logto | 2026-11-09 | medium | low | Logto SAML authn endpoint processed XML that was not well formed because its va… |
| [GHSA-h78h-2fqr-6p46](logto-ghsa-h78h-2fqr-6p46.md) | Logto | 2026-12-07 | medium | low | Logto turned wildcard email list entries and redirect URIs into regexes with ex… |
| [GHSA-j4c2-52v3-57j8](logto-ghsa-j4c2-52v3-57j8.md) | Logto | 2026-12-07 | medium | low | Logto accepted imported password digests with unbounded cost parameters, lettin… |
| [GHSA-x8cf-7x64-p9hm](logto-ghsa-x8cf-7x64-p9hm.md) | Logto | 2026-12-07 | medium | low | Logto integration-test workflow interpolated github.head_ref into a shell step,… |
| [GHSA-xr43-mq36-98xj](logto-ghsa-xr43-mq36-98xj.md) | Logto | 2026-12-07 | medium | low | @logto/tunnel followed symlinks inside the experience directory, letting reques… |
| [CVE-2025-57282, GHSA-qr28-p3wr-mxq3](ngrok-cve-2025-57282.md) | ngrok (npm wrapper) | 2026-05-18 | high | low | ngrok npm package versions 4.3.3 and 5.0.0-beta.2 were vulnerable to command in… |
| [CVE-2026-40575, GHSA-7x63-xv5r-3p2x](oauth2-proxy-cve-2026-40575.md) | oauth2-proxy | 2026-04-14 | critical | high | oauth2-proxy in reverse-proxy mode trusted a client-supplied X-Forwarded-Uri wh… |
| [GHSA-63jm-59jj-478j](oauth2-proxy-ghsa-63jm-59jj-478j.md) | oauth2-proxy | 2026-10-01 | critical | high | oauth2-proxy skip-auth path exemptions could be bypassed when downstream compon… |
| [GHSA-wr5q-7wxw-x568](oauth2-proxy-ghsa-wr5q-7wxw-x568.md) | oauth2-proxy | 2026-10-01 | critical | high | Trusted-IP exemption bypassed by spoofing the real-client-IP header or abusing… |
| [CVE-2026-41059, GHSA-pxq7-h93f-9jrg](oauth2-proxy-cve-2026-41059.md) | oauth2-proxy | 2026-04-14 | high | high | oauth2-proxy skip-auth patterns could be widened with a # or %23 in the path, m… |
| [CVE-2026-40574, GHSA-c5c4-8r6x-56w3](oauth2-proxy-cve-2026-40574.md) | oauth2-proxy | 2026-04-14 | medium | high | oauth2-proxy email_domain check accepted multi-@ email claims such as attacker@… |
| [GHSA-hhqp-vx7f-5c6m](oauth2-proxy-ghsa-hhqp-vx7f-5c6m.md) | oauth2-proxy | 2026-10-01 | medium | high | oauth2-proxy logged the complete HTTP request, including cookies and Authorizat… |
| [CVE-2026-34454, GHSA-f24x-5g9q-753f](oauth2-proxy-cve-2026-34454.md) | oauth2-proxy | 2026-04-14 | low | medium | oauth2-proxy stopped clearing the session cookie when rendering the sign-in pag… |
| [CVE-2026-34457, GHSA-5hvv-m4w4-gf6v](oauth2-proxy-cve-2026-34457.md) | oauth2-proxy | 2026-04-14 | critical | low | oauth2-proxy treated any request with the health-check User-Agent as a successf… |
| [CVE-2026-33504, GHSA-r9w3-57w2-gch2](ory-hydra-cve-2026-33504.md) | Ory Hydra | 2026-03-20 | high | low | Admin list APIs accept forged encrypted pagination tokens that inject SQL when… |
| [CVE-2026-33505, GHSA-c38g-mx2c-9wf2](ory-keto-cve-2026-33505.md) | Ory Keto | 2026-03-20 | high | low | GetRelationships accepts forged pagination tokens leading to SQL injection, wit… |
| [CVE-2026-33503, GHSA-hgx2-28f8-6g2r](ory-kratos-cve-2026-33503.md) | Ory Kratos | 2026-03-20 | high | low | ListCourierMessages admin API accepts forged pagination tokens leading to SQL i… |
| [CVE-2026-33494, GHSA-p224-6x5r-fjpm](ory-oathkeeper-cve-2026-33494.md) | Ory Oathkeeper | 2026-03-20 | critical | high | Rules matched against the raw un-normalised path, so /public/../admin reaches p… |
| [CVE-2026-33496, GHSA-4mq7-pvjg-xp2r](ory-oathkeeper-cve-2026-33496.md) | Ory Oathkeeper | 2026-03-20 | high | medium | Introspection cache keyed only by token, so a token valid on one introspection… |
| [CVE-2026-33495, GHSA-vhr5-ggp3-qq85](ory-oathkeeper-cve-2026-33495.md) | Ory Oathkeeper | 2026-03-20 | medium | medium | X-Forwarded-Proto was always honoured for rule matching even when trust_forward… |
| [CVE-2026-33506, GHSA-3wjr-6gw8-9j22](ory-polis-cve-2026-33506.md) | Ory Polis | 2026-03-20 | high | medium | Login page passes the callbackUrl query parameter to router.push unchecked, all… |
| [CVE-2026-136132, GHSA-5h3v-3645-78xj](pangolin-cve-2026-136132.md) | Pangolin | 2026-11-19 | critical | high | Path-based bypass rules ignored encoded slashes, so %2F paths passed the access… |
| [GHSA-5ph5-x9xv-86fv](pangolin-ghsa-5ph5-x9xv-86fv.md) | Pangolin | 2026-11-19 | critical | high | Share-link access tokens were not bound to their resource, authenticating to an… |
| [CVE-2026-72001](pangolin-cve-2026-72001.md) | Pangolin | 2026-08-31 | high | high | Share-link authentication omitted the resource id from token verification, so o… |
| [GHSA-9784-q2hc-2qqq](pangolin-ghsa-9784-q2hc-2qqq.md) | Pangolin | 2026-11-19 | high | high | AI gateway forwards the caller's Cookie header, including dashboard session, to… |
| [GHSA-m664-jx49-xhw7](pangolin-ghsa-m664-jx49-xhw7.md) | Pangolin | 2026-11-19 | medium | high | Short-lived request token never consumed because the delete hit the wrong table… |
| [GHSA-fhv5-xx8r-wxfg](pangolin-ghsa-fhv5-xx8r-wxfg.md) | Pangolin | 2026-11-16 | critical | medium | Resource-session cache key omitted the resource id, so a session for one resour… |
| [GHSA-crpc-rp68-mfm3](pangolin-ghsa-crpc-rp68-mfm3.md) | Pangolin | 2026-11-30 | high | medium | Private AI gateway skips per-resource authorisation and trusts a client-supplie… |
| [CVE-2026-149952, GHSA-644r-xxfr-r2cx](pangolin-cve-2026-149952.md) | Pangolin | 2026-11-30 | medium | medium | Dashboard pages pick a browser-gateway target from a client-supplied p-host hea… |
| [GHSA-9jf6-h455-mjxr](pangolin-ghsa-9jf6-h455-mjxr.md) | Pangolin | 2026-11-30 | medium | medium | Deleting a role leaves its members' devices with access to private resources un… |
| [GHSA-mwjq-ccjw-mc3v](pangolin-ghsa-mwjq-ccjw-mc3v.md) | Pangolin | 2026-11-30 | medium | medium | AI gateway attributes requests to users from unauthenticated client-supplied re… |
| [CVE-2026-149967, GHSA-9xxh-cx3p-fx3m](pangolin-cve-2026-149967.md) | Pangolin | 2026-11-19 | critical | low | Target creation binds a resource to a site without checking both belong to the… |
| [GHSA-3cfx-v2f2-3mqq](pangolin-ghsa-3cfx-v2f2-3mqq.md) | Pangolin | 2026-11-19 | critical | low | Access middlewares resolve objects from query parameters while handlers use the… |
| [GHSA-5fhj-4377-xc89](pangolin-ghsa-5fhj-4377-xc89.md) | Pangolin | 2026-11-30 | critical | low | Prototype pollution via Newt Docker labels lets a site agent become admin of ot… |
| [GHSA-hpcv-689w-jrg3](pangolin-ghsa-hpcv-689w-jrg3.md) | Pangolin | 2026-11-16 | critical | low | Unescaped target path interpolated into Traefik router rules lets org users inj… |
| [GHSA-v6q2-c45v-8vx8](pangolin-ghsa-v6q2-c45v-8vx8.md) | Pangolin | 2026-11-16 | critical | low | Attaching another org's resource policy to one's own resource exposes and edits… |
| [CVE-2026-152625, GHSA-3pr6-pcvv-9jrp](pangolin-cve-2026-152625.md) | Pangolin | 2026-11-19 | high | low | Unauthenticated internal API returns decrypted OIDC client id and secret for ev… |
| [CVE-2026-152628, GHSA-jrw8-9wwj-v598](pangolin-cve-2026-152628.md) | Pangolin | 2026-11-30 | high | low | Org admins could create local-site targets pointing at Pangolin's internal API,… |
| [CVE-2026-155668, GHSA-8545-x36p-gq22](pangolin-cve-2026-155668.md) | Pangolin | 2026-11-30 | high | low | Domain-attached redirects could answer on another organisation's hostname and o… |
| [GHSA-3cxv-w5ph-7p6h](pangolin-ghsa-3cxv-w5ph-7p6h.md) | Pangolin | 2026-11-19 | high | low | Hard-coded installer key lets anyone register a remote exit node and reach hybr… |
| [GHSA-3v9x-p98q-v9xm](pangolin-ghsa-3v9x-p98q-v9xm.md) | Pangolin | 2026-11-30 | high | low | AI gateway fetches an org-configured upstreamUrl without destination checks, re… |
| [GHSA-5772-vhpw-ppr8](pangolin-ghsa-5772-vhpw-ppr8.md) | Pangolin | 2026-11-19 | high | low | Unauthenticated lookup-user endpoint rate-limited by looked-up identifier, allo… |
| [GHSA-h2fx-28w9-5j77](pangolin-ghsa-h2fx-28w9-5j77.md) | Pangolin | 2026-11-30 | high | low | Delegated API-key and invite permissions let a narrow custom role grant itself… |
| [GHSA-jvg3-hj7x-crcp](pangolin-ghsa-jvg3-hj7x-crcp.md) | Pangolin | 2026-11-30 | high | low | Device approval decisions applied to any org's pending approval because the org… |
| [GHSA-w92q-9g55-f4r2](pangolin-ghsa-w92q-9g55-f4r2.md) | Pangolin | 2026-11-19 | high | low | Inverted hostname-uniqueness check lets any org create a resource on another or… |
| [CVE-2026-142100, GHSA-xwxw-2638-jcpp](pangolin-cve-2026-142100.md) | Pangolin | 2026-11-30 | medium | low | Unauthenticated resource auth-info endpoint leaks name, internal URL and auth m… |
| [CVE-2026-151147, GHSA-q435-g5g9-3j59](pangolin-cve-2026-151147.md) | Pangolin | 2026-12-07 | medium | low | Org-admin regex path rules compiled and run against every pre-auth request path… |
| [CVE-2026-3209](pangolin-cve-2026-3209.md) | Pangolin | 2026-02-25 | medium | low | Improper access control in verifyRoleAccess / verifyApiKeyRoleAccess in the rol… |
| [GHSA-4g5q-jhqv-4j6c](pangolin-ghsa-4g5q-jhqv-4j6c.md) | Pangolin | 2026-11-30 | medium | low | Alert webhooks and HTTP log streaming fetch admin-configured URLs with no IP va… |
| [GHSA-9vcq-r7wr-9r3r](pangolin-ghsa-9vcq-r7wr-9r3r.md) | Pangolin | 2026-11-19 | medium | low | Olm peer/add installs WireGuard peers on sites the client is not associated wit… |
| [GHSA-c5c6-hhqh-9jch](pangolin-ghsa-c5c6-hhqh-9jch.md) | Pangolin | 2026-11-30 | medium | low | Any authenticated user can read other orgs' round-trip message status by sequen… |
| [GHSA-j32m-3vr4-9ghw](pangolin-ghsa-j32m-3vr4-9ghw.md) | Pangolin | 2026-11-19 | medium | low | Missing domain access check and resourceId validation allow cross-org domain re… |
| [CVE-2026-50285, GHSA-ggw3-5987-rx77](pomerium-cve-2026-50285.md) | Pomerium | 2026-06-04 | high | medium | Pre-auth callback decompresses attacker-encrypted zstd payloads without a size… |
| [GHSA-2mw7-pp2q-hw2f](pomerium-ghsa-2mw7-pp2q-hw2f.md) | Pomerium | 2026-12-14 | medium | low | Kubernetes impersonation proxy could be bypassed to call the API server as Pome… |
| [GHSA-pj2c-mjp8-p2m9](pomerium-ghsa-pj2c-mjp8-p2m9.md) | Pomerium | 2026-10-02 | low | low | Filter misconfiguration prevented upstream connection reuse across clients, cau… |
| [CVE-2026-31813, GHSA-v36f-qvww-8w8m](supabase-auth-cve-2026-31813.md) | Supabase Auth (GoTrue) | 2026-03-11 | medium | high | Apple and Azure ID-token flow accepted tokens from attacker-controlled OIDC iss… |
| [CVE-2026-123799, GHSA-w9fp-wv6g-pqv8](supertokens-cve-2026-123799.md) | SuperTokens | 2026-10-16 | high | high | Dashboard sessions never checked for expiry, so expired admin sessions kept aut… |
| [CVE-2026-146633, GHSA-gqxr-rwq8-hvrq](supertokens-cve-2026-146633.md) | SuperTokens | 2026-10-22 | high | high | supertokens-golang verified id_token signatures but not aud or iss, so an id_to… |
| [CVE-2026-146634, GHSA-j9qp-rxcc-p53p](supertokens-cve-2026-146634.md) | SuperTokens | 2026-10-22 | high | high | supertokens-node: Apple form_post callback redirected to a frontendRedirectURI… |
| [CVE-2026-146635, GHSA-3vrp-2rj4-wvw6](supertokens-cve-2026-146635.md) | SuperTokens | 2026-10-22 | high | high | supertokens-python: Apple form_post callback redirected to a frontendRedirectUR… |
| [CVE-2026-146636, GHSA-4wv9-8h92-4cg8](supertokens-cve-2026-146636.md) | SuperTokens | 2026-10-22 | high | high | supertokens-golang: Apple form_post callback redirected to a frontendRedirectUR… |
| [GHSA-43xx-6crf-23mc](supertokens-ghsa-43xx-6crf-23mc.md) | SuperTokens | 2026-10-22 | high | high | supertokens-python: dashboard write restriction checked whether the raw URL inc… |
| [GHSA-cwq8-r97g-9cvh](supertokens-ghsa-cwq8-r97g-9cvh.md) | SuperTokens | 2026-10-22 | high | high | supertokens-node: dashboard write restriction checked whether the raw URL inclu… |
| [GHSA-hqq3-8w38-vh5v](supertokens-ghsa-hqq3-8w38-vh5v.md) | SuperTokens | 2026-10-22 | high | high | supertokens-golang: dashboard write restriction checked whether the raw URL inc… |
| [CVE-2026-123797, GHSA-q7mc-f2jm-r4gr](supertokens-cve-2026-123797.md) | SuperTokens | 2026-10-16 | high | medium | Unknown tenant path prefix makes API-key and IP checks fail open while the hand… |
| [CVE-2026-123801, GHSA-3r7x-rhvc-fw28](supertokens-cve-2026-123801.md) | SuperTokens | 2026-10-16 | high | medium | SAML callback never consumed the RelayState or recorded assertion IDs, so one c… |
| [GHSA-496x-gccr-82xf](supertokens-ghsa-496x-gccr-82xf.md) | SuperTokens | 2026-10-22 | high | medium | supertokens-node decompressed gzip and deflate request bodies on unauthenticate… |
| [GHSA-4hf2-33qv-rq88](supertokens-ghsa-4hf2-33qv-rq88.md) | SuperTokens | 2026-10-22 | high | medium | supertokens-python: automatic account linking checked that the incoming email w… |
| [GHSA-93m2-695m-88qg](supertokens-ghsa-93m2-695m-88qg.md) | SuperTokens | 2026-10-22 | high | medium | supertokens-node: automatic account linking checked that the incoming email was… |
| [GHSA-gwhx-68r6-qm37](supertokens-ghsa-gwhx-68r6-qm37.md) | SuperTokens | 2026-11-09 | high | medium | SuperTokens Core OpenTelemetry method spans exported every traced argument, inc… |
| [GHSA-hpc5-3pxp-x6q7](supertokens-ghsa-hpc5-3pxp-x6q7.md) | SuperTokens | 2026-10-22 | high | medium | supertokens-golang panicked on an access token whose JWT header lacked a string… |
| [GHSA-hqvg-896m-p9q6](supertokens-ghsa-hqvg-896m-p9q6.md) | SuperTokens | 2026-11-09 | high | medium | SuperTokens Core OAuth client endpoints did not check client ownership and pass… |
| [GHSA-rccr-fgjm-5vj6](supertokens-ghsa-rccr-fgjm-5vj6.md) | SuperTokens | 2026-11-09 | high | medium | SuperTokens Core SAML replay protection could be bypassed by an assertion witho… |
| [GHSA-rg6v-28j6-7rj9](supertokens-ghsa-rg6v-28j6-7rj9.md) | SuperTokens | 2026-11-09 | high | medium | SuperTokens Core skipped API-key and IP checks for an existing app that briefly… |
| [GHSA-wqq3-fv92-4r77](supertokens-ghsa-wqq3-fv92-4r77.md) | SuperTokens | 2026-11-09 | high | medium | SuperTokens Core dashboard core-config API returned database password, connecti… |
| [CVE-2026-123804, GHSA-2pc4-vw9j-454c](supertokens-cve-2026-123804.md) | SuperTokens | 2026-10-16 | medium | medium | Session creation raced account unlink, so a session inserted after unlink revok… |
| [GHSA-46hr-c4pm-7mx5](supertokens-ghsa-46hr-c4pm-7mx5.md) | SuperTokens | 2026-10-22 | medium | medium | supertokens-node AWS Lambda adapter stripped the API Gateway stage as a bare st… |
| [GHSA-4gh4-865v-mvp9](supertokens-ghsa-4gh4-865v-mvp9.md) | SuperTokens | 2026-11-09 | medium | medium | SuperTokens Core bulk import error messages included imported plain-text passwo… |
| [GHSA-4jp4-pv69-8pj9](supertokens-ghsa-4jp4-pv69-8pj9.md) | SuperTokens | 2026-11-09 | medium | medium | SuperTokens Core left password reset tokens and sessions valid after email, pas… |
| [GHSA-8q27-96vx-r652](supertokens-ghsa-8q27-96vx-r652.md) | SuperTokens | 2026-11-09 | medium | medium | SuperTokens Core skipped API-key and IP checks when the appId in the path did n… |
| [GHSA-v546-3qmg-crjx](supertokens-ghsa-v546-3qmg-crjx.md) | SuperTokens | 2026-11-09 | medium | medium | SuperTokens Core WebAuthn sign-in options could be consumed twice by concurrent… |
| [GHSA-xf2m-rvh2-qphf](supertokens-ghsa-xf2m-rvh2-qphf.md) | SuperTokens | 2026-11-09 | medium | medium | SuperTokens Core legacy SAML token endpoint ignored the authorization code, so… |
| [CVE-2026-123800, GHSA-4rf2-xqvf-8rcx](supertokens-cve-2026-123800.md) | SuperTokens | 2026-10-16 | critical | low | App-scoped API key can rewrite the parent connection URI domain's config and AP… |
| [CVE-2026-123798, GHSA-gvx2-mwmj-wwvj](supertokens-cve-2026-123798.md) | SuperTokens | 2026-10-16 | high | low | SAML signature verified without profile validation, allowing XML Signature Wrap… |
| [CVE-2026-123802, GHSA-wfg2-vqfg-rqh6](supertokens-cve-2026-123802.md) | SuperTokens | 2026-10-16 | high | low | SAML audience was checked for the response as a whole while identity was read f… |
| [CVE-2026-123803, GHSA-6v34-w48w-44rc](supertokens-cve-2026-123803.md) | SuperTokens | 2026-10-16 | high | low | WebAuthn sign-in looked up options and credential owner without the tenant, so… |
| [GHSA-2m5j-wc9f-jxc9](supertokens-ghsa-2m5j-wc9f-jxc9.md) | SuperTokens | 2026-10-22 | high | low | supertokens-golang: WebAuthn account recovery accepted options generated for an… |
| [GHSA-4q5j-g87v-jg3j](supertokens-ghsa-4q5j-g87v-jg3j.md) | SuperTokens | 2026-10-22 | high | low | supertokens-python: WebAuthn account recovery accepted options generated for an… |
| [GHSA-7xgh-95v6-9224](supertokens-ghsa-7xgh-95v6-9224.md) | SuperTokens | 2026-10-22 | high | low | supertokens-node: WebAuthn account recovery accepted options generated for anot… |
| [GHSA-9mv6-rgp8-qc98](supertokens-ghsa-9mv6-rgp8-qc98.md) | SuperTokens | 2026-11-09 | high | low | SuperTokens Core deprecated tenant update APIs could turn a required secondary… |
| [GHSA-j2gj-xm95-8ggf](supertokens-ghsa-j2gj-xm95-8ggf.md) | SuperTokens | 2026-11-09 | high | low | SuperTokens Core TOTP checks raced under concurrency and were stored per tenant… |
| [GHSA-m734-pwcf-jp9x](supertokens-ghsa-m734-pwcf-jp9x.md) | SuperTokens | 2026-11-09 | high | low | SuperTokens Core OAuth login and consent accept/reject endpoints did not check… |
| [GHSA-qq3r-g9v7-4853](supertokens-ghsa-qq3r-g9v7-4853.md) | SuperTokens | 2026-11-09 | high | low | SuperTokens Core third-party sign-in rewrote the email of another tenant's user… |
| [CVE-2026-37171](supertokens-cve-2026-37171.md) | SuperTokens | 2026-08-07 | medium | low | SuperTokens Core lacked tenant separation, letting an authenticated party in on… |
| [GHSA-2w87-q3mm-f3v2](supertokens-ghsa-2w87-q3mm-f3v2.md) | SuperTokens | 2026-11-09 | medium | low | Email-password sign-up auto-verified placeholder fake emails belonging to other… |
| [GHSA-hg2v-c5hc-6822](supertokens-ghsa-hg2v-c5hc-6822.md) | SuperTokens | 2026-11-09 | medium | low | SuperTokens Core WebAuthn stored client-supplied credential ids, resolved the s… |
| [GHSA-p3g5-65f3-544w](supertokens-ghsa-p3g5-65f3-544w.md) | SuperTokens | 2026-10-22 | medium | low | supertokens-golang FetchAndSetClaim built role and permission claims for the pu… |
| [GHSA-p8xx-gvr9-52wq](supertokens-ghsa-p8xx-gvr9-52wq.md) | SuperTokens | 2026-11-09 | medium | low | SuperTokens Core dashboard and email-password sign-in revealed whether an email… |
| [GHSA-4gjh-4r5h-p8fc](supertokens-ghsa-4gjh-4r5h-p8fc.md) | SuperTokens | 2026-10-22 | low | low | supertokens-python: validate_access_token_structure never checked the tId claim… |
| [GHSA-4ppr-m64c-mjv3](supertokens-ghsa-4ppr-m64c-mjv3.md) | SuperTokens | 2026-11-09 | low | low | SuperTokens Core WebAuthn recovery API resolved users by app rather than tenant… |
| [GHSA-8645-f2j4-v8qj](supertokens-ghsa-8645-f2j4-v8qj.md) | SuperTokens | 2026-10-22 | low | low | supertokens-node: validateAccessTokenStructure never checked the tId claim of v… |
| [GHSA-vw3m-mqr7-wgvf](supertokens-ghsa-vw3m-mqr7-wgvf.md) | SuperTokens | 2026-11-09 | low | low | SuperTokens Core in PostgreSQL LEGACY mode allowed concurrent account-linking r… |
| [TS-2026-018](tailscale-ts-2026-018.md) | Tailscale | 2026-11-12 | unknown | high | Kubernetes API proxy fell back to client X-Forwarded-For when peer lookup faile… |
| [TS-2026-003](tailscale-ts-2026-003.md) | Tailscale | 2026-05-29 | unknown | medium | Tailscale coordination server wrote complete OAuth client access tokens into ta… |
| [TS-2026-008](tailscale-ts-2026-008.md) | Tailscale | 2026-07-13 | unknown | medium | A request with a non-absolute path sent the Serve handler lookup into an endles… |
| [TS-2026-010](tailscale-ts-2026-010.md) | Tailscale | 2026-07-24 | unknown | medium | Forwarded SSH environment variables were visible on the child command line and… |
| [TS-2026-017](tailscale-ts-2026-017.md) | Tailscale | 2026-10-26 | unknown | medium | HTTP/2 streams shared one context so capability headers for one mount leaked in… |
| [TS-2026-019](tailscale-ts-2026-019.md) | Tailscale | 2026-12-02 | unknown | medium | Kubernetes API proxy accepted PROXY protocol headers locally letting local proc… |
| [CVE-2026-107060](tailscale-cve-2026-107060.md) | Tailscale | 2026-10-29 | critical | low | Insecure permissions in the Tailscale Android app let unauthorized parties chan… |
| [TS-2026-001](tailscale-ts-2026-001.md) | Tailscale | 2026-01-15 | unknown | low | Tailscale macOS tssentineld built a sudo shell command with the username interp… |
| [TS-2026-002](tailscale-ts-2026-002.md) | Tailscale | 2026-05-13 | unknown | low | Tailscale client web interface /api/routes reset exit node and subnet routes on… |
| [TS-2026-004](tailscale-ts-2026-004.md) | Tailscale | 2026-06-03 | unknown | low | Tailscale SSH checked Unix socket forwarding permissions lexically without reso… |
| [TS-2026-005](tailscale-ts-2026-005.md) | Tailscale | 2026-06-03 | unknown | low | Non-root Serve operator could make root tailscaled proxy to privileged Unix soc… |
| [TS-2026-006](tailscale-ts-2026-006.md) | Tailscale | 2026-06-11 | unknown | low | Tailscale SSH accepted numeric UIDs as usernames so UID 0 bypassed nonroot ACL… |
| [TS-2026-007](tailscale-ts-2026-007.md) | Tailscale | 2026-07-10 | unknown | low | Service IPs accepted traffic on unadvertised ports and forwarded it to loopback… |
| [TS-2026-009](tailscale-ts-2026-009.md) | Tailscale | 2026-07-13 | unknown | low | SSH usernames starting with a dash were passed to getent as flags, leading to a… |
| [TS-2026-011](tailscale-ts-2026-011.md) | Tailscale | 2026-08-18 | unknown | low | 4via6 subnet routers forwarded to loopback, link-local and metadata addresses e… |
| [TS-2026-012](tailscale-ts-2026-012.md) | Tailscale | 2026-10-13 | unknown | low | libtailscale keyed passed descriptors by the sender fd so connections got the w… |
| [TS-2026-013](tailscale-ts-2026-013.md) | Tailscale | 2026-10-21 | unknown | low | Eight compromised eMudhra intermediate CAs could issue certificates for any dom… |
| [TS-2026-014](tailscale-ts-2026-014.md) | Tailscale | 2026-10-26 | unknown | low | SSH Unix socket forwarding ran as root, letting users reach root-only sockets |
| [TS-2026-015](tailscale-ts-2026-015.md) | Tailscale | 2026-10-26 | unknown | low | Authenticated SSH peers could grow tailscaled memory with window-change and env… |
| [TS-2026-016](tailscale-ts-2026-016.md) | Tailscale | 2026-10-26 | unknown | low | Serve TCP forwards to Unix sockets dialed as root and symlink checks ran only a… |
| [teleport-18-9-2-aws-x-forwarded-host-ssrf](teleport-18-9-2-aws-x-forwarded-host-ssrf.md) | teleport | 2026-06-26 | unknown | high | Teleport AWS app access trusted a client X-Forwarded-Host header, letting a cra… |
| [teleport-18-10-1-aws-console-destination-bypass](teleport-18-10-1-aws-console-destination-bypass.md) | teleport | 2026-08-19 | high | medium | Teleport checked AWS Console app destinations with raw string prefix matching i… |
| [teleport-18-10-1-kube-url-encoding-rbac-bypass](teleport-18-10-1-kube-url-encoding-rbac-bypass.md) | teleport | 2026-08-19 | high | medium | Teleport misclassified URL-encoded Kubernetes subresource paths, so exec, attac… |
| [teleport-18-10-1-sso-mfa-bypass](teleport-18-10-1-sso-mfa-bypass.md) | teleport | 2026-08-19 | high | medium | Teleport Auth accepted an empty SSO MFA token before the SSO callback had store… |
| [teleport-18-10-3-oidc-idp-jwt-minting](teleport-18-10-3-oidc-idp-jwt-minting.md) | teleport | 2026-08-19 | high | medium | Teleport GenerateAppToken let app service nodes mint OIDC IdP JWTs with any sub… |
| [teleport-18-10-1-cloud-discovery-integration-bypass](teleport-18-10-1-cloud-discovery-integration-bypass.md) | teleport | 2026-08-19 | high | low | Teleport Cloud DiscoveryConfigs did not always require an integration for every… |
| [teleport-18-10-1-join-request-proxy-crash](teleport-18-10-1-join-request-proxy-crash.md) | teleport | 2026-08-19 | high | low | A crafted unauthenticated IAM or Azure join request with missing data made the… |
| [teleport-18-10-1-moderated-file-transfer-exec](teleport-18-10-1-moderated-file-transfer-exec.md) | teleport | 2026-08-19 | high | low | An approved Teleport moderated file-transfer request could be consumed by a non… |
| [teleport-18-10-1-tcp-mcp-app-authz-bypass](teleport-18-10-1-tcp-mcp-app-authz-bypass.md) | teleport | 2026-08-19 | high | low | When several Teleport apps shared one public address, authorization could be ch… |
| [teleport-18-10-1-x509-subject-forgery](teleport-18-10-1-x509-subject-forgery.md) | teleport | 2026-08-19 | high | low | Several Teleport trusted-cluster TLS paths skipped intended peer certificate ve… |
| [teleport-18-10-3-access-monitoring-rules-bypass](teleport-18-10-3-access-monitoring-rules-bypass.md) | teleport | 2026-08-19 | high | low | Teleport Access Monitoring Rules ignored constrained requested resources when e… |
| [teleport-18-10-3-connect-updater-lpe](teleport-18-10-3-connect-updater-lpe.md) | teleport | 2026-08-19 | high | low | The Teleport Connect per-machine Windows updater staged installers in a user-in… |
| [teleport-18-10-3-integration-routing-rce](teleport-18-10-3-integration-routing-rce.md) | teleport | 2026-08-19 | high | low | MCP and other apps without integration support could trigger Teleport proxy-loc… |
| [teleport-18-10-3-roles-anywhere-authz-bypass](teleport-18-10-3-roles-anywhere-authz-bypass.md) | teleport | 2026-08-19 | high | low | Teleport issued AWS Roles Anywhere credentials before the normal app authorizat… |
| [teleport-18-7-6-cross-node-recording-access](teleport-18-7-6-cross-node-recording-access.md) | teleport | 2026-04-29 | high | low | Teleport did not fully authorize system service access to recordings and audit… |
| [teleport-18-7-6-encrypted-recordings-authz-bypass](teleport-18-7-6-encrypted-recordings-authz-bypass.md) | teleport | 2026-04-29 | high | low | Some Teleport v18 encrypted session recording APIs lacked authorization checks,… |
| [teleport-18-7-6-aws-db-endpoint-ssrf](teleport-18-7-6-aws-db-endpoint-ssrf.md) | teleport | 2026-04-29 | medium | low | Teleport did not validate AWS database endpoints for DynamoDB, OpenSearch and K… |
| [CVE-2026-144489](teleport-cve-2026-144489.md) | Teleport | 2026-12-05 | high | medium | Unauthenticated WebSocket frame header with a huge length made Teleport Proxy a… |
| [CVE-2026-150016](teleport-cve-2026-150016.md) | Teleport | 2026-12-11 | high | low | Git push auditing buffered the whole push in memory when the flush-pkt arrived… |
| [CVE-2026-150025](teleport-cve-2026-150025.md) | Teleport | 2026-12-11 | high | low | Desktop protocol messages with client-declared 32-bit lengths made the Teleport… |
| [CVE-2026-150026](teleport-cve-2026-150026.md) | Teleport | 2026-12-11 | high | low | Kubernetes session join read WebSocket messages with no size limit allowing mem… |
| [CVE-2026-150017](teleport-cve-2026-150017.md) | Teleport | 2026-12-11 | medium | low | Reading auth connectors with secrets skipped admin-action MFA, exposing OIDC/Gi… |
| [CVE-2026-144488](teleport-cve-2026-144488.md) | Teleport | 2026-12-05 | low | low | Moderated SFTP transfer approval compared path strings and followed symlinks, b… |
| [CVE-2026-150024](teleport-cve-2026-150024.md) | Teleport | 2026-12-11 | low | low | Hardware key agent used a fixed shared temp directory without ownership checks… |
| [CVE-2026-137182, GHSA-vx8c-f5hh-c8pf](tinyauth-cve-2026-137182.md) | tinyauth | 2026-09-07 | critical | high | Tinyauth nginx forward-auth trusted client X-Original-URL to pick which app and… |
| [CVE-2026-33544, GHSA-9q5m-jfc4-wc92](tinyauth-cve-2026-33544.md) | tinyauth | 2026-04-01 | high | high | Tinyauth kept OAuth login state in shared memory so concurrent logins could rec… |
| [CVE-2026-97736, GHSA-r27r-rr9v-vv37](tinyauth-cve-2026-97736.md) | tinyauth | 2026-07-30 | high | high | Tinyauth path allow/block rules were unanchored regexes over the full URI inclu… |
| [CVE-2026-32245, GHSA-xg2q-62g2-cvcm](tinyauth-cve-2026-32245.md) | tinyauth | 2026-03-11 | medium | high | Tinyauth OIDC token endpoint did not check that an authorization code belonged… |
| [CVE-2026-77560, GHSA-328g-jx67-v94g](tinyauth-cve-2026-77560.md) | tinyauth | 2026-07-15 | high | medium | Tinyauth matched hostnames case-sensitively so changing case escaped per-app ac… |
| [CVE-2026-77561, GHSA-9xhm-w3wj-xhqh](tinyauth-cve-2026-77561.md) | tinyauth | 2026-07-15 | medium | medium | Failed logins for 257 distinct usernames triggered a global Tinyauth login lock… |
| [CVE-2026-32246, GHSA-3q28-qjrv-qr39](tinyauth-cve-2026-32246.md) | tinyauth | 2026-03-11 | critical | low | Tinyauth OIDC authorize endpoint issued tokens to users who had not completed T… |
| [GHSA-pcj4-r7vg-3jvw](tinyauth-ghsa-pcj4-r7vg-3jvw.md) | tinyauth | 2026-05-21 | high | low | Tinyauth Kubernetes label provider let any Ingress set access rules for unrelat… |
| [CVE-2026-77582, GHSA-456h-ww26-f758](tinyauth-cve-2026-77582.md) | tinyauth | 2026-07-15 | medium | low | Tinyauth local login took longer for existing users, revealing valid usernames |
| [CVE-2026-55149, GHSA-qqff-5854-px68](vouch-proxy-cve-2026-55149.md) | Vouch Proxy | 2026-06-11 | high | medium | vouch-proxy allocated a slice sized by the part count in an attacker-chosen coo… |
| [CVE-2026-144969, GHSA-8cr2-7rvm-hxq5](zitadel-cve-2026-144969.md) | Zitadel | 2026-12-01 | high | high | Account takeover via host header in the identity provider flow of Login V2 |
| [CVE-2026-32130, GHSA-83pv-4xxp-rm2x](zitadel-cve-2026-32130.md) | Zitadel | 2026-03-11 | high | high | SCIM Authentication Bypass via URL Encoding |
| [CVE-2026-55672, GHSA-xqxv-4jc2-x56x](zitadel-cve-2026-55672.md) | Zitadel | 2026-06-17 | high | high | Missing client_id binding in OIDC authorization code exchange and refresh token… |
| [CVE-2026-140411, GHSA-fphg-99ff-7qrp](zitadel-cve-2026-140411.md) | Zitadel | 2026-11-13 | medium | high | Login V2: external IdP sign-in callback not bound to the initiating browser (lo… |
| [CVE-2026-55669, GHSA-g5h5-m4hm-xjrr](zitadel-cve-2026-55669.md) | Zitadel | 2026-06-17 | medium | high | Missing Token Audience Validation (`aud`) in JWT IdP Provider |
| [CVE-2026-56665, GHSA-v77h-2w3m-94hx](zitadel-cve-2026-56665.md) | Zitadel | 2026-06-22 | medium | high | Missing Token Expiration (`exp`) Validation in JWT IdP Provider |
| [CVE-2026-56666, GHSA-992q-9gwp-7r79](zitadel-cve-2026-56666.md) | Zitadel | 2026-06-22 | medium | high | Auto-linking by email: IdP-side email verification is not checked |
| [CVE-2026-105207, GHSA-g8gj-gq47-xgf4](zitadel-cve-2026-105207.md) | Zitadel | 2026-09-04 | critical | medium | ZITADEL let an unauthenticated user link their own external IdP identity to a v… |
| [CVE-2026-110801, GHSA-738m-7888-jfv8](zitadel-cve-2026-110801.md) | Zitadel | 2026-07-29 | critical | medium | ZITADEL Login V1 accepted forged external IdP fields to pre-create accounts bou… |
| [CVE-2026-105208, GHSA-jh3m-cr2x-qp88](zitadel-cve-2026-105208.md) | Zitadel | 2026-09-04 | high | medium | ZITADEL IdP intent tokens used malleable unauthenticated encryption and could b… |
| [CVE-2026-105213, GHSA-558c-v5wc-9w4q](zitadel-cve-2026-105213.md) | Zitadel | 2026-08-14 | high | medium | ZITADEL Login V2 did not check organization deactivation, so its users kept log… |
| [CVE-2026-109372, GHSA-x4c7-fpcx-w9q6](zitadel-cve-2026-109372.md) | Zitadel | 2026-09-28 | high | medium | ZITADEL accepted a SAML assertion from one IdP to complete a login intent start… |
| [CVE-2026-109373, GHSA-jh92-5mrj-p2w2](zitadel-cve-2026-109373.md) | Zitadel | 2026-09-28 | high | medium | ZITADEL Login V2 rotated and returned tokens for guessable session ids taken fr… |
| [CVE-2026-119127, GHSA-mchc-246r-6m76](zitadel-cve-2026-119127.md) | Zitadel | 2026-10-15 | high | medium | ZITADEL Login V2 built reset and invite email links from client-supplied host h… |
| [CVE-2026-119128, GHSA-84fg-x5h4-w8xv](zitadel-cve-2026-119128.md) | Zitadel | 2026-10-15 | high | medium | Account takeover in Login V2 through a forgeable email verification proof |
| [CVE-2026-119129, GHSA-qj3q-235g-qr6w](zitadel-cve-2026-119129.md) | Zitadel | 2026-10-15 | high | medium | One-Click Account Takeover through Device Code |
| [CVE-2026-135175, GHSA-qvxq-53gh-64f6](zitadel-cve-2026-135175.md) | Zitadel | 2026-11-13 | high | medium | Bypass of GHSA-mchc-246r-6m76: account takeover via userinfo in the public host… |
| [CVE-2026-140407, GHSA-3985-45jm-558m](zitadel-cve-2026-140407.md) | Zitadel | 2026-11-13 | high | medium | Login V1: Authentication bypass in the OIDC authorization code flow |
| [CVE-2026-140409, GHSA-vg5j-vf6h-586m](zitadel-cve-2026-140409.md) | Zitadel | 2026-11-13 | high | medium | Login V2 exposes internal functions as unauthenticated endpoints |
| [CVE-2026-140412, GHSA-3gwf-ph53-v73c](zitadel-cve-2026-140412.md) | Zitadel | 2026-11-13 | high | medium | Login V2: authentication bypass via unauthenticated (zero-factor) session for O… |
| [CVE-2026-27946, GHSA-282g-fhmx-xf54](zitadel-cve-2026-27946.md) | Zitadel | 2026-02-25 | high | medium | Users Can Self-Verify Email/Phone via UpdateHumanUser API |
| [CVE-2026-29067, GHSA-pfrf-9r5f-73f5](zitadel-cve-2026-29067.md) | Zitadel | 2026-03-07 | high | medium | ZITADEL: Account Takeover Due to Improper Instance Validation in V2 Login |
| [CVE-2026-29193, GHSA-25rw-g6ff-fmg8](zitadel-cve-2026-29193.md) | Zitadel | 2026-03-04 | high | medium | Bypassing Zitadel Login Behavior and Security Policy in Login V2 |
| [CVE-2026-140408, GHSA-pm3x-9hh8-g745](zitadel-cve-2026-140408.md) | Zitadel | 2026-11-13 | medium | medium | Login V2: Arbitrary Redirect URL Accepted |
| [CVE-2026-27840, GHSA-6mq3-xmgp-pjm5](zitadel-cve-2026-27840.md) | Zitadel | 2026-02-25 | medium | medium | Truncated opaque tokens are still valid |
| [CVE-2026-56664, GHSA-wxg7-w2v3-w38g](zitadel-cve-2026-56664.md) | Zitadel | 2026-06-17 | medium | medium | Missing Issued-At (`iat`) Freshness Validation in JWT IdP Provider |
| [CVE-2026-105209, GHSA-pq2q-2c6r-75c4](zitadel-cve-2026-105209.md) | Zitadel | 2026-08-14 | critical | low | ZITADEL let org admins issue passkey enrollment codes for users in other orgs |
| [CVE-2026-110796, GHSA-45f2-5q3r-xgg6](zitadel-cve-2026-110796.md) | Zitadel | 2026-07-29 | critical | low | ZITADEL hosted login accepted passkey enrollment on an identify-only session, e… |
| [CVE-2026-155592, GHSA-5gr8-8wfj-3rhc](zitadel-cve-2026-155592.md) | Zitadel | 2026-12-16 | critical | low | Project takeover by creating a project with the ID of a project in another orga… |
| [CVE-2026-155594, GHSA-qx3g-qf45-rmvq](zitadel-cve-2026-155594.md) | Zitadel | 2026-12-01 | critical | low | Privilege escalation to instance and system administrator via project creation |
| [CVE-2026-155597, GHSA-68mv-8rxc-2rrr](zitadel-cve-2026-155597.md) | Zitadel | 2026-12-01 | critical | low | Privilege escalation by creating a user with the ID of a user in another organi… |
| [CVE-2026-29191, GHSA-pr34-2v5x-6qjq](zitadel-cve-2026-29191.md) | Zitadel | 2026-03-04 | critical | low | 1-Click Account Takeover via XSS in /saml-post Endpoint |
| [CVE-2026-105210, GHSA-72q5-mv5c-vxv4](zitadel-cve-2026-105210.md) | Zitadel | 2026-08-14 | high | low | ZITADEL Login V1 let unauthenticated users enroll MFA and overwrite phone numbe… |
| [CVE-2026-105211, GHSA-3gwm-5wx8-4gm6](zitadel-cve-2026-105211.md) | Zitadel | 2026-08-14 | high | low | ZITADEL Login V2 returned OTP-Email and OTP-SMS codes in the response, giving M… |
| [CVE-2026-109371, GHSA-4hgj-wm6c-q7p2](zitadel-cve-2026-109371.md) | Zitadel | 2026-09-24 | high | low | ZITADEL Login V1 let an unauthenticated attacker rename any user after entering… |
| [CVE-2026-140413, GHSA-gx82-3gqq-j4h5](zitadel-cve-2026-140413.md) | Zitadel | 2026-11-13 | high | low | Session API and Login V2: organization login policy not enforced for password s… |
| [CVE-2026-145022, GHSA-qqv8-37gw-ww2q](zitadel-cve-2026-145022.md) | Zitadel | 2026-11-18 | high | low | Missing second-factor check on authenticator enrollment in Login V2 (MFA bypass) |
| [CVE-2026-155593, GHSA-g8gm-547r-665m](zitadel-cve-2026-155593.md) | Zitadel | 2026-12-01 | high | low | Unauthenticated user attribute disclosure via SAML AttributeQuery |
| [CVE-2026-155595, GHSA-6hq4-74jm-4hj4](zitadel-cve-2026-155595.md) | Zitadel | 2026-12-01 | high | low | Account takeover via password reset code returned without user.write |
| [CVE-2026-155596, GHSA-j24h-w6rf-r4c6](zitadel-cve-2026-155596.md) | Zitadel | 2026-12-01 | high | low | Management API allows organization managers to modify user grants in other orga… |
| [CVE-2026-29192, GHSA-6rx5-m2rc-hmf7](zitadel-cve-2026-29192.md) | Zitadel | 2026-03-04 | high | low | Stored XSS via Default URI Redirect Leads to Account Takeover |
| [CVE-2026-32131, GHSA-wr6r-59xg-4pj2](zitadel-cve-2026-32131.md) | Zitadel | 2026-03-11 | high | low | Cross-Tenant Information Disclosure in Management API |
| [CVE-2026-32132, GHSA-2x66-r53r-9r86](zitadel-cve-2026-32132.md) | Zitadel | 2026-03-11 | high | low | Reactivation of Expired Passkey Registration Codes |
| [CVE-2026-44671, GHSA-rxvx-hhpj-q6px](zitadel-cve-2026-44671.md) | Zitadel | 2026-05-04 | high | low | LDAP Filter Injection in Login Flow |
| [CVE-2026-54693, GHSA-jq8w-8q2f-ffm9](zitadel-cve-2026-54693.md) | Zitadel | 2026-06-08 | high | low | Users Can Self-Verify Email/Phone via API |
| [CVE-2026-56667, GHSA-5wcj-9wj4-j65h](zitadel-cve-2026-56667.md) | Zitadel | 2026-06-22 | high | low | Stored XSS via Default URI Redirect in Login V2 |
| [CVE-2026-56668, GHSA-vrh8-c9cm-wh8v](zitadel-cve-2026-56668.md) | Zitadel | 2026-06-22 | high | low | Unauthorized Token Privilege Escalation in OAuth2 Token Exchange |
| [CVE-2026-85056, GHSA-9993-rfwp-rhwf](zitadel-cve-2026-85056.md) | Zitadel | 2026-07-17 | high | low | MFA bypass via session reuse in Login V2 |
| [CVE-2026-85057, GHSA-fgmf-7rf8-m6vf](zitadel-cve-2026-85057.md) | Zitadel | 2026-07-17 | high | low | Actions V1 sandbox escape: host file read via require() |
| [CVE-2026-105206, GHSA-j344-gqv4-84ff](zitadel-cve-2026-105206.md) | Zitadel | 2026-09-04 | medium | low | ZITADEL user.read in one org could list auth methods of users in any other org |
| [CVE-2026-140410, GHSA-9vfg-mj6p-vwjc](zitadel-cve-2026-140410.md) | Zitadel | 2026-11-13 | medium | low | Login V2: opening a link adds an OTP email or SMS second factor to a signed-in… |
| [CVE-2026-155590, GHSA-9959-5p58-4x98](zitadel-cve-2026-155590.md) | Zitadel | 2026-12-16 | medium | low | Login V2: one-time codes by SMS or email can be triggered without the first fac… |
| [CVE-2026-155591, GHSA-9xr8-86q8-4f47](zitadel-cve-2026-155591.md) | Zitadel | 2026-12-16 | medium | low | Login V2: user enumeration despite “Ignore unknown usernames” |
| [CVE-2026-23511, GHSA-pvm5-9frx-264r](zitadel-cve-2026-23511.md) | Zitadel | 2026-01-15 | medium | low | User enumeration vulnerability in Login UIs |
| [CVE-2026-33132, GHSA-g2pf-ww5m-2r9m](zitadel-cve-2026-33132.md) | Zitadel | 2026-03-17 | medium | low | Missing enforcement of organization scopes |
| [CVE-2026-76081, GHSA-v859-c572-qh5p](zitadel-cve-2026-76081.md) | Zitadel | 2026-07-10 | medium | low | Improper Role Revocation on Granted Projects during Multiple Role Deletions |
| [CVE-2026-109374, GHSA-w4gv-rcwj-w6r5](zitadel-cve-2026-109374.md) | Zitadel | 2026-09-28 | low | low | ZITADEL end-user impersonator role could impersonate administrators via token e… |
| [CVE-2026-110800, GHSA-93hm-8q29-c8cr](zitadel-cve-2026-110800.md) | Zitadel | 2026-07-29 | low | low | ZITADEL org domain HTTP verification used a plain HTTP client, bypassing SSRF p… |
| [CVE-2026-27945, GHSA-7777-fhq9-592v](zitadel-cve-2026-27945.md) | Zitadel | 2026-02-25 | low | low | Potential SSRF via Actions |
| [CVE-2026-55670, GHSA-6x8v-2fq5-2229](zitadel-cve-2026-55670.md) | Zitadel | 2026-06-17 | low | low | Cross-Tenant User Leakage via Recycled Identifiers |
| [CVE-2026-55671, GHSA-29jh-8cfq-rr8x](zitadel-cve-2026-55671.md) | Zitadel | 2026-06-17 | low | low | Server-Side Request Forgery (SSRF) and Denylist Bypass in Outgoing HTTP Compone… |
| [GHSA-j8gq-92xf-382c](zitadel-oidc-ghsa-j8gq-92xf-382c.md) | Zitadel OIDC library (zitadel/oidc) | 2026-08-24 | medium | medium | Authentication bypass due to cryptographic flaw |

### MCP proxies and gateways

287 findings: Docker MCP Gateway, ContextForge, MetaMCP, mcp-remote, Supergateway, LiteLLM, Kong and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [GHSA-vrqm-3x52-5334](1mcp-agent-ghsa-vrqm-3x52-5334.md) | 1MCP agent | 2026-11-18 | high | high | The runtime issued full-scope tokens to loopback callers, and a same-host rever… |
| [GHSA-6gqg-32mr-c5mr](1mcp-agent-ghsa-6gqg-32mr-c5mr.md) | 1MCP agent | 2026-11-18 | medium | high | A malicious OAuth client display name executed script on the consent page. |
| [GHSA-cr93-4jfr-5pxr](1mcp-agent-ghsa-cr93-4jfr-5pxr.md) | 1MCP agent | 2026-11-18 | medium | high | Inbound OAuth clients could approve their own authorization requests. |
| [GHSA-cchm-8w92-5fj8](1mcp-agent-ghsa-cchm-8w92-5fj8.md) | 1MCP agent | 2026-11-18 | critical | medium | Older repository Docker Compose files published an unauthenticated MCP service… |
| [GHSA-hgw5-5g33-6jcv](1mcp-agent-ghsa-hgw5-5g33-6jcv.md) | 1MCP agent | 2026-11-18 | high | medium | Streamable HTTP sessions could be reused by a different authenticated client. |
| [GHSA-27cv-w74p-v9g3](1mcp-agent-ghsa-27cv-w74p-v9g3.md) | 1MCP agent | 2026-11-18 | critical | low | Unsigned client-supplied context could influence backend server launch template… |
| [GHSA-3v23-pcx8-rq4c](1mcp-agent-ghsa-3v23-pcx8-rq4c.md) | 1MCP agent | 2026-11-18 | high | low | The local HTTP MCP service accepted unexpected Host headers. |
| [GHSA-qpm5-84hx-fcr6](1mcp-agent-ghsa-qpm5-84hx-fcr6.md) | 1MCP agent | 2026-11-25 | high | low | OAuth tag grants did not restrict backend access on streamable HTTP and SSE whe… |
| [GHSA-m73c-6c29-hrc4](1mcp-agent-ghsa-m73c-6c29-hrc4.md) | 1MCP agent | 2026-11-18 | medium | low | Cross-origin web pages could call the local REST tool-invocation API when authe… |
| [GHSA-865q-jmwq-g7g3](agentgateway-ghsa-865q-jmwq-g7g3.md) | agentgateway | 2026-12-01 | low | high | agentgateway forwarded Upgrade: h2c to backends, so a non-compliant backend cou… |
| [GHSA-mvgg-jvj2-4frq](agentgateway-ghsa-mvgg-jvj2-4frq.md) | agentgateway | 2026-07-27 | high | medium | Reusing an MCP session id on a route to a different backend combined the old ba… |
| [CVE-2026-29791, GHSA-v2x6-wwfw-r2rq](agentgateway-cve-2026-29791.md) | agentgateway | 2026-03-04 | medium | low | MCP-to-OpenAPI conversion did not sanitize path, query and header values. |
| [GHSA-7hv4-jgp9-mgx2](agentgateway-ghsa-7hv4-jgp9-mgx2.md) | agentgateway | 2026-10-27 | medium | low | Reusing an MCP session id on another route combined the original backend connec… |
| [GHSA-8qfj-9cv9-8898, CVE-2026-145313](agentgateway-ghsa-8qfj-9cv9-8898.md) | agentgateway | 2026-12-01 | medium | low | The loopback and link-local restriction for dynamic backends was not enforced f… |
| [GHSA-gghm-86rw-mm23](agentgateway-ghsa-gghm-86rw-mm23.md) | agentgateway | 2026-12-01 | medium | low | A stateful MCP session reused across routes could keep the backend credentials… |
| [GHSA-h7hp-2f8r-9g9c](agentgateway-ghsa-h7hp-2f8r-9g9c.md) | agentgateway | 2026-10-02 | medium | low | The earlier fix for MCP-to-OpenAPI parameter sanitization was incomplete. |
| [GHSA-qm3r-hhvc-62cp](agentgateway-ghsa-qm3r-hhvc-62cp.md) | agentgateway | 2026-10-27 | medium | low | MCP requests with an invalid JSON-RPC id skipped mcpAuthorization but were stil… |
| [CVE-2026-18830](bedrock-agentcore-cve-2026-18830.md) | Amazon Bedrock AgentCore | 2026-08-04 | high | low | Crafted content blocks could make the AgentCore harness execute configured tool… |
| [CVE-2026-124719](apisix-cve-2026-124719.md) | Apache APISIX | 2026-11-13 | low | high | In openapi-to-mcp, a caller could override a route-configured identity header w… |
| [CVE-2026-124726](apisix-cve-2026-124726.md) | Apache APISIX | 2026-11-13 | medium | low | openapi-to-mcp tool calls could reach API paths the OpenAPI document never decl… |
| [GHSA-45cx-h54m-w632](archestra-ghsa-45cx-h54m-w632.md) | Archestra | 2026-10-14 | medium | medium | The default CORS config allowed all origins with credentials, letting other sit… |
| [GHSA-756r-j46f-ch6q](archestra-ghsa-756r-j46f-ch6q.md) | Archestra | 2026-10-15 | medium | low | Direct MCP tool calls from internal chat skipped block_always and sensitive-con… |
| [GHSA-mr62-rhg7-9m4v](archestra-ghsa-mr62-rhg7-9m4v.md) | Archestra | 2026-10-14 | medium | low | The human-approval gate never fired when an exception policy had been added bef… |
| [CVE-2026-115413, GHSA-4prq-p2x5-w9fh](aws-api-mcp-server-cve-2026-115413.md) | AWS API MCP Server | 2026-10-27 | high | high | The AWS API MCP Server did not properly validate the audience of OAuth tokens. |
| [CVE-2026-139934](azure-api-management-cve-2026-139934.md) | Azure API Management | 2026-12-03 | critical | low | An unauthenticated attacker could perform administrative APIM operations, inclu… |
| [CVE-2026-1721, GHSA-w5cr-2qhr-jqc5, GHSA-cvhv-6xm6-c3v4](cloudflare-agents-cve-2026-1721.md) | Cloudflare Agents (AI Playground) | 2026-02-13 | medium | medium | The AI Playground's MCP OAuth callback reflected error_description into HTML. |
| [composio-2026-05-breach](composio-2026-05-breach.md) | Composio | 2026-05-21 | unknown | medium | Attackers reached Composio auxiliary systems via an employee Gmail OAuth token… |
| [CVE-2026-76092, GHSA-g879-4j4f-6vj7](docker-mcp-gateway-cve-2026-76092.md) | Docker MCP Gateway | 2026-07-09 | critical | high | In container mode the gateway never installed its bearer-token middleware, so p… |
| [CVE-2026-76099, GHSA-mqq5-qh4g-2g8g](docker-mcp-gateway-cve-2026-76099.md) | Docker MCP Gateway | 2026-07-09 | critical | low | Dynamic management tools (mcp-add, mcp-config-set) had no authorization gate an… |
| [CVE-2026-55887, GHSA-r2xf-7jw5-pjg6](docker-mcp-gateway-cve-2026-55887.md) | Docker MCP Gateway | 2026-06-16 | high | low | A crafted OCI image label could inject extra arguments into the docker run comm… |
| [CVE-2026-76094, GHSA-6m8f-w97w-99h7](docker-mcp-gateway-cve-2026-76094.md) | Docker MCP Gateway | 2026-07-09 | high | low | MCP server image signature verification was off by default and only covered ima… |
| [CVE-2026-76095, GHSA-6pq5-p7fc-7xhq](docker-mcp-gateway-cve-2026-76095.md) | Docker MCP Gateway | 2026-07-09 | medium | low | A file:// server reference was read from any absolute host path. |
| [CVE-2026-76097, GHSA-m5m2-mrxf-7j7q](docker-mcp-gateway-cve-2026-76097.md) | Docker MCP Gateway | 2026-07-09 | medium | low | Aggregated backend servers shared one flat tool namespace, so one server could… |
| [GHSA-jfp6-4vv7-6m6c](docker-mcp-gateway-ghsa-jfp6-4vv7-6m6c.md) | Docker MCP Gateway | 2026-10-08 | medium | low | A malformed resource URI returned by a downstream MCP server crashed the gatewa… |
| [GHSA-qg99-jrvf-j9fh](docker-mcp-gateway-ghsa-qg99-jrvf-j9fh.md) | Docker MCP Gateway | 2026-10-13 | medium | low | Case-variant tool names from a downstream server could impersonate the gateway'… |
| [CVE-2026-76093, GHSA-625j-rw87-4ghr](docker-mcp-gateway-cve-2026-76093.md) | Docker MCP Gateway | 2026-07-09 | low | low | The gateway dialed remote MCP server URLs from configuration without any host o… |
| [GHSA-953h-535j-jg2v](envoy-ai-gateway-ghsa-953h-535j-jg2v.md) | Envoy AI Gateway | 2026-10-07 | high | high | Session resume did not check the subject embedded in the MCP session id, and th… |
| [GHSA-mgwh-j6v5-5mf8](envoy-ai-gateway-ghsa-mgwh-j6v5-5mf8.md) | Envoy AI Gateway | 2026-11-06 | high | high | The MCP proxy listened on all interfaces, so callers could skip Envoy and send… |
| [GHSA-q522-4f3c-h4g8](envoy-ai-gateway-ghsa-q522-4f3c-h4g8.md) | Envoy AI Gateway | 2026-10-07 | medium | high | The MCP authorization filter evaluated scopes and claims from unverified JWTs w… |
| [GHSA-43xg-mvg9-qwpq](envoy-ai-gateway-ghsa-43xg-mvg9-qwpq.md) | Envoy AI Gateway | 2026-09-26 | high | medium | The MCP proxy read entire POST bodies into memory before any checks. |
| [GHSA-qcwp-vgvh-h3cm](envoy-ai-gateway-ghsa-qcwp-vgvh-h3cm.md) | Envoy AI Gateway | 2026-10-07 | high | medium | Errors while evaluating CEL authorization rules on MCP routes silently skipped… |
| [GHSA-4gph-2hhr-5mwg](envoy-ai-gateway-ghsa-4gph-2hhr-5mwg.md) | Envoy AI Gateway | 2026-05-13 | medium | medium | A JSON-RPC parsing differential let MCP messages be altered so downstream autho… |
| [GHSA-72hp-5vm2-frr7](envoy-ai-gateway-ghsa-72hp-5vm2-frr7.md) | Envoy AI Gateway | 2026-11-06 | medium | medium | An MCP session created on an OAuth-protected route could be resumed through ano… |
| [GHSA-5gx6-2mh3-32v4](envoy-ai-gateway-ghsa-5gx6-2mh3-32v4.md) | Envoy AI Gateway | 2026-09-27 | high | low | An unguarded tool call id dereference crashed the external processor. |
| [GHSA-29m3-89jf-3q5v](envoy-ai-gateway-ghsa-29m3-89jf-3q5v.md) | Envoy AI Gateway | 2026-11-06 | medium | low | The controller buffered OAuth metadata responses without a size limit, letting… |
| [GHSA-3qgx-4x8m-wwhg](envoy-ai-gateway-ghsa-3qgx-4x8m-wwhg.md) | Envoy AI Gateway | 2026-11-06 | medium | low | The earlier fix still passed the MCP session encryption seed to the extproc sid… |
| [GHSA-3x83-9r4x-q3px](envoy-ai-gateway-ghsa-3x83-9r4x-q3px.md) | Envoy AI Gateway | 2026-09-27 | medium | low | MCP backend API keys were embedded in plaintext in generated HTTPRoute resource… |
| [GHSA-76mr-h444-pcqq](envoy-ai-gateway-ghsa-76mr-h444-pcqq.md) | Envoy AI Gateway | 2026-09-29 | medium | low | Missing nil checks on session lookups crashed the MCP handlers. |
| [GHSA-99m8-cq7v-gw4g](envoy-ai-gateway-ghsa-99m8-cq7v-gw4g.md) | Envoy AI Gateway | 2026-11-06 | medium | low | Malformed 2xx backend responses crashed the external processor through nil dere… |
| [GHSA-qv6v-2357-v3gm](envoy-ai-gateway-ghsa-qv6v-2357-v3gm.md) | Envoy AI Gateway | 2026-09-26 | medium | low | aigw run logged the full config, including literal API keys, at info level. |
| [GHSA-r86v-rw5r-2cpj](envoy-ai-gateway-ghsa-r86v-rw5r-2cpj.md) | Envoy AI Gateway | 2026-10-07 | medium | low | The MCP session encryption seed was passed as a literal container argument in t… |
| [GHSA-vgp6-h389-r473](envoy-ai-gateway-ghsa-vgp6-h389-r473.md) | Envoy AI Gateway | 2026-09-26 | medium | low | An upstream-controlled SSE index caused unbounded slice allocation. |
| [GHSA-ph8c-hp5f-jr6w](envoy-ai-gateway-ghsa-ph8c-hp5f-jr6w.md) | Envoy AI Gateway | 2026-11-06 | low | low | A prompt hidden by promptSelector could still be fetched with a direct prompts/… |
| [CVE-2026-27124, GHSA-rww4-4w9c-7733](fastmcp-cve-2026-27124.md) | FastMCP | 2026-03-31 | high | high | OAuthProxy's callback did not verify consent, enabling the confused deputy atta… |
| [GHSA-97m6-p7v2-w9h7](fastmcp-ghsa-97m6-p7v2-w9h7.md) | FastMCP | 2026-12-12 | high | high | Authenticated FastMCP proxies forwarded the client's bearer token to the backen… |
| [CVE-2025-69196, GHSA-5h2m-4q8j-pqpj](fastmcp-cve-2025-69196.md) | FastMCP | 2026-03-15 | medium | high | OAuthProxy ignored the resource parameter, so tokens could be reused across MCP… |
| [GHSA-78c8-3jhx-5mg7](fastmcp-ghsa-78c8-3jhx-5mg7.md) | FastMCP | 2026-11-21 | medium | high | OAuthProxy could redeem one authorization code twice under concurrency. |
| [GHSA-2qh8-g8rv-3mx5](fastmcp-ghsa-2qh8-g8rv-3mx5.md) | FastMCP | 2026-10-16 | high | medium | The unbounded CIMD document cache and client store let unauthenticated callers… |
| [GHSA-g3qv-ccc3-7v63](fastmcp-ghsa-g3qv-ccc3-7v63.md) | FastMCP | 2026-12-12 | high | medium | Tokens without a sub claim shared principal-scoped session state. |
| [GHSA-4wv4-fj64-gpmg](fastmcp-ghsa-4wv4-fj64-gpmg.md) | FastMCP | 2026-12-12 | medium | medium | OAuthProxy merged ID-JAG users from different identity providers that shared a… |
| [GHSA-39hv-x76v-j25m](fastmcp-ghsa-39hv-x76v-j25m.md) | FastMCP | 2026-12-09 | low | medium | OAuthProxy remembered consent by client id and redirect URI only, not by scopes. |
| [CVE-2026-32871, GHSA-vv7q-7jx5-f767](fastmcp-cve-2026-32871.md) | FastMCP | 2026-03-31 | high | low | The OpenAPI provider built backend URLs from tool arguments without encoding, a… |
| [GHSA-55mv-72ff-88r2](fastmcp-ghsa-55mv-72ff-88r2.md) | FastMCP | 2026-12-15 | high | low | fastmcp-ts opened the server-supplied authorization URL with cmd /c start on Wi… |
| [GHSA-8wrm-97hg-3347](fastmcp-ghsa-8wrm-97hg-3347.md) | FastMCP | 2026-12-12 | high | low | Servers started with run() on loopback accepted any Host and Origin. |
| [GHSA-c5f5-r5g6-7g35](fastmcp-ghsa-c5f5-r5g6-7g35.md) | FastMCP | 2026-12-15 | high | low | fastmcp-ts sent a pre-registered client secret to whatever authorization server… |
| [GHSA-c9jv-cqx3-hjv6](fastmcp-ghsa-c9jv-cqx3-hjv6.md) | FastMCP | 2026-12-12 | high | low | Task-mode tool calls on a mounted server skipped that server's middleware, incl… |
| [GHSA-mhwm-p596-p7q4](fastmcp-ghsa-mhwm-p596-p7q4.md) | FastMCP | 2026-10-16 | high | low | ToolInjectionMiddleware bypassed per-tool authorization. |
| [GHSA-p8g9-xjch-9mxg](fastmcp-ghsa-p8g9-xjch-9mxg.md) | FastMCP | 2026-10-16 | high | low | Each unknown JWT kid triggered a JWKS refetch, amplifying unauthenticated traff… |
| [GHSA-39xr-fv37-m88f](fastmcp-ghsa-39xr-fv37-m88f.md) | FastMCP | 2026-12-15 | medium | low | OpenAPI object parameters let an MCP client override query parameters and cooki… |
| [GHSA-53cj-f5h2-r9x2](fastmcp-ghsa-53cj-f5h2-r9x2.md) | FastMCP | 2026-12-04 | medium | low | A percent-encoded or fragment-suffixed URI could read a resource that the gatew… |
| [GHSA-63pr-7fpf-v477](fastmcp-ghsa-63pr-7fpf-v477.md) | FastMCP | 2026-10-16 | medium | low | Component manager enable and disable routes skipped the auth provider when requ… |
| [GHSA-6868-q46w-rmjv](fastmcp-ghsa-6868-q46w-rmjv.md) | FastMCP | 2026-10-16 | medium | low | host_origin_protection was silently ignored on the SSE transport. |
| [GHSA-76mv-6cmh-q7fj](fastmcp-ghsa-76mv-6cmh-q7fj.md) | FastMCP | 2026-10-16 | medium | low | MultiAuth discarded which provider authenticated a token and merged security st… |
| [GHSA-7xgj-8392-5q4r](fastmcp-ghsa-7xgj-8392-5q4r.md) | FastMCP | 2026-10-20 | medium | low | Authorization rules changed by a server transform were skipped on direct calls. |
| [GHSA-99xm-8q53-5c8p](fastmcp-ghsa-99xm-8q53-5c8p.md) | FastMCP | 2026-10-16 | medium | low | OpenAPI path parameters set to .. still reached other backend routes after the… |
| [GHSA-9r2p-wqjm-p73w](fastmcp-ghsa-9r2p-wqjm-p73w.md) | FastMCP | 2026-12-15 | medium | low | staticTokenVerifier accepted names like toString as valid bearer tokens. |
| [GHSA-cj55-7cfm-qvf5](fastmcp-ghsa-cj55-7cfm-qvf5.md) | FastMCP | 2026-12-02 | medium | low | The interactive OAuth client sent a pre-registered client_secret to the authori… |
| [GHSA-cvh9-vvj6-7pf6](fastmcp-ghsa-cvh9-vvj6-7pf6.md) | FastMCP | 2026-12-15 | medium | low | Encoded slashes in OpenAPI path parameters could route tool calls to undeclared… |
| [GHSA-cvvj-vqcj-pr6v](fastmcp-ghsa-cvvj-vqcj-pr6v.md) | FastMCP | 2026-12-02 | medium | low | Several auth providers dropped required_scopes when a custom token_verifier was… |
| [GHSA-m2xc-hx3h-rjf6](fastmcp-ghsa-m2xc-hx3h-rjf6.md) | FastMCP | 2026-10-16 | medium | low | The OpenAPI provider forwarded the incoming Cookie header to third-party backen… |
| [GHSA-qvjc-pw7p-hvg5](fastmcp-ghsa-qvjc-pw7p-hvg5.md) | FastMCP | 2026-10-16 | medium | low | OpenAPI components forwarded undeclared header, cookie and query arguments, let… |
| [GHSA-vqqp-x5qm-5qp4](fastmcp-ghsa-vqqp-x5qm-5qp4.md) | FastMCP | 2026-10-20 | medium | low | M2M OAuth client providers had no issuer binding, so a client secret could be s… |
| [GHSA-p3jh-m45x-q6fj](fastmcp-ghsa-p3jh-m45x-q6fj.md) | FastMCP | 2026-12-09 | low | low | JWTVerifier did not check the nbf claim. |
| [gemini-cli-issue-30391](gemini-cli-issue-30391.md) | Gemini CLI | 2026-11-20 | unknown | medium | Gemini CLI sent a stored MCP OAuth token to a server URL changed in config, wit… |
| [CVE-2026-48529, GHSA-pjp5-fpmr-3349](github-mcp-server-cve-2026-48529.md) | GitHub MCP Server (remote) | 2026-06-09 | medium | medium | In HTTP mode with lockdown on, a process-global cache used the first user's Gra… |
| [GHSA-4jx5-gxj3-xx54](higress-ghsa-4jx5-gxj3-xx54.md) | Higress | 2026-11-30 | high | high | Shipped basic-auth, hmac-auth and oauth plugins could keep a caller-supplied co… |
| [GHSA-m4wc-gcm6-7m94](higress-ghsa-m4wc-gcm6-7m94.md) | Higress | 2026-11-06 | high | high | A consumer could impersonate another when a downstream policy trusted the first… |
| [GHSA-f64h-g64j-27jg](higress-ghsa-f64h-g64j-27jg.md) | Higress | 2026-11-30 | critical | medium | The ext-auth plugin with with_request_body enabled could forward requests witho… |
| [GHSA-f34h-2ccw-38g9](higress-ghsa-f34h-2ccw-38g9.md) | Higress | 2026-11-06 | high | medium | HTTP/2 requests carrying a body without Content-Length, Content-Type or Transfe… |
| [GHSA-p5hx-h3j3-88v7](higress-ghsa-p5hx-h3j3-88v7.md) | Higress | 2026-11-06 | high | medium | ext-auth in envoy mode built the authorizer path including the query, so ../ in… |
| [GHSA-vq2m-q387-8w6c](higress-ghsa-vq2m-q387-8w6c.md) | Higress | 2026-11-06 | high | medium | ai-proxy joined basePath with the request target including its query, so ../ in… |
| [GHSA-22wm-rffj-7842](higress-ghsa-22wm-rffj-7842.md) | Higress | 2026-11-06 | medium | medium | The Go jwt-auth plugin panicked on a malformed Cookie header and failed open. |
| [GHSA-m2c6-99hj-c5q5](higress-ghsa-m2c6-99hj-c5q5.md) | Higress | 2026-11-30 | medium | medium | An untrusted request header could override MCP server configuration and attach… |
| [GHSA-2p86-8jfr-xcgq](higress-ghsa-2p86-8jfr-xcgq.md) | Higress | 2026-11-30 | high | low | An Ingress annotation value was interpolated into gateway-wide EnvoyFilter JSON… |
| [GHSA-h5gr-pxqp-9m3f](higress-ghsa-h5gr-pxqp-9m3f.md) | Higress | 2026-11-06 | high | low | The allowTools MCP policy applied only to its route, so the same MCP backend re… |
| [GHSA-hwrm-wv28-r44f](higress-ghsa-hwrm-wv28-r44f.md) | Higress | 2026-11-30 | high | low | The built-in database MCP server loaded without authentication, allowing arbitr… |
| [GHSA-vwrx-mmcf-hjwj](higress-ghsa-vwrx-mmcf-hjwj.md) | Higress | 2026-11-06 | high | low | hmac-auth-apisix skipped authentication on routes with an empty allow list when… |
| [GHSA-wvrm-p9j5-gx8m](higress-ghsa-wvrm-p9j5-gx8m.md) | Higress | 2026-11-06 | high | low | An enabled RAG MCP server let untrusted clients write to Milvus and plant store… |
| [GHSA-36ph-2f82-fmrj](higress-ghsa-36ph-2f82-fmrj.md) | Higress | 2026-11-06 | medium | low | CORS allow_origin_patterns were unanchored regexes, so attacker origins contain… |
| [CVE-2026-110278](mcp-context-forge-cve-2026-110278.md) | IBM ContextForge MCP Gateway | 2026-11-13 | high | high | ContextForge ignored per-server identity propagation settings and used static s… |
| [GHSA-vgf8-3685-66j9](mcp-context-forge-ghsa-vgf8-3685-66j9.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | high | OAuth tokens minted in a lower (DEV) environment were accepted by higher (UAT/P… |
| [GHSA-hxq2-5h3j-jqjv](mcp-context-forge-ghsa-hxq2-5h3j-jqjv.md) | IBM ContextForge MCP Gateway | 2026-08-25 | medium | high | Cached session auth contexts ignored the JWT exp claim, so expired tokens were… |
| [CVE-2026-53709, GHSA-m8rv-5m6m-32ff](mcp-context-forge-cve-2026-53709.md) | IBM ContextForge MCP Gateway | 2026-06-15 | critical | medium | A hardcoded default JWT_SECRET_KEY in source and .env.example allowed pre-auth… |
| [GHSA-8pcq-mx48-hjvj](mcp-context-forge-ghsa-8pcq-mx48-hjvj.md) | IBM ContextForge MCP Gateway | 2026-08-25 | critical | medium | docker-compose shipped a publicly known JWT secret as the fallback, allowing fo… |
| [GHSA-5424-f25v-29r8](mcp-context-forge-ghsa-5424-f25v-29r8.md) | IBM ContextForge MCP Gateway | 2026-08-24 | high | medium | The default environment accepted the predictable JWT signing key 'changeme', al… |
| [GHSA-gj7g-7r6g-jc8v, GHSA-w8vq-gj3v-h664](mcp-context-forge-ghsa-gj7g-7r6g-jc8v.md) | IBM ContextForge MCP Gateway | 2026-08-25 | medium | medium | Team-scoped admin tokens could list and manage every OAuth client registered th… |
| [GHSA-55gx-p285-xw7f](mcp-context-forge-ghsa-55gx-p285-xw7f.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | low | Any authenticated tenant could read other teams' plugin-binding policies, inclu… |
| [GHSA-9qxh-fpx5-vxvw](mcp-context-forge-ghsa-9qxh-fpx5-vxvw.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | low | The SQL sanitizer and resource_filter plugins decided on a string that the down… |
| [GHSA-c7vv-9h9c-fvj4](mcp-context-forge-ghsa-c7vv-9h9c-fvj4.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | low | SSRF checks ran at registration time, but outbound clients followed redirects t… |
| [GHSA-qmfj-jjw4-8qrq](mcp-context-forge-ghsa-qmfj-jjw4-8qrq.md) | IBM ContextForge MCP Gateway | 2026-09-07 | high | low | The admin A2A agent edit route did not check ownership, letting any holder of a… |
| [GHSA-vwf3-4xxj-qg6h](mcp-context-forge-ghsa-vwf3-4xxj-qg6h.md) | IBM ContextForge MCP Gateway | 2026-06-15 | high | low | Prompt templates were rendered with an unsandboxed Jinja2 environment, letting… |
| [CVE-2026-104877, GHSA-x39c-q2jx-f325](mcp-context-forge-cve-2026-104877.md) | IBM ContextForge MCP Gateway | 2026-08-24 | medium | low | The roots API accepted file:// and any other URI scheme with no access checks a… |
| [CVE-2026-53708, GHSA-9hgc-g3w5-67cm](mcp-context-forge-cve-2026-53708.md) | IBM ContextForge MCP Gateway | 2026-06-15 | medium | low | The gateway test endpoint resolved DNS for validation separately from connectin… |
| [CVE-2026-53711, GHSA-x6gc-rm5j-55mw](mcp-context-forge-cve-2026-53711.md) | IBM ContextForge MCP Gateway | 2026-06-15 | medium | low | Stored XSS in the admin UI through the global prompts feature. |
| [GHSA-rj22-3ww8-gmv4](mcp-context-forge-ghsa-rj22-3ww8-gmv4.md) | IBM ContextForge MCP Gateway | 2026-08-25 | medium | low | The team join approval flow checked ownership of one team but approved requests… |
| [GHSA-4fjp-h2h7-87cv](kgateway-ghsa-4fjp-h2h7-87cv.md) | kgateway | 2026-12-17 | high | medium | The body transformation filter passed the final HTTP/2 DATA frame through untra… |
| [GHSA-6r6j-r4gr-q3p6](kgateway-ghsa-6r6j-r4gr-q3p6.md) | kgateway | 2026-12-17 | high | medium | Transformations were skipped for requests and responses that ended with HTTP tr… |
| [GHSA-cpgm-9h5q-h5cq](kgateway-ghsa-cpgm-9h5q-h5cq.md) | kgateway | 2026-12-17 | medium | medium | A backend TLS policy with no usable CA was accepted but left upstream certifica… |
| [GHSA-jccv-hmjw-vv9j](kgateway-ghsa-jccv-hmjw-vv9j.md) | kgateway | 2026-12-17 | medium | medium | get_cookie() trimmed Unicode whitespace from cookie names, letting a padded coo… |
| [GHSA-9pr7-4gvr-27wm](kgateway-ghsa-9pr7-4gvr-27wm.md) | kgateway | 2026-12-17 | high | low | Routes of a broader HTTPS listener could serve the hostname of a more specific… |
| [GHSA-wx89-4593-368g](kgateway-ghsa-wx89-4593-368g.md) | kgateway | 2026-12-17 | high | low | Gateway-wide client certificate validation in a ListenerPolicy was never applie… |
| [CVE-2026-102688, GHSA-36fr-64g3-wqx4](kgateway-cve-2026-102688.md) | kgateway | 2026-08-11 | medium | low | A TrafficPolicy could reference another namespace's OAuth2 GatewayExtension, an… |
| [GHSA-g592-h77r-4jj6](kgateway-ghsa-g592-h77r-4jj6.md) | kgateway | 2026-12-17 | medium | low | When parsing bodies as JSON, top-level fields could overwrite the values return… |
| [GHSA-pq3m-fxpf-hx83](kgateway-ghsa-pq3m-fxpf-hx83.md) | kgateway | 2026-12-17 | medium | low | A delegated child route could switch off the parent route's authentication even… |
| [CVE-2026-13341, GHSA-7767-3m3w-2p44](kong-mcp-konnect-cve-2026-13341.md) | Kong Konnect MCP server | 2026-07-03 | high | low | Attacker text in Konnect analytics data could prompt-inject AI assistants using… |
| [CVE-2026-8446, GHSA-5238-72vg-52vh](langflow-cve-2026-8446.md) | Langflow MCP Composer | 2026-08-01 | high | high | With MCP Composer enabled and project auth_type oauth, unauthenticated requests… |
| [CVE-2026-35030, GHSA-jjhc-v7c2-5hh6](litellm-cve-2026-35030.md) | LiteLLM | 2026-04-03 | critical | high | The OIDC userinfo cache was keyed on the first 20 characters of the token, whic… |
| [CVE-2026-49468, GHSA-4xpc-pv4p-pm3w](litellm-cve-2026-49468.md) | LiteLLM | 2026-05-28 | critical | high | A Host header parsing flaw let unauthenticated requests reach protected managem… |
| [CVE-2026-59822, GHSA-7488-6r32-c95q](litellm-cve-2026-59822.md) | LiteLLM | 2026-06-30 | high | high | The MCP Streamable HTTP endpoint accepted any bearer token by falling back to a… |
| [CVE-2026-93355, GHSA-w5h5-479w-p5hx](litellm-cve-2026-93355.md) | LiteLLM | 2026-11-24 | high | high | JWT and SSO sign-in fell back to matching users by email, letting someone with… |
| [GHSA-6g5v-v6mm-qqfv](litellm-ghsa-6g5v-v6mm-qqfv.md) | LiteLLM | 2026-12-18 | critical | medium | A mixed-case form Content-Type let any virtual key bypass request body checks a… |
| [GHSA-4gmp-6c2c-jx7g](litellm-ghsa-4gmp-6c2c-jx7g.md) | LiteLLM | 2026-12-16 | high | medium | Stdio MCP servers set to true_passthrough accepted tool calls without any authe… |
| [GHSA-f67f-9557-458c](litellm-ghsa-f67f-9557-458c.md) | LiteLLM | 2026-12-16 | high | medium | Pass-through endpoints with auth set to a non-boolean like 'true' accepted unau… |
| [GHSA-p8hg-wgxh-3m7x](litellm-ghsa-p8hg-wgxh-3m7x.md) | LiteLLM | 2026-12-18 | high | medium | OAuth endpoints read from an MCP server's discovery document let unauthenticate… |
| [CVE-2026-12773, GHSA-4jcj-7x88-m979](litellm-cve-2026-12773.md) | LiteLLM | 2026-06-21 | medium | medium | UserAPIKeyAuth in LiteLLM's MCP proxy had an improper authentication weakness w… |
| [GHSA-xpf6-jpp2-mm7r](litellm-ghsa-xpf6-jpp2-mm7r.md) | LiteLLM | 2026-11-23 | medium | medium | With prompt logging on, raw request headers including Authorization and Cookie… |
| [CVE-2026-42271, GHSA-v4p8-mg3p-g94g](litellm-cve-2026-42271.md) | LiteLLM | 2026-04-21 | high | low | Authenticated MCP stdio test endpoints ran a command taken from the request bod… |
| [GHSA-jf5m-38r6-hv7v](litellm-ghsa-jf5m-38r6-hv7v.md) | LiteLLM | 2026-12-16 | high | low | Responses API requests naming a toolset could call tools on MCP servers the key… |
| [GHSA-28j3-9x3h-556f](litellm-ghsa-28j3-9x3h-556f.md) | LiteLLM | 2026-11-23 | medium | low | The unauthenticated /public/mcp_hub endpoint listed every MCP server by default. |
| [GHSA-4m97-2326-7ghj](litellm-ghsa-4m97-2326-7ghj.md) | LiteLLM | 2026-12-16 | medium | low | The x-litellm-mcp-debug header disclosed upstream MCP server URLs to unauthoriz… |
| [CVE-2026-12798, GHSA-c693-x898-5g4h](litellm-cve-2026-12798.md) | LiteLLM | 2026-06-21 | low | low | The MCP OpenAPI spec loader fetched an unvalidated spec_path URL. |
| [GHSA-wmjf-2m46-2352](mcp-inspector-ghsa-wmjf-2m46-2352.md) | MCP Inspector | 2026-10-21 | high | medium | The CVE-2025-49596 fix failed open when the Origin header was absent, restoring… |
| [GHSA-3xgv-mvj6-g78r](mcp-inspector-ghsa-3xgv-mvj6-g78r.md) | MCP Inspector | 2026-11-18 | medium | medium | The legacy SSE GET stream was also buffered without a cap, bypassing the GHSA-9… |
| [GHSA-9w48-x22j-rrm7](mcp-inspector-ghsa-9w48-x22j-rrm7.md) | MCP Inspector | 2026-11-12 | medium | medium | A malicious MCP server could crash the Inspector proxy by keeping a POST SSE re… |
| [GHSA-4fc4-wcmh-4g86](mcp-inspector-ghsa-4fc4-wcmh-4g86.md) | MCP Inspector | 2026-10-21 | critical | low | A malicious OAuth callback could switch the Inspector from HTTP to stdio transp… |
| [GHSA-6x67-4w4w-9f3w](mcp-inspector-ghsa-6x67-4w4w-9f3w.md) | MCP Inspector | 2026-10-21 | critical | low | A remote MCP App could steal the Inspector proxy's auth token from its same-ori… |
| [GHSA-q978-78c7-phqw](mcp-inspector-ghsa-q978-78c7-phqw.md) | MCP Inspector | 2026-10-21 | high | low | A remote MCP server could run code on Windows and WSL through the OAuth authori… |
| [GHSA-vcc9-3xgm-p9v4](mcp-inspector-ghsa-vcc9-3xgm-p9v4.md) | MCP Inspector | 2026-10-21 | high | low | The CVE-2025-49596 fix still allowed DNS rebinding to read the API token and st… |
| [GHSA-29xf-gpc8-j9v3](mcp-inspector-ghsa-29xf-gpc8-j9v3.md) | MCP Inspector | 2026-12-11 | medium | low | Enterprise Managed Authorization (SEP-990) code forwarded credentials across re… |
| [GHSA-2rq8-f55p-j2jp](mcp-inspector-ghsa-2rq8-f55p-j2jp.md) | MCP Inspector | 2026-10-21 | medium | low | The proxy address could be set from URL query parameters, so the session token… |
| [GHSA-3jj9-6p6m-3m96](mcp-inspector-ghsa-3jj9-6p6m-3m96.md) | MCP Inspector | 2026-12-11 | medium | low | Clearing OAuth state silently skipped token revocation in some configurations. |
| [GHSA-5572-x678-xmv8](mcp-inspector-ghsa-5572-x678-xmv8.md) | MCP Inspector | 2026-11-12 | medium | low | An authorization check in paths.ts could be bypassed. |
| [GHSA-f6mc-jg3x-vq53](mcp-inspector-ghsa-f6mc-jg3x-vq53.md) | MCP Inspector | 2026-10-21 | medium | low | The /fetch proxy forwarded Authorization and Cookie headers across cross-origin… |
| [GHSA-m5pj-3536-3xcp](mcp-inspector-ghsa-m5pj-3536-3xcp.md) | MCP Inspector | 2026-10-21 | medium | low | The /api/fetch proxy read upstream responses with no size cap. |
| [GHSA-8qgq-27v6-55w3](mcp-inspector-ghsa-8qgq-27v6-55w3.md) | MCP Inspector | 2026-10-21 | low | low | The Inspector proxy logged SSE authentication and custom headers verbatim. |
| [GHSA-fvg8-f358-w2c8](mcp-inspector-ghsa-fvg8-f358-w2c8.md) | MCP Inspector | 2026-11-12 | low | low | Gaps in fetchGuard.ts allowed server-side request forgery. |
| [GHSA-v2gx-m79c-pvxj](mcp-inspector-ghsa-v2gx-m79c-pvxj.md) | MCP Inspector | 2026-11-27 | low | low | The OAuth destination guard did not block the NAT64 prefix 64:ff9b::/96, allowi… |
| [CVE-2026-77244, GHSA-wrhw-j3f9-8vc6](mcp-atlassian-cve-2026-77244.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | critical | high | The HTTP transport's opaque token verifier accepted any non-empty token and fel… |
| [CVE-2026-77254, GHSA-vc8m-84rp-53hx](mcp-atlassian-cve-2026-77254.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | critical | high | POST requests without an Authorization header used the globally configured Jira… |
| [GHSA-5j8j-256g-vvp5](mcp-atlassian-ghsa-5j8j-256g-vvp5.md) | mcp-atlassian (remote MCP server) | 2026-08-19 | critical | high | Under --transport sse the user token middleware never matched SSE paths, so any… |
| [GHSA-2w5r-h8v2-c9cx](mcp-atlassian-ghsa-2w5r-h8v2-c9cx.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | medium | high | The SSE auth gate added in 0.23.1 matched exact paths and missed most of the mo… |
| [GHSA-rh5v-38gg-q3jj](mcp-atlassian-ghsa-rh5v-38gg-q3jj.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | high | medium | X-Atlassian-*-Url headers allowed unauthenticated SSRF and bypassed the authent… |
| [GHSA-6g2v-78xr-8523](mcp-atlassian-ghsa-6g2v-78xr-8523.md) | mcp-atlassian (remote MCP server) | 2026-11-23 | low | medium | SSE and streamable HTTP session ids were not bound to the credential that opene… |
| [CVE-2026-27826, GHSA-7r34-79r5-rcc9](mcp-atlassian-cve-2026-27826.md) | mcp-atlassian (remote MCP server) | 2026-02-24 | high | low | Unvalidated X-Atlassian-Jira-Url and X-Atlassian-Confluence-Url headers let una… |
| [CVE-2026-73497, GHSA-489g-7rxv-6c8q](mcp-atlassian-cve-2026-73497.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | high | low | The SSRF fix resolved the header-supplied host once and trusted it, allowing DN… |
| [CVE-2026-77242, GHSA-72fm-whvq-jghf](mcp-atlassian-cve-2026-77242.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | high | low | The CVE-2026-27826 fix validated the resolved IP but did not pin it, so DNS reb… |
| [CVE-2026-77243, GHSA-3r68-hf9h-887v](mcp-atlassian-cve-2026-77243.md) | mcp-atlassian (remote MCP server) | 2026-07-10 | high | low | ENABLED_TOOLS and toolset filters applied only to tools/list; tools/call could… |
| [GHSA-3qhx-3fh4-8w9v](mcp-atlassian-ghsa-3qhx-3fh4-8w9v.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | medium | low | Attachment retrieval could send service credentials to off-origin URLs and acro… |
| [GHSA-5w8q-mmhc-55fp](mcp-atlassian-ghsa-5w8q-mmhc-55fp.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | medium | low | The OAuth setup callback listener bound to 0.0.0.0, letting network attackers h… |
| [GHSA-jpxv-989p-f3pf](mcp-atlassian-ghsa-jpxv-989p-f3pf.md) | mcp-atlassian (remote MCP server) | 2026-11-08 | medium | low | In external-auth mode the request URL header could send forwarded credentials t… |
| [GHSA-qx98-vrcc-c5w9](mcp-atlassian-ghsa-qx98-vrcc-c5w9.md) | mcp-atlassian (remote MCP server) | 2026-11-16 | medium | low | HTTP transports did not check Host and Origin while answering unauthenticated r… |
| [CVE-2026-100307, GHSA-rxf3-qgpv-wxvr](mcp-gateway-registry-cve-2026-100307.md) | mcp-gateway-registry (AWS) | 2026-11-11 | high | low | Missing authorization on /api/servers/* allowed escalation to gateway admin. |
| [CVE-2026-125926, GHSA-fc39-fwh3-wv5r](mcp-gateway-registry-cve-2026-125926.md) | mcp-gateway-registry (AWS) | 2026-11-11 | high | low | The server registration and update API fetched attacker-supplied URLs without v… |
| [CVE-2026-14471, GHSA-79qc-vqfr-xx5q](mcp-gateway-registry-cve-2026-14471.md) | mcp-gateway-registry (AWS) | 2026-07-06 | high | low | Authenticated SQL injection in the metrics retention policy subsystem. |
| [GHSA-rhr5-9885-h94g](mcp-hub-ghsa-rhr5-9885-h94g.md) | mcp-hub | 2026-12-17 | high | medium | The OAuth callback page wrote the server_name parameter into HTML without escap… |
| [GHSA-63x8-837c-hf82](mcp-hub-ghsa-63x8-837c-hf82.md) | mcp-hub | 2026-12-17 | high | low | HTTP and SSE endpoints lacked Host and Origin checks and authentication, so any… |
| [GHSA-v885-m37m-j6vx](mcp-hub-ghsa-v885-m37m-j6vx.md) | mcp-hub | 2026-12-17 | high | low | The HTTP server had no authentication and listened on all interfaces. |
| [GHSA-38p3-36g5-w284](mcp-hub-ghsa-38p3-36g5-w284.md) | mcp-hub | 2026-12-17 | medium | low | The hub checked neither Host nor Origin, so web pages could drive its API. |
| [GHSA-4h57-262x-9x24, CVE-2026-144950](mcp-proxy-sparfenyuk-ghsa-4h57-262x-9x24.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | medium | medium | Routine diagnostics logged custom credential headers, URL userinfo and query va… |
| [GHSA-7c72-p4rr-wqfp](mcp-proxy-sparfenyuk-ghsa-7c72-p4rr-wqfp.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | high | low | Permitted older MCP SDK versions buffered request bodies with no size limit. |
| [GHSA-8grc-q47q-7v3r](mcp-proxy-sparfenyuk-ghsa-8grc-q47q-7v3r.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | high | low | HTTP server mode did not validate Host and Origin, so web pages could reach a l… |
| [GHSA-qqp2-rvfh-xvxg](mcp-proxy-sparfenyuk-ghsa-qqp2-rvfh-xvxg.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | medium | low | Automatic cross-authority redirects carried operator-supplied credential header… |
| [CVE-2026-52001](mcp-remote-cve-2026-52001.md) | mcp-remote | 2026-09-24 | high | medium | mcp-remote's SSE transport could send OAuth bearer tokens to endpoints outside… |
| [CVE-2026-51994](mcp-remote-cve-2026-51994.md) | mcp-remote | 2026-09-24 | critical | low | mcp-remote followed the resource_metadata URL from a server's WWW-Authenticate… |
| [CVE-2026-108716](mcp-remote-cve-2026-108716.md) | mcp-remote (punkpeye fork) | 2026-10-11 | medium | low | The device-code OAuth flow sent client secrets and received tokens over plain h… |
| [CVE-2026-81091, GHSA-f2jg-rm2x-hc5p](mcp-use-cve-2026-81091.md) | mcp-use | 2026-08-27 | high | low | mcp-use's inspector proxy forwarded to any destination named in X-Target-URL or… |
| [GHSA-vjqc-c9vf-3qfh](mcp-use-ghsa-vjqc-c9vf-3qfh.md) | mcp-use | 2026-12-18 | high | low | The mcp-use Inspector proxy accepted requests from any web origin, exposing the… |
| [CVE-2026-145359](mcpjungle-cve-2026-145359.md) | MCPJungle | 2026-12-04 | critical | medium | Unauthenticated POST /init could initialise enterprise-mode servers, yielding t… |
| [CVE-2026-136266, GHSA-8353-5qhw-8hfw](meta-ads-mcp-cve-2026-136266.md) | Meta Ads MCP | 2026-07-31 | critical | high | With --sse-response the auth middleware was installed on an app that was never… |
| [CVE-2026-48039, GHSA-9gw6-46qc-99vr](meta-ads-mcp-cve-2026-48039.md) | Meta Ads MCP | 2026-05-20 | critical | high | Unauthenticated HTTP MCP requests could run tools and leak the operator's Meta… |
| [CVE-2026-54547, GHSA-2v2f-mvfg-ph56](meta-ads-mcp-cve-2026-54547.md) | Meta Ads MCP | 2026-06-05 | high | high | Any X-Pipeboard-Token header value satisfied the auth check and reused the oper… |
| [GHSA-75j5-qp3x-mx37](meta-ads-mcp-ghsa-75j5-qp3x-mx37.md) | Meta Ads MCP | 2026-09-22 | medium | low | The local OAuth callback server had reflected XSS, an unauthenticated /token en… |
| [CVE-2026-79537](metamcp-cve-2026-79537.md) | MetaMCP | 2026-09-29 | critical | medium | MetaMCP dispatched requests to any session named in mcp-session-id without chec… |
| [CVE-2026-79538](metamcp-cve-2026-79538.md) | MetaMCP | 2026-09-29 | critical | low | MetaMCP's internal MCP inspector proxy endpoint started stdio processes from re… |
| [CVE-2026-149102](metamcp-cve-2026-149102.md) | MetaMCP | 2026-12-09 | high | low | Authenticated users could create API keys bound to other users by passing user_… |
| [CVE-2026-149104](metamcp-cve-2026-149104.md) | MetaMCP | 2026-12-09 | medium | low | Any user could read and clear the process-wide server log. |
| [CVE-2026-149103](metamcp-cve-2026-149103.md) | MetaMCP | 2026-12-09 | low | low | Users could read other accounts' MCP server tool lists by server UUID. |
| [CVE-2026-109492](microsoft-mcp-gateway-cve-2026-109492.md) | Microsoft MCP Gateway | 2026-11-10 | high | low | An authenticated user could access other users' resources in Microsoft MCP Gate… |
| [GHSA-frpg-5vp2-p974](microsoft-mcp-gateway-ghsa-frpg-5vp2-p974.md) | Microsoft MCP Gateway | 2026-10-16 | high | low | Creating a resource named like an existing Kubernetes object let a user take ov… |
| [GHSA-2qcm-3gv6-2mfc](obot-ghsa-2qcm-3gv6-2mfc.md) | Obot MCP Gateway | 2026-10-06 | high | high | An attacker could start a CLI login, send the link to a signed-in user, and col… |
| [GHSA-gjv5-3gxw-g748](obot-ghsa-gjv5-3gxw-g748.md) | Obot MCP Gateway | 2026-11-20 | high | high | A user could capture another user's upstream MCP OAuth sign-in because the flow… |
| [GHSA-jwgp-hqmv-m4p6](obot-ghsa-jwgp-hqmv-m4p6.md) | Obot MCP Gateway | 2026-11-20 | high | high | State-changing API requests authenticated by cookie were accepted from other or… |
| [GHSA-xwmw-prc4-v3cr](obot-ghsa-xwmw-prc4-v3cr.md) | Obot MCP Gateway | 2026-06-22 | high | high | Anyone could register an OAuth client with an external redirect URI and the aut… |
| [GHSA-cp2w-pc8v-r54p](obot-ghsa-cp2w-pc8v-r54p.md) | Obot MCP Gateway | 2026-11-20 | critical | medium | Users who renamed themselves to 'anonymous' skipped authorization on MCP server… |
| [GHSA-jj4w-pfgv-4mrm](obot-ghsa-jj4w-pfgv-4mrm.md) | Obot MCP Gateway | 2026-05-08 | critical | medium | The documented Docker quickstart exposed Obot on 0.0.0.0:8080 with authenticati… |
| [GHSA-vw82-7fv8-r6gp](obot-ghsa-vw82-7fv8-r6gp.md) | Obot MCP Gateway | 2026-05-08 | critical | medium | The /mcp-connect/{id} gateway endpoint did not enforce access control rules, so… |
| [GHSA-4h4x-wccp-crrx](obot-ghsa-4h4x-wccp-crrx.md) | Obot MCP Gateway | 2026-11-20 | medium | medium | The trailing-slash redirect turned /%2Fevil.example/ into a redirect to another… |
| [GHSA-cv8w-jqg2-jg55](obot-ghsa-cv8w-jqg2-jg55.md) | Obot MCP Gateway | 2026-10-31 | medium | medium | The sign-in rd redirect check could be bypassed with a tab character, as in /<t… |
| [GHSA-9c8h-62wc-j78p](obot-ghsa-9c8h-62wc-j78p.md) | Obot MCP Gateway | 2026-12-09 | critical | low | Crafted MCP server and tool descriptions got past the Markdown sanitizer and ra… |
| [GHSA-57qx-69p6-3w3g](obot-ghsa-57qx-69p6-3w3g.md) | Obot MCP Gateway | 2026-10-31 | high | low | Token exchange and refresh went to the token endpoint a remote MCP server adver… |
| [GHSA-6fwv-3h4c-37j9](obot-ghsa-6fwv-3h4c-37j9.md) | Obot MCP Gateway | 2026-09-17 | high | low | The fix for the /mcp-connect authorization bypass missed /mcp-connect-composite… |
| [GHSA-j4vr-8r3p-jmp9](obot-ghsa-j4vr-8r3p-jmp9.md) | Obot MCP Gateway | 2026-12-09 | high | low | Users could call vMCP tools an administrator had not granted by sending request… |
| [GHSA-jgh3-fggc-mcpm](obot-ghsa-jgh3-fggc-mcpm.md) | Obot MCP Gateway | 2026-06-22 | high | low | Remote MCP server URLs supplied at registration were fetched server-side with n… |
| [GHSA-x3hf-v55x-jcp6](obot-ghsa-x3hf-v55x-jcp6.md) | Obot MCP Gateway | 2026-10-31 | high | low | Obot trusted the resource identifier in a remote server's protected resource me… |
| [CVE-2026-105138, GHSA-q5wf-87f5-cxgq](obot-cve-2026-105138.md) | Obot MCP Gateway | 2026-10-07 | medium | low | Static configuration values on catalog entries, such as API keys in headers, we… |
| [CVE-2026-105139, GHSA-xhpw-65qw-wj6m](obot-cve-2026-105139.md) | Obot MCP Gateway | 2026-10-06 | medium | low | vMCP profiles restricted tools but not prompts or resources. |
| [CVE-2026-105140, GHSA-929v-v9hq-5xhr](obot-cve-2026-105140.md) | Obot MCP Gateway | 2026-10-07 | medium | low | Overlapping group refreshes could restore a group membership just removed in th… |
| [GHSA-2mfp-9vv3-q737](obot-ghsa-2mfp-9vv3-q737.md) | Obot MCP Gateway | 2026-10-31 | medium | low | File-type config values were written into a shell heredoc, so a line containing… |
| [GHSA-89qx-gch8-6rcw](obot-ghsa-89qx-gch8-6rcw.md) | Obot MCP Gateway | 2026-11-20 | medium | low | User-supplied URL template values could redirect a remote MCP server entry to a… |
| [GHSA-pr6h-vr44-xq8j](obot-ghsa-pr6h-vr44-xq8j.md) | Obot MCP Gateway | 2026-06-22 | medium | low | Enabling registry auth did not protect the MCP Registry endpoints under /v0.1/. |
| [GHSA-r3m3-5rmh-h3fm](obot-ghsa-r3m3-5rmh-h3fm.md) | Obot MCP Gateway | 2026-10-31 | medium | low | Obot's block on loopback, private and link-local destinations could be bypassed… |
| [CVE-2026-44427, GHSA-v8vw-gw5j-w7m6](mcp-registry-cve-2026-44427.md) | Official MCP Registry | 2026-05-04 | low | medium | The trailing-slash middleware redirected //evil.com/ to a protocol-relative URL. |
| [CVE-2026-44428, GHSA-95c3-6vvw-4mrq](mcp-registry-cve-2026-44428.md) | Official MCP Registry | 2026-05-04 | low | medium | GitHub OIDC tokens could be replayed across registry deployments because they s… |
| [GHSA-gffq-g4jm-4rph](mcp-registry-ghsa-gffq-g4jm-4rph.md) | Official MCP Registry | 2026-12-06 | high | low | Incomplete credential validation could let a third party publish under a name t… |
| [CVE-2026-44430, GHSA-r48c-v28r-pf6v](mcp-registry-cve-2026-44430.md) | Official MCP Registry | 2026-05-04 | medium | low | HTTP namespace verification could dial 6to4, NAT64 and site-local IPv6 addresse… |
| [GHSA-6whf-f7gm-x9cg](mcp-registry-ghsa-6whf-f7gm-x9cg.md) | Official MCP Registry | 2026-11-27 | medium | low | Control of an organization's GitHub Pages content could grant registry publishi… |
| [CVE-2026-135300, GHSA-2hj6-2qpj-pqj2](pomerium-cve-2026-135300.md) | Pomerium | 2026-11-23 | critical | high | Pomerium's MCP token endpoint skipped client secret checks for client_secret_ba… |
| [GHSA-fr88-cxv8-762p](pomerium-ghsa-fr88-cxv8-762p.md) | Pomerium | 2026-12-16 | high | high | A quoted email address such as 'eve@corp.example@'@attacker.tld passed Pomerium… |
| [GHSA-cqmh-8f5g-9m2w](pomerium-ghsa-cqmh-8f5g-9m2w.md) | Pomerium | 2026-10-27 | medium | low | mcp_tool rules could be bypassed by tools/call requests that the authorizer rea… |
| [CVE-2026-156320](portkey-gateway-cve-2026-156320.md) | Portkey AI Gateway | 2026-12-20 | high | medium | The /log/stream SSE route was unauthenticated and exposed API keys, Authorizati… |
| [CVE-2026-82270](portkey-gateway-cve-2026-82270.md) | Portkey AI Gateway | 2026-08-28 | high | low | The /v1/proxy/* route lacked request validation, so a custom host header forwar… |
| [CVE-2026-110719](portkey-gateway-cve-2026-110719.md) | Portkey AI Gateway | 2026-10-14 | medium | low | The x-portkey-custom-host header could point the gateway at loopback and Docker… |
| [CVE-2026-45609, GHSA-qjp4-4jvr-xqg3](spring-mcp-security-cve-2026-45609.md) | Spring AI mcp-security | 2026-05-11 | high | low | The MCP client fetched OAuth discovery and metadata URLs without SSRF checks. |
| [GHSA-5f8w-f448-47cj](spring-mcp-security-ghsa-5f8w-f448-47cj.md) | Spring AI mcp-security | 2026-08-06 | medium | low | CIMD auto-registration did OIDC discovery against unvalidated issuer URLs. |
| [CVE-2026-132121](supergateway-cve-2026-132121.md) | supergateway | 2026-11-18 | high | medium | Supergateway's stdio-to-WebSocket mode did not check Origin, so web pages could… |
| [CVE-2026-131857](supergateway-cve-2026-131857.md) | supergateway | 2026-11-17 | high | low | A sessionId of toString or constructor crashed supergateway's SSE mode. |
| [GHSA-gc9p-rmpx-vv9j](toolhive-ghsa-gc9p-rmpx-vv9j.md) | ToolHive (Stacklok) | 2026-09-08 | critical | high | Workloads created through the API with OIDC configured ran unauthenticated beca… |
| [GHSA-2gjv-f568-6cxp](toolhive-ghsa-2gjv-f568-6cxp.md) | ToolHive (Stacklok) | 2026-09-26 | high | high | The OAuth callback accepted an upstream login completed by a browser that did n… |
| [GHSA-f2r8-76jf-vprh](toolhive-ghsa-f2r8-76jf-vprh.md) | ToolHive (Stacklok) | 2026-10-14 | high | high | The embedded authorization server issued codes and tokens to any self-registere… |
| [GHSA-h4mf-84xq-q2fc](toolhive-ghsa-h4mf-84xq-q2fc.md) | ToolHive (Stacklok) | 2026-09-08 | high | high | Any POST to a path ending in /sse bypassed the authorization middleware on the… |
| [GHSA-wm2j-ch74-276r](toolhive-ghsa-wm2j-ch74-276r.md) | ToolHive (Stacklok) | 2026-09-22 | high | high | The legacy HTTP+SSE proxy broadcast backend JSON-RPC responses to every connect… |
| [GHSA-6mhr-q7v5-2vvh](toolhive-ghsa-6mhr-q7v5-2vvh.md) | ToolHive (Stacklok) | 2026-12-14 | medium | high | A proxy acting as the OAuth protected resource relayed the backend's WWW-Authen… |
| [GHSA-7qm5-mcvg-c27h](toolhive-ghsa-7qm5-mcvg-c27h.md) | ToolHive (Stacklok) | 2026-11-04 | medium | high | A client Connection header could make the proxy drop tokens and headers ToolHiv… |
| [GHSA-p75j-74x4-x786](toolhive-ghsa-p75j-74x4-x786.md) | ToolHive (Stacklok) | 2026-12-03 | medium | high | The embedded authorization server rotated refresh tokens but never detected reu… |
| [GHSA-g7gq-2r4g-3qw8](toolhive-ghsa-g7gq-2r4g-3qw8.md) | ToolHive (Stacklok) | 2026-10-07 | high | medium | Webhook and rate-limit middlewares were skipped for POSTs with a non-JSON Conte… |
| [GHSA-hqg7-qjgg-q779](toolhive-ghsa-hqg7-qjgg-q779.md) | ToolHive (Stacklok) | 2026-09-22 | high | medium | MCP sessions were not bound to the authenticated principal, so users could reus… |
| [GHSA-5cgx-5frr-fgv5](toolhive-ghsa-5cgx-5frr-fgv5.md) | ToolHive (Stacklok) | 2026-10-19 | medium | medium | Concurrent requests with the same JSON-RPC id swapped responses and skipped the… |
| [GHSA-6pmc-fq7m-rqqw](toolhive-ghsa-6pmc-fq7m-rqqw.md) | ToolHive (Stacklok) | 2026-10-26 | medium | medium | vMCP checked session ownership only inside call handlers, not on every session-… |
| [GHSA-cmf3-r76g-m472](toolhive-ghsa-cmf3-r76g-m472.md) | ToolHive (Stacklok) | 2026-10-22 | medium | medium | Guards on GET /oauth/authorize read client_id from the query, but the OAuth lib… |
| [GHSA-cq95-p782-fp35](toolhive-ghsa-cq95-p782-fp35.md) | ToolHive (Stacklok) | 2026-12-11 | medium | medium | With several upstream identity providers sharing one callback, a later provider… |
| [GHSA-rxgh-62mp-jq63](toolhive-ghsa-rxgh-62mp-jq63.md) | ToolHive (Stacklok) | 2026-10-08 | medium | medium | The tool allow-list was skipped when the tool-call filter could not decode the… |
| [GHSA-hxx3-f8cg-r974](toolhive-ghsa-hxx3-f8cg-r974.md) | ToolHive (Stacklok) | 2026-09-21 | high | low | Ambiguous JSON members (duplicate keys) bypassed MCP authorization and argument… |
| [GHSA-xv9h-79wp-q9w6](toolhive-ghsa-xv9h-79wp-q9w6.md) | ToolHive (Stacklok) | 2026-08-28 | high | low | Cross-origin pages could create workloads with chosen host bind mounts through… |
| [CVE-2026-58196, GHSA-pr64-jmmf-jp54](toolhive-cve-2026-58196.md) | ToolHive (Stacklok) | 2026-06-26 | medium | low | Remote MCP server authentication discovery made host-side requests to attacker-… |
| [GHSA-3qvw-5c9g-77xx](toolhive-ghsa-3qvw-5c9g-77xx.md) | ToolHive (Stacklok) | 2026-10-14 | medium | low | Parallel token requests crashed the embedded auth server with in-memory storage. |
| [GHSA-55fx-7mrm-8gj6](toolhive-ghsa-55fx-7mrm-8gj6.md) | ToolHive (Stacklok) | 2026-12-14 | medium | low | The embedded auth server's memory storage kept large request buffers alive thro… |
| [GHSA-5fxr-h2mc-549g](toolhive-ghsa-5fxr-h2mc-549g.md) | ToolHive (Stacklok) | 2026-12-11 | medium | low | thv run discovered the authorization server from metadata the remote MCP server… |
| [GHSA-5qvc-p8pv-v4rr](toolhive-ghsa-5qvc-p8pv-v4rr.md) | ToolHive (Stacklok) | 2026-11-30 | medium | low | DCR accepted unbounded repeated grant_types and response_types. |
| [GHSA-5rmv-vp45-994h](toolhive-ghsa-5rmv-vp45-994h.md) | ToolHive (Stacklok) | 2026-12-01 | medium | low | The management API passed requests without Origin and did not check Host, so DN… |
| [GHSA-6w3g-cmjg-86q2](toolhive-ghsa-6w3g-cmjg-86q2.md) | ToolHive (Stacklok) | 2026-09-08 | medium | low | HTTPS client_id URLs bypassed the CIMD loopback gate and reached loopback servi… |
| [GHSA-7h6f-8rq9-53cw](toolhive-ghsa-7h6f-8rq9-53cw.md) | ToolHive (Stacklok) | 2026-10-22 | medium | low | Requests using the 2026-07-28 MCP protocol skipped the Host check. |
| [GHSA-8rgq-f53x-rcp6](toolhive-ghsa-8rgq-f53x-rcp6.md) | ToolHive (Stacklok) | 2026-09-22 | medium | low | completion/complete bypassed prompt and resource authorization in direct proxie… |
| [GHSA-9g36-v347-4qg8](toolhive-ghsa-9g36-v347-4qg8.md) | ToolHive (Stacklok) | 2026-11-30 | medium | low | Every authorize request stored a pending authorization with no cap. |
| [GHSA-9v4w-3mqh-6vmm](toolhive-ghsa-9v4w-3mqh-6vmm.md) | ToolHive (Stacklok) | 2026-09-08 | medium | low | A UTF-8 byte order mark bypassed the tool allowlist in both directions. |
| [GHSA-c845-h686-jqcp](toolhive-ghsa-c845-h686-jqcp.md) | ToolHive (Stacklok) | 2026-12-14 | medium | low | OIDC token validation decoded bearer tokens of any size before checking them. |
| [GHSA-cxgm-qmwm-pcc6](toolhive-ghsa-cxgm-qmwm-pcc6.md) | ToolHive (Stacklok) | 2026-12-01 | medium | low | A RunConfig with an empty host made the loopback proxy skip its Origin check. |
| [GHSA-fc24-4fqm-5xwx](toolhive-ghsa-fc24-4fqm-5xwx.md) | ToolHive (Stacklok) | 2026-12-03 | medium | low | Bodies decoded differently by the backend (charset, Content-Encoding) bypassed… |
| [GHSA-fv4m-7vqg-hg28](toolhive-ghsa-fv4m-7vqg-hg28.md) | ToolHive (Stacklok) | 2026-12-11 | medium | low | Redis session records were shared across workloads, so a session id chose anoth… |
| [GHSA-g3h2-7q8p-c2jv](toolhive-ghsa-g3h2-7q8p-c2jv.md) | ToolHive (Stacklok) | 2026-12-01 | medium | low | A cross-site GET to /skills/content made the local server fetch an attacker-cho… |
| [GHSA-gxpp-wxcp-37jf](toolhive-ghsa-gxpp-wxcp-37jf.md) | ToolHive (Stacklok) | 2026-10-14 | medium | low | The JWT-bearer replay check could be bypassed by re-encoding an assertion with… |
| [GHSA-pmc3-89c8-mxr6](toolhive-ghsa-pmc3-89c8-mxr6.md) | ToolHive (Stacklok) | 2026-12-11 | medium | low | Pending device logins were unbounded, so unauthenticated users could exhaust au… |
| [GHSA-q656-jppg-j2qr](toolhive-ghsa-q656-jppg-j2qr.md) | ToolHive (Stacklok) | 2026-11-23 | medium | low | A kubernetesServiceAccount OIDC config did not restrict which service accounts… |
| [GHSA-r633-ppfp-jgj6](toolhive-ghsa-r633-ppfp-jgj6.md) | ToolHive (Stacklok) | 2026-09-22 | medium | low | Modern protocol resource subscriptions bypassed per-resource authorization. |
| [GHSA-r8r8-2857-6wcq](toolhive-ghsa-r8r8-2857-6wcq.md) | ToolHive (Stacklok) | 2026-12-08 | medium | low | A static OAuth client secret was sent to a token endpoint chosen by the remote… |
| [GHSA-vp25-q49w-jjfq](toolhive-ghsa-vp25-q49w-jjfq.md) | ToolHive (Stacklok) | 2026-12-08 | medium | low | A remote server's own DNS records could switch off the private-IP guard. |
| [GHSA-w35h-j57v-qf63](toolhive-ghsa-w35h-j57v-qf63.md) | ToolHive (Stacklok) | 2026-11-30 | medium | low | DCR requests with inline jwks containing RSA private keys exhausted CPU. |
| [GHSA-w5cr-42f9-wc6f](toolhive-ghsa-w5cr-42f9-wc6f.md) | ToolHive (Stacklok) | 2026-12-11 | medium | low | The embedded authorization server parsed JWS inputs with x5c chains and headers… |
| [GHSA-wj8j-9jrr-822f](toolhive-ghsa-wj8j-9jrr-822f.md) | ToolHive (Stacklok) | 2026-10-14 | medium | low | private_key_jwt DCR accepted RSA keys of any size, allowing CPU exhaustion. |
| [GHSA-x93c-fqj5-f398](toolhive-ghsa-x93c-fqj5-f398.md) | ToolHive (Stacklok) | 2026-10-26 | medium | low | Passthrough headers fell back to the session creator's values when a later requ… |
| [GHSA-xxj8-2394-p272](toolhive-ghsa-xxj8-2394-p272.md) | ToolHive (Stacklok) | 2026-12-14 | medium | low | In discovered mode, vMCP ignored per-backend auth overrides and sent the worklo… |
| [CVE-2026-54450, GHSA-pph6-vfjv-vpjw](toolhive-cve-2026-54450.md) | ToolHive (Stacklok) | 2026-06-04 | low | low | The SSRF guard missed NAT64 ranges, allowing metadata and internal access behin… |
| [GHSA-885j-5mwp-7xpx](toolhive-ghsa-885j-5mwp-7xpx.md) | ToolHive (Stacklok) | 2026-12-11 | low | low | For legacy SSE, query names the backend read as sessionId bypassed ToolHive's s… |
| [GHSA-9x86-xxq3-6xmj](toolhive-ghsa-9x86-xxq3-6xmj.md) | ToolHive (Stacklok) | 2026-12-01 | low | low | Binding to a non-loopback address turned off the Origin check with no way to re… |
| [GHSA-f3jp-x8mp-pf7g](toolhive-ghsa-f3jp-x8mp-pf7g.md) | ToolHive (Stacklok) | 2026-12-04 | low | low | Tool annotations learned from one session's tools/list were applied to calls in… |
| [GHSA-j99q-29fc-6fh5](toolhive-ghsa-j99q-29fc-6fh5.md) | ToolHive (Stacklok) | 2026-12-01 | low | low | The local LLM proxy checked Host but forwarded cross-origin requests with the u… |
| [traefik-hub-2026-07-mcp-router-rule-injection](traefik-hub-2026-07-mcp-router-rule-injection.md) | Traefik Hub (MCP plugin) | 2026-07-01 | unknown | low | Traefik Hub release notes for 2026-07-01 list a fix for router rule injection i… |
| [CVE-2026-119983, GHSA-4x35-6qr8-ww48](vscode-cve-2026-119983.md) | VS Code MCP client | 2026-11-10 | high | low | A remote MCP server could supply a new SSE endpoint that VS Code followed witho… |

### MCP SDKs, OAuth servers and JWT/JOSE/SAML libraries

213 findings: official MCP SDKs, FastMCP, oauthlib, Authlib, PyJWT, joserfc, fast-jwt, go-jose, samlify, Spring Authorization Server and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-41213, GHSA-jhm7-29pj-4xvf](node-oauth2-server-cve-2026-41213.md) | @node-oauth/oauth2-server | 2026-04-16 | medium | high | @node-oauth/oauth2-server: PKCE code_verifier ABNF not enforced in token exchan… |
| [CVE-2026-104056, GHSA-8wx9-759m-hfm8](authlib-cve-2026-104056.md) | Authlib | 2026-10-01 | critical | low | Authlib version 1.7.2 and below contains a vulnerability where discovery JSON m… |
| [CVE-2026-41427, GHSA-xr8f-h2gw-9xh6](better-auth-oauth-provider-cve-2026-41427.md) | Better Auth OAuth provider | 2026-04-16 | high | high | OAuth 2.1 Provider: Unprivileged users can register OAuth clients |
| [CVE-2026-53517, GHSA-392p-2q2v-4372](better-auth-oauth-provider-cve-2026-53517.md) | Better Auth OAuth provider | 2026-07-07 | high | high | Better Auth: OAuth refresh-token rotation forks the token family on concurrent… |
| [CVE-2026-53518, GHSA-7w99-5wm4-3g79](better-auth-oauth-provider-cve-2026-53518.md) | Better Auth OAuth provider | 2026-07-07 | high | high | @better-auth/oauth-provider's OAuth authorization-code grant allows concurrent… |
| [GHSA-p2fr-6hmx-4528](better-auth-oauth-provider-ghsa-p2fr-6hmx-4528.md) | Better Auth OAuth provider | 2026-07-07 | medium | high | @better-auth/oauth-provider may provide access tokens for unauthorized audience… |
| [CVE-2026-44476, GHSA-m6vc-f87m-cc2h](doorkeeper-openid-connect-cve-2026-44476.md) | doorkeeper-openid_connect | 2026-06-04 | medium | high | Doorkeeper Openid Connect: Dynamic Client Registration feature creates public c… |
| [CVE-2026-35039, GHSA-rp9m-7r4c-75qg](fast-jwt-cve-2026-35039.md) | fast-jwt | 2026-04-03 | critical | medium | fast-jwt: Cache Confusion via cacheKeyBuilder Collisions Can Return Claims From… |
| [CVE-2026-107723, GHSA-5hjw-83fp-phq9](fast-jwt-cve-2026-107723.md) | fast-jwt | 2026-10-08 | high | medium | fast-jwt : Silent claim-validator bypass when JWT payload is a JSON array |
| [CVE-2026-107719, GHSA-x937-hj6v-793p](fast-jwt-cve-2026-107719.md) | fast-jwt | 2026-10-08 | medium | medium | fast-jwt: Verifier cache accepts expired JWTs without iat. |
| [CVE-2026-107721, GHSA-687g-22h4-j4w4](fast-jwt-cve-2026-107721.md) | fast-jwt | 2026-10-08 | medium | medium | fast-jwt clockTolerance: Infinity silently bypasses both exp and nbf validation… |
| [CVE-2026-35040, GHSA-3j8v-cgw4-2g6q](fast-jwt-cve-2026-35040.md) | fast-jwt | 2026-04-09 | medium | medium | fast-jwt: Stateful RegExp (/g or /y) causes non-deterministic allowed-claim val… |
| [CVE-2026-107722, GHSA-ww5h-9m49-7xx4](fast-jwt-cve-2026-107722.md) | fast-jwt | 2026-10-08 | critical | low | fast-jwt: Incomplete patch of CVE-2026-34950: Non-whitespace key-prefix re-enab… |
| [CVE-2026-34950, GHSA-mvf2-f6gm-w987](fast-jwt-cve-2026-34950.md) | fast-jwt | 2026-04-02 | critical | low | fast-jwt: Incomplete fix for CVE-2023-48223: JWT Algorithm Confusion via Whites… |
| [CVE-2026-44351, GHSA-gmvf-9v4p-v8jc](fast-jwt-cve-2026-44351.md) | fast-jwt | 2026-05-06 | critical | low | fast-jwt: JWT auth bypass due to empty HMAC secret accepted by async key resolv… |
| [CVE-2026-107720, GHSA-8wpc-h4q6-8fxv](fast-jwt-cve-2026-107720.md) | fast-jwt | 2026-10-08 | high | low | fast-jwt: createVerifier accepts unsigned JWTs when key is '' or null and algor… |
| [CVE-2026-107724, GHSA-g3jj-5cmm-3hxx](fast-jwt-cve-2026-107724.md) | fast-jwt | 2026-10-08 | high | low | fast-jwt treats raw public JWK JSON as an HMAC secret, enabling HS256 token for… |
| [CVE-2026-35042, GHSA-hm7r-c7qw-ghp6](fast-jwt-cve-2026-35042.md) | fast-jwt | 2026-04-03 | high | low | fast-jwt accepts unknown `crit` header extensions (RFC 7515 violation) |
| [CVE-2026-35041, GHSA-cjw9-ghj4-fwxf](fast-jwt-cve-2026-35041.md) | fast-jwt | 2026-04-09 | medium | low | fast-jwt has a ReDoS when using RegExp in allowed* leading to CPU exhaustion du… |
| [GHSA-cg3c-5x66-h9cc](fastmcp-ghsa-cg3c-5x66-h9cc.md) | FastMCP | 2026-10-18 | high | medium | Attacker-controlled regex in RegexSearchTransform can block a FastMCP worker |
| [GHSA-j4mm-jcg5-fw93](fastmcp-ghsa-j4mm-jcg5-fw93.md) | FastMCP | 2026-12-12 | high | medium | Regular expression denial of service in URI-template resource matching |
| [GHSA-5jqq-p5jq-4ph6](fastmcp-ghsa-5jqq-p5jq-4ph6.md) | FastMCP | 2026-12-15 | medium | medium | fastmcp-ts: OpenAPI path parameters can reach endpoints the spec does not decla… |
| [GHSA-69q6-8rx2-mw2c](fastmcp-ghsa-69q6-8rx2-mw2c.md) | FastMCP | 2026-12-12 | medium | medium | Webhook verification and delivery read a receiver's whole response into memory |
| [GHSA-c3q8-4mcq-p7vg](fastmcp-ghsa-c3q8-4mcq-p7vg.md) | FastMCP | 2026-10-16 | medium | medium | Hashed FastMCPApp tool calls bypass disable and allowlist visibility rules |
| [GHSA-gpgx-58w2-xwwf](fastmcp-ghsa-gpgx-58w2-xwwf.md) | FastMCP | 2026-10-16 | critical | low | Remote code execution in FastMCP client when parsing a server-supplied tool out… |
| [GHSA-57vm-5fr9-3r5x](fastmcp-ghsa-57vm-5fr9-3r5x.md) | FastMCP | 2026-10-16 | high | low | Incomplete fix for CVE-2025-64340: command injection in claude-code/gemini-cli… |
| [GHSA-7xv9-hpg8-g78x](fastmcp-ghsa-7xv9-hpg8-g78x.md) | FastMCP | 2026-12-15 | high | low | fastmcp-ts: generate_ui sandbox escape runs caller-supplied code in the host No… |
| [CVE-2025-64340, GHSA-m8x7-r2rg-vh5g](fastmcp-cve-2025-64340.md) | FastMCP | 2026-03-31 | medium | low | FastMCP has a Command Injection vulnerability - Gemini CLI |
| [GHSA-6755-568w-5m9m](fastmcp-ghsa-6755-568w-5m9m.md) | FastMCP | 2026-12-15 | medium | low | Snake-case request_state in wire params bypasses RequestStateBoundary AES-GCM s… |
| [GHSA-6gh9-rqmj-453h](fastmcp-ghsa-6gh9-rqmj-453h.md) | FastMCP | 2026-12-12 | medium | low | OpenAPI tools expanded an object argument for a string parameter into extra que… |
| [GHSA-j2vv-4fhq-qj77](fastmcp-ghsa-j2vv-4fhq-qj77.md) | FastMCP | 2026-12-02 | medium | low | Remote tool metadata injects instructions and shell syntax into generated skills |
| [GHSA-jqv4-p99g-86r2](fastmcp-ghsa-jqv4-p99g-86r2.md) | FastMCP | 2026-12-15 | low | low | fastmcp dev apps: AppBridge persists across iframe navigation, letting external… |
| [GHSA-pwp3-fpg3-p53c](fastmcp-ghsa-pwp3-fpg3-p53c.md) | FastMCP | 2026-10-16 | low | low | Skill providers read a symlinked SKILL.md that points outside its skill folder |
| [CVE-2026-116587, GHSA-mgcc-cww5-fp2q](go-jose-cve-2026-116587.md) | go-jose | 2026-10-27 | high | medium | Go JOSE: DoS when parsing JWKs that contain RSA keys |
| [CVE-2026-34986, GHSA-78h2-9frx-2jm8](go-jose-cve-2026-34986.md) | go-jose | 2026-04-03 | high | low | Go JOSE Panics in JWE decryption |
| [GHSA-6mp9-8xrw-74r4](go-jose-ghsa-6mp9-8xrw-74r4.md) | go-jose | 2026-09-04 | high | low | Panics in JSON parsing and CBC-HMAC processing |
| [CVE-2026-116585, GHSA-4w3g-jfj2-cw2q](go-jose-cve-2026-116585.md) | go-jose | 2026-10-28 | medium | low | Go JOSE: Panic during CBC-HMAC processing |
| [CVE-2026-116586, GHSA-vvm8-gf78-28g4](go-jose-cve-2026-116586.md) | go-jose | 2026-10-28 | medium | low | Go JOSE: Panics in JSON parsing |
| [GHSA-c67m-wr4h-2ccg](go-jose-ghsa-c67m-wr4h-2ccg.md) | go-jose | 2026-10-30 | medium | low | Denial of service processing JWS and JWE JSON serialization |
| [GHSA-p9j4-2j95-j4rv](go-jose-ghsa-p9j4-2j95-j4rv.md) | go-jose | 2026-10-30 | medium | low | Unprotected JWE headers can override empty or null protected values |
| [GHSA-v6h2-qj3f-2h6v](go-jose-ghsa-v6h2-qj3f-2h6v.md) | go-jose | 2026-10-30 | medium | low | Denial of service when verifying certificates |
| [GHSA-27pc-rm86-68pq](go-jose-ghsa-27pc-rm86-68pq.md) | go-jose | 2026-10-30 | low | low | Panic on JWT claim matching an embedded unexported field |
| [GHSA-r39w-98wm-9pp6](go-jose-ghsa-r39w-98wm-9pp6.md) | go-jose | 2026-10-30 | low | low | Panic during RSA JWK thumbprint processing |
| [CVE-2026-33487, GHSA-479m-364c-43vc](goxmldsig-cve-2026-33487.md) | goxmldsig | 2026-03-18 | high | low | validateSignature Loop Variable Capture Signature Bypass in goxmldsig |
| [GHSA-w8vq-gj3v-h664](mcp-context-forge-ghsa-w8vq-gj3v-h664.md) | IBM ContextForge MCP Gateway | 2026-09-02 | medium | high | Scoped admin OAuth DCR endpoints ignore token_teams restrictions and expose glo… |
| [CVE-2026-53710, GHSA-xm98-3vcf-fph7](mcp-context-forge-cve-2026-53710.md) | IBM ContextForge MCP Gateway | 2026-08-24 | critical | low | mcp-contextforge-gateway has RestrictedPython sandbox bypass via getattr builti… |
| [GHSA-gv3m-3mvj-w6f2](mcp-context-forge-ghsa-gv3m-3mvj-w6f2.md) | IBM ContextForge MCP Gateway | 2026-08-25 | critical | low | Server-Side Request Forgery (SSRF) in url_to_markdown_server via Unvalidated UR… |
| [GHSA-578v-pgw5-36gv](mcp-context-forge-ghsa-578v-pgw5-36gv.md) | IBM ContextForge MCP Gateway | 2026-08-25 | high | low | Server-Side Request Forgery (SSRF) in mcp-rss-search via Unvalidated URL Fetchi… |
| [CVE-2026-142242, GHSA-j78m-9g88-c867](jjwt-cve-2026-142242.md) | JJWT | 2026-12-02 | high | low | JJWT through 0.13.0 contains an unbounded decompression vulnerability in Defaul… |
| [GHSA-gxvx-r3w2-mm6m](josekit-ghsa-gxvx-r3w2-mm6m.md) | josekit (Rust) | 2026-11-22 | medium | low | JWE decrypt ignores crit and inflates zip with no limit |
| [CVE-2026-75509, GHSA-r74j-q665-7rpj](joserfc-cve-2026-75509.md) | joserfc | 2026-08-18 | medium | medium | joserfc accepts array-typed single-string claims (iss/sub/jti) , issuer-validat… |
| [CVE-2026-62995, GHSA-5jhw-7jv7-qcqq](joserfc-cve-2026-62995.md) | joserfc | 2026-07-13 | low | medium | joserfc accepts JWT with padding, leading to JWT malleability |
| [GHSA-mcm9-p458-pjmc](joserfc-ghsa-mcm9-p458-pjmc.md) | joserfc | 2026-11-03 | low | medium | List-valued jti is accepted by exact-value JWT claim validation |
| [CVE-2026-102946, GHSA-4pp3-559j-c5c2](joserfc-cve-2026-102946.md) | joserfc | 2026-09-09 | critical | low | JWS signature verification bypass via empty signatures array in jws.deserialize… |
| [CVE-2026-119283, GHSA-jpxq-7h8p-2q76](joserfc-cve-2026-119283.md) | joserfc | 2026-10-30 | high | low | joserfc: Unbounded JWE General JSON `recipients` Array Leads to CPU Exhaustion… |
| [CVE-2026-27932, GHSA-w5r5-m38g-f9f9](joserfc-cve-2026-27932.md) | joserfc | 2026-03-02 | high | low | joserfc's PBES2 p2c Unbounded Iteration Count enables Denial of Service (DoS) |
| [CVE-2026-49852, GHSA-gg9x-qcx2-xmrh](joserfc-cve-2026-49852.md) | joserfc | 2026-07-02 | high | low | joserfc: HS256/HS384/HS512 verify accepts empty/nil HMAC key (cross-language si… |
| [GHSA-hwgg-pgp5-r4ch](joserfc-ghsa-hwgg-pgp5-r4ch.md) | joserfc | 2026-11-03 | high | low | JWE JSON aad segment is decoded with no size limit, bypassing every other JWERe… |
| [GHSA-vvgp-wfq3-pjxj](joserfc-ghsa-vvgp-wfq3-pjxj.md) | joserfc | 2026-11-03 | high | low | joserfc OctKey accepts DER-encoded RSA public keys as HMAC secrets (key-type co… |
| [CVE-2026-119284, GHSA-9pg5-8c7x-5hfx](joserfc-cve-2026-119284.md) | joserfc | 2026-10-30 | medium | low | joserfc: Compact JWS size guard allocates attacker-controlled segments before r… |
| [CVE-2026-48990, GHSA-wphv-vfrh-23q5](joserfc-cve-2026-48990.md) | joserfc | 2026-06-26 | medium | low | joserfc: b64=false RFC7797 JWS payloads bypass JWSRegistry payload-size limits… |
| [CVE-2026-25537, GHSA-h395-gr6q-cpjc](jsonwebtoken-rust-cve-2026-25537.md) | jsonwebtoken (Rust crate) | 2026-02-03 | medium | high | jsonwebtoken has Type Confusion that leads to potential authorization bypass |
| [GHSA-4gj5-m54m-9gq6](jsonwebtoken-rust-ghsa-4gj5-m54m-9gq6.md) | jsonwebtoken (Rust crate) | 2026-11-13 | medium | high | Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix) |
| [GHSA-698m-q5wh-jf73](jsonwebtoken-rust-ghsa-698m-q5wh-jf73.md) | jsonwebtoken (Rust crate) | 2026-11-13 | high | medium | HS256/384/512 verify accepts an empty HMAC key (from_secret and oct JWK k='') e… |
| [CVE-2026-84185, GHSA-wwmx-rghj-gq83](jwcrypto-cve-2026-84185.md) | jwcrypto | 2026-09-01 | low | medium | General JSON JWS kid binding bypass during JWKSet verification |
| [CVE-2026-142105, GHSA-ww73-x89g-mf7r](jwcrypto-cve-2026-142105.md) | jwcrypto | 2026-12-02 | medium | low | Untrusted JWE `epk` header and JWK Set entries can trigger unbounded key genera… |
| [CVE-2026-39373, GHSA-fjrm-76x2-c4q4](jwcrypto-cve-2026-39373.md) | jwcrypto | 2026-04-08 | medium | low | JWCrypto: JWE ZIP decompression bomb |
| [CVE-2026-80179, GHSA-96rv-c4vc-h4f4](jwcrypto-cve-2026-80179.md) | jwcrypto | 2026-08-26 | medium | low | jwcrypto exhausts memory on compact JWE inputs with many period delimiters |
| [GHSA-55rq-jr76-669m](jwcrypto-ghsa-55rq-jr76-669m.md) | jwcrypto | 2026-12-02 | medium | low | JWS `verify()` re-encodes and hashes the whole payload for every entry in `sign… |
| [CVE-2026-92091, GHSA-pwgw-f7xr-863h](jwcrypto-cve-2026-92091.md) | jwcrypto | 2026-09-15 | low | low | Quadratic key_ops duplicate check in JWK.import_key allows CPU-exhaustion DoS |
| [GHSA-x863-g495-4cjc](mcp-csharp-sdk-ghsa-x863-g495-4cjc.md) | MCP C# SDK | 2026-11-03 | high | medium | Missing user ID claims collapse authenticated principals and allow MCP session… |
| [CVE-2026-33252, GHSA-89xv-2j6f-qhc8](mcp-go-sdk-cve-2026-33252.md) | MCP Go SDK | 2026-03-19 | high | medium | Cross-Site Tool Execution for HTTP Servers without Authorizatrion in github.com… |
| [CVE-2026-34742, GHSA-xw59-hvm2-8pj6](mcp-go-sdk-cve-2026-34742.md) | MCP Go SDK | 2026-04-01 | high | medium | DNS Rebinding Protection Disabled by Default in Model Context Protocol Go SDK f… |
| [GHSA-gmc3-mcxv-gqgv](mcp-go-sdk-ghsa-gmc3-mcxv-gqgv.md) | MCP Go SDK | 2026-12-08 | low | medium | HTTP client transports and OAuth requests followed cross-origin redirects, forw… |
| [CVE-2026-27896, GHSA-wvj2-96wp-fq3f](mcp-go-sdk-cve-2026-27896.md) | MCP Go SDK | 2026-02-26 | high | low | MCP Go SDK Vulnerable to Improper Handling of Case Sensitivity |
| [GHSA-q382-vc8q-7jhj](mcp-go-sdk-ghsa-q382-vc8q-7jhj.md) | MCP Go SDK | 2026-03-19 | high | low | Improper handling of null Unicode character when parsing JSON in github.com/mod… |
| [GHSA-2fw8-7jmw-r937](mcp-inspector-ghsa-2fw8-7jmw-r937.md) | MCP Inspector | 2026-11-04 | medium | medium | MCP Inspector can stall on a malicious tool output schema regex. |
| [GHSA-77rc-j3p4-jpf5](mcp-inspector-ghsa-77rc-j3p4-jpf5.md) | MCP Inspector | 2026-12-11 | medium | medium | Web client: an XML resource from a malicious MCP server makes formatXml build o… |
| [GHSA-2mr9-588x-f57x](mcp-inspector-ghsa-2mr9-588x-f57x.md) | MCP Inspector | 2026-12-05 | medium | low | CLI and TUI print server-controlled C1 controls to the terminal |
| [GHSA-6977-jcvm-w66h](mcp-inspector-ghsa-6977-jcvm-w66h.md) | MCP Inspector | 2026-12-11 | medium | low | Untrusted MCP App Sandboxed Views Can Execute Privileged visibility: ['model']… |
| [GHSA-h9j8-vj8g-v3gg](mcp-inspector-ghsa-h9j8-vj8g-v3gg.md) | MCP Inspector | 2026-11-05 | medium | low | MCP App escapes its CSP by navigating its own frame |
| [GHSA-rwv7-mh2c-ff2p](mcp-inspector-ghsa-rwv7-mh2c-ff2p.md) | MCP Inspector | 2026-11-05 | medium | low | Unvalidated runtimeArguments and identifier in server.json import & unvalidated… |
| [GHSA-v2hc-926m-x3hr](mcp-inspector-ghsa-v2hc-926m-x3hr.md) | MCP Inspector | 2026-12-05 | medium | low | [v1] MCP App can navigate its sandbox frame to an attacker origin; the proxy ke… |
| [GHSA-pm8r-w6jq-59hg](mcp-inspector-ghsa-pm8r-w6jq-59hg.md) | MCP Inspector | 2026-12-18 | low | low | MCP Apps: ui/download-file approval executes after the view starts navigating a… |
| [GHSA-pp85-586h-2m95](mcp-inspector-ghsa-pp85-586h-2m95.md) | MCP Inspector | 2026-11-12 | low | low | server.json import: declared environment-variable defaults change what the revi… |
| [CVE-2026-108395, GHSA-4x8c-5vv7-973f](mcp-java-sdk-cve-2026-108395.md) | MCP Java SDK | 2026-08-19 | high | medium | Unbounded request-body reads in mcp-core HTTP server transports allow remote de… |
| [CVE-2026-35568, GHSA-8jxr-pr72-r468](mcp-java-sdk-cve-2026-35568.md) | MCP Java SDK | 2026-04-07 | high | medium | Java-SDK has a DNS Rebinding Vulnerability |
| [GHSA-2hm9-qff2-hrpj](mcp-java-sdk-ghsa-2hm9-qff2-hrpj.md) | MCP Java SDK | 2026-10-20 | high | medium | Unbounded session retention in the Streamable HTTP transport allows an initiali… |
| [GHSA-hp8w-r5wh-cw9q](mcp-java-sdk-ghsa-hp8w-r5wh-cw9q.md) | MCP Java SDK | 2026-10-20 | high | medium | Default stateless Servlet transport accepts browser cross-origin tool calls |
| [CVE-2026-34237, GHSA-hv2w-8mjj-jw22](mcp-java-sdk-cve-2026-34237.md) | MCP Java SDK | 2026-03-30 | medium | medium | MCP Java SDK has a Hardcoded Wildcard CORS (Access-Control-Allow-Origin: *) |
| [GHSA-5q7x-232h-f834](mcp-java-sdk-ghsa-5q7x-232h-f834.md) | MCP Java SDK | 2026-08-19 | medium | medium | Unbounded reads when parsing Server-Sent Events in HTTP client transports |
| [GHSA-w83x-jw8h-w4rj](mcp-java-sdk-ghsa-w83x-jw8h-w4rj.md) | MCP Java SDK | 2026-10-20 | medium | medium | Server/client session dispatch returns raw handler exception messages (and the… |
| [CVE-2026-63658, GHSA-f47c-p7wj-q7gx](mcp-kotlin-sdk-cve-2026-63658.md) | MCP Kotlin SDK | 2026-09-03 | high | medium | Unauthenticated Remote Denial of Service in MCP Kotlin SDK Streamable HTTP tran… |
| [CVE-2026-53937, GHSA-74gp-qhv5-v493](mcp-kotlin-sdk-cve-2026-53937.md) | MCP Kotlin SDK | 2026-06-02 | medium | medium | Unbounded line buffer in StdioServerTransport/StdioClientTransport leads to mem… |
| [CVE-2026-63657, GHSA-4x39-xh35-w96w](mcp-kotlin-sdk-cve-2026-63657.md) | MCP Kotlin SDK | 2026-09-03 | medium | medium | Unbounded memory growth in `StreamableHttpClientTransport` when parsing inline… |
| [CVE-2026-53965, GHSA-7m52-jw36-44r3](mcp-php-sdk-cve-2026-53965.md) | MCP PHP SDK | 2026-08-19 | high | medium | MCP PHP SDK: client HttpTransport SSE buffer (sseBuffer .= chunk) grows unbound… |
| [GHSA-f4rf-6ghj-mhr6](mcp-php-sdk-ghsa-f4rf-6ghj-mhr6.md) | MCP PHP SDK | 2026-11-10 | low | medium | OAuth middleware endpoints bypass request body limits and allow unauthenticated… |
| [CVE-2026-116684, GHSA-w4fh-qvv9-3v23](mcp-python-sdk-cve-2026-116684.md) | MCP Python SDK | 2026-10-27 | medium | high | Model Context Protocol Python SDK: Server bearer-token authentication accepts t… |
| [CVE-2026-109527, GHSA-fmmv-w9g8-j3gc](mcp-python-sdk-cve-2026-109527.md) | MCP Python SDK | 2026-09-30 | high | medium | HTTP server transports and OAuth endpoints read request bodies with no size lim… |
| [CVE-2026-52869, GHSA-jpw9-pfvf-9f58](mcp-python-sdk-cve-2026-52869.md) | MCP Python SDK | 2026-07-16 | high | medium | MCP Python SDK: HTTP transports serve session requests without verifying the au… |
| [CVE-2026-52870, GHSA-hvrp-rf83-w775](mcp-python-sdk-cve-2026-52870.md) | MCP Python SDK | 2026-07-16 | high | medium | MCP Python SDK: Experimental task handlers allow any client to access and cance… |
| [CVE-2026-59950, GHSA-vj7q-gjh5-988w](mcp-python-sdk-cve-2026-59950.md) | MCP Python SDK | 2026-07-16 | high | medium | MCP Python SDK: WebSocket server transport does not support Host/Origin validat… |
| [CVE-2026-116685, GHSA-5h93-6whr-6q8j](mcp-python-sdk-cve-2026-116685.md) | MCP Python SDK | 2026-10-27 | medium | medium | Model Context Protocol Python SDK: HTTP client transports followed cross-origin… |
| [CVE-2026-59951, GHSA-84m7-p3x7-pcfv](mcp-python-sdk-cve-2026-59951.md) | MCP Python SDK | 2026-10-15 | medium | medium | MCP Python SDK: Unbounded Session Accumulation in StreamableHTTP Transport Enab… |
| [CVE-2026-115563, GHSA-qx49-fqc8-xw99](mcp-python-sdk-cve-2026-115563.md) | MCP Python SDK | 2026-11-19 | high | low | Model Context Protocol Python SDK: OAuth client could send credentials to an au… |
| [CVE-2026-116686, GHSA-rwrf-2pqf-9j8j](mcp-python-sdk-cve-2026-116686.md) | MCP Python SDK | 2026-10-27 | medium | low | Model Context Protocol Python SDK: Client fetched server-chosen $ref URLs while… |
| [GHSA-wqm4-g6j3-7272](mcp-registry-ghsa-wqm4-g6j3-7272.md) | MCP Registry | 2026-11-27 | medium | medium | mcp-publisher login could leave credentials in the project directory |
| [CVE-2026-45781, GHSA-2v5f-5r6w-p67r](mcp-registry-cve-2026-45781.md) | MCP Registry | 2026-05-19 | low | medium | MCP Registry: OCI validator skips ownership check on upstream rate limits |
| [GHSA-5wxh-cqfc-g442](mcp-registry-ghsa-5wxh-cqfc-g442.md) | MCP Registry | 2026-11-27 | low | medium | Registry writes could repeat package ownership checks within a single request |
| [GHSA-gghq-332h-wjmj](mcp-registry-ghsa-gghq-332h-wjmj.md) | MCP Registry | 2026-11-27 | low | medium | Oversized published records inflate catalog listing responses |
| [GHSA-rxhc-fwc2-57jq](mcp-registry-ghsa-rxhc-fwc2-57jq.md) | MCP Registry | 2026-11-27 | low | medium | Generic OIDC authentication can panic when matching list-valued claims |
| [GHSA-v3gx-9qjq-qw99](mcp-registry-ghsa-v3gx-9qjq-qw99.md) | MCP Registry | 2026-11-27 | low | medium | Generic OIDC authentication could panic when comparing object-valued claims |
| [CVE-2026-44429, GHSA-rqv2-m695-f8j4](mcp-registry-cve-2026-44429.md) | MCP Registry | 2026-05-08 | medium | low | MCP Registry vulnerable to stored XSS in catalogue UI via attribute-quote break… |
| [GHSA-hmqx-f27x-7xgw](mcp-registry-ghsa-hmqx-f27x-7xgw.md) | MCP Registry | 2026-11-27 | medium | low | A registry listing could block another publisher from listing the same remote e… |
| [GHSA-63qw-32rh-g9jv](mcp-registry-ghsa-63qw-32rh-g9jv.md) | MCP Registry | 2026-11-27 | low | low | Registry edits can exceed the 4 KiB publisher-metadata limit |
| [GHSA-h327-wjfh-fpwr](mcp-registry-ghsa-h327-wjfh-fpwr.md) | MCP Registry | 2026-11-27 | low | low | Concurrent publishes could mark multiple versions of a server as latest |
| [CVE-2026-33946, GHSA-qvqr-5cv7-wh35](mcp-ruby-sdk-cve-2026-33946.md) | MCP Ruby SDK | 2026-03-27 | high | medium | MCP Ruby SDK: Insufficient Session Binding Allows SSE Stream Hijacking via Sess… |
| [CVE-2026-67431, GHSA-5p9g-j988-pcwv](mcp-ruby-sdk-cve-2026-67431.md) | MCP Ruby SDK | 2026-07-30 | high | medium | MCP Ruby SDK: Ruby SSE Session Poisoning |
| [CVE-2026-67432, GHSA-h669-8m4g-r2hc](mcp-ruby-sdk-cve-2026-67432.md) | MCP Ruby SDK | 2026-07-30 | high | medium | MCP Ruby SDK: Unbounded JSON-RPC request body causes uncontrolled memory alloca… |
| [CVE-2026-63118, GHSA-rjr6-rcgv-9m7m](mcp-ruby-sdk-cve-2026-63118.md) | MCP Ruby SDK | 2026-07-30 | medium | medium | MCP Ruby SDK: Streamable HTTP transport lacks DNS-rebinding (Host/Origin) prote… |
| [CVE-2026-63119, GHSA-7683-3w9x-ch42](mcp-ruby-sdk-cve-2026-63119.md) | MCP Ruby SDK | 2026-07-30 | medium | medium | MCP Ruby SDK: Unbounded line buffer in stdio transports leads to memory exhaust… |
| [CVE-2026-67430, GHSA-52jp-gj8w-j6xh](mcp-ruby-sdk-cve-2026-67430.md) | MCP Ruby SDK | 2026-07-30 | medium | medium | MCP Ruby SDK: Unbounded session retention in StreamableHTTPTransport allows mem… |
| [GHSA-4m5j-jjfc-97gx](mcp-ruby-sdk-ghsa-4m5j-jjfc-97gx.md) | MCP Ruby SDK | 2026-08-15 | medium | low | OAuth discovery security check allows SSRF to private hosts over HTTPS |
| [CVE-2026-111771, GHSA-rvq5-wwqv-78pq](mcp-typescript-sdk-cve-2026-111771.md) | MCP TypeScript SDK | 2026-10-20 | medium | high | MCP TypeScript SDK: Server bearer authentication accepted tokens issued for ano… |
| [CVE-2026-0621, GHSA-8r9q-7v3j-jr4g, GHSA-cqwc-fm46-7fff](mcp-typescript-sdk-cve-2026-0621.md) | MCP TypeScript SDK | 2026-01-05 | high | medium | Anthropic's MCP TypeScript SDK has a ReDoS vulnerability |
| [CVE-2026-111767, GHSA-22jm-h49p-29qw](mcp-typescript-sdk-cve-2026-111767.md) | MCP TypeScript SDK | 2026-10-20 | high | medium | MCP TypeScript SDK: Experimental tasks were not tied to the session that create… |
| [CVE-2026-111768, GHSA-46jr-4wx8-v453](mcp-typescript-sdk-cve-2026-111768.md) | MCP TypeScript SDK | 2026-10-20 | high | medium | MCP TypeScript SDK: One HTTP request within the default size limit could exhaus… |
| [CVE-2026-111770, GHSA-jm63-cq47-j5jp](mcp-typescript-sdk-cve-2026-111770.md) | MCP TypeScript SDK | 2026-10-20 | high | medium | MCP TypeScript server SDK: Shared transport or server instances delivered one H… |
| [CVE-2026-25536, GHSA-345p-7cg4-v4c7](mcp-typescript-sdk-cve-2026-25536.md) | MCP TypeScript SDK | 2026-02-04 | high | medium | @modelcontextprotocol/sdk has cross-client data leak via shared server/transpor… |
| [GHSA-f897-62hf-6gxq](mcp-typescript-sdk-ghsa-f897-62hf-6gxq.md) | MCP TypeScript SDK | 2026-10-27 | high | medium | MCP TypeScript SDK: HTTP server transports and handlers did not limit request b… |
| [CVE-2026-111769, GHSA-6prh-2h8m-c8cw](mcp-typescript-sdk-cve-2026-111769.md) | MCP TypeScript SDK | 2026-10-20 | medium | medium | MCP TypeScript client SDK: HTTP client transports and OAuth requests followed c… |
| [CVE-2026-104850, GHSA-6qxp-vccf-f47h](mcp-typescript-sdk-cve-2026-104850.md) | MCP TypeScript SDK | 2026-10-06 | high | low | MCP TypeScript SDK: OAuth client could send credentials to an authorization ser… |
| [GHSA-7c72-p4rr-wqfp](mcp-proxy-ghsa-7c72-p4rr-wqfp.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | high | medium | Permitted older MCP SDK versions lack HTTP request-body limits |
| [GHSA-8grc-q47q-7v3r](mcp-proxy-ghsa-8grc-q47q-7v3r.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | high | medium | Missing Host/Origin validation permits browser-mediated access to HTTP-exposed… |
| [CVE-2026-144950, GHSA-4h57-262x-9x24](mcp-proxy-cve-2026-144950.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | medium | medium | Routine transport diagnostics disclose credentials, query values and MCP sessio… |
| [GHSA-qqp2-rvfh-xvxg](mcp-proxy-ghsa-qqp2-rvfh-xvxg.md) | mcp-proxy (sparfenyuk) | 2026-11-02 | medium | medium | Cross-authority redirects can disclose custom credentials and MCP request state… |
| [mcp-remote F-10 (no CVE)](mcp-remote-f-10-redirect-validation-bypass.md) | mcp-remote | unknown | unknown | medium | mcp-remote OAuth discovery follows redirects without re-validating each hop |
| [CVE-2026-51996](mcp-remote-cve-2026-51996.md) | mcp-remote | 2026-09-24 | critical | low | mcp-remote uses MD5-derived prefixes (getServerUrlHash) to separate per-server… |
| [CVE-2026-51995](mcp-remote-cve-2026-51995.md) | mcp-remote | 2026-09-24 | high | low | mcp-remote fetches authorization-server metadata from an origin chosen by serve… |
| [CVE-2026-51997](mcp-remote-cve-2026-51997.md) | mcp-remote | 2026-09-24 | high | low | mcp-remote opens a server-chosen authorization URL in the browser without rejec… |
| [mcp-remote F-09 (no CVE)](mcp-remote-f-09-cleartext-token-storage.md) | mcp-remote | unknown | unknown | low | mcp-remote stores OAuth access/refresh tokens, client secrets and PKCE verifier… |
| [CVE-2026-54605, GHSA-prq8-7wvh-44qh](ruby-oauth-cve-2026-54605.md) | oauth (Ruby gem) | 2026-07-28 | high | medium | OAuth: Cross-origin token-request redirects can expose signed request metadata |
| [CVE-2026-54603, GHSA-pp92-crg2-gfv9](ruby-oauth2-cve-2026-54603.md) | oauth2 (Ruby gem) | 2026-07-28 | high | medium | OAuth2::Client#request: Protocol-relative redirect Location overrides authority… |
| [CVE-2026-118669, GHSA-7984-qgvg-3j9c](oauthlib-cve-2026-118669.md) | OAuthLib | 2026-10-30 | high | high | OAuthLib: Token grants can use attacker-supplied client_id for authorization af… |
| [CVE-2026-49272, GHSA-3jp2-3mrg-2vxc](oauthlib-cve-2026-49272.md) | OAuthLib | 2026-10-27 | high | high | OAuthLib: Bearer token can be retrieved as long as client knows a valid client… |
| [CVE-2026-49265, GHSA-xpv3-w29h-x7cv](oauthlib-cve-2026-49265.md) | OAuthLib | 2026-09-29 | medium | high | Oauthlib: Timing Attack Vulnerability in PKCE code_verifier Comparison (CWE-208) |
| [CVE-2026-49264, GHSA-hj66-6f7g-4r5v](oauthlib-cve-2026-49264.md) | OAuthLib | 2026-09-29 | medium | low | Oauthlib : Unsafe JSONP callback injection in RevocationEndpoint allows arbitra… |
| [CVE-2026-102267, GHSA-9v7f-9g4p-ffgj](pyjwt-cve-2026-102267.md) | PyJWT | 2026-09-29 | high | medium | PyJWT: PyJWKClient follows redirects when fetching JWKS |
| [CVE-2026-101917, GHSA-2gx3-rcp4-g85q](pyjwt-cve-2026-101917.md) | PyJWT | 2026-09-29 | medium | medium | PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid… |
| [CVE-2026-102274, GHSA-w6j9-cwv2-h6wq](pyjwt-cve-2026-102274.md) | PyJWT | 2026-09-29 | medium | medium | PyJWT: Malformed RSA JWK aborts parsing of an entire JWK Set |
| [CVE-2026-102275, GHSA-x33g-cr3x-6449](pyjwt-cve-2026-102275.md) | PyJWT | 2026-10-05 | medium | medium | PyJWT accepts inconsistent OKP x/d JWKs, causing public/private key identity co… |
| [CVE-2026-103001, GHSA-gvp8-978c-rx2q](pyjwt-cve-2026-103001.md) | PyJWT | 2026-09-30 | medium | medium | PyJWT.decode() reintroduces options-dict mutation, enabling silent claim-verifi… |
| [CVE-2026-48524, GHSA-fhv5-28vv-h8m8](pyjwt-cve-2026-48524.md) | PyJWT | 2026-06-15 | low | medium | PyJWKClient unbounded JWKS endpoint requests via attacker-controlled kid values… |
| [CVE-2026-102268, GHSA-ffc3-869f-jxw9](pyjwt-cve-2026-102268.md) | PyJWT | 2026-09-29 | critical | low | PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public k… |
| [CVE-2026-102266, GHSA-9j54-fg26-wv3r](pyjwt-cve-2026-102266.md) | PyJWT | 2026-09-29 | high | low | PyJWT: PyJWK accepts empty HMAC keys, bypassing PyJWT's empty-key validation |
| [CVE-2026-102271, GHSA-p4g4-x82p-q773](pyjwt-cve-2026-102271.md) | PyJWT | 2026-09-29 | high | low | PyJWT: Public keys in DER form are accepted as HMAC secrets, bypassing the CVE-… |
| [CVE-2026-102272, GHSA-r6x4-923q-g947](pyjwt-cve-2026-102272.md) | PyJWT | 2026-09-29 | high | low | PyJWT BOM Bypass |
| [CVE-2026-102273, GHSA-w2cx-738m-mc7w](pyjwt-cve-2026-102273.md) | PyJWT | 2026-09-29 | high | low | PyJWT accepts public JWK containers as HMAC secrets |
| [CVE-2026-32597, GHSA-752w-5fwx-jx9f](pyjwt-cve-2026-32597.md) | PyJWT | 2026-03-13 | high | low | PyJWT accepts unknown `crit` header extensions |
| [CVE-2026-48526, GHSA-xgmm-8j9v-c9wx](pyjwt-cve-2026-48526.md) | PyJWT | 2026-06-15 | high | low | PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens when… |
| [GHSA-pxh4-856f-4h89](pyjwt-ghsa-pxh4-856f-4h89.md) | PyJWT | 2026-10-22 | high | low | PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClie… |
| [CVE-2026-101918, GHSA-42vr-xj54-vc7v](pyjwt-cve-2026-101918.md) | PyJWT | 2026-09-30 | medium | low | PyJWT: Unauthenticated RecursionError DoS in pre-verification payload parse (Py… |
| [CVE-2026-102265, GHSA-8wjv-2p76-3863](pyjwt-cve-2026-102265.md) | PyJWT | 2026-09-29 | medium | low | PyJWT: Uncaught RecursionError in jwt.decode() on deeply nested token header |
| [CVE-2026-102269, GHSA-hxm8-2xgr-2p9m](pyjwt-cve-2026-102269.md) | PyJWT | 2026-09-29 | medium | low | PyJWT: Non-canonical signature segments enable raw-token revocation bypass |
| [CVE-2026-102270, GHSA-jwrc-g2q2-pq5p](pyjwt-cve-2026-102270.md) | PyJWT | 2026-09-30 | medium | low | PyJWT: ReDoS vulnerability when calling the `is_pem_format` function. |
| [CVE-2026-48522, GHSA-993g-76c3-p5m4](pyjwt-cve-2026-48522.md) | PyJWT | 2026-06-15 | medium | low | PyJWKClient: missing scheme allowlist enables CVE-2024-21643-class SSRF + token… |
| [CVE-2026-48523, GHSA-jq35-7prp-9v3f](pyjwt-cve-2026-48523.md) | PyJWT | 2026-06-15 | medium | low | PyJWT: Algorithm allow-list bypass when decoding with `PyJWK` / `PyJWKClient` k… |
| [CVE-2026-48525, GHSA-w7vc-732c-9m39](pyjwt-cve-2026-48525.md) | PyJWT | 2026-06-15 | medium | low | PyJWT: Unauthenticated DoS via unbounded Base64URL decoding of unused payload s… |
| [CVE-2026-142217, GHSA-h27r-wm82-6j7c](pysaml2-cve-2026-142217.md) | pysaml2 | 2026-12-02 | high | low | IdentityPython pysaml2 through 7.5.5 contains an XML signature wrapping vulnera… |
| [CVE-2026-120459, GHSA-7jv8-hwmh-86qc](python-jose-cve-2026-120459.md) | python-jose | 2026-11-02 | critical | low | python-jose through 3.5.0 contains an authentication bypass vulnerability that… |
| [CVE-2026-85394, GHSA-3qf3-8w2g-rqmx](python-jose-cve-2026-85394.md) | python-jose | 2026-09-03 | critical | low | python-jose algorithm confusion guard bypassed by DER-encoded public keys |
| [CVE-2026-152871, GHSA-8rf4-653w-xgqg](python3-saml-cve-2026-152871.md) | python3-saml | 2026-12-15 | critical | low | python3-saml through 1.16.0 contains a metadata signature wrapping vulnerabilit… |
| [CVE-2026-138378, GHSA-4cf9-9v89-p9v5](react-native-pure-jwt-cve-2026-138378.md) | react-native-pure-jwt | 2026-11-29 | critical | low | react-native-pure-jwt before 3.1.1 on Android contains a signature verification… |
| [CVE-2026-42559, GHSA-89vp-x53w-74fx](rmcp-cve-2026-42559.md) | rmcp (MCP Rust SDK) | 2026-05-06 | high | medium | rmcp Streamable HTTP server transport has a DNS rebinding vulnerability |
| [CVE-2026-63128, GHSA-9pj6-vhgr-3mwh](rmcp-cve-2026-63128.md) | rmcp (MCP Rust SDK) | 2026-09-16 | high | medium | RMCP: Unauthenticated permanent session-table leak in rmcp Streamable HTTP serv… |
| [GHSA-4432-vg92-fqh6](rmcp-ghsa-4432-vg92-fqh6.md) | rmcp (MCP Rust SDK) | 2026-10-20 | high | medium | Unauthenticated unbounded tool_schemas cache growth in rmcp Streamable HTTP ser… |
| [CVE-2026-64684, GHSA-9g45-5xwm-f3wc](rmcp-cve-2026-64684.md) | rmcp (MCP Rust SDK) | 2026-09-17 | medium | medium | RMCP: Custom HTTP headers leak to cross-origin redirect targets |
| [GHSA-c9f9-cp8h-jcj5](rmcp-ghsa-c9f9-cp8h-jcj5.md) | rmcp (MCP Rust SDK) | 2026-11-05 | medium | medium | Unbounded response-body buffering in rmcp Streamable HTTP clients allows memory… |
| [CVE-2026-63127, GHSA-33f5-2c5q-wgwj](rmcp-cve-2026-63127.md) | rmcp (MCP Rust SDK) | 2026-09-16 | high | low | RMCP: Missing Resource Field Validation in OAuth Protected Resource Metadata Di… |
| [GHSA-5p52-q7pq-9fq2](rmcp-ghsa-5p52-q7pq-9fq2.md) | rmcp (MCP Rust SDK) | 2026-10-22 | medium | low | OAuth authorization-server metadata SSRF filter checks host strings, not resolv… |
| [CVE-2026-45363, GHSA-c32j-vqhx-rx3x](ruby-jwt-cve-2026-45363.md) | ruby-jwt | 2026-05-18 | high | low | ruby-jwt: Empty-key HMAC bypass; cross-language sibling of CVE-2026-44351 |
| [GHSA-w8r9-gp23-wcxp](samlify-ghsa-w8r9-gp23-wcxp.md) | samlify | 2026-10-20 | critical | low | samlify accepts an attacker-controlled signing certificate when IdP metadata us… |
| [CVE-2026-46490, GHSA-34r5-q4jw-r36m](samlify-cve-2026-46490.md) | samlify | 2026-05-21 | high | low | samlify: XML Injection in AttributeValue Allows Privilege Escalation in Signed… |
| [GHSA-3427-gh8x-vv2c](samlify-ghsa-3427-gh8x-vv2c.md) | samlify | 2026-10-20 | high | low | Unbounded DEFLATE Inflation in SAML Redirect Binding Parser Leads to Remote Una… |
| [GHSA-963m-r92r-qm7c](samlify-ghsa-963m-r92r-qm7c.md) | samlify | 2026-10-20 | high | low | XML comment node-splitting in SP assertion extraction allows SAML impersonation… |
| [GHSA-wj54-2vfp-35f2](samlify-ghsa-wj54-2vfp-35f2.md) | samlify | 2026-10-20 | high | low | Missing InResponseTo validation enables SAMLResponse replay and IdP-initiated S… |
| [GHSA-wr2x-fh6q-q243](samlify-ghsa-wr2x-fh6q-q243.md) | samlify | 2026-10-20 | high | low | Redirect and SimpleSign signatures are not bound to the parsed message |
| [GHSA-wxh7-j2vx-w63f](samlify-ghsa-wxh7-j2vx-w63f.md) | samlify | 2026-10-20 | high | low | Missing AudienceRestriction enforcement enables cross-SP account takeover |
| [GHSA-3gg4-m4mq-vcxc](samlify-ghsa-3gg4-m4mq-vcxc.md) | samlify | 2026-10-20 | medium | low | EncryptedAssertion decryption accepts RSA-1.5 key transport and TripleDES-CBC |
| [GHSA-63ch-w8pw-4mf2](samlify-ghsa-63ch-w8pw-4mf2.md) | samlify | 2026-10-20 | medium | low | Signature wrapping bypass for LogoutRequest and AuthnRequest |
| [GHSA-fq9x-v53h-7w5p](samlify-ghsa-fq9x-v53h-7w5p.md) | samlify | 2026-10-20 | medium | low | samlify: CVE-2026-46490 fix escapes attribute values but leaves attribute metad… |
| [CVE-2026-110782, GHSA-r7hw-jx6r-756g](simplesamlphp-cve-2026-110782.md) | SimpleSAMLphp | 2026-11-17 | high | low | SAML2: Incomplete fix of CVE-2026-49283: unsigned embedded Response bypasses HT… |
| [CVE-2026-49283, GHSA-6929-8p9f-26jx](simplesamlphp-cve-2026-49283.md) | SimpleSAMLphp | 2026-07-02 | high | low | SimpleSAMLphp HTTP-Artifact TLS validator confusion allows cross-IdP authentica… |
| [CVE-2026-49284, GHSA-q8r6-xj3f-wrrm](simplesamlphp-cve-2026-49284.md) | SimpleSAMLphp | 2026-07-02 | high | low | SimpleSAMLphp SP accepts a response from an unexpected IdP when unsigned `Respo… |
| [CVE-2026-49289, GHSA-5cjr-mxj5-wmrx](simplesamlphp-cve-2026-49289.md) | SimpleSAMLphp | 2026-07-02 | high | low | SimpleSAMLphp has Possible DoS via XPath Transform |
| [CVE-2026-46491, GHSA-jrrg-99xh-5j2q](simplesamlphp-casserver-cve-2026-46491.md) | SimpleSAMLphp casserver module | 2026-05-15 | high | low | SimpleSAMLphp casserver FileSystemTicketStore path traversal allows out-of-tick… |
| [CVE-2025-65954, GHSA-cvrm-5hp6-h523](simplesamlphp-casserver-cve-2025-65954.md) | SimpleSAMLphp casserver module | 2026-05-15 | medium | low | SimpleSAMLphp casserver: Open Redirect in logout |
| [CVE-2026-32600, GHSA-r353-4845-pr5p](simplesamlphp-xml-security-cve-2026-32600.md) | simplesamlphp/xml-security | 2026-03-13 | high | low | simplesamlphp/xml-security: Missing AES-GCM Authentication Tag Validation on En… |
| [CVE-2026-59316, GHSA-5pc3-v4c3-6pv4](spring-authorization-server-cve-2026-59316.md) | Spring Authorization Server | 2026-08-27 | high | high | Spring Authorization Server's default consent page renders user-controlled valu… |
| [CVE-2026-59355, GHSA-mhfq-9687-g8m3](spring-authorization-server-cve-2026-59355.md) | Spring Authorization Server | 2026-08-27 | medium | high | In versions of Spring Authorization Server 1.5.0 through 1.5.7, the authorizati… |
| [CVE-2026-22752, GHSA-h9v6-4cv4-ghhq](spring-authorization-server-cve-2026-22752.md) | Spring Authorization Server | 2026-07-16 | critical | medium | Authentication bypass by primary weakness vulnerability in Spring Security Spri… |
| [CVE-2026-41706, GHSA-x2r2-rvhq-2mqv](spring-security-cve-2026-41706.md) | Spring Security | 2026-06-10 | medium | high | Spring Security: Open Redirect via Unvalidated Post-Login Redirect URL Stored i… |
| [CVE-2026-22748, GHSA-cvc6-q2cp-2xhw](spring-security-oauth2-cve-2026-22748.md) | Spring Security OAuth2 (jose) | 2026-04-22 | medium | medium | Spring Security has Potential Security Misconfiguration when Using withIssuerLo… |
| [CVE-2026-41008, GHSA-4r8w-73jc-3m7q](spring-authorization-server-cve-2026-41008.md) | Spring Security OAuth2 Authorization Server | 2026-06-10 | medium | low | Spring Security OAuth2 Authorization Server: Authorization endpoint performs in… |
| [CVE-2026-40988, GHSA-m69x-pw9p-7j3q](spring-security-saml2-cve-2026-40988.md) | Spring Security SAML2 Service Provider | 2026-06-10 | high | low | Spring Security SAML2 Service Provider: Unbounded writer inflates the compresse… |
| [CVE-2026-40993, GHSA-2q7c-5gjm-7q23](spring-security-saml2-cve-2026-40993.md) | Spring Security SAML2 Service Provider | 2026-06-10 | high | low | Spring Security SAML2 Service Provider is vulnerable to Deserialization of Untr… |
| [CVE-2026-41003, GHSA-3pjj-qpw6-5fcm](spring-security-saml2-cve-2026-41003.md) | Spring Security SAML2 Service Provider | 2026-06-10 | high | low | Spring Security SAML2 Service Provider: RelyingPartyRegistration may run arbitr… |
| [CVE-2026-41694, GHSA-ww38-37g9-m3q3](spring-security-saml2-cve-2026-41694.md) | Spring Security SAML2 Service Provider | 2026-06-10 | low | low | Spring Security SAML2 Service Provider: Decryption Oracle Vulnerability from Un… |
| [GHSA-3prj-6hqw-cm82](web-token-jwt-framework-ghsa-3prj-6hqw-cm82.md) | web-token JWT Framework (PHP) | 2026-06-18 | high | low | PHP JWT Library: PBES2-HS*+A*KW unwrap accepts an unbounded p2c iteration count… |
| [GHSA-jc38-x7x8-2xc8](web-token-jwt-framework-ghsa-jc38-x7x8-2xc8.md) | web-token JWT Framework (PHP) | 2026-06-18 | high | low | PHP JWT Framework: JWSVerifier uses algorithm from unprotected header, enabling… |
| [GHSA-5739-39v2-5754](web-token-jwt-framework-ghsa-5739-39v2-5754.md) | web-token JWT Framework (PHP) | 2026-06-18 | medium | low | PHP JWT Library: RSA1_5 (RSAES-PKCS1-v1_5) decryption lacks implicit rejection,… |
| [GHSA-6vvh-pxr4-25r7](web-token-jwt-framework-ghsa-6vvh-pxr4-25r7.md) | web-token JWT Framework (PHP) | 2026-06-18 | medium | low | PHP JWT Framework: Chacha20Poly1305 key-encryption algorithm discards the Poly1… |
| [CVE-2026-32313, GHSA-4v26-v6cg-g6f9](xmlseclibs-cve-2026-32313.md) | xmlseclibs | 2026-03-13 | high | low | xmlseclibs: Missing AES-GCM Authentication Tag Validation on Encrypted Nodes Al… |

### Reverse proxies and web servers

456 findings: nginx, Caddy, Traefik, Envoy, HAProxy, Apache httpd, lighttpd, Pingora and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-31908](apisix-cve-2026-31908.md) | Apache APISIX | 2026-04-14 | critical | high | forward-auth plugin configuration lets an attacker inject headers into the requ… |
| [CVE-2026-124679](apisix-cve-2026-124679.md) | Apache APISIX | 2026-11-13 | high | high | jwe-decrypt (strict: false) and forward-auth (allow_degradation) could pass a c… |
| [CVE-2026-124680](apisix-cve-2026-124680.md) | Apache APISIX | 2026-11-13 | high | high | encoded dot segments route to an unauthenticated route while the upstream serve… |
| [CVE-2026-39999](apisix-cve-2026-39999.md) | Apache APISIX | 2026-06-19 | high | high | jwt-auth algorithm confusion lets an attacker bypass authentication in some con… |
| [CVE-2026-124666](apisix-cve-2026-124666.md) | Apache APISIX | 2026-11-13 | medium | high | multi-auth falling back from wolf-rbac kept client-supplied Wolf identity heade… |
| [CVE-2026-39998](apisix-cve-2026-39998.md) | Apache APISIX | 2026-06-19 | medium | high | forward-auth did not remove client-supplied copies of the identity headers it f… |
| [CVE-2026-44087](apisix-cve-2026-44087.md) | Apache APISIX | 2026-06-19 | medium | high | openid-connect plugin under default config let clients spoof the identity heade… |
| [CVE-2026-49230](apisix-cve-2026-49230.md) | Apache APISIX | 2026-06-19 | medium | high | jwe-decrypt did not validate the integrity tag under default config, allowing a… |
| [CVE-2026-63041](apisix-cve-2026-63041.md) | Apache APISIX | 2026-08-26 | medium | high | attach-consumer-label did not strip client-supplied consumer-label headers, ena… |
| [CVE-2026-94269](apisix-cve-2026-94269.md) | Apache APISIX | 2026-10-01 | medium | high | servlet-style path normalisation mismatch lets an encoded path reach a protecte… |
| [CVE-2026-94276](apisix-cve-2026-94276.md) | Apache APISIX | 2026-10-01 | medium | high | openid-connect introspection accepted a token active for one issuer on a route… |
| [CVE-2026-44915](apisix-cve-2026-44915.md) | Apache APISIX | 2026-06-19 | low | high | cas-auth open redirect via an unsanitized cookie value, usable for phishing and… |
| [CVE-2026-48895](apisix-cve-2026-48895.md) | Apache APISIX | 2026-06-19 | low | high | cas-auth built the CAS service URL from client headers, enabling open redirect… |
| [CVE-2026-49871](apisix-cve-2026-49871.md) | Apache APISIX | 2026-06-19 | low | high | cas-auth login CSRF lets an attacker sign a victim in as the attacker |
| [CVE-2026-94220](apisix-cve-2026-94220.md) | Apache APISIX | 2026-10-01 | low | high | feishu-auth and dingtalk-auth login CSRF could establish a victim session under… |
| [CVE-2026-31923](apisix-cve-2026-31923.md) | Apache APISIX | 2026-04-14 | high | medium | openid-connect plugin defaulted ssl_verify to false, so IdP traffic (tokens, di… |
| [CVE-2026-74848](apisix-cve-2026-74848.md) | Apache APISIX | 2026-08-27 | high | medium | serverless plugin routes could make other clients receive attacker-chosen or ot… |
| [CVE-2026-94250](apisix-cve-2026-94250.md) | Apache APISIX | 2026-10-01 | high | medium | batch-requests plugin aggregates sub-responses without limits, letting an unaut… |
| [CVE-2026-124716](apisix-cve-2026-124716.md) | Apache APISIX | 2026-11-13 | medium | medium | authz-keycloak granted access when the user held any one of several required pe… |
| [CVE-2026-124723](apisix-cve-2026-124723.md) | Apache APISIX | 2026-11-13 | medium | medium | with match_uri_encoded_slash and skip_mtls_uri_regex, encoded paths skip the cl… |
| [CVE-2026-47339](apisix-cve-2026-47339.md) | Apache APISIX | 2026-06-19 | medium | medium | authz-casdoor shared session state so a caller could authenticate with credenti… |
| [CVE-2026-47341](apisix-cve-2026-47341.md) | Apache APISIX | 2026-06-19 | medium | medium | hmac-auth in some configurations allowed a signed request token to be replayed… |
| [CVE-2026-49872](apisix-cve-2026-49872.md) | Apache APISIX | 2026-06-19 | medium | medium | cas-auth could accept credentials or sessions obtained from a different source |
| [CVE-2026-78242](apisix-cve-2026-78242.md) | Apache APISIX | 2026-10-01 | medium | medium | data-mask could fail to redact request headers in logger output for some respon… |
| [CVE-2026-82806](apisix-cve-2026-82806.md) | Apache APISIX | 2026-10-01 | medium | medium | authz-keycloak permission list could carry one request authorization scope into… |
| [CVE-2026-94212](apisix-cve-2026-94212.md) | Apache APISIX | 2026-10-01 | medium | medium | saml-auth under default config let any unauthenticated attacker impersonate any… |
| [CVE-2026-44046](apisix-cve-2026-44046.md) | Apache APISIX | 2026-06-19 | low | medium | wolf-rbac by default trusted client-supplied identity/IP data, polluting logs a… |
| [CVE-2026-49231](apisix-cve-2026-49231.md) | Apache APISIX | 2026-06-19 | low | medium | opa plugin with non-default config relayed client-spoofed identity headers to t… |
| [CVE-2026-75005](apisix-cve-2026-75005.md) | Apache APISIX | 2026-08-27 | high | low | a single small request can pin a worker at 100% CPU on graphql-limit-count rout… |
| [CVE-2026-75020](apisix-cve-2026-75020.md) | Apache APISIX | 2026-08-27 | high | low | ldap-auth injection lets a user with valid LDAP credentials authenticate as a c… |
| [CVE-2026-31924](apisix-cve-2026-31924.md) | Apache APISIX | 2026-04-14 | medium | low | tencent-cloud-cls logger plugin exported logs over plaintext HTTP |
| [CVE-2026-33006](httpd-cve-2026-33006.md) | Apache HTTP Server (httpd) | 2026-05-04 | medium | medium | Apache httpd mod_auth_digest timing attack (fixed in 2.4.67) |
| [CVE-2026-49975](httpd-cve-2026-49975.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | medium | Apache httpd mod_http2 denial of service (fixed in 2.4.68) |
| [CVE-2026-29168](httpd-cve-2026-29168.md) | Apache HTTP Server (httpd) | 2026-05-05 | low | medium | Apache httpd mod_md unrestricted OCSP response (fixed in 2.4.67) |
| [CVE-2026-33523](httpd-cve-2026-33523.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | medium | Apache httpd multiple modules: HTTP response splitting forwarding malicious sta… |
| [CVE-2026-23918](httpd-cve-2026-23918.md) | Apache HTTP Server (httpd) | 2026-05-04 | high | low | Apache httpd http2: double free and possible RCE on early reset (fixed in 2.4.6… |
| [CVE-2026-24072](httpd-cve-2026-24072.md) | Apache HTTP Server (httpd) | 2026-05-04 | medium | low | Apache httpd mod_rewrite elevation of privileges via ap_expr (fixed in 2.4.67) |
| [CVE-2026-34355](httpd-cve-2026-34355.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | low | Apache httpd mod_proxy_html buffer overflow (fixed in 2.4.68) |
| [CVE-2026-42535](httpd-cve-2026-42535.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | low | Apache httpd mod_dav_fs protected directory access (fixed in 2.4.68) |
| [CVE-2026-43951](httpd-cve-2026-43951.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | low | Apache httpd OOB read in merge_response_headers can cause crash (fixed in 2.4.6… |
| [CVE-2026-44119](httpd-cve-2026-44119.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | low | Apache httpd escalation of privilege through expressions in .htaccess in multip… |
| [CVE-2026-44186](httpd-cve-2026-44186.md) | Apache HTTP Server (httpd) | 2026-06-08 | medium | low | Apache httpd Loop in proxy_ftp_handler in mod_proxy_ftp (fixed in 2.4.68) |
| [CVE-2026-28780](httpd-cve-2026-28780.md) | Apache HTTP Server (httpd) | 2026-05-05 | low | low | Apache httpd buffer overflow in mod_proxy_ajp via ajp_msg_check_header() (fixed… |
| [CVE-2026-29167](httpd-cve-2026-29167.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd mod_ldap per-dir use-after-free (fixed in 2.4.68) |
| [CVE-2026-29169](httpd-cve-2026-29169.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | low | Apache httpd mod_dav_lock indirect lock crash (fixed in 2.4.67) |
| [CVE-2026-29170](httpd-cve-2026-29170.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd mod_proxy_ftp XSS (fixed in 2.4.68) |
| [CVE-2026-33007](httpd-cve-2026-33007.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | low | Apache httpd mod_authn_socache crash (fixed in 2.4.67) |
| [CVE-2026-33857](httpd-cve-2026-33857.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | low | Apache httpd Off-by-one OOB reads in AJP getter functions (fixed in 2.4.67) |
| [CVE-2026-34032](httpd-cve-2026-34032.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | low | Apache httpd mod_proxy_ajp heap buffer over-read due to missing null-terminatio… |
| [CVE-2026-34059](httpd-cve-2026-34059.md) | Apache HTTP Server (httpd) | 2026-05-04 | low | low | Apache httpd mod_proxy_ajp heap over-read and memory disclosure in ajp_parse_da… |
| [CVE-2026-34356](httpd-cve-2026-34356.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd ProxyPassReverseCookieMap buffer overflow (fixed in 2.4.68) |
| [CVE-2026-42536](httpd-cve-2026-42536.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd mod_xml2enc heap overflow (fixed in 2.4.68) |
| [CVE-2026-44185](httpd-cve-2026-44185.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd Stack buffer over-read in mod_ssl OCSP send_request (fixed in 2.4.… |
| [CVE-2026-44631](httpd-cve-2026-44631.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd Heap underflow in ap_regname via signed char overflow (fixed in 2.… |
| [CVE-2026-48913](httpd-cve-2026-48913.md) | Apache HTTP Server (httpd) | 2026-06-08 | low | low | Apache httpd mod_http2 memory corruption when file handles exhausted (fixed in… |
| [CVE-2026-27586, GHSA-hffm-g8v7-wrv7](caddy-cve-2026-27586.md) | Caddy | 2026-02-23 | high | high | Two swallowed errors made Caddy mTLS accept any system-trusted client cert when… |
| [CVE-2026-30851, GHSA-7r4p-vjf4-gxv4](caddy-cve-2026-30851.md) | Caddy | 2026-03-06 | high | high | forward_auth copy_headers only set headers the auth service returned and never… |
| [CVE-2026-52844, GHSA-qrp7-cvwr-j2c6](caddy-cve-2026-52844.md) | Caddy | 2026-06-08 | high | high | On Windows, /private%5csecret.txt missed /private/* path rules but file_server… |
| [CVE-2026-52845, GHSA-f59h-q822-g45g](caddy-cve-2026-52845.md) | Caddy | 2026-06-08 | high | high | forward_auth copy_headers deleted Remote-User but not Remote_User, which FastCG… |
| [GHSA-f278-mgc7-46j3](caddy-ghsa-f278-mgc7-46j3.md) | Caddy | 2026-11-04 | medium | high | Caddy matchers saw the cleaned path while php_fastcgi derived SCRIPT_FILENAME f… |
| [CVE-2026-55458, GHSA-8qx7-j2v2-x6q5](caddy-cve-2026-55458.md) | Caddy | 2026-10-13 | low | high | Caddy stripped hop-by-hop headers from normal responses but not from 101 Switch… |
| [GHSA-r766-rf9f-588h](caddy-ghsa-r766-rf9f-588h.md) | Caddy | 2026-11-04 | high | medium | Host and :authority values with dot segments or slashes escaped a {host}-based… |
| [CVE-2026-27587, GHSA-g7pc-pc7g-h8jh](caddy-cve-2026-27587.md) | Caddy | 2026-02-23 | medium | medium | Caddy path matcher skipped lowercasing when the pattern had %xx escapes, lettin… |
| [CVE-2026-27588, GHSA-x76f-jf84-rqj8](caddy-cve-2026-27588.md) | Caddy | 2026-02-23 | medium | medium | Caddy host matcher became case-sensitive for lists over 100 hosts, letting Host… |
| [CVE-2026-27589, GHSA-879p-475x-rqh2](caddy-cve-2026-27589.md) | Caddy | 2026-02-23 | medium | medium | Without enforce_origin, Caddy's local admin API accepted cross-origin POST /loa… |
| [CVE-2026-45692, GHSA-x5w9-xh9r-mvfc](caddy-cve-2026-45692.md) | Caddy | 2026-05-13 | medium | medium | A remote admin cert limited to /config/.../routes/0 could also reach routes/01… |
| [CVE-2026-77281, GHSA-j8px-rmrx-76h9](caddy-cve-2026-77281.md) | Caddy | 2026-07-10 | medium | medium | Three Caddy 2.11.3 bugs: rewrite placeholder re-expansion, an unbounded request… |
| [GHSA-25cw-38mq-q7m6](caddy-ghsa-25cw-38mq-q7m6.md) | Caddy | 2026-11-04 | medium | medium | try_files resolved /file/./ to the regular file while path matchers saw a direc… |
| [GHSA-69hv-5jfc-mvmv](caddy-ghsa-69hv-5jfc-mvmv.md) | Caddy | 2026-11-04 | medium | medium | rewrite inserted {http.matchers.file.remainder} unescaped and decoded it again,… |
| [GHSA-gx7w-56w6-g48x](caddy-ghsa-gx7w-56w6-g48x.md) | Caddy | 2026-05-13 | medium | medium | Caddy remote admin access checked paths with HasPrefix, so access to /pki/ca/pr… |
| [CVE-2026-27590, GHSA-5r3v-vc8m-m96g](caddy-cve-2026-27590.md) | Caddy | 2026-02-23 | high | low | Caddy FastCGI computed the split index on a lowercased path and applied it to t… |
| [CVE-2026-45135, GHSA-m675-2p33-xv9g](caddy-cve-2026-45135.md) | Caddy | 2026-05-13 | high | low | Caddy FastCGI splitPos misused case-insensitive Unicode search, letting non-.ph… |
| [GHSA-wwhq-w58m-w29c](caddy-ghsa-wwhq-w58m-w29c.md) | Caddy | 2026-05-13 | high | low | The CVE-2026-30852 fix only covered placeholder keys; literal vars keys still d… |
| [CVE-2026-27585, GHSA-4xrr-hq4w-6vf4](caddy-cve-2026-27585.md) | Caddy | 2026-02-23 | medium | low | Caddy file matcher did not escape backslashes in try_files glob patterns, enabl… |
| [CVE-2026-30852, GHSA-m2w3-8f23-hxxf](caddy-cve-2026-30852.md) | Caddy | 2026-03-06 | medium | low | vars_regexp expanded user input a second time, so {env.X} or {file.path} in a h… |
| [CVE-2026-52846, GHSA-vcc4-2c75-vc9v](caddy-cve-2026-52846.md) | Caddy | 2026-06-08 | medium | low | Caddy's stripHTML template function could be bypassed with malformed tags such… |
| [GHSA-6365-7ppr-5r92](caddy-ghsa-6365-7ppr-5r92.md) | Caddy | 2026-07-10 | medium | low | With forward_auth and reverse_proxy in one handler, Caddy sometimes sent the au… |
| [GHSA-jf74-f69g-hcj9](caddy-ghsa-jf74-f69g-hcj9.md) | Caddy | 2026-11-04 | medium | low | With no HOME or XDG_DATA_HOME, Caddy stored keys under ./caddy and a file_serve… |
| [CVE-2026-26308, GHSA-ghc4-35x6-crw5](envoy-cve-2026-26308.md) | envoy | 2026-03-10 | high | high | RBAC Header Validation Bypass via Multi-Value Header Concatenation |
| [CVE-2026-48743, GHSA-8phg-2h2q-jgxf](envoy-cve-2026-48743.md) | envoy | 2026-06-23 | high | high | HTTP/3 to HTTP/1 request smuggling via headers-only request with nonzero Conten… |
| [CVE-2026-73548, GHSA-3vhp-c83q-jqc2](envoy-cve-2026-73548.md) | envoy | 2026-08-26 | high | high | Cross-user response poisoning via a generic (non-WebSocket) HTTP upgrade on Env… |
| [CVE-2026-73553, GHSA-77x5-xqjg-hprq](envoy-cve-2026-73553.md) | envoy | 2026-08-26 | high | high | Path Parameter Canonicalization Bypasses Path-Based Security Rules |
| [CVE-2026-47775, GHSA-396h-jpq4-vc7p](envoy-cve-2026-47775.md) | envoy | 2026-06-23 | medium | high | OAuth2 Filter: Padding Oracle via AES-256-CBC Cookie Decryption |
| [CVE-2026-73511, GHSA-m745-gh6x-349x](envoy-cve-2026-73511.md) | envoy | 2026-08-26 | medium | high | Potential path-matching/authentication bypass when using Envoy in combination w… |
| [CVE-2026-73551, GHSA-2w8w-rfw7-8gg4](envoy-cve-2026-73551.md) | envoy | 2026-08-26 | medium | high | Path normalization does not handle dot and dotdot segments with parameters |
| [CVE-2026-47774, GHSA-22m2-hvr2-xqc8](envoy-cve-2026-47774.md) | envoy | 2026-06-03 | high | medium | HTTP/2 memory exhaustion via cookie header size bypass and HPACK amplification |
| [CVE-2026-48042, GHSA-f24p-rxw2-g6pv](envoy-cve-2026-48042.md) | envoy | 2026-06-23 | high | medium | Stack overflow in destructor of highly nested JSON |
| [CVE-2026-73547, GHSA-87ph-jqwm-pg6r](envoy-cve-2026-73547.md) | envoy | 2026-08-26 | high | medium | ext_authz: request `:path` pseudoheader dereferenced w/o null check |
| [CVE-2026-73550, GHSA-qgf6-qvhw-4hvh](envoy-cve-2026-73550.md) | envoy | 2026-08-26 | high | medium | HTTP/2 Discarded Host Header 200 GB Header-Copy OOM in Envoy |
| [CVE-2026-73552, GHSA-23xh-2qxr-3xv8](envoy-cve-2026-73552.md) | envoy | 2026-08-26 | high | medium | HTTP RBAC safe_regex can fail open on RFC-valid obs-text header values |
| [GHSA-8vc2-jrm4-835w](envoy-ghsa-8vc2-jrm4-835w.md) | envoy | 2026-10-06 | high | medium | Unauthenticated remote crash (null pointer dereference) in the OAuth2 HTTP filt… |
| [CVE-2026-47778, GHSA-f8x4-rw5x-f3r7](envoy-cve-2026-47778.md) | envoy | 2026-06-23 | medium | medium | Embedded NUL in TLS DNS SAN Truncation in the Default TLS Certificate Validator… |
| [CVE-2026-6994](envoy-cve-2026-6994.md) | envoy | 2026-04-25 | medium | medium | Injection in the header_mutation filter query parameter handler (params.add) |
| [GHSA-47vj-9r25-wv5j](envoy-ghsa-47vj-9r25-wv5j.md) | envoy | 2026-10-06 | medium | medium | Crash in api_key_auth HTTP filter when hiding credentials on requests without a… |
| [GHSA-3wvj-j6qm-62mr](envoy-ghsa-3wvj-j6qm-62mr.md) | envoy | 2026-10-23 | critical | low | Out-of-Bounds Write in Brotli Decompressor |
| [CVE-2026-146568](envoy-cve-2026-146568.md) | envoy | 2026-12-10 | high | low | Network ext_authz filter TLS alert on deny terminates the Envoy process in Open… |
| [CVE-2026-47220, GHSA-j9wh-4qfm-wf2v](envoy-cve-2026-47220.md) | envoy | 2026-06-23 | high | low | Segmentation fault when using %REQUESTED_SERVER_NAME% in log format |
| [CVE-2026-48044, GHSA-m3p9-47wh-88wg](envoy-cve-2026-48044.md) | envoy | 2026-06-23 | high | low | Zstd Decompressor: Ratio Check at Wrong Loop Depth lead to memory explosion |
| [CVE-2026-73512, GHSA-r6j2-mrm5-72mg](envoy-cve-2026-73512.md) | envoy | 2026-08-26 | high | low | use-after-free in QUIC on internal redirects |
| [CVE-2026-73513, GHSA-jjmm-fw8p-crpw](envoy-cve-2026-73513.md) | envoy | 2026-08-26 | high | low | oghttp2 upstream trailers incorrect handling |
| [CVE-2026-73546, GHSA-pv9h-4fxf-7vrg](envoy-cve-2026-73546.md) | envoy | 2026-08-26 | high | low | Stored XSS in Admin Stats Interface (/stats?format=html) |
| [GHSA-p7c7-7c47-pwch](envoy-ghsa-p7c7-7c47-pwch.md) | envoy | 2026-06-23 | high | low | Denial-of-Service Attack Against the HTTP/3 Stack via QPACK Blocked Decoding |
| [CVE-2026-26309, GHSA-56cj-wgg3-x943](envoy-cve-2026-26309.md) | envoy | 2026-03-10 | medium | low | Off-by-one write in JsonEscaper::escapeString() |
| [CVE-2026-26310, GHSA-3cw6-2j68-868p](envoy-cve-2026-26310.md) | envoy | 2026-03-10 | medium | low | Crash for scoped ip address in Envoy during DNS |
| [CVE-2026-26311, GHSA-84xm-r438-86px](envoy-cve-2026-26311.md) | envoy | 2026-03-10 | medium | low | HTTP: filter chain execution on reset streams causing UAF crash |
| [CVE-2026-26330, GHSA-c23c-rp3m-vpg3](envoy-cve-2026-26330.md) | envoy | 2026-03-10 | medium | low | global rate limit may crash when the response phase limit is enabled and the re… |
| [CVE-2026-47204, GHSA-3jxh-8p6x-7pf6](envoy-cve-2026-47204.md) | envoy | 2026-06-23 | medium | low | Envoy: grpc_stats filter segfault on Connect protocol requests to direct_respon… |
| [CVE-2026-47205, GHSA-mvh9-767w-x47j](envoy-cve-2026-47205.md) | envoy | 2026-06-23 | medium | low | ext_authz Use-After-Free during Stream Teardown with Per-Route Overrides |
| [CVE-2026-47207, GHSA-68cv-hq5f-g6xv](envoy-cve-2026-47207.md) | envoy | 2026-06-23 | medium | low | Envoy crashes if multiple unexpected ext_proc responses are packed into one gRP… |
| [CVE-2026-47221, GHSA-rcff-gw58-pjpr](envoy-cve-2026-47221.md) | envoy | 2026-06-23 | medium | low | Null pointer deref in internal redirects |
| [CVE-2026-47692, GHSA-wh36-hm39-mm3r](envoy-cve-2026-47692.md) | envoy | 2026-06-23 | medium | low | PROXY Protocol v2 header generator emits 'skipped' TLVs, causing 65 KB attacker… |
| [CVE-2026-48090, GHSA-3cj2-c63f-q26f](envoy-cve-2026-48090.md) | envoy | 2026-06-23 | medium | low | HTTP: OAuth2 filter late async token completion after stream teardown (UAF / cr… |
| [CVE-2026-48497, GHSA-j6g2-wf95-q66q](envoy-cve-2026-48497.md) | envoy | 2026-06-23 | medium | low | Abnormal process termination in DNS UDP filter |
| [CVE-2026-48521, GHSA-5vff-j9p4-38j3](envoy-cve-2026-48521.md) | envoy | 2026-08-26 | medium | low | HTTP/3 connection pool selection null-derefs in ProdClusterManagerFactory::allo… |
| [CVE-2026-48706, GHSA-7q3f-gwg7-j8g4](envoy-cve-2026-48706.md) | envoy | 2026-06-23 | medium | low | Envoy Heap Buffer Overflow in TcpStatsdSink |
| [CVE-2026-50572, GHSA-q8wp-gf7q-m8cv](envoy-cve-2026-50572.md) | envoy | 2026-08-26 | medium | low | ext_authz - RawHttpClientImpl onSuccess 0x0 segfault |
| [CVE-2026-73549, GHSA-jp5f-qr64-c9vw](envoy-cve-2026-73549.md) | envoy | 2026-08-26 | medium | low | Incomplete fix for CVE-2026-26310: copyInternetAddressAndPort crashes on scoped… |
| [GHSA-cgpp-6xcr-2533](envoy-ghsa-cgpp-6xcr-2533.md) | envoy | 2026-12-16 | medium | low | TLS session resumption bypasses downstream client-authentication policy changes |
| [GHSA-hj9h-c8g8-hvq5](envoy-gateway-ghsa-hj9h-c8g8-hvq5.md) | Envoy Gateway | 2026-12-16 | high | high | For an HTTPS remoteJWKS.uri without backendRefs, Envoy Gateway configured Envoy… |
| [CVE-2026-53713, GHSA-wcrf-9vrr-854f](envoy-gateway-cve-2026-53713.md) | Envoy Gateway | 2026-06-05 | critical | medium | The Lua sandbox path check did not collapse double slashes, so //etc/passwd or… |
| [GHSA-2v8f-fr4q-h3h5](envoy-gateway-ghsa-2v8f-fr4q-h3h5.md) | Envoy Gateway | 2026-12-16 | high | medium | Sending the host-rewrite header twice made the loopback deny rule see a comma-j… |
| [GHSA-4mhq-wpmx-f3h2](envoy-gateway-ghsa-4mhq-wpmx-f3h2.md) | Envoy Gateway | 2026-12-16 | high | medium | The loopback deny rules for DynamicResolver HTTP routes were case-sensitive and… |
| [GHSA-rj9x-qj59-gwg6](envoy-gateway-ghsa-rj9x-qj59-gwg6.md) | Envoy Gateway | 2026-12-16 | high | medium | DynamicResolver backends applied the host allowlist before DNS resolution, so a… |
| [GHSA-78g9-7vgm-984c](envoy-gateway-ghsa-78g9-7vgm-984c.md) | Envoy Gateway | 2026-09-03 | medium | medium | The controller fetched <issuer>/.well-known/openid-configuration for any tenant… |
| [GHSA-c957-gghr-v6fv](envoy-gateway-ghsa-c957-gghr-v6fv.md) | Envoy Gateway | 2026-12-16 | medium | medium | The xDS TokenReview pod-name binding check ran only when Status.User.Extra was… |
| [GHSA-vp65-6644-qpqj](envoy-gateway-ghsa-vp65-6644-qpqj.md) | Envoy Gateway | 2026-09-03 | medium | medium | The Wasm OCI fetcher retried failed HTTPS requests over plaintext HTTP with the… |
| [GHSA-gmx8-fhfh-mgjx](envoy-gateway-ghsa-gmx8-fhfh-mgjx.md) | Envoy Gateway | 2026-09-29 | critical | low | In ControllerNamespace mode a namespace admin could make Envoy Gateway run a pr… |
| [CVE-2026-22771, GHSA-xrwg-mqj6-6m22](envoy-gateway-cve-2026-22771.md) | Envoy Gateway | 2026-01-12 | high | low | Lua scripts in EnvoyExtensionPolicy could leak proxy credentials and run code i… |
| [CVE-2026-53714, GHSA-22xc-xg2r-9j7v](envoy-gateway-cve-2026-53714.md) | Envoy Gateway | 2026-06-05 | high | low | In GatewayNamespaceMode the xDS server authenticated only streaming DeltaDiscov… |
| [GHSA-gh7q-fc5g-jqj5](envoy-gateway-ghsa-gh7q-fc5g-jqj5.md) | Envoy Gateway | 2026-09-03 | high | low | A SecurityPolicy targeting an unprogrammed TCP listener made the translation lo… |
| [GHSA-qhrx-cqpw-vr6p](envoy-gateway-ghsa-qhrx-cqpw-vr6p.md) | Envoy Gateway | 2026-09-29 | high | low | EnvoyProxy deployment patches were applied as strategic-merge patches with no f… |
| [GHSA-w42f-28h3-998w](envoy-gateway-ghsa-w42f-28h3-998w.md) | Envoy Gateway | 2026-09-03 | high | low | A tenant-supplied container securityContext replaced Envoy Gateway's secure def… |
| [CVE-2026-53715, GHSA-8fv2-88gg-hm7q](envoy-gateway-cve-2026-53715.md) | Envoy Gateway | 2026-06-05 | medium | low | The Wasm cache HTTP server read a shared map without a lock while tenant-driven… |
| [CVE-2026-53716, GHSA-cxpq-8v7q-cg56](envoy-gateway-cve-2026-53716.md) | Envoy Gateway | 2026-06-05 | medium | low | The Wasm HTTP fetcher decompressed gzip with io.ReadAll and no output limit, so… |
| [CVE-2026-53717, GHSA-h7pq-86h8-rp5x](envoy-gateway-cve-2026-53717.md) | Envoy Gateway | 2026-06-05 | medium | low | OCI layer extraction allocated a buffer sized by the untrusted tar header, lett… |
| [CVE-2026-53718, GHSA-fcrp-7gc2-93g7](envoy-gateway-cve-2026-53718.md) | Envoy Gateway | 2026-06-05 | medium | low | Extension-managed custom backendRefs from an HTTPRoute to another namespace wer… |
| [CVE-2026-53719, GHSA-m2v6-2jmh-4c68](envoy-gateway-cve-2026-53719.md) | Envoy Gateway | 2026-06-05 | medium | low | A SecurityPolicy targeting a TCPRoute without spec.authorization made the gatew… |
| [GHSA-2fvr-33wm-m245](envoy-gateway-ghsa-2fvr-33wm-m245.md) | Envoy Gateway | 2026-09-29 | medium | low | In GatewayNamespaceMode the xDS server panicked when a TokenReview Extra map la… |
| [GHSA-498c-phfc-22mm](envoy-gateway-ghsa-498c-phfc-22mm.md) | Envoy Gateway | 2026-12-16 | medium | low | The xDS TokenReview check matched the pod name but not the pod namespace or ser… |
| [GHSA-4q5v-c23h-2v6h](envoy-gateway-ghsa-4q5v-c23h-2v6h.md) | Envoy Gateway | 2026-09-03 | medium | low | The OCI permission cache held a lock during remote registry I/O, so a slow tena… |
| [GHSA-96cx-jxxx-xq9c](envoy-gateway-ghsa-96cx-jxxx-xq9c.md) | Envoy Gateway | 2026-12-16 | medium | low | The global rate limit gRPC server never requested client certificates, so any w… |
| [GHSA-f4q8-qv6f-hp9j](envoy-gateway-ghsa-f4q8-qv6f-hp9j.md) | Envoy Gateway | 2026-12-16 | medium | low | The xDS server picked a snapshot by client-supplied node.Cluster without bindin… |
| [GHSA-f6cj-6hq3-w6jp](envoy-gateway-ghsa-f6cj-6hq3-w6jp.md) | Envoy Gateway | 2026-12-16 | medium | low | A SecurityPolicy whose external service backendRefs all had weight 0 produced a… |
| [GHSA-pvjw-x88g-5xqw](envoy-gateway-ghsa-pvjw-x88g-5xqw.md) | Envoy Gateway | 2026-09-03 | medium | low | An HTTPRouteFilter credential injector header value that passed admission but f… |
| [GHSA-w8pq-w3vf-3w7r](envoy-gateway-ghsa-w8pq-w3vf-3w7r.md) | Envoy Gateway | 2026-12-16 | medium | low | EnvoyProxy telemetry sink backendRefs could point at Services in other namespac… |
| [CVE-2026-104939, GHSA-qcp7-h72p-6whw](nginx-ingress-controller-cve-2026-104939.md) | F5 NGINX Ingress Controller | 2026-10-14 | high | high | ExternalAuth policy grants access before the IdP response is properly handled (… |
| [CVE-2026-94197, GHSA-5m5m-935w-8wj6](nginx-ingress-controller-cve-2026-94197.md) | F5 NGINX Ingress Controller | 2026-10-14 | high | high | Client X-Forwarded-*/X-Original-URI headers reach the external auth subrequest… |
| [CVE-2026-55723, GHSA-wxxq-mwhh-cvm2](nginx-ingress-controller-cve-2026-55723.md) | F5 NGINX Ingress Controller | 2026-07-15 | high | low | Config injection through CRD fields and Ingress annotations (F5 NGINX Ingress C… |
| [CVE-2026-77180, GHSA-rq28-44f4-q58q](nginx-ingress-controller-cve-2026-77180.md) | F5 NGINX Ingress Controller | 2026-09-02 | high | low | Config injection through Ingress annotations (F5 NGINX Ingress Controller) |
| [CVE-2026-52865, GHSA-gv6x-94m7-c6hh](nginx-ingress-controller-cve-2026-52865.md) | F5 NGINX Ingress Controller | 2026-07-15 | medium | low | Crafted Ingress or TransportServer crashes the controller (F5 NGINX Ingress Con… |
| [CVE-2026-110353](haproxy-cve-2026-110353.md) | HAProxy | 2026-10-22 | high | medium | A truncated HTTP/2 PING frame made HAProxy's H2 mux spin on unconsumed data unt… |
| [CVE-2026-110354](haproxy-cve-2026-110354.md) | HAProxy | 2026-10-22 | high | medium | An HTTP/1.1 chunked request left HAProxy's H1 parser re-processing the same byt… |
| [CVE-2026-155440](haproxy-cve-2026-155440.md) | HAProxy | 2026-12-18 | high | medium | HAProxy mux-h2 accepted a HEADERS frame on a stream already in error state, let… |
| [CVE-2026-90678](haproxy-cve-2026-90678.md) | HAProxy | 2026-09-13 | high | medium | HAProxy credited an HTTP/3 DATA frame's declared length before receiving it and… |
| [CVE-2026-33555](haproxy-cve-2026-33555.md) | HAProxy | 2026-04-13 | medium | medium | HAProxy HTTP/3 parser did not check body length against Content-Length when a s… |
| [CVE-2026-55203](haproxy-cve-2026-55203.md) | HAProxy | 2026-06-18 | critical | low | Integer overflow in HAProxy FCGI record length tracking let a malicious FastCGI… |
| [CVE-2026-155439](haproxy-cve-2026-155439.md) | HAProxy | 2026-12-18 | high | low | HAProxy mux-quic could leave a stream on its STOP_SENDING/RESET_STREAM list, tr… |
| [CVE-2026-26080](haproxy-cve-2026-26080.md) | HAProxy | 2026-02-12 | high | low | A QUIC packet with a truncated varint sends HAProxy's frame parser into an infi… |
| [CVE-2026-26081](haproxy-cve-2026-26081.md) | HAProxy | 2026-02-12 | high | low | Malformed QUIC Initial packet triggers an integer underflow in token validation… |
| [CVE-2026-55204](haproxy-cve-2026-55204.md) | HAProxy | 2026-06-18 | high | low | HAProxy hpack_dht_insert() did not check hpack_dht_defrag() for failure under m… |
| [CVE-2026-109575](haproxy-cve-2026-109575.md) | HAProxy Data Plane API | 2026-10-12 | critical | high | Configuring tls_ca and tls_port made Data Plane API disable Basic auth globally… |
| [CVE-2026-47360](httpd-cve-2026-47360.md) | httpd | 2026-10-01 | low | high | mod_session_cookie may still forward the session cookie to the backend when Ses… |
| [CVE-2026-138782](httpd-cve-2026-138782.md) | httpd | 2026-12-10 | high | medium | mod_http2 crashes on an over-long :method pseudo-header that is not first in th… |
| [CVE-2026-141404](httpd-cve-2026-141404.md) | httpd | 2026-12-10 | high | medium | mod_http2 aborts on DATA for a reset stream sent after the client own GOAWAY |
| [CVE-2026-128881](httpd-cve-2026-128881.md) | httpd | 2026-12-10 | medium | medium | Race in mod_authn_socache lets concurrent requests crash workers and probabilis… |
| [CVE-2026-63718](httpd-cve-2026-63718.md) | httpd | 2026-10-01 | low | medium | mod_proxy_uwsgi mishandles Transfer-Encoding in uwsgi responses, allowing respo… |
| [CVE-2026-73636](httpd-cve-2026-73636.md) | httpd | 2026-10-01 | low | medium | mod_auth_digest one-time nonces can be replayed when AuthDigestNonceLifetime is… |
| [CVE-2026-79768](httpd-cve-2026-79768.md) | httpd | 2026-10-01 | low | medium | mod_userdir exposes files via a /./ path with an absolute non-wildcard UserDir |
| [CVE-2026-119618](httpd-cve-2026-119618.md) | httpd | 2026-11-11 | critical | low | mod_http2 heap corruption and possible RCE through unsynchronised access in ass… |
| [CVE-2026-137827](httpd-cve-2026-137827.md) | httpd | 2026-12-10 | critical | low | Heap corruption and possible RCE in mod_http2 when concurrent HTTP/2 requests h… |
| [CVE-2026-106023](httpd-cve-2026-106023.md) | httpd | 2026-11-11 | high | low | mod_md NULL pointer dereference during request processing crashes a child proce… |
| [CVE-2026-121991](httpd-cve-2026-121991.md) | httpd | 2026-12-10 | high | low | mod_ssl use after free in the SSLVerify callback lets a late client certificate… |
| [CVE-2026-130807](httpd-cve-2026-130807.md) | httpd | 2026-12-10 | high | low | mod_ssl use after free on HTTP/2 connection shutdown triggered by a TLS protoco… |
| [CVE-2026-106165](httpd-cve-2026-106165.md) | httpd | 2026-12-10 | medium | low | Race in mod_ssl lets concurrent HTTP/2 requests on one TLS 1.2 connection bypas… |
| [CVE-2026-136280](httpd-cve-2026-136280.md) | httpd | 2026-12-10 | medium | low | Event MPM use after free when keep-alive connections close while all workers ar… |
| [CVE-2026-137884](httpd-cve-2026-137884.md) | httpd | 2026-12-10 | medium | low | mod_http2 use after free on shared mmap state for filter-generated content |
| [CVE-2026-42528](httpd-cve-2026-42528.md) | httpd | 2026-10-01 | medium | low | mod_dav shared lock size miscalculation lets a lock-creating user crash child p… |
| [CVE-2026-57941](httpd-cve-2026-57941.md) | httpd | 2026-10-01 | medium | low | mod_http2 use after free / wild write through re-entrant use of the shared sess… |
| [CVE-2026-59685](httpd-cve-2026-59685.md) | httpd | 2026-10-01 | medium | low | ap_directory_walk() out-of-bounds write on Windows when 8.3 short names expand… |
| [CVE-2026-63292](httpd-cve-2026-63292.md) | httpd | 2026-10-01 | medium | low | mod_vhost_alias stack overflow via a Host header over 8192 bytes with a raised… |
| [CVE-2026-93546](httpd-cve-2026-93546.md) | httpd | 2026-10-01 | medium | low | mod_dav_fs integer overflow on PROPPATCH with many XML namespaces crashes worke… |
| [CVE-2026-109163](httpd-cve-2026-109163.md) | httpd | 2026-11-11 | low | low | mod_vhost_alias one-byte stack overwrite introduced by the fix for CVE-2026-632… |
| [CVE-2026-130902](httpd-cve-2026-130902.md) | httpd | 2026-12-10 | low | low | htcacheclean follows links via a race, letting a local user delete files outsid… |
| [CVE-2026-135118](httpd-cve-2026-135118.md) | httpd | 2026-12-10 | low | low | mod_authnz_ldap makes the wrong authorization decision with AuthLDAPCompareDNOn… |
| [CVE-2026-138785](httpd-cve-2026-138785.md) | httpd | 2026-12-10 | low | low | Race in the mod_http2 worker pool allocator when request bursts coincide with i… |
| [CVE-2026-140065](httpd-cve-2026-140065.md) | httpd | 2026-12-10 | low | low | mod_ssl ignores a lower per-directory SSLVerifyDepth, accepting longer certific… |
| [CVE-2026-42356](httpd-cve-2026-42356.md) | httpd | 2026-10-01 | low | low | Internal redirects from CGI programs can cause non-CGI files in CGI directories… |
| [CVE-2026-46729](httpd-cve-2026-46729.md) | httpd | 2026-10-01 | low | low | mod_heartmonitor NULL pointer dereference over the unicast listener |
| [CVE-2026-48005](httpd-cve-2026-48005.md) | httpd | 2026-10-01 | low | low | mod_auth_digest accepts forged Authorization headers that reset nonce-count sta… |
| [CVE-2026-56153](httpd-cve-2026-56153.md) | httpd | 2026-10-01 | low | low | mod_charset_lite heap overflow in finish_partial_char |
| [CVE-2026-56154](httpd-cve-2026-56154.md) | httpd | 2026-10-01 | low | low | mod_rewrite use after free when using %{LA-U:HTTP:...} lookahead variables |
| [CVE-2026-56449](httpd-cve-2026-56449.md) | httpd | 2026-10-01 | low | low | mod_proxy_html out-of-bounds write in dump_content on crafted response bodies (… |
| [CVE-2026-58415](httpd-cve-2026-58415.md) | httpd | 2026-10-01 | low | low | mod_dav_fs serves the .DAV state directory over GET, exposing dead properties |
| [CVE-2026-58577](httpd-cve-2026-58577.md) | httpd | 2026-12-10 | low | low | mod_http2 leaves a stale nghttp2 user_data reference to a stream reset before p… |
| [CVE-2026-59797](httpd-cve-2026-59797.md) | httpd | 2026-10-01 | low | low | mod_ssl SSLRequire allows .htaccess authors to use file-reading ap_expr functio… |
| [CVE-2026-63045](httpd-cve-2026-63045.md) | httpd | 2026-10-01 | low | low | mod_proxy_ftp trusts the PASV reply address, letting an FTP server make the pro… |
| [CVE-2026-63686](httpd-cve-2026-63686.md) | httpd | 2026-10-01 | low | low | mod_xml2enc NULL pointer dereference when a backend response charset conversion… |
| [CVE-2026-73637](httpd-cve-2026-73637.md) | httpd | 2026-10-01 | low | low | mod_auth_digest use after free under concurrent Digest requests corrupts authen… |
| [CVE-2026-24513, GHSA-4g2f-xcph-2335](ingress-nginx-cve-2026-24513.md) | ingress-nginx (Kubernetes) | 2026-02-04 | low | high | auth-url protection bypass with a broken custom-errors backend (ingress-nginx (… |
| [CVE-2026-24514, GHSA-2pf9-vr92-6h3v](ingress-nginx-cve-2026-24514.md) | ingress-nginx (Kubernetes) | 2026-02-04 | medium | medium | Validating admission controller memory exhaustion (ingress-nginx (Kubernetes)) |
| [CVE-2025-15566, GHSA-whpv-427c-7hc3](ingress-nginx-cve-2025-15566.md) | ingress-nginx (Kubernetes) | 2026-02-06 | high | low | auth-proxy-set-headers annotation nginx configuration injection (ingress-nginx… |
| [CVE-2026-1580, GHSA-9h3p-52vh-959w](ingress-nginx-cve-2026-1580.md) | ingress-nginx (Kubernetes) | 2026-02-04 | high | low | auth-method annotation nginx configuration injection (ingress-nginx (Kubernetes… |
| [CVE-2026-24512, GHSA-jx8c-56mg-h6vp](ingress-nginx-cve-2026-24512.md) | ingress-nginx (Kubernetes) | 2026-02-04 | high | low | rules.http.paths.path nginx configuration injection (ingress-nginx (Kubernetes)) |
| [CVE-2026-3288, GHSA-c56h-j8gw-3v54](ingress-nginx-cve-2026-3288.md) | ingress-nginx (Kubernetes) | 2026-03-09 | high | low | rewrite-target annotation nginx configuration injection (ingress-nginx (Kuberne… |
| [CVE-2026-4342, GHSA-f53h-mxv9-cp98](ingress-nginx-cve-2026-4342.md) | ingress-nginx (Kubernetes) | 2026-03-20 | high | low | Comment-based nginx configuration injection through annotation combination (ing… |
| [CVE-2026-116472, GHSA-xhjh-q6rj-vw2f](ingress-nginx-cve-2026-116472.md) | ingress-nginx (Kubernetes) | 2026-11-05 | low | low | mirror-target annotation reaches the controller's unauthenticated config API (i… |
| [CVE-2026-144419, GHSA-w44g-8m76-8gc5](istio-cve-2026-144419.md) | Istio | 2026-10-16 | high | high | AuthorizationPolicy method rules compiled to case-sensitive :method matchers, s… |
| [CVE-2026-31837, GHSA-v75c-crr9-733c](istio-cve-2026-31837.md) | Istio | 2026-03-10 | high | high | When a JWKS fetch failed, istiod fell back to hardcoded, publicly known default… |
| [CVE-2026-145236, GHSA-7m6f-j3gp-2r53](istio-cve-2026-145236.md) | Istio | 2026-11-06 | medium | high | AuthorizationPolicy conditions on request.headers[:authority] or [host] were ma… |
| [CVE-2026-145370, GHSA-7vw6-2xxx-fch6](istio-cve-2026-145370.md) | Istio | 2026-12-02 | high | medium | istiod read remote JWKS and OpenID discovery responses with no size limit, so a… |
| [CVE-2026-144418, GHSA-qm8v-g4f9-qhjx](istio-cve-2026-144418.md) | Istio | 2026-08-27 | medium | medium | When a BackendTLSPolicy CA reference could not be resolved, sidecars silently s… |
| [CVE-2026-145365, GHSA-77vw-rg85-wx5x](istio-cve-2026-145365.md) | Istio | 2026-11-06 | medium | medium | ztunnel's traceparent parser checked only the 55-byte length before indexing sp… |
| [CVE-2026-39350, GHSA-9gcg-w975-3rjh](istio-cve-2026-39350.md) | Istio | 2026-04-15 | medium | medium | AuthorizationPolicy serviceAccounts values were used as regexes with unescaped… |
| [CVE-2026-41413, GHSA-fgw5-hp8f-xfhc](istio-cve-2026-41413.md) | Istio | 2026-04-15 | medium | medium | istiod fetched RequestAuthentication jwksUri targets without filtering localhos… |
| [GHSA-6v6w-3mxm-pq9g](istio-ghsa-6v6w-3mxm-pq9g.md) | Istio | 2026-12-17 | medium | medium | In ambient mode, PeerAuthentication and AuthorizationPolicy written with select… |
| [ISTIO-SECURITY-2026-007 malformed sub panic (no CVE or GHSA)](istio-security-2026-007-oidc-sub-panic.md) | Istio | 2026-10-15 | unknown | medium | istiod panicked when its OIDC/JWT authenticator received a token with a malform… |
| [ISTIO-SECURITY-2026-009 JWKS refresh (no CVE or GHSA)](istio-security-2026-009-jwks-refresh.md) | Istio | 2026-11-06 | unknown | medium | istiod's background JWKS refresh cached fetched responses without checking they… |
| [ISTIO-SECURITY-2026-011 loopback jwksUri (no CVE or GHSA)](istio-security-2026-011-jwks-loopback.md) | Istio | 2026-12-17 | unknown | medium | istiod could still fetch jwksUri targets on loopback, reaching localhost-truste… |
| [CVE-2026-144420, GHSA-7p2q-4xvg-vxc6](istio-cve-2026-144420.md) | Istio | 2026-10-16 | high | low | A ServiceEntry claiming an IP-addressed waypoint's address made istiod panic on… |
| [CVE-2026-145238, GHSA-635j-qv98-9275](istio-cve-2026-145238.md) | Istio | 2026-11-06 | high | low | istiod ignored a url.Parse error on an istio.io/debug xDS resource name and the… |
| [CVE-2026-145240, GHSA-cxwg-46mx-q8hf](istio-cve-2026-145240.md) | Istio | 2026-11-06 | high | low | In sidecar TPROXY mode a new connection reusing a closed connection's 4-tuple m… |
| [CVE-2026-145364, GHSA-rr2c-p22p-6r9r](istio-cve-2026-145364.md) | Istio | 2026-11-06 | high | low | An operator-precedence bug in ambient PeerAuthentication conversion skipped por… |
| [CVE-2026-145366, GHSA-jjv7-h974-mjch](istio-cve-2026-145366.md) | Istio | 2026-12-02 | high | low | istiod's SAN parser matched GeneralName tag numbers without class or constructe… |
| [CVE-2026-145368, GHSA-r567-vfff-9c27](istio-cve-2026-145368.md) | Istio | 2026-12-02 | high | low | An xDS NACK for a resource type the stream never subscribed to made istiod dere… |
| [CVE-2026-145371, GHSA-g435-phf9-7g5m](istio-cve-2026-145371.md) | Istio | 2026-12-02 | high | low | A DNS ServiceEntry with no endpoints enrolled in a waypoint made istiod panic w… |
| [CVE-2026-145372, GHSA-vwc3-94w5-r373](istio-cve-2026-145372.md) | Istio | 2026-12-02 | high | low | With Gateway API disabled, a gateway-name pod label or a cross-namespace creden… |
| [GHSA-232f-jhpg-rvj4](istio-ghsa-232f-jhpg-rvj4.md) | Istio | 2026-12-17 | high | low | ztunnel decoded mis-encoded SubjectAltName entries that Go x509 ignores, lettin… |
| [GHSA-9437-hqf7-89h4](istio-ghsa-9437-hqf7-89h4.md) | Istio | 2026-12-17 | high | low | istiod kept a per-ISTIO_VERSION client counter for every client-supplied versio… |
| [CVE-2026-144421, GHSA-8jw7-82jp-wr2c](istio-cve-2026-144421.md) | Istio | 2026-11-06 | medium | low | An ambient AuthorizationPolicy with an empty to or from entry crashed istiod me… |
| [CVE-2026-145237, GHSA-gf6w-6mxv-5fj4](istio-cve-2026-145237.md) | Istio | 2026-11-06 | medium | low | Multicluster istiod validated a proxy's token against one cluster but served SD… |
| [CVE-2026-145239, GHSA-9gqj-583v-mpqp](istio-cve-2026-145239.md) | Istio | 2026-11-06 | medium | low | AuthorizationPolicy ipBlocks, notIpBlocks and source.ip on waypoints and HBONE… |
| [CVE-2026-145367, GHSA-2crx-44xc-8wq7](istio-cve-2026-145367.md) | Istio | 2026-12-02 | medium | low | ztunnel did not enforce AuthorizationPolicy trustDomains, notTrustDomains or so… |
| [CVE-2026-145369, GHSA-94hp-7c48-x2x3](istio-cve-2026-145369.md) | Istio | 2026-12-02 | medium | low | Two reserved internal.istio.io annotations were not rejected on user-created Ga… |
| [CVE-2026-31838, GHSA-974c-2wxh-g4ww](istio-cve-2026-31838.md) | Istio | 2026-03-10 | medium | low | istiod's xDS debug handler skipped the caller-namespace check, letting any auth… |
| [GHSA-5fmr-m6jq-h632](istio-ghsa-5fmr-m6jq-h632.md) | Istio | 2026-12-17 | medium | low | Earlier CLUSTER_ID fix only applied to JWT-authenticated xDS callers, so certif… |
| [ISTIO-SECURITY-2026-002 (no CVE)](istio-security-2026-002.md) | Istio | 2026-03-21 | medium | low | A user with VirtualService permission in one namespace can claim arbitrary host… |
| [CVE-2026-111943](istio-cve-2026-111943.md) | Istio | 2026-10-21 | unknown | low | Istio images, Go binaries and ztunnel trusted eight eMudhra intermediate CA cer… |
| [CVE-2026-17578](kong-cve-2026-17578.md) | Kong Event Gateway | 2026-08-05 | low | medium | Event Gateway AWS IAM encryption never rotated its AES-GCM key, risking nonce c… |
| [CVE-2026-1907, GHSA-vwxq-38j7-x48j](kong-cve-2026-1907.md) | Kong Gateway (Enterprise and OSS) | 2026-10-12 | high | low | Crafted clustering RPC requests to a Kong Hybrid-mode control plane can run SQL… |
| [CVE-2026-14916](kong-cve-2026-14916.md) | Kong Gateway Enterprise | 2026-08-10 | high | high | MCP OAuth2 / DataKit JWT validation in Kong Enterprise accepts forged JWTs via… |
| [CVE-2026-6338](kong-cve-2026-6338.md) | Kong Gateway Enterprise | 2026-06-05 | medium | high | HTTP/1.1 parsing flaw in Kong Gateway Enterprise lets requests be smuggled past… |
| [CVE-2026-14917](kong-cve-2026-14917.md) | Kong Gateway Enterprise | 2026-08-10 | high | medium | Kong SAML plugin with validate_assertion_signature=false accepts unsigned asser… |
| [CVE-2026-96437](kong-cve-2026-96437.md) | Kong Gateway Enterprise | 2026-11-10 | high | medium | ai-azure-content-safety skips inspection of request bodies larger than the in-m… |
| [CVE-2026-45186](kong-cve-2026-45186.md) | Kong Gateway Enterprise (bundled libexpat) | 2026-06-05 | low | low | Bundled libexpat before 2.8.1 has quadratic attribute collision checks, allowin… |
| [CVE-2026-34180](kong-cve-2026-34180.md) | Kong Gateway Enterprise (bundled OpenSSL) | 2026-08-10 | low | low | Bundled OpenSSL ASN.1 parsing over-read; Kong rates it a Low residual risk |
| [CVE-2026-125092](kong-cve-2026-125092.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | high | Kong matched routes on the raw request target including a # fragment, so a requ… |
| [CVE-2026-92439](kong-cve-2026-92439.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | high | Kong SAML plugin ignores AudienceRestriction, so an assertion issued for anothe… |
| [CVE-2026-92441](kong-cve-2026-92441.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | high | Decoded CR/LF from the path end up unescaped in X-Forwarded-Prefix on regex rou… |
| [CVE-2026-105986](kong-cve-2026-105986.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | medium | Delegated Kong admin can bypass the RBAC self-protection check by percent-encod… |
| [CVE-2026-123041](kong-cve-2026-123041.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | medium | request-callout plugin cache key misses headers derived from other inputs, so o… |
| [CVE-2026-125083](kong-cve-2026-125083.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | medium | vault-auth builds the Vault KV URL from an unescaped token, letting a consumer… |
| [CVE-2026-128967](kong-cve-2026-128967.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | medium | ldap-auth cache keyed without TLS settings lets results from an unverified LDAP… |
| [CVE-2026-92440](kong-cve-2026-92440.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | medium | Wrong route priority with the default route_match_calculation can pick a route… |
| [CVE-2026-125019](kong-cve-2026-125019.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | low | Delegated non-super-admin with write access to /admins can exceed its delegatio… |
| [CVE-2026-125088](kong-cve-2026-125088.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | low | Workspace-scoped Kong admin can modify admin accounts outside its workspace and… |
| [CVE-2026-125089](kong-cve-2026-125089.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-30 | high | low | graphql-proxy-cache-advanced can answer a GraphQL mutation from cache without f… |
| [CVE-2026-92442](kong-cve-2026-92442.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | low | graphql-proxy-cache-advanced omits caller identity from its cache key, so one c… |
| [CVE-2026-92443](kong-cve-2026-92443.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | low | Kong caching plugins cache responses to requests carrying Authorization and ser… |
| [CVE-2026-92544](kong-cve-2026-92544.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | low | Client-influenced model names are written unescaped into the Kong database by L… |
| [CVE-2026-92545](kong-cve-2026-92545.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | high | low | proxy-cache plugins omit the hostname from the cache key, so a response for one… |
| [CVE-2026-92558](kong-cve-2026-92558.md) | Kong Gateway Enterprise, Kong AI Gateway | 2026-11-10 | medium | low | proxy-cache plugins do not escape separators in the cache key, so a crafted req… |
| [CVE-2026-33947](kong-cve-2026-33947.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled libjq) | 2026-08-10 | medium | low | Bundled libjq recursion on very long path arrays can crash an NGINX worker when… |
| [CVE-2026-39979](kong-cve-2026-39979.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled libjq) | 2026-08-10 | medium | low | Bundled libjq reads past a non-NUL-terminated buffer when reporting a JSON pars… |
| [CVE-2026-32316](kong-cve-2026-32316.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled libjq) | 2026-08-10 | low | low | Bundled libjq integer overflow in string append/replace can corrupt the heap; K… |
| [CVE-2026-123007](kong-cve-2026-123007.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-11-19 | critical | medium | Bundled NGINX HTTP/2 flow-control window overflow allows worker crash, memory d… |
| [CVE-2026-97629](kong-cve-2026-97629.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-11-30 | low | medium | Bundled NGINX TLS session ticket forgery can bypass client certificate verifica… |
| [CVE-2026-123633](kong-cve-2026-123633.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-11-19 | critical | low | Bundled NGINX frees an HTTP/2 connection still in use when near the worker conn… |
| [CVE-2026-42055](kong-cve-2026-42055.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-08-10 | critical | low | Bundled NGINX heap overflow building HTTP/2/gRPC upstream requests with large h… |
| [CVE-2026-42533](kong-cve-2026-42533.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-08-10 | critical | low | Bundled NGINX regex map heap overflow, reachable only with a custom config usin… |
| [CVE-2026-1642](kong-cve-2026-1642.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-10-13 | high | low | Bundled NGINX lets a MITM between Kong and the upstream inject plaintext into a… |
| [CVE-2026-42945](kong-cve-2026-42945.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-06-05 | high | low | Bundled NGINX rewrite module flaw needing a specific rewrite directive; Kong ro… |
| [CVE-2026-42946](kong-cve-2026-42946.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-06-05 | high | low | Bundled NGINX scgi_pass/uwsgi_pass flaw; Kong does not use these modules by def… |
| [CVE-2026-56434](kong-cve-2026-56434.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-10-13 | high | low | Bundled NGINX SSI use-after-free reachable by a malicious upstream when SSI is… |
| [CVE-2026-60005](kong-cve-2026-60005.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-10-13 | high | low | Bundled NGINX slice module can read uninitialized memory when the slice directi… |
| [CVE-2026-40460](kong-cve-2026-40460.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-05-29 | medium | low | Bundled NGINX HTTP/3/QUIC flaw; Kong default config does not enable HTTP/3 |
| [CVE-2026-40701](kong-cve-2026-40701.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-06-05 | medium | low | Bundled NGINX flaw in ssl_verify_client with built-in OCSP; Kong does not use N… |
| [CVE-2026-42934](kong-cve-2026-42934.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-06-05 | medium | low | Bundled NGINX charset module bug needing charset conversion plus proxying with… |
| [CVE-2026-48142](kong-cve-2026-48142.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-10-13 | medium | low | Bundled NGINX charset module over-read can leak memory or crash a worker when c… |
| [CVE-2026-15176](kong-cve-2026-15176.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-11-30 | low | low | Bundled NGINX alias+rewrite $request_filename buffer overflow; Kong rates it Lo… |
| [CVE-2026-93479](kong-cve-2026-93479.md) | Kong Gateway Enterprise, Kong AI Gateway (bundled NGINX) | 2026-11-30 | low | low | Bundled NGINX regex map capture buffer overflow; Kong rates it Low as its defau… |
| [CVE-2026-49975](kong-cve-2026-49975.md) | Kong Gateway Enterprise, Kong AI Gateway, Kong Mesh | 2026-10-13 | high | medium | HTTP/2 Bomb resource exhaustion on Kong Gateway, AI Gateway and Mesh HTTP/2 lis… |
| [GHSA-3278-c88v-xrh4](kong-ghsa-3278-c88v-xrh4.md) | Kong Kubernetes Ingress Controller | 2026-05-13 | medium | medium | KIC diagnostics dumps showed secret-backed plugin config in plaintext despite -… |
| [CVE-2026-15228, GHSA-g9h6-h2xj-mf78](kong-cve-2026-15228.md) | Kong Kubernetes Ingress Controller | 2026-07-29 | high | low | Namespace-scoped Secret creators can push duplicate CA-cert IDs that make Kong… |
| [GHSA-m23h-6mwm-39m8](kong-ghsa-m23h-6mwm-39m8.md) | Kong Kubernetes Ingress Controller | 2026-05-13 | medium | low | In managed GatewayClass mode KIC skipped ReferenceGrant checks, letting a names… |
| [CVE-2026-122034](kong-cve-2026-122034.md) | Kong Mesh | 2026-12-16 | critical | medium | Kong Mesh follows redirects when fetching dataplane Envoy admin data, letting a… |
| [CVE-2026-122036](kong-cve-2026-122036.md) | Kong Mesh | 2026-12-16 | high | medium | Kong Mesh GUI inserted unescaped policy text when a URL-supplied filter failed… |
| [CVE-2026-18676, GHSA-3vcp-chfh-f6r2](kong-cve-2026-18676.md) | Kong Mesh | 2026-08-12 | medium | medium | Default kuma-cp CORS reflects any Origin and treats localhost as admin, so a we… |
| [CVE-2026-122002](kong-cve-2026-122002.md) | Kong Mesh | 2026-12-16 | critical | low | A KDS client can write a GlobalSecret holding a token signing key to the Kong M… |
| [CVE-2026-122035](kong-cve-2026-122035.md) | Kong Mesh | 2026-12-16 | high | low | Kong Mesh admission webhook only set the namespace label when missing, so a use… |
| [CVE-2026-18674, GHSA-m58j-fjmc-h3g4](kong-cve-2026-18674.md) | Kong Mesh | 2026-08-17 | high | low | Kong Mesh global CP trusted an in-band zone identifier, letting one enrolled zo… |
| [CVE-2026-18677, GHSA-744g-c785-x65q](kong-cve-2026-18677.md) | Kong Mesh | 2026-08-12 | medium | low | In universal mode kuma-cp only validated the kuma.io/workload label for workloa… |
| [CVE-2026-47774](kong-cve-2026-47774.md) | Kong Mesh (Envoy data plane); also listed for Kong Gateway Enterprise and AI Gateway | 2026-10-13 | high | medium | Envoy in Kong Mesh can be driven to memory exhaustion over HTTP/2 via cookie he… |
| [CVE-2026-16543, GHSA-h4fh-j7xg-vwcx](kong-cve-2026-16543.md) | Kong Operator (embedded KIC) | 2026-07-29 | high | low | Same duplicate CA-cert ID config-sync DoS as CVE-2026-15228, in the KIC embedde… |
| [CVE-2026-10730, INCIBE-2026-1042](lighttpd-cve-2026-10730.md) | lighttpd | 2026-12-17 | medium | high | lighttpd mapped different valid header names to the same HTTP_* CGI variable, l… |
| [lighttpd-1.4.83 (no CVE found)](lighttpd-1.4.83-security-fixes.md) | lighttpd | 2026-06-14 | unknown | medium | lighttpd 1.4.83 security fixes beyond CVE-2026-10730: reject invalid backend Co… |
| [CVE-2026-152877](lighttpd-cve-2026-152877.md) | lighttpd | 2026-12-15 | high | low | A malformed Timeout header on a WebDAV LOCK request sends lighttpd mod_webdav i… |
| [GHSA-6c2f-rc7q-c43c](mod_auth_openidc-ghsa-6c2f-rc7q-c43c.md) | mod_auth_openidc | 2026-11-23 | high | high | mod_auth_openidc: Request headers named by OIDCAuthNHeader, OIDCWhiteListedClai… |
| [GHSA-gcc4-wwpg-r8q8](mod_auth_openidc-ghsa-gcc4-wwpg-r8q8.md) | mod_auth_openidc | 2026-08-09 | medium | high | mod_auth_openidc: multiple security fixes in mod_auth_openidc 2.4.20.1 |
| [GHSA-wcvh-g65p-v576](mod_auth_openidc-ghsa-wcvh-g65p-v576.md) | mod_auth_openidc | 2026-07-28 | low | high | mod_auth_openidc: OAuth 2.0 RS: local JWT Access Token skips audience validatio… |
| [GHSA-98m5-m556-8684](mod_auth_openidc-ghsa-98m5-m556-8684.md) | mod_auth_openidc | 2026-11-01 | high | medium | mod_auth_openidc: Authentication bypass via user recycling in sub-requests and… |
| [GHSA-gwg9-pmp9-m6wv](mod_auth_openidc-ghsa-gwg9-pmp9-m6wv.md) | mod_auth_openidc | 2026-11-01 | medium | medium | mod_auth_openidc: OAuth 2.0 RS: cached access token validation result not bound… |
| [GHSA-j3g4-73w8-p842](mod_auth_openidc-ghsa-j3g4-73w8-p842.md) | mod_auth_openidc | 2026-11-01 | medium | medium | mod_auth_openidc: Provider-metadata-driven command execution via exec: passphra… |
| [CVE-2026-54789, GHSA-vgr5-qcpp-x2pr](mod_auth_openidc-cve-2026-54789.md) | mod_auth_openidc | 2026-07-02 | high | low | mod_auth_openidc: Out-of-bounds read and write in state cookie parsing |
| [GHSA-ww76-2prx-j357](mod_auth_openidc-ghsa-ww76-2prx-j357.md) | mod_auth_openidc | 2026-12-14 | medium | low | mod_auth_openidc: DoS when using OIDCSessionType client-cookie and sending a cr… |
| [GHSA-4hf6-8r46-w7f5](mod_auth_openidc-ghsa-4hf6-8r46-w7f5.md) | mod_auth_openidc | 2026-12-09 | low | low | mod_auth_openidc: OIDCPassClaimsAs ... none passes integer claims from a dangli… |
| [CVE-2026-123007, GHSA-m4q8-cf44-f42r](nginx-cve-2026-123007.md) | nginx | 2026-11-18 | high | medium | Memory corruption in HTTP/2 flow control in nginx; fixed in 1.31.9+, 1.30.7+ |
| [CVE-2026-123633, GHSA-7xxj-p8w5-434q](nginx-cve-2026-123633.md) | nginx | 2026-11-18 | high | medium | Use-after-free in HTTP/2 in nginx; fixed in 1.31.9+, 1.30.7+ |
| [CVE-2026-27654, GHSA-6r46-2qjx-j5j3](nginx-cve-2026-27654.md) | nginx | 2026-03-24 | high | medium | Buffer overflow in ngx_http_dav_module in nginx; fixed in 1.29.7+, 1.28.3+ |
| [CVE-2026-42055, GHSA-78jw-ww3g-9wp7](nginx-cve-2026-42055.md) | nginx | 2026-06-17 | high | medium | Buffer overflow in the ngx_http_proxy_v2_module and ngx_http_grpc_module in ngi… |
| [CVE-2026-141132, GHSA-2m47-jq97-r3x7](nginx-cve-2026-141132.md) | nginx | 2026-12-09 | medium | medium | Buffer overflow when using underscores_in_headers in nginx; fixed in 1.31.11+,… |
| [CVE-2026-40460, GHSA-h7rq-f9gq-mc8r](nginx-cve-2026-40460.md) | nginx | 2026-05-13 | medium | medium | HTTP/3 address spoofing in nginx; fixed in 1.31.0+, 1.30.1+ |
| [CVE-2026-42926, GHSA-v43f-895r-chhh](nginx-cve-2026-42926.md) | nginx | 2026-05-13 | medium | medium | HTTP/2 request injection in the ngx_http_proxy_module in nginx; fixed in 1.31.0… |
| [CVE-2026-95101, GHSA-g6r5-95cx-mpp9](nginx-cve-2026-95101.md) | nginx | 2026-10-14 | medium | medium | Request body injection in HTTP/3 in nginx; fixed in 1.31.7+, 1.30.6+ |
| [CVE-2026-113425, GHSA-rmpv-v5m5-rr27](nginx-cve-2026-113425.md) | nginx | 2026-11-18 | high | low | Use-after-free in mail proxy module in nginx; fixed in 1.31.9+, 1.30.7+ |
| [CVE-2026-118899, GHSA-mjqw-rmmf-hgxf](nginx-cve-2026-118899.md) | nginx | 2026-11-18 | high | low | Infinite loop while reading client request body over TLS 1.3 in nginx; fixed in… |
| [CVE-2026-121810, GHSA-fxx2-rrmx-x4v2](nginx-cve-2026-121810.md) | nginx | 2026-11-18 | high | low | Use-after-free in HTTP/3 in nginx; fixed in 1.31.9+, 1.30.7+ |
| [CVE-2026-123634, GHSA-qxf8-26hv-4jh5](nginx-cve-2026-123634.md) | nginx | 2026-11-18 | high | low | Use-after-free during response processing in resolver in nginx; fixed in 1.31.9… |
| [CVE-2026-15176, GHSA-cvv4-j4mx-w8q5](nginx-cve-2026-15176.md) | nginx | 2026-10-14 | high | low | Buffer overflow when using alias with rewrite in nginx; fixed in 1.31.7+, 1.30.… |
| [CVE-2026-27651, GHSA-82w2-x7hf-5h8r](nginx-cve-2026-27651.md) | nginx | 2026-03-24 | high | low | NULL pointer dereference while using CRAM-MD5 or APOP in nginx; fixed in 1.29.7… |
| [CVE-2026-27784, GHSA-hwq5-42j9-jvqj](nginx-cve-2026-27784.md) | nginx | 2026-03-24 | high | low | Buffer overflow in the ngx_http_mp4_module in nginx; fixed in 1.29.7+, 1.28.3+ |
| [CVE-2026-32647, GHSA-6364-x4qj-7w59](nginx-cve-2026-32647.md) | nginx | 2026-03-24 | high | low | Buffer overflow in the ngx_http_mp4_module in nginx; fixed in 1.29.7+, 1.28.3+ |
| [CVE-2026-42530, GHSA-5mcp-3252-f5vr](nginx-cve-2026-42530.md) | nginx | 2026-06-17 | high | low | Use-after-free in HTTP/3 in nginx; fixed in 1.31.2+ |
| [CVE-2026-42533, GHSA-fxfg-v4rj-hp95](nginx-cve-2026-42533.md) | nginx | 2026-07-15 | high | low | Buffer overflow when using map and regex in nginx; fixed in 1.31.3+, 1.30.4+ |
| [CVE-2026-42945, GHSA-gcgv-v5gf-c543](nginx-cve-2026-42945.md) | nginx | 2026-05-13 | high | low | Buffer overflow in the ngx_http_rewrite_module in nginx; fixed in 1.31.0+, 1.30… |
| [CVE-2026-60005, GHSA-vxcv-h5wj-jxr5](nginx-cve-2026-60005.md) | nginx | 2026-07-15 | high | low | Memory disclosure when using ngx_http_slice_module in nginx; fixed in 1.31.3+,… |
| [CVE-2026-9256, GHSA-h78r-86c6-jgp4](nginx-cve-2026-9256.md) | nginx | 2026-05-22 | high | low | Buffer overflow in the ngx_http_rewrite_module in nginx; fixed in 1.31.1+, 1.30… |
| [CVE-2026-93479, GHSA-v72q-v4vf-2mx7](nginx-cve-2026-93479.md) | nginx | 2026-10-14 | high | low | Buffer overflow in script evaluation in nginx; fixed in 1.31.7+, 1.30.6+ |
| [CVE-2026-97205, GHSA-ff5w-vvxc-fm9x](nginx-cve-2026-97205.md) | nginx | 2026-10-14 | high | low | Use-after-free when using asynchronous file I/O (AIO) in nginx; fixed in 1.31.7… |
| [CVE-2026-120967, GHSA-q9wg-m5cc-h828](nginx-cve-2026-120967.md) | nginx | 2026-11-18 | medium | low | SNI bypass when using client certificate validation in stream in nginx; fixed i… |
| [CVE-2026-120993, GHSA-39qv-989q-vg33](nginx-cve-2026-120993.md) | nginx | 2026-11-18 | medium | low | NULL pointer dereference when using PROXY protocol version 2 in nginx; fixed in… |
| [CVE-2026-123640, GHSA-c32q-x8cv-vhfr](nginx-cve-2026-123640.md) | nginx | 2026-11-18 | medium | low | Insufficient validation in stream ssl_preread module in nginx; fixed in 1.31.9+… |
| [CVE-2026-125283, GHSA-cgqq-hx2v-pf8c](nginx-cve-2026-125283.md) | nginx | 2026-11-18 | medium | low | Buffer overflow when using alias with try_files in nginx; fixed in 1.31.9+, 1.3… |
| [CVE-2026-132779, GHSA-8jpx-4j5j-qwfq](nginx-cve-2026-132779.md) | nginx | 2026-11-23 | medium | low | Excessive CPU usage in TLS 1.3 with ssl_early_data in nginx; fixed in 1.31.10+,… |
| [CVE-2026-137663, GHSA-r7hc-pv84-w77m](nginx-cve-2026-137663.md) | nginx | 2026-12-09 | medium | low | Use-after-free when discarding request body in nginx; fixed in 1.31.11+, 1.30.9+ |
| [CVE-2026-141128, GHSA-qjmv-82rm-8wqw](nginx-cve-2026-141128.md) | nginx | 2026-12-09 | medium | low | Segmentation fault in TLS 1.3 keepalive connections in nginx; fixed in 1.31.11+… |
| [CVE-2026-141133, GHSA-pgwg-58pg-gj3j](nginx-cve-2026-141133.md) | nginx | 2026-12-09 | medium | low | Memory disclosure via $document_root in nginx; fixed in 1.31.11+, 1.30.9+ |
| [CVE-2026-141135, GHSA-hv7g-5q47-2wm7](nginx-cve-2026-141135.md) | nginx | 2026-12-09 | medium | low | Use-after-free in HTTP/3 with OCSP in nginx; fixed in 1.31.11+, 1.30.9+ |
| [CVE-2026-141138, GHSA-x7wx-w8v2-h72j](nginx-cve-2026-141138.md) | nginx | 2026-12-09 | medium | low | Buffer overflow in the ngx_http_mp4_module in nginx; fixed in 1.31.11+, 1.30.9+ |
| [CVE-2026-1642, GHSA-7chh-rv6q-8pp3](nginx-cve-2026-1642.md) | nginx | 2026-02-04 | medium | low | SSL upstream injection in nginx; fixed in 1.29.5+, 1.28.2+ |
| [CVE-2026-28755, GHSA-hgfr-jmpr-2p89](nginx-cve-2026-28755.md) | nginx | 2026-03-24 | medium | low | OCSP result bypass in stream in nginx; fixed in 1.29.7+, 1.28.3+ |
| [CVE-2026-40701, GHSA-x88q-x2r7-vg3g](nginx-cve-2026-40701.md) | nginx | 2026-05-13 | medium | low | resolver use-after-free in OCSP in nginx; fixed in 1.31.0+, 1.30.1+ |
| [CVE-2026-42934, GHSA-6vmc-2wh4-77qp](nginx-cve-2026-42934.md) | nginx | 2026-05-13 | medium | low | Buffer overread in the ngx_http_charset_module in nginx; fixed in 1.31.0+, 1.30… |
| [CVE-2026-42946, GHSA-fm65-xrrr-c358](nginx-cve-2026-42946.md) | nginx | 2026-05-13 | medium | low | Buffer overread in the ngx_http_scgi_module and ngx_http_uwsgi_module in nginx;… |
| [CVE-2026-48142, GHSA-2388-jp8v-fg9w](nginx-cve-2026-48142.md) | nginx | 2026-06-17 | medium | low | Buffer overread in the ngx_http_charset_module in nginx; fixed in 1.31.2+, 1.30… |
| [CVE-2026-56434, GHSA-m73p-xg7q-m8f2](nginx-cve-2026-56434.md) | nginx | 2026-07-15 | medium | low | Use-after-free when using ngx_http_ssi_module in nginx; fixed in 1.31.3+, 1.30.… |
| [CVE-2026-90439, GHSA-fjgw-pmcm-g7j7](nginx-cve-2026-90439.md) | nginx | 2026-09-15 | medium | low | Buffer overflow when using ngx_http_v3_module in nginx; fixed in 1.31.6+, 1.30.… |
| [CVE-2026-97629, GHSA-qhwc-5g9q-3669](nginx-cve-2026-97629.md) | nginx | 2026-10-14 | medium | low | Session forgery when using TLS session tickets in nginx; fixed in 1.31.7+, 1.30… |
| [CVE-2026-28753, GHSA-ggr6-fmr8-2m8g](nginx-cve-2026-28753.md) | nginx | 2026-03-24 | low | low | Injection in auth_http and XCLIENT in nginx; fixed in 1.29.7+, 1.28.3+ |
| [CVE-2026-11311, GHSA-9566-3h6w-56pp](nginx-gateway-fabric-cve-2026-11311.md) | NGINX Gateway Fabric | 2026-06-17 | high | low | Config injection via NginxProxy serverTokens and AuthenticationFilter extraAuth… |
| [CVE-2026-129557, GHSA-r2mw-hw5r-fr72](nginx-gateway-fabric-cve-2026-129557.md) | NGINX Gateway Fabric | 2026-12-09 | high | low | Cross-namespace NGINX Agent impersonation via own Gateway (NGINX Gateway Fabric) |
| [CVE-2026-133570, GHSA-w66c-33hw-93qg](nginx-gateway-fabric-cve-2026-133570.md) | NGINX Gateway Fabric | 2026-12-09 | high | low | Directive injection through request-mirror backend reference name (NGINX Gatewa… |
| [CVE-2026-136269, GHSA-3vjp-5gxx-jjmf](nginx-gateway-fabric-cve-2026-136269.md) | NGINX Gateway Fabric | 2026-12-09 | high | low | Regex path routes can define shared nginx variables and disrupt other tenants (… |
| [CVE-2026-144316, GHSA-7w3q-p36r-xx43](nginx-gateway-fabric-cve-2026-144316.md) | NGINX Gateway Fabric | 2026-12-09 | high | low | Tenant deployment patches applied across namespaces with control-plane rights (… |
| [CVE-2026-50107, GHSA-gx48-gh32-62q5](nginx-gateway-fabric-cve-2026-50107.md) | NGINX Gateway Fabric | 2026-06-17 | high | low | Config injection via NginxProxy access log format (NGINX Gateway Fabric) |
| [CVE-2026-66362, GHSA-94x9-2xmh-58p8](nginx-gateway-fabric-cve-2026-66362.md) | NGINX Gateway Fabric | 2026-09-02 | high | low | Config injection via AuthenticationFilter OIDC clientID, cookieName or clientSe… |
| [CVE-2026-91184, GHSA-8rxj-rxx8-xj47](nginx-gateway-fabric-cve-2026-91184.md) | NGINX Gateway Fabric | 2026-10-14 | high | low | AuthenticationFilter realm breaks out of auth_basic and injects directives (NGI… |
| [CVE-2026-137447, GHSA-x55h-56rj-39rg](nginx-gateway-fabric-cve-2026-137447.md) | NGINX Gateway Fabric | 2026-12-09 | medium | low | AuthenticationFilter secrets copied into every Gateway pod (NGINX Gateway Fabri… |
| [CVE-2026-32682, GHSA-vh3x-jr27-wpwh](nginx-gateway-fabric-cve-2026-32682.md) | NGINX Gateway Fabric | 2026-06-17 | medium | low | GRPCRoute backendRef filters crash the control plane (NGINX Gateway Fabric) |
| [CVE-2026-96615, GHSA-h8jf-9855-344m](nginx-gateway-fabric-cve-2026-96615.md) | NGINX Gateway Fabric | 2026-10-14 | medium | low | Agent gRPC impersonation exposes other namespaces' TLS keys (NGINX Gateway Fabr… |
| [CVE-2026-60065, GHSA-w94h-5qpm-994v](nginx-plus-cve-2026-60065.md) | NGINX Plus | 2026-07-15 | low | low | Heap over-read in the NGINX Plus MQTT filter module (NGINX Plus) |
| [CVE-2026-18329, GHSA-jm9r-m8jm-j2hr](njs-cve-2026-18329.md) | njs (NGINX JavaScript) | 2026-09-02 | high | high | js_access fails open when async body processing throws (njs (NGINX JavaScript)) |
| [CVE-2026-101019, GHSA-fvf3-54p5-jg2m](njs-cve-2026-101019.md) | njs (NGINX JavaScript) | 2026-10-14 | medium | medium | XML attribute accessors disagree with canonicalization, weakening signed-XML ch… |
| [CVE-2026-78222, GHSA-27f9-cgjj-wvcv](njs-cve-2026-78222.md) | njs (NGINX JavaScript) | 2026-09-02 | high | low | Worker crash reading Response.statusText after ngx.fetch() (njs (NGINX JavaScri… |
| [CVE-2026-78689, GHSA-3gxx-pmrm-ghvv](njs-cve-2026-78689.md) | njs (NGINX JavaScript) | 2026-09-02 | high | low | Heap overflow in xml.exclusiveC14n() namespace prefix list parsing (njs (NGINX… |
| [CVE-2026-8711, GHSA-pj32-6rxc-gcmq](njs-cve-2026-8711.md) | njs (NGINX JavaScript) | 2026-05-19 | high | low | Heap buffer overflow with js_fetch_proxy and client-controlled variables (njs (… |
| [CVE-2026-101025, GHSA-4jj4-r79f-9v3x](njs-cve-2026-101025.md) | njs (NGINX JavaScript) | 2026-10-14 | medium | low | Memory leak when xml.parse() fails (njs (NGINX JavaScript)) |
| [CVE-2026-2833, GHSA-xq2h-p299-vjwv, GHSA-f9v3-j2m7-4hpg](pingora-cve-2026-2833.md) | Pingora | 2026-03-05 | critical | high | Pingora forwarded bytes after an Upgrade request to the backend before the back… |
| [CVE-2026-2835, GHSA-hj7x-879w-vrp7, GHSA-262p-vjx5-45xh](pingora-cve-2026-2835.md) | Pingora | 2026-03-05 | critical | high | Pingora allowed close-delimited HTTP/1.0 request bodies and mishandled multiple… |
| [CVE-2026-105299, GHSA-vx4q-2c55-cvmg](pingora-cve-2026-105299.md) | Pingora | 2026-10-20 | high | high | Pingora forwarded the client Connection header and the headers it nominated to… |
| [CVE-2026-105298, GHSA-mgg9-6xw2-jfgp](pingora-cve-2026-105298.md) | Pingora | 2026-10-20 | medium | high | Pingora accepted HTTP/2 requests whose Host differed from :authority; filters s… |
| [CVE-2026-105297, GHSA-7gpj-mj4q-x62x](pingora-cve-2026-105297.md) | Pingora | 2026-10-20 | high | medium | Pingora HTTP/2 server ran with a 16 MiB header list and unlimited concurrent st… |
| [CVE-2026-2836, GHSA-f93w-pcj3-rggc, GHSA-2m8c-2374-465f](pingora-cve-2026-2836.md) | Pingora | 2026-03-05 | high | low | Pingora default cache key used only the URI path, ignoring host and scheme, ena… |
| [CVE-2026-29054, GHSA-92mv-8f8w-wq52](traefik-cve-2026-29054.md) | traefik | 2026-03-04 | high | high | Case-Sensitive Bypass in Connection Header Allows Removal of X-Forwarded Headers |
| [CVE-2026-33186, GHSA-46wh-3698-f2cx](traefik-cve-2026-33186.md) | traefik | 2026-03-27 | high | high | Path-based authorisation bypass via gRPC-Go dependency (CVE-2026-33186) |
| [CVE-2026-35051, GHSA-6384-m2mw-rf54](traefik-cve-2026-35051.md) | traefik | 2026-04-24 | high | high | ForwardAuth trustForwardHeader=false allows spoofed X-Forwarded-Prefix to bypas… |
| [CVE-2026-39858, GHSA-5m6w-wvh7-57vm](traefik-cve-2026-39858.md) | traefik | 2026-04-24 | high | high | Forwarded alias spoofing top pre-auth decision bypass |
| [CVE-2026-40912, GHSA-6jwx-7vp4-9847](traefik-cve-2026-40912.md) | traefik | 2026-04-24 | high | high | StripPrefixRegex auth bypass via Path/RawPath desync |
| [CVE-2026-48020, GHSA-xf64-8mw2-4gr2](traefik-cve-2026-48020.md) | traefik | 2026-06-05 | high | high | Traefik StripPrefix Route-Level Auth Bypass via Path Normalization |
| [CVE-2026-54763, GHSA-x677-9fxg-v5c5](traefik-cve-2026-54763.md) | traefik | 2026-07-01 | high | high | Incomplete fix for CVE-2026-33433 + CVE-2026-39858 cross-cohort: headerField un… |
| [CVE-2026-65600, GHSA-cxjq-mrr5-89rv](traefik-cve-2026-65600.md) | traefik | 2026-07-09 | high | high | Authentication Bypass via Path Traversal in ReplacePathRegex Middleware |
| [CVE-2026-88004, GHSA-v67p-phpq-fc8x](traefik-cve-2026-88004.md) | traefik | 2026-09-07 | high | high | Entrypoint header sanitisation (aliasing names, X-Forwarded-*) scans headers on… |
| [CVE-2026-88008, GHSA-w4v4-9rw7-5326](traefik-cve-2026-88008.md) | traefik | 2026-09-07 | high | high | Client Upgrade: h2c and HTTP2-Settings are forwarded; a backend answering 101 g… |
| [CVE-2026-88009, GHSA-f52w-8j3h-j724](traefik-cve-2026-88009.md) | traefik | 2026-09-07 | high | high | Rootless HTTP/1 request-target (e.g. http:http://vhost/admin) is routed as '/'… |
| [GHSA-cp28-5662-543f](traefik-ghsa-cp28-5662-543f.md) | traefik | 2026-11-12 | high | high | sanitizePath leaves dot-segments with path parameters (/..;x/) unresolved, so S… |
| [GHSA-h7j7-gm2j-mq6j](traefik-ghsa-h7j7-gm2j-mq6j.md) | traefik | 2026-12-18 | high | high | Ingress NGINX provider forwards client X-Original-URL/X-Original-Method/X-Real-… |
| [CVE-2026-33433, GHSA-qr99-7898-vr7c](traefik-cve-2026-33433.md) | traefik | 2026-03-27 | medium | high | BasicAuth/DigestAuth Identity Spoofing via Non-Canonical headerField |
| [CVE-2026-54762, GHSA-4mr2-fg2p-w63c](traefik-cve-2026-54762.md) | traefik | 2026-06-19 | medium | high | Traefik Kubernetes Ingress NGINX provider fails open when auth-secret resolutio… |
| [CVE-2026-54764, GHSA-3q9r-p662-5j8m](traefik-cve-2026-54764.md) | traefik | 2026-07-01 | medium | high | ForwardAuth middleware leaks X-Forwarded-Port spoofing via untrusted X-Forwarde… |
| [CVE-2026-88011, GHSA-rf44-j88r-hh8c](traefik-cve-2026-88011.md) | traefik | 2026-08-27 | medium | high | ForwardAuth identity spoofing via dot-form header alias |
| [CVE-2026-88007, GHSA-qqjf-53cj-pwvv](traefik-cve-2026-88007.md) | traefik | 2026-09-07 | critical | medium | HTTP/3 entrypoint never installs the per-connection transport holder, so NTLM/N… |
| [GHSA-5w68-77r2-r64c](traefik-ghsa-5w68-77r2-r64c.md) | traefik | 2026-08-21 | critical | medium | Complete authentication bypass in the `digestAuth` middleware |
| [CVE-2026-26999, GHSA-xw98-5q62-jx94](traefik-cve-2026-26999.md) | traefik | 2026-03-04 | high | medium | TLS Handshake Error Handling Allows Stalled Connections on TCP Routers |
| [CVE-2026-27141, GHSA-4hjq-9h5c-252j](traefik-cve-2026-27141.md) | traefik | 2026-03-11 | high | medium | HTTP/2 frames can cause a running server to panic |
| [CVE-2026-48491, GHSA-5r4w-85f3-pw66](traefik-cve-2026-48491.md) | traefik | 2026-06-05 | high | medium | SNICheck ignores wildcard TLSOptions mappings, allowing domain-fronted mTLS byp… |
| [CVE-2026-67309, GHSA-8rxv-jg7p-wvg3](traefik-cve-2026-67309.md) | traefik | 2026-07-16 | high | medium | Kubernetes Ingress NGINX RewriteTarget Path Traversal Allows Route-Level Authen… |
| [CVE-2026-71324, GHSA-3ccp-42pg-hgv6](traefik-cve-2026-71324.md) | traefik | 2026-07-27 | high | medium | Cross-user response poisoning via proxied CONNECT on Traefik's shared backend k… |
| [GHSA-53qr-784g-cj35](traefik-ghsa-53qr-784g-cj35.md) | traefik | 2026-10-07 | high | medium | FastProxy backend pool ignores NTLM/Negotiate connection isolation, handing a v… |
| [GHSA-ccgh-9g52-6vwg](traefik-ghsa-ccgh-9g52-6vwg.md) | traefik | 2026-11-12 | high | medium | Ingress NGINX provider builds Ssl-Client-* headers per Ingress while mTLS appli… |
| [GHSA-hrpp-p4fc-wwf8](traefik-ghsa-hrpp-p4fc-wwf8.md) | traefik | 2026-10-21 | high | medium | ForwardAuth subrequests share one auth-server connection pool, leaking NTLM/Neg… |
| [GHSA-jh7r-pf92-7jp8](traefik-ghsa-jh7r-pf92-7jp8.md) | traefik | 2026-12-18 | high | medium | Compress middleware allocates and sorts one entry per Accept-Encoding token, le… |
| [GHSA-m3gr-xf9r-m4pm](traefik-ghsa-m3gr-xf9r-m4pm.md) | traefik | 2026-12-11 | high | medium | Unreadable clientAuth.caFiles entry is dropped, so the TLS option is built with… |
| [GHSA-mwrr-6hp4-pxr6](traefik-ghsa-mwrr-6hp4-pxr6.md) | traefik | 2026-10-07 | high | medium | Ingress NGINX provider forwards client-supplied Ssl-Client-* identity headers o… |
| [GHSA-p956-6gvv-mxqp](traefik-ghsa-p956-6gvv-mxqp.md) | traefik | 2026-11-12 | high | medium | Incomplete fix for GHSA-hrpp-p4fc-wwf8: NTLM/Negotiate credentials in Proxy-Aut… |
| [GHSA-qm9f-w54v-q2qh](traefik-ghsa-qm9f-w54v-q2qh.md) | traefik | 2026-10-07 | high | medium | Preauthenticated Negotiate on the first request authenticates a socket in the g… |
| [CVE-2026-26998, GHSA-fw45-f5q2-2p4x](traefik-cve-2026-26998.md) | traefik | 2026-03-04 | medium | medium | ForwardAuth Middleware Allows Unbounded Response Body, Causing Potential Denial… |
| [CVE-2026-32595, GHSA-g3hg-j4jv-cwfr](traefik-cve-2026-32595.md) | traefik | 2026-03-20 | medium | medium | BasicAuth Middleware Timing Attack Allows Username Enumeration |
| [CVE-2026-41181, GHSA-p6hg-qh38-555r](traefik-cve-2026-41181.md) | traefik | 2026-05-04 | medium | medium | Errors middleware forwards Authorization and Cookie headers to separate error p… |
| [CVE-2026-41263, GHSA-6x2q-h3cr-8j2h](traefik-cve-2026-41263.md) | traefik | 2026-04-24 | medium | medium | BasicAuth middleware: timing side-channel vulnerability |
| [CVE-2026-88010, GHSA-8fcf-v89g-xpg6](traefik-cve-2026-88010.md) | traefik | 2026-09-07 | medium | medium | BasicAuth singleflight key includes the stored secret, so concurrent probes rev… |
| [CVE-2026-88012, GHSA-7ghq-v6jf-g56c](traefik-cve-2026-88012.md) | traefik | 2026-08-27 | medium | medium | respondingTimeouts.readTimeout is not applied to HTTP/3, leaving slow-body uplo… |
| [GHSA-42x2-976f-ph52](traefik-ghsa-42x2-976f-ph52.md) | traefik | 2026-11-24 | medium | medium | Docker/Swarm password, Knative token and HTTP provider headers not redacted in… |
| [GHSA-rr42-h8r2-f28g](traefik-ghsa-rr42-h8r2-f28g.md) | traefik | 2026-11-12 | medium | medium | BasicAuth hashes passwords of any length with MD5-crypt, giving ~1857x CPU ampl… |
| [CVE-2026-71326, GHSA-6765-c87h-8mrf](traefik-cve-2026-71326.md) | traefik | 2026-08-03 | low | medium | BasicAuth singleflight key collision allows authenticated identity spoofing |
| [CVE-2025-68121, GHSA-gv8r-9rw9-9697](traefik-cve-2025-68121.md) | traefik | 2026-02-20 | high | low | TLS ClientAuth Bypass on HTTP/3 |
| [CVE-2026-25949, GHSA-89p3-4642-cr2w](traefik-cve-2026-25949.md) | traefik | 2026-02-12 | high | low | TCP readTimeout bypass via STARTTLS on Postgres |
| [CVE-2026-32305, GHSA-wvvq-wgcr-9q48](traefik-cve-2026-32305.md) | traefik | 2026-03-20 | high | low | Potential mTLS Bypass via Fragmented TLS ClientHello Causing Pre-SNI Sniff Fall… |
| [CVE-2026-53622, GHSA-9cr8-q42q-g8m7](traefik-cve-2026-53622.md) | traefik | 2026-06-05 | high | low | HTTP/3 mTLS bypass via exact SNI TLSOptions lookup for wildcard and mixed-case… |
| [CVE-2026-71327, GHSA-fgjj-px3w-67xx](traefik-cve-2026-71327.md) | traefik | 2026-08-03 | high | low | Gateway API route identity collision allows cross-namespace backend hijacking |
| [GHSA-3rh5-223h-cpwr](traefik-ghsa-3rh5-223h-cpwr.md) | traefik | 2026-11-24 | high | low | Compress middleware Brotli writer holds megabytes of state per in-flight respon… |
| [GHSA-7vpc-68c2-vjw4](traefik-ghsa-7vpc-68c2-vjw4.md) | traefik | 2026-12-18 | high | low | TCP routers with TLS termination remove the read deadline after ClientHello, so… |
| [GHSA-cjr6-pf59-jq29](traefik-ghsa-cjr6-pf59-jq29.md) | traefik | 2026-08-27 | high | low | ingress-nginx from-to-www-redirect sibling router serves the auth-protected bac… |
| [GHSA-cw35-4q88-3rmp](traefik-ghsa-cw35-4q88-3rmp.md) | traefik | 2026-10-07 | high | low | Connection-scoped NTLM/Kerberos round tripper not keyed by service, so one Serv… |
| [GHSA-fh26-gfpp-7xxx](traefik-ghsa-fh26-gfpp-7xxx.md) | traefik | 2026-10-07 | high | low | SNI check is skipped when req.TLS is nil, which Go 1.27 leaves unset for HTTP/2… |
| [GHSA-g55h-rg46-x9c5](traefik-ghsa-g55h-rg46-x9c5.md) | traefik | 2026-08-21 | high | low | TLS option confusion in multi-host routers can bypass mTLS for protected hosts |
| [GHSA-h422-c34x-hh7w](traefik-ghsa-h422-c34x-hh7w.md) | traefik | 2026-12-09 | high | low | Routers inheriting entrypoint TLS share one config object, so another provider'… |
| [GHSA-j994-9gqj-9hwq](traefik-ghsa-j994-9gqj-9hwq.md) | traefik | 2026-08-21 | high | low | Same-host Ingress TLS option conflict disables client-certificate authentication |
| [GHSA-m6wx-622r-48r9](traefik-ghsa-m6wx-622r-48r9.md) | traefik | 2026-08-21 | high | low | Kubernetes Ingress service middleware bypasses crossProviderNamespaces |
| [GHSA-mr26-95m4-7g93](traefik-ghsa-mr26-95m4-7g93.md) | traefik | 2026-12-09 | high | low | WASM plugin mounts follow host symlinks, giving a plugin read/write access to t… |
| [GHSA-p8wx-ph99-xgcr](traefik-ghsa-p8wx-ph99-xgcr.md) | traefik | 2026-10-16 | high | low | Ingress NGINX provider: auth-tls-secret mTLS silently disabled when another Ing… |
| [GHSA-qvj7-gq9c-hp7q](traefik-ghsa-qvj7-gq9c-hp7q.md) | traefik | 2026-10-07 | high | low | Ingress NGINX provider: the HTTP router generated for an ssl-passthrough Ingres… |
| [GHSA-rv2h-qh7j-xrjw](traefik-ghsa-rv2h-qh7j-xrjw.md) | traefik | 2026-10-07 | high | low | Ingress NGINX provider: auth-tls-secret names differing by dot vs dash collide,… |
| [GHSA-wggr-xpvg-397w](traefik-ghsa-wggr-xpvg-397w.md) | traefik | 2026-12-09 | high | low | crossProviderNamespaces: [] (documented deny-all) is decoded as unset and allow… |
| [GHSA-ww7c-q3mv-xx22](traefik-ghsa-ww7c-q3mv-xx22.md) | traefik | 2026-10-16 | high | low | FastProxy: data race on the shared bufio.Reader after an HTTP/1 upgrade lets cl… |
| [GHSA-x5pf-cqh3-2gv8](traefik-ghsa-x5pf-cqh3-2gv8.md) | traefik | 2026-11-12 | high | low | Compress middleware zstd encoder pins about 18 MiB per in-flight response |
| [GHSA-xv5x-242w-7hf7](traefik-ghsa-xv5x-242w-7hf7.md) | traefik | 2026-11-02 | high | low | Any NTLM/Negotiate Authorization header allocates a per-connection backend tran… |
| [CVE-2026-112778, GHSA-rh7m-2m44-x32f](traefik-cve-2026-112778.md) | traefik | 2026-10-05 | medium | low | Kubernetes Ingress/Service annotations can reference Middlewares, ServersTransp… |
| [CVE-2026-22045, GHSA-cwjm-3f7h-9hwq](traefik-cve-2026-22045.md) | traefik | 2026-01-15 | medium | low | ACME TLS-ALPN fast path lacks timeouts and close on handshake stall |
| [CVE-2026-29777, GHSA-8q2w-wr49-whqj](traefik-cve-2026-29777.md) | traefik | 2026-03-11 | medium | low | Kubernetes gateway rule injection via unescaped backticks in HTTPRoute match va… |
| [CVE-2026-32695, GHSA-67jx-r9pv-98rj](traefik-cve-2026-32695.md) | traefik | 2026-03-27 | medium | low | Ingress Rule Injection Allows Host Restriction Bypass in Traefik |
| [CVE-2026-41174, GHSA-xhjw-95fp-8vgq](traefik-cve-2026-41174.md) | traefik | 2026-04-24 | medium | low | Traefik Kubernetes CRD allows unauthorized cross-namespace middleware binding |
| [CVE-2026-44774, GHSA-96qj-4jj5-wcjc](traefik-cve-2026-44774.md) | traefik | 2026-05-11 | medium | low | Gateway API TraefikService backend accepts rest@internal, allowing unauthorized… |
| [CVE-2026-54761, GHSA-3g6v-2r68-prfc](traefik-cve-2026-54761.md) | traefik | 2026-06-11 | medium | low | Kubernetes Gateway crossProviderNamespaces bypass allows HTTPRoute outside the… |
| [CVE-2026-54765, GHSA-6p8f-p8j2-rqmv](traefik-cve-2026-54765.md) | traefik | 2026-07-01 | medium | low | Gateway HTTPRoute backendRef filters can leak backend context across routes sha… |
| [CVE-2026-65601, GHSA-qq9q-x9w4-chhj](traefik-cve-2026-65601.md) | traefik | 2026-07-09 | medium | low | Traefik Gateway API HTTPRoute BackendRef ExtensionRef Namespace Confusion |
| [CVE-2026-65602, GHSA-42cj-m3vj-89wv](traefik-cve-2026-65602.md) | traefik | 2026-07-09 | medium | low | Traefik CRD IngressRouteTCP ServersTransport Cross-Provider Namespace Bypass |
| [CVE-2026-71325, GHSA-62fc-8686-hfmq](traefik-cve-2026-71325.md) | traefik | 2026-08-03 | medium | low | `allowCrossNamespace=false` bypass via `@kubernetescrd` TraefikService backendR… |
| [GHSA-2272-4vv8-65ww](traefik-ghsa-2272-4vv8-65ww.md) | traefik | 2026-10-07 | medium | low | A negated Host matcher counts as serving the host, causing a TLS-option conflic… |
| [GHSA-9657-c2gv-wjpj](traefik-ghsa-9657-c2gv-wjpj.md) | traefik | 2026-11-24 | medium | low | Trailing-dot host names evade TLS-option conflict detection, letting a router s… |
| [GHSA-mhjw-hmjv-p99x](traefik-ghsa-mhjw-hmjv-p99x.md) | traefik | 2026-10-07 | medium | low | Per-connection NTLM/Kerberos sticky round tripper slot written without synchron… |
| [GHSA-28hp-c82p-8vqj](traefik-ghsa-28hp-c82p-8vqj.md) | traefik | 2026-10-16 | low | low | Ingress NGINX provider: TLS-option cache hit skips the cross-namespace check on… |
| [CVE-2026-34475, VSV00018](varnish-cve-2026-34475.md) | Varnish Cache | 2026-03-16 | medium | high | Varnish mishandled absolute-form request targets with path /, so an unchecked r… |
| [CVE-2026-40396](varnish-cve-2026-40396.md) | Varnish Cache | 2026-04-12 | medium | low | Varnish Cache 9.0.0 could overflow its workspace when a lingering HTTP/1 sessio… |
| [CVE-2026-40394](varnish-cve-2026-40394.md) | Varnish Cache / Varnish Enterprise | 2026-04-12 | medium | low | Varnish workspace overflow during HTTP/1 to HTTP/2 session upgrade with certain… |
| [CVE-2026-50052, VSV00019](varnish-cve-2026-50052.md) | Varnish Cache / Vinyl Cache | 2026-05-18 | low | high | An HTTP/2 request parsing flaw in Varnish/Vinyl let clients inject invalid head… |
| [CVE-2026-93894, VSV00020](varnish-cve-2026-93894.md) | Varnish Cache / Vinyl Cache | 2026-09-16 | low | low | VCL .upper() and .lower() string methods could overflow the workspace and crash… |
| [CVE-2026-40395](varnish-cve-2026-40395.md) | Varnish Enterprise | 2026-04-12 | medium | low | vmod_headerplus write_req0() could overflow the workspace when req had too many… |

### Python web stack

225 findings: FastAPI, Starlette, Django, Flask, Werkzeug, uvicorn, Hypercorn, aiohttp and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-111064, GHSA-5wr8-gcqf-gqf3](aiohttp-cve-2026-111064.md) | aiohttp | 2026-10-19 | high | high | aiohttp server lacks an initial request/header timeout |
| [CVE-2026-128130, GHSA-28qf-cpwq-vmc2](aiohttp-cve-2026-128130.md) | aiohttp | 2026-11-16 | high | high | AIOHTTP: Pure-Python parser request replay and buffer growth behind a declined… |
| [CVE-2026-111748, GHSA-f9xw-jh8m-3mwq](aiohttp-cve-2026-111748.md) | aiohttp | 2026-10-20 | medium | high | AIOHTTP: Absolute-form request targets can spoof Request.scheme |
| [CVE-2026-111750, GHSA-pqxq-w44r-73xw](aiohttp-cve-2026-111750.md) | aiohttp | 2026-10-20 | medium | high | AIOHTTP: Pure-Python parser request smuggling |
| [CVE-2026-34525, GHSA-c427-h43c-vf67](aiohttp-cve-2026-34525.md) | aiohttp | 2026-04-01 | medium | high | AIOHTTP accepts duplicate Host headers |
| [CVE-2026-69243, GHSA-mfx4-hv73-q22v](aiohttp-cve-2026-69243.md) | aiohttp | 2026-08-03 | medium | high | AIOHTTP: HTTP request smuggling via WebSocket upgrade |
| [CVE-2025-69224, GHSA-69f9-5gxw-wvc2](aiohttp-cve-2025-69224.md) | aiohttp | 2026-01-05 | low | high | AIOHTTP's unicode processing of header values could cause parsing discrepancies |
| [CVE-2026-34520, GHSA-63hf-3vf5-4wqf](aiohttp-cve-2026-34520.md) | aiohttp | 2026-04-01 | low | high | AIOHTTP's C parser (llhttp) accepts null bytes and control characters in respon… |
| [CVE-2025-69223, GHSA-6mq8-rvhq-8wgg](aiohttp-cve-2025-69223.md) | aiohttp | 2026-01-05 | high | medium | AIOHTTP's HTTP Parser auto_decompress feature is vulnerable to zip bomb |
| [CVE-2026-111066, GHSA-9xw5-w5jj-pvcg](aiohttp-cve-2026-111066.md) | aiohttp | 2026-10-20 | high | medium | AIOHTTP: File descriptor exhaustion in multipart requests |
| [CVE-2026-123817, GHSA-2g87-pp6c-29x5](aiohttp-cve-2026-123817.md) | aiohttp | 2026-10-19 | high | medium | aiohttp: Multiple instances of excessive or unbounded memory/CPU use |
| [CVE-2026-128126, GHSA-xgw8-8ccx-rmqh](aiohttp-cve-2026-128126.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: Too many URL-encoded form fields block the event loop |
| [CVE-2026-128127, GHSA-24c4-3p7v-29cm](aiohttp-cve-2026-128127.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: Base64 multipart parts bypass client_max_size |
| [CVE-2026-128128, GHSA-3rp8-rxj8-mvjw](aiohttp-cve-2026-128128.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: WebSocket max_msg_size bypass via integer overflow |
| [CVE-2026-128129, GHSA-pw86-h8fm-j323](aiohttp-cve-2026-128129.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: Unbounded buffering of data received during an upgrade request |
| [CVE-2026-128131, GHSA-h4cc-hm5h-fmm9](aiohttp-cve-2026-128131.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: Concatenated compressed streams cause excessive CPU use |
| [CVE-2026-128132, GHSA-5rmc-48h2-hvcm](aiohttp-cve-2026-128132.md) | aiohttp | 2026-11-16 | high | medium | AIOHTTP: WebSocket receive queue limits bypassed by small or compressed messages |
| [CVE-2025-69228, GHSA-6jhg-hg63-jvvf](aiohttp-cve-2025-69228.md) | aiohttp | 2026-01-05 | medium | medium | AIOHTTP vulnerable to denial of service through large payloads |
| [CVE-2025-69229, GHSA-g84x-mcqj-x9qq](aiohttp-cve-2025-69229.md) | aiohttp | 2026-01-05 | medium | medium | AIOHTTP vulnerable to DoS through chunked messages |
| [CVE-2026-22815, GHSA-w2fm-2cpv-w7v5](aiohttp-cve-2026-22815.md) | aiohttp | 2026-04-01 | medium | medium | aiohttp allows unlimited trailer headers, leading to possible uncapped memory u… |
| [CVE-2026-34516, GHSA-m5qp-6w8w-w647](aiohttp-cve-2026-34516.md) | aiohttp | 2026-04-01 | medium | medium | AIOHTTP has a Multipart Header Size Bypass |
| [CVE-2026-54273, GHSA-4fvr-rgm6-gqmc](aiohttp-cve-2026-54273.md) | aiohttp | 2026-06-15 | medium | medium | aiohttp: HTTP/1 Pipelined Requests Queue Without Limit |
| [CVE-2026-54274, GHSA-xcgm-r5h9-7989](aiohttp-cve-2026-54274.md) | aiohttp | 2026-06-15 | medium | medium | aiohttp: Incomplete websocket frame payloads bypass memory limits |
| [CVE-2026-54277, GHSA-63hw-fmq6-xxg2](aiohttp-cve-2026-54277.md) | aiohttp | 2026-06-15 | medium | medium | aiohttp: C HTTP Parser Bypasses max_line_size for Fragmented Lines |
| [CVE-2026-54278, GHSA-g3cq-j2xw-wf74](aiohttp-cve-2026-54278.md) | aiohttp | 2026-06-15 | medium | medium | aiohttp: Unread Compressed Request Bodies Bypass client_max_size During Cleanup |
| [CVE-2026-34517, GHSA-3wq7-rqq7-wx6j](aiohttp-cve-2026-34517.md) | aiohttp | 2026-04-01 | low | medium | AIOHTTP has late size enforcement for non-file multipart fields causes memory D… |
| [CVE-2026-128124, GHSA-jm3w-gw2p-xjfj](aiohttp-cve-2026-128124.md) | aiohttp | 2026-11-16 | high | low | AIOHTTP: Event loop stall in add_domain() wildcard matching |
| [CVE-2026-69244, GHSA-cq5v-8q36-5273](aiohttp-cve-2026-69244.md) | aiohttp | 2026-08-03 | high | low | AIOHTTP: Out-of-bounds heap read in C HTTP response parser error path (malforme… |
| [CVE-2025-69227, GHSA-jj3x-wxrx-4x23](aiohttp-cve-2025-69227.md) | aiohttp | 2026-01-05 | medium | low | AIOHTTP vulnerable to DoS when bypassing asserts |
| [CVE-2026-111063, GHSA-494j-54xm-rwp3](aiohttp-cve-2026-111063.md) | aiohttp | 2026-10-19 | medium | low | AIOHTTP: Secure attribute not enforced for shared cookie |
| [CVE-2026-111065, GHSA-6cjc-53gc-5rqm](aiohttp-cve-2026-111065.md) | aiohttp | 2026-10-20 | medium | low | AIOHTTP: Connector pool exhaustion via Max-Age overflow |
| [CVE-2026-128125, GHSA-5pv8-vvhc-h7jv](aiohttp-cve-2026-128125.md) | aiohttp | 2026-11-16 | medium | low | AIOHTTP: Unbounded cookie storage in client CookieJar |
| [CVE-2026-34515, GHSA-p998-jp59-783m](aiohttp-cve-2026-34515.md) | aiohttp | 2026-04-01 | medium | low | AIOHTTP affected by UNC SSRF/NTLMv2 Credential Theft/Local File Read in static… |
| [CVE-2026-34993, GHSA-jg22-mg44-37j8](aiohttp-cve-2026-34993.md) | aiohttp | 2026-06-03 | medium | low | AIOHTTP is Vulnerable to Deserialization of Untrusted Data |
| [CVE-2026-47265, GHSA-hg6j-4rv6-33pg](aiohttp-cve-2026-47265.md) | aiohttp | 2026-06-03 | medium | low | AIOHTTP is vulnerable to cross-origin redirect with per-request cookies |
| [CVE-2026-54276, GHSA-hpj7-wq8m-9hgp](aiohttp-cve-2026-54276.md) | aiohttp | 2026-06-15 | medium | low | aiohttp: DigestAuthMiddleware Applies Credentials to Cross-Origin Redirect Chal… |
| [CVE-2026-59881, GHSA-mq44-7p77-q5h7](aiohttp-cve-2026-59881.md) | aiohttp | 2026-08-03 | medium | low | AIOHTTP: WebSocket client accepts compressed frames without negotiated permessa… |
| [CVE-2025-69225, GHSA-mqqc-3gqh-h2x8](aiohttp-cve-2025-69225.md) | aiohttp | 2026-01-05 | low | low | AIOHTTP has unicode match groups in regexes for ASCII protocol elements |
| [CVE-2025-69226, GHSA-54jq-c3m8-4m76](aiohttp-cve-2025-69226.md) | aiohttp | 2026-01-05 | low | low | AIOHTTP vulnerable to brute-force leak of internal static ﬁle path components |
| [CVE-2025-69230, GHSA-fh55-r93g-j68g](aiohttp-cve-2025-69230.md) | aiohttp | 2026-01-05 | low | low | AIOHTTP Vulnerable to Cookie Parser Warning Storm |
| [CVE-2026-111749, GHSA-gx76-c99x-2c96](aiohttp-cve-2026-111749.md) | aiohttp | 2026-10-20 | low | low | AIOHTTP: Cookie from subdomain can remove Host-Only Scope from existing cookies |
| [CVE-2026-34513, GHSA-hcc4-c3v8-rx92](aiohttp-cve-2026-34513.md) | aiohttp | 2026-04-01 | low | low | AIOHTTP Affected by Denial of Service (DoS) via Unbounded DNS Cache in TCPConne… |
| [CVE-2026-34514, GHSA-2vrm-gr82-f7m5](aiohttp-cve-2026-34514.md) | aiohttp | 2026-04-01 | low | low | AIOHTTP has CRLF injection through multipart part content type header construct… |
| [CVE-2026-34518, GHSA-966j-vmvw-g2g9](aiohttp-cve-2026-34518.md) | aiohttp | 2026-04-01 | low | low | AIOHTTP leaks Cookie and Proxy-Authorization headers on cross-origin redirect |
| [CVE-2026-34519, GHSA-mwh4-6h8g-pg8w](aiohttp-cve-2026-34519.md) | aiohttp | 2026-04-01 | low | low | AIOHTTP has HTTP response splitting via \r in reason phrase |
| [CVE-2026-50269, GHSA-m6qw-4cw2-hm4m](aiohttp-cve-2026-50269.md) | aiohttp | 2026-06-15 | low | low | aiohttp: CRLF injection in multipart headers |
| [CVE-2026-54275, GHSA-4m7w-qmgq-4wj5](aiohttp-cve-2026-54275.md) | aiohttp | 2026-06-15 | low | low | aiohttp: TLS Server Hostname Override Is Ignored When Reusing HTTPS Connections |
| [CVE-2026-54279, GHSA-2fqr-mr3j-6wp8](aiohttp-cve-2026-54279.md) | aiohttp | 2026-06-15 | low | low | aiohttp: Host-Only Cookies Become Domain Cookies After CookieJar Persistence |
| [CVE-2026-54280, GHSA-9x8q-7h8h-wcw9](aiohttp-cve-2026-54280.md) | aiohttp | 2026-06-15 | low | low | aiohttp: Payload Response Resources Are Not Closed After Mid-Body Disconnect |
| [CVE-2026-27962, GHSA-wvwj-cvrp-7pv5](authlib-cve-2026-27962.md) | authlib | 2026-03-16 | critical | medium | Authlib JWS JWK Header Injection: Signature Verification Bypass |
| [CVE-2026-96760, GHSA-6v38-4h7w-rj9h](authlib-cve-2026-96760.md) | authlib | 2026-10-27 | critical | medium | Authlib: empty signatures validation in JWS JSON deserialization |
| [CVE-2026-114615, GHSA-7vr2-2fgp-9w7p](authlib-cve-2026-114615.md) | authlib | 2026-10-27 | high | medium | Authlib incomplete algorithm-confusion fix permits HMAC forgery with prefixed p… |
| [CVE-2026-114616, GHSA-8m4g-j4wp-wgcg](authlib-cve-2026-114616.md) | authlib | 2026-10-27 | high | medium | Authlib accepts an empty HMAC key, allowing JWS/JWT signature forgery (HS256/HS… |
| [CVE-2026-116672, GHSA-c73q-w75p-j82v](authlib-cve-2026-116672.md) | authlib | 2026-10-30 | high | medium | Authlib RFC 7592 examples omit registration-access-token client binding |
| [CVE-2026-28498, GHSA-m344-f55w-2m6j](authlib-cve-2026-28498.md) | authlib | 2026-03-16 | high | medium | Authlib: Fail-Open Cryptographic Verification in OIDC Hash Binding |
| [CVE-2026-28802, GHSA-7wc2-qxgw-g8gg](authlib-cve-2026-28802.md) | authlib | 2026-03-04 | high | medium | Authlib: Setting `alg: none` and a blank signature appears to bypass signature… |
| [GHSA-f7j6-p4qx-gq99](authlib-ghsa-f7j6-p4qx-gq99.md) | authlib | 2026-11-05 | high | medium | OpenSSH keys with a tab separator and OpenSSH certificates are accepted as HMAC… |
| [GHSA-gp2m-377p-m4j3](authlib-ghsa-gp2m-377p-m4j3.md) | authlib | 2026-11-03 | high | medium | OIDC Web clients can register `javascript:` redirect URIs, causing same-origin… |
| [GHSA-vg67-6p2g-mfhc](authlib-ghsa-vg67-6p2g-mfhc.md) | authlib | 2026-12-02 | high | medium | Dynamic client registration accepts javascript: URLs in client_uri, tos_uri and… |
| [CVE-2025-68158, GHSA-fg6f-75jq-6523](authlib-cve-2025-68158.md) | authlib | 2026-01-08 | medium | medium | Authlib has 1-click Account Takeover vulnerability |
| [CVE-2026-114617, GHSA-c5mf-xmp2-59rc](authlib-cve-2026-114617.md) | authlib | 2026-10-27 | medium | medium | Authlib: ID token can disable its own nonce validation via the nonce_supported… |
| [CVE-2026-114618, GHSA-fch4-3c6x-j4gc](authlib-cve-2026-114618.md) | authlib | 2026-10-27 | medium | medium | Authlib: Default JWT bearer grant accepts assertions for the wrong audience |
| [CVE-2026-41425, GHSA-jj8c-mmj3-mmgv](authlib-cve-2026-41425.md) | authlib | 2026-04-16 | medium | medium | Authlib: Cross-site request forging when using cache |
| [CVE-2026-41479, GHSA-w8p2-r796-3vmq](authlib-cve-2026-41479.md) | authlib | 2026-06-08 | medium | medium | Authlib OAuth 2.0 has Open Redirect in Authorization API that allows attacker-c… |
| [CVE-2026-44681, GHSA-r95x-qfjj-fjj2](authlib-cve-2026-44681.md) | authlib | 2026-05-13 | medium | medium | Authlib OIDC Implicit/Hybrid Authorization Vulnerable to Open Redirect |
| [GHSA-xjwv-fw68-2chh](authlib-ghsa-xjwv-fw68-2chh.md) | authlib | 2026-11-17 | medium | medium | Confidential clients can authenticate with their client_id only on endpoints th… |
| [CVE-2026-114614, GHSA-jj7h-c3hg-m23x](authlib-cve-2026-114614.md) | authlib | 2026-10-27 | low | medium | Authlib: is_secure_transport() loopback exemption can be bypassed with a userin… |
| [CVE-2026-28490, GHSA-7432-952r-cw78](authlib-cve-2026-28490.md) | authlib | 2026-03-16 | high | low | Authlib Vulnerable to JWE RSA1_5 Bleichenbacher Padding Oracle |
| [GHSA-7j7q-pr24-2r3f](authlib-ghsa-7j7q-pr24-2r3f.md) | authlib | 2026-12-02 | high | low | authlib.jose: JWS JSON deserialization verifies an unbounded number of `signatu… |
| [GHSA-8cj9-p42v-64gg](authlib-ghsa-8cj9-p42v-64gg.md) | authlib | 2026-11-16 | high | low | authlib.jose: unbounded JWE JSON `recipients` array forces one RSA private-key… |
| [GHSA-f3fg-34g9-v7jx](authlib-ghsa-f3fg-34g9-v7jx.md) | authlib | 2026-11-01 | high | low | Authlib ID-JAG issues access tokens beyond the scope signed by the identity pro… |
| [GHSA-j9px-qhmf-w8c3](authlib-ghsa-j9px-qhmf-w8c3.md) | authlib | 2026-12-02 | high | low | Authlib removes validate hooks from the caller's claims_options, so an applicat… |
| [CVE-2026-114619, GHSA-q686-2qmg-hqc7](authlib-cve-2026-114619.md) | authlib | 2026-10-27 | medium | low | Authlib: OpenID implicit grant checks raw scope instead of allowed scope before… |
| [CVE-2026-114620, GHSA-x4rv-c3wx-4cr8](authlib-cve-2026-114620.md) | authlib | 2026-10-27 | medium | low | Authlib: Unvalidated request_uri fetch in JWT-secured authorization request (JA… |
| [GHSA-2c3j-qwxw-7hg9](authlib-ghsa-2c3j-qwxw-7hg9.md) | authlib | 2026-12-02 | medium | low | OAuth2Client.fetch_token(authorization_response=...) skips the state check when… |
| [GHSA-2mw8-rwrm-44hv](authlib-ghsa-2mw8-rwrm-44hv.md) | authlib | 2026-12-16 | medium | low | OAuth 1 signed requests can be replayed or changed without breaking the signatu… |
| [GHSA-4gjv-v7fq-ghfp](authlib-ghsa-4gjv-v7fq-ghfp.md) | authlib | 2026-11-16 | medium | low | OAuth 1.0 server accepts HMAC-SHA1 / PLAINTEXT signatures made with an empty cl… |
| [GHSA-5mqf-4prf-9r2m](authlib-ghsa-5mqf-4prf-9r2m.md) | authlib | 2026-11-16 | medium | low | authlib.jose ECDH-1PU+A*KW: decryption accepts any 'enc', so a co-recipient can… |
| [GHSA-9qr6-8289-9j56](authlib-ghsa-9qr6-8289-9j56.md) | authlib | 2026-11-04 | medium | low | ID-JAG grant resolves the user from sub alone, so one trusted IdP can obtain to… |
| [GHSA-cg3f-7pqx-v33v](authlib-ghsa-cg3f-7pqx-v33v.md) | authlib | 2026-11-14 | medium | low | IDJAGGrant accepts a key-bound ID-JAG without proof of possession |
| [CVE-2026-0672, PSF-2026-5](cpython-cve-2026-0672.md) | cpython (python stdlib) | 2026-01-20 | unknown | medium | http.cookies.Morsel header injection via control characters |
| [CVE-2026-0865, PSF-2026-6](cpython-cve-2026-0865.md) | cpython (python stdlib) | 2026-01-20 | unknown | medium | wsgiref.headers.Headers accepted newlines in header names and values |
| [CVE-2026-3644, PSF-2026-11](cpython-cve-2026-3644.md) | cpython (python stdlib) | 2026-03-16 | unknown | medium | Incomplete fix for http.cookies control characters (CVE-2026-0672) |
| [CVE-2025-11468, PSF-2026-1](cpython-cve-2025-11468.md) | cpython (python stdlib) | 2026-01-20 | unknown | low | Email header injection via comment folding |
| [CVE-2025-15282, PSF-2026-2](cpython-cve-2025-15282.md) | cpython (python stdlib) | 2026-01-20 | unknown | low | urllib DataHandler header injection via data URL mediatype |
| [CVE-2026-103995, PSF-2026-47](cpython-cve-2026-103995.md) | cpython (python stdlib) | 2026-10-27 | unknown | low | http.client accepted malformed Content-Length and chunk-size values |
| [CVE-2026-116566, PSF-2026-48](cpython-cve-2026-116566.md) | cpython (python stdlib) | 2026-10-29 | unknown | low | socket.getaddrinfo() accepted null bytes in host and port |
| [CVE-2026-1299, PSF-2026-8](cpython-cve-2026-1299.md) | cpython (python stdlib) | 2026-01-23 | unknown | low | email BytesGenerator header injection with LiteralHeader |
| [CVE-2026-1502, PSF-2026-15](cpython-cve-2026-1502.md) | cpython (python stdlib) | 2026-04-10 | unknown | low | http.client did not reject CR/LF in proxy tunnel headers or host |
| [CVE-2026-15806, PSF-2026-36](cpython-cve-2026-15806.md) | cpython (python stdlib) | 2026-08-18 | unknown | low | urllib HTTPPasswordMgr ignored URL scheme when matching credentials |
| [CVE-2026-6019, PSF-2026-21](cpython-cve-2026-6019.md) | cpython (python stdlib) | 2026-04-22 | unknown | low | http.cookies Morsel.js_output() script injection |
| [CVE-2026-44546, GHSA-xh68-hfp5-5x5m](daphne-cve-2026-44546.md) | daphne | 2026-06-03 | low | high | daphne: WebSocket handshake header smuggling through autobahn splitlines() mish… |
| [CVE-2026-44545, GHSA-rrc9-mx66-ffcm](daphne-cve-2026-44545.md) | daphne | 2026-06-03 | medium | medium | daphne: Unauthenticated attackers can cause excessive memory consumption by sen… |
| [CVE-2026-3902, GHSA-mvfq-ggxm-9mc5](django-cve-2026-3902.md) | django | 2026-04-07 | high | high | Django vulnerable to ASGI header spoofing via underscore/hyphen conflation |
| [CVE-2026-33034, GHSA-933h-hp56-hf7m](django-cve-2026-33034.md) | django | 2026-04-07 | high | medium | Django: SGI requests with a missing or understated `Content-Length` header coul… |
| [CVE-2026-125673, GHSA-6v66-qxmf-99r3](django-cve-2026-125673.md) | django | 2026-12-02 | medium | medium | Django cache poisoning via incorrect normalization of dot-segment request paths |
| [CVE-2026-15337, GHSA-2f9m-qhxg-w5v5](django-cve-2026-15337.md) | django | 2026-08-04 | medium | medium | Django: Potential denial of service in check_for_language() |
| [CVE-2026-33033, GHSA-5mf9-h53q-7mhq](django-cve-2026-33033.md) | django | 2026-04-07 | medium | medium | Django has potential DoS via MultiPartParser through crafted multipart uploads |
| [CVE-2026-53878, GHSA-8qcx-xf44-272x](django-cve-2026-53878.md) | django | 2026-07-07 | medium | medium | Django: DomainNameValidator permits newline characters that may enable HTTP hea… |
| [CVE-2026-5766, GHSA-w26r-rmm8-9c29](django-cve-2026-5766.md) | django | 2026-05-05 | medium | medium | Django has an Improper Handling of Length Parameter Inconsistency |
| [CVE-2026-77050, GHSA-mxcg-2f2x-4q92](django-cve-2026-77050.md) | django | 2026-10-06 | medium | medium | Django is vulnerable to denial of service via memory exhaustion in get_supporte… |
| [CVE-2026-84429, GHSA-76g2-x83x-73r7](django-cve-2026-84429.md) | django | 2026-10-06 | medium | medium | Django is vulnerable to denial of service via quadratic-time parsing in parse_h… |
| [CVE-2025-14550, GHSA-33mw-q7rj-mjwj](django-cve-2025-14550.md) | django | 2026-02-03 | low | medium | Django has Inefficient Algorithmic Complexity |
| [CVE-2026-35193, GHSA-qpc8-7fxc-cm4p](django-cve-2026-35193.md) | django | 2026-06-03 | low | medium | Django: UpdateCacheMiddleware may disclose private cached responses by omitting… |
| [CVE-2026-132092, GHSA-c7wh-8726-4mmj](django-cve-2026-132092.md) | django | 2026-12-02 | critical | low | Django vulnerable to SQL injection in range and in lookups involving percent si… |
| [CVE-2026-1207, GHSA-mwm9-4648-f68q](django-cve-2026-1207.md) | django | 2026-02-03 | high | low | Django has an SQL Injection issue |
| [CVE-2026-124827, GHSA-fh3p-824r-m74q](django-cve-2026-124827.md) | django | 2026-12-02 | high | low | Django GIS RasterField allows arbitrary file creation at attacker-controlled lo… |
| [CVE-2026-1287, GHSA-gvg8-93h5-g6qq](django-cve-2026-1287.md) | django | 2026-02-03 | high | low | Django has an SQL Injection issue |
| [CVE-2026-15307, GHSA-wvqv-fj8w-qmhm](django-cve-2026-15307.md) | django | 2026-08-04 | high | low | Django GeoDjango spatial lookups allow file writes and outbound requests throug… |
| [CVE-2026-25673, GHSA-8p8v-wh79-9r56](django-cve-2026-25673.md) | django | 2026-03-03 | high | low | Django vulnerable to Uncontrolled Resource Consumption |
| [CVE-2026-111211, GHSA-cc89-hg86-h2hx](django-cve-2026-111211.md) | django | 2026-11-03 | medium | low | Django’s BaseGeometryWidget allows log injection via crafted geometry values |
| [CVE-2026-111362, GHSA-gmp6-3w93-2w6x](django-cve-2026-111362.md) | django | 2026-11-03 | medium | low | Django OGRGeometry allows server-side requests to attacker-selected destination… |
| [CVE-2026-114582, GHSA-c37w-4pqp-2hm7](django-cve-2026-114582.md) | django | 2026-11-03 | medium | low | Django is vulnerable to server-side request forgery and local file reads via Sp… |
| [CVE-2026-115868, GHSA-2q44-jvmf-fqjp](django-cve-2026-115868.md) | django | 2026-12-02 | medium | low | Django’s truncatechars_html and Truncator.chars() are vulnerable to cross-site… |
| [CVE-2026-119642, GHSA-q4vj-h54x-h77f](django-cve-2026-119642.md) | django | 2026-12-02 | medium | low | Django admin changelist allows related model data enumeration through pk alias… |
| [CVE-2026-127929, GHSA-863v-qwvv-xg3r](django-cve-2026-127929.md) | django | 2026-12-02 | medium | low | Django admin changelist allows staff users to enumerate model values via revers… |
| [CVE-2026-1312, GHSA-6426-9fv3-65x8](django-cve-2026-1312.md) | django | 2026-02-03 | medium | low | Django has an SQL Injection issue |
| [CVE-2026-132809, GHSA-hp5x-9rj6-742r](django-cve-2026-132809.md) | django | 2026-12-02 | medium | low | Django’s OGRGeometry.wkb allocates an undersized buffer for geometries larger t… |
| [CVE-2026-15830, GHSA-q238-5cxm-5c9h](django-cve-2026-15830.md) | django | 2026-08-04 | medium | low | Django GeoDjango vulnerable to denial of service through deeply nested geometry… |
| [CVE-2026-15920, GHSA-8rmj-xgq5-w9qm](django-cve-2026-15920.md) | django | 2026-08-04 | medium | low | Django admin allows stored cross-site scripting through URLField links |
| [CVE-2026-53877, GHSA-crhf-3pfg-w68w](django-cve-2026-53877.md) | django | 2026-07-07 | medium | low | Django: GDALRaster may over-read heap memory when constructed from bytes |
| [CVE-2026-87890, GHSA-7cqx-w4gp-37v7](django-cve-2026-87890.md) | django | 2026-10-06 | medium | low | Django is vulnerable to server-side request forgery via bytes values in GeoDjan… |
| [CVE-2026-87975, GHSA-x869-hccf-fv7r](django-cve-2026-87975.md) | django | 2026-10-06 | medium | low | Django model formsets with editable primary keys allow forged deletion of objec… |
| [CVE-2025-13473, GHSA-2mcm-79hx-8fxw](django-cve-2025-13473.md) | django | 2026-02-03 | low | low | Django has Observable Timing Discrepancy |
| [CVE-2026-113593, GHSA-rpcg-ffqj-qpjw](django-cve-2026-113593.md) | django | 2026-11-03 | low | low | Django cache middleware may expose private data due to identical cache keys for… |
| [CVE-2026-1285, GHSA-4rrr-2h4v-f3j9](django-cve-2026-1285.md) | django | 2026-02-03 | low | low | Django has Inefficient Algorithmic Complexity |
| [CVE-2026-25674, GHSA-mjgh-79qc-68w3](django-cve-2026-25674.md) | django | 2026-03-03 | low | low | Django has a Race Condition vulnerability |
| [CVE-2026-35192, GHSA-7h2m-m8vj-598h](django-cve-2026-35192.md) | django | 2026-05-05 | low | low | Django Uses Persistent Cookies Containing Sensitive Information |
| [CVE-2026-4277, GHSA-pwjp-ccjc-ghwg](django-cve-2026-4277.md) | django | 2026-04-07 | low | low | Django vulnerable to privilege abuse in GenericInlineModelAdmin |
| [CVE-2026-4292, GHSA-mmwr-2jhp-mc7j](django-cve-2026-4292.md) | django | 2026-04-07 | low | low | Django vulnerable to privilege abuse in ModelAdmin.list_editable |
| [CVE-2026-48587, GHSA-923m-gv2p-w5qp](django-cve-2026-48587.md) | django | 2026-06-03 | low | low | Django: has_vary_header may expose cached responses when Vary values contain wh… |
| [CVE-2026-48588, GHSA-3h9f-r86x-qvjx](django-cve-2026-48588.md) | django | 2026-07-07 | low | low | Django: cache middleware may expose private responses when unrelated request co… |
| [CVE-2026-6873, GHSA-h7pc-vwp9-298g](django-cve-2026-6873.md) | django | 2026-06-03 | low | low | Django: signed cookies are vulnerable to salt namespace collisions |
| [CVE-2026-6907, GHSA-5hrc-gvxj-w55p](django-cve-2026-6907.md) | django | 2026-05-05 | low | low | Django Uses Cache Containing Sensitive Information |
| [CVE-2026-7666, GHSA-mm6v-q8q9-pgcf](django-cve-2026-7666.md) | django | 2026-06-03 | low | low | Django fails to prevent reuse of a partially-initialized connection after a fai… |
| [CVE-2026-8404, GHSA-8cjm-8mp7-r2xf](django-cve-2026-8404.md) | django | 2026-06-03 | low | low | Django: UpdateCacheMiddleware may disclose cached responses due to case-sensiti… |
| [CVE-2026-27982, GHSA-2jpr-83rg-v67j](django-allauth-cve-2026-27982.md) | django-allauth | 2026-03-05 | medium | low | django-allauth has an open redirect vulnerability |
| [CVE-2026-155328, GHSA-f56c-v883-vx8r](fastapi-cve-2026-155328.md) | fastapi | 2026-11-17 | high | medium | Denial of Service via quadratic processing of request parameters |
| [CVE-2026-27205, GHSA-68rp-wp8r-4726](flask-cve-2026-27205.md) | flask | 2026-02-19 | low | low | Flask session does not add `Vary: Cookie` header when accessed in some ways |
| [GHSA-vxg4-47v8-5phf](granian-ghsa-vxg4-47v8-5phf.md) | granian | 2026-10-28 | medium | high | Windows static file serving exposes sibling directories sharing the mount prefix |
| [CVE-2026-42544, GHSA-vrg7-482j-p6f6](granian-cve-2026-42544.md) | granian | 2026-05-06 | high | medium | Granian vulnerable to unauthenticated DoS via WebSocket subprotocol header panic |
| [GHSA-58xq-375p-x9cm](granian-ghsa-58xq-375p-x9cm.md) | granian | 2026-11-04 | high | medium | Granian RSGI WebSocket rejection path aborts worker process via invalid default… |
| [CVE-2026-42545, GHSA-f5p7-9fr5-8jmj](granian-cve-2026-42545.md) | granian | 2026-05-06 | medium | low | Granian vulnerable to DoS via WSGI response header panic |
| [CVE-2026-134820, CVE-2026-134820](gunicorn-cve-2026-134820.md) | gunicorn | 2026-11-22 | unknown | high | Gunicorn 25.2.0 before 27.0.0 HTTP request smuggling via ASGI Python parser |
| [CVE-2026-134821, CVE-2026-134821](gunicorn-cve-2026-134821.md) | gunicorn | 2026-11-22 | high | medium | Gunicorn 25.2.0 before 27.0.0 memory exhaustion via ASGI HTTP/1 parser |
| [CVE-2026-71554, GHSA-6hr6-w5qg-qmwg](h2-cve-2026-71554.md) | h2 | 2026-08-06 | medium | high | h2: Duplicate Host header could facilitate request smuggling |
| [CVE-2026-59980, GHSA-8v8h-hg4w-mvq2](hpack-cve-2026-59980.md) | hpack | 2026-09-24 | medium | low | hpack: Unbounded variable integer decoding can cause run-away computation on ma… |
| [CVE-2026-142228, CVE-2026-142228](httpx-cve-2026-142228.md) | httpx | 2026-12-02 | unknown | low | httpx through 0.29.0 memory exhaustion via unbounded response decompression |
| [CVE-2026-145494, CVE-2026-145494](hypercorn-cve-2026-145494.md) | hypercorn | 2026-12-05 | medium | high | Hypercorn through 0.18.0 WSGI header spoofing via underscore header names |
| [CVE-2026-48061, GHSA-3qmc-cj7q-62hv](litestar-cve-2026-48061.md) | litestar | 2026-06-10 | medium | high | Litestar: AllowedHostsMiddleware bypasses host validation via client-controlled… |
| [CVE-2026-25478, GHSA-2p2x-hpg8-cqp2](litestar-cve-2026-25478.md) | litestar | 2026-02-09 | high | low | Litestar's CORS origin allowlist has a bypass due to unescaped regex metacharac… |
| [CVE-2026-48060, GHSA-542p-wvx7-72m4](litestar-cve-2026-48060.md) | litestar | 2026-06-10 | high | low | Litestar has HTML Injection Through its CSRF Token |
| [CVE-2026-25479, GHSA-93ph-p7v4-hwh4](litestar-cve-2026-25479.md) | litestar | 2026-02-09 | medium | low | Litestar's AllowedHosts has a validation bypass due to unescaped regex metachar… |
| [CVE-2026-25480, GHSA-vxqx-rh46-q2pg](litestar-cve-2026-25480.md) | litestar | 2026-02-09 | medium | low | Litestar's FileStore key canonicalization collisions allow response cache mixup… |
| [CVE-2026-28356, GHSA-p2m9-wcp5-6qw3](multipart-cve-2026-28356.md) | multipart | 2026-03-12 | high | medium | multipart vulnerable to ReDoS in `parse_options_header()` |
| [GHSA-jqgg-295g-hxxc](multipart-ghsa-jqgg-295g-hxxc.md) | multipart | 2026-11-28 | medium | medium | Denial of service via computationally expensive charsets |
| [GHSA-jx4h-j67c-r3cr](multipart-ghsa-jx4h-j67c-r3cr.md) | multipart | 2026-11-28 | low | low | Whitespace header folding bypasses multipart's size and count limits and exhaus… |
| [CVE-2026-133276, GHSA-r49w-vh47-r4hf](pydantic-cve-2026-133276.md) | pydantic | 2026-10-29 | medium | low | Validation bypass of Pydantic V1 dataclasses allowing extra data |
| [CVE-2026-133421, GHSA-jfv7-ghgv-gx4x](pydantic-cve-2026-133421.md) | pydantic | 2026-10-29 | medium | low | Quadratic time timedelta validation in Pydantic V1 |
| [CVE-2026-133422, GHSA-49g6-96jj-f7r9](pydantic-cve-2026-133422.md) | pydantic | 2026-10-29 | medium | low | Quadratic time unique_items list validation in Pydantic V1 |
| [CVE-2026-133424, GHSA-3r8g-cqwr-jr29](pydantic-cve-2026-133424.md) | pydantic | 2026-10-29 | medium | low | Validation bypass of aliased fields in TypedDict and dataclasses allowing extra… |
| [CVE-2026-133426, GHSA-gj4f-r7mf-jjxh](pydantic-cve-2026-133426.md) | pydantic | 2026-10-29 | medium | low | Unbounded exponent in Fraction validation |
| [CVE-2026-133428, GHSA-955g-x97g-8mcp](pydantic-cve-2026-133428.md) | pydantic | 2026-10-29 | medium | low | Quadratic time and memory multi-host URL validation |
| [CVE-2026-133429, GHSA-qpmf-fgh3-ff25](pydantic-cve-2026-133429.md) | pydantic | 2026-10-29 | medium | low | Validation bypass of extra data keys in JSON model validation |
| [CVE-2026-42561, GHSA-pp6c-gr5w-3c5g](python-multipart-cve-2026-42561.md) | python-multipart | 2026-05-06 | high | medium | python-multipart has Denial of Service via unbounded multipart part headers |
| [CVE-2026-53539, GHSA-5rvq-cxj2-64vf](python-multipart-cve-2026-53539.md) | python-multipart | 2026-06-15 | high | medium | python-multipart: Quadratic-time querystring parsing with semicolon separators… |
| [CVE-2026-149228, GHSA-qj86-fwff-p8c8](python-multipart-cve-2026-149228.md) | python-multipart | 2026-12-17 | medium | medium | Denial of Service via per-byte scanning of boundary padding, near-delimiters, a… |
| [CVE-2026-40347, GHSA-mj87-hwqh-73pj](python-multipart-cve-2026-40347.md) | python-multipart | 2026-04-15 | medium | medium | python-multipart affected by Denial of Service via large multipart preamble or… |
| [CVE-2026-24486, GHSA-wp53-j4wj-2cfg](python-multipart-cve-2026-24486.md) | python-multipart | 2026-01-26 | high | low | Python-Multipart has Arbitrary File Write via Non-Default Configuration |
| [CVE-2026-154999, GHSA-v2qr-c7qm-5hwr](python-multipart-cve-2026-154999.md) | python-multipart | 2026-12-17 | medium | low | Path traversal out of UPLOAD_DIR on Windows via drive-prefixed filenames |
| [CVE-2026-154331, GHSA-2mhv-3mch-9wvq](python-multipart-cve-2026-154331.md) | python-multipart | 2026-12-17 | low | low | Content-Disposition parameter smuggling via quoted-pair backslash handling in p… |
| [CVE-2026-53537, GHSA-vffw-93wf-4j4q](python-multipart-cve-2026-53537.md) | python-multipart | 2026-06-15 | low | low | python-multipart: Content-Disposition parameter smuggling via RFC 2231/5987 ext… |
| [CVE-2026-53538, GHSA-6jv3-5f52-599m](python-multipart-cve-2026-53538.md) | python-multipart | 2026-06-15 | low | low | python-multipart: Semicolon treated as querystring field separator enables para… |
| [CVE-2026-53540, GHSA-v9pg-7xvm-68hf](python-multipart-cve-2026-53540.md) | python-multipart | 2026-06-15 | low | low | python-multipart: Negative Content-Length in parse_form buffers the entire body… |
| [GHSA-v853-p72q-4cfw](quart-ghsa-v853-p72q-4cfw.md) | quart | 2026-10-05 | high | medium | Quart leaks raw request body (incl. plaintext passwords) to stdout via stray de… |
| [CVE-2026-25645, GHSA-gc5v-m9x4-r6x2](requests-cve-2026-25645.md) | requests | 2026-03-25 | medium | low | Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility fun… |
| [CVE-2026-85078, GHSA-wmj6-g64g-j7q5](sanic-cve-2026-85078.md) | sanic | 2026-09-17 | medium | high | sanic chunked trailer request smuggling allows hidden second request execution |
| [CVE-2026-85077, GHSA-m64h-22vf-48wm](sanic-cve-2026-85077.md) | sanic | 2026-07-17 | high | medium | HTTP response header injection via missing CR/LF validation in Sanic HTTP/1.1 r… |
| [CVE-2026-155940, GHSA-r9ph-x68w-rx5r](starlette-cve-2026-155940.md) | starlette | 2026-12-18 | medium | high | Route matcher accepts trailing newline in request paths |
| [CVE-2026-48710, GHSA-86qp-5c8j-p5mr](starlette-cve-2026-48710.md) | starlette | 2026-06-04 | medium | high | Starlette has missing Host header validation that poisons request.url.path, byp… |
| [CVE-2026-155725, GHSA-g2cf-gvmv-xqv6](starlette-cve-2026-155725.md) | starlette | 2026-12-18 | high | medium | Denial of Service via client-chosen multipart charset decoding |
| [CVE-2026-54283, GHSA-82w8-qh3p-5jfq](starlette-cve-2026-54283.md) | starlette | 2026-06-15 | high | medium | Starlette: request.form() limits silently ignored for application/x-www-form-ur… |
| [CVE-2026-54282, GHSA-jp82-jpqv-5vv3](starlette-cve-2026-54282.md) | starlette | 2026-06-15 | low | medium | Starlette: Unvalidated request path concatenated into authority poisons request… |
| [CVE-2026-48818, GHSA-wqp7-x3pw-xc5r](starlette-cve-2026-48818.md) | starlette | 2026-06-15 | high | low | Starlette: SSRF and NTLM credential theft via UNC paths in StaticFiles on Windo… |
| [CVE-2026-156195, GHSA-c375-xmjr-3hg8](starlette-cve-2026-156195.md) | starlette | 2026-12-19 | medium | low | Denial of Service via polynomial regex backtracking in compound route segments |
| [CVE-2026-48817, GHSA-x746-7m8f-x49c](starlette-cve-2026-48817.md) | starlette | 2026-06-15 | medium | low | Starlette: Arbitrary HTTP method dispatched to `HTTPEndpoint` attributes via `g… |
| [CVE-2026-152758, GHSA-x93w-7jmp-whwp](starlette-cve-2026-152758.md) | starlette | 2026-12-19 | low | low | StaticFiles serves NTFS Alternate Data Streams on Windows |
| [CVE-2026-31958, GHSA-qjxf-f2mg-c6mc](tornado-cve-2026-31958.md) | tornado | 2026-03-12 | high | medium | Tornado is vulnerable to DoS due to too many multipart parts |
| [CVE-2026-82397, GHSA-mpf4-983q-p7j4](tornado-cve-2026-82397.md) | tornado | 2026-09-02 | high | medium | Tornado: Urlencoded body parsing omits max_num_fields, so one request can stall… |
| [CVE-2026-115927, GHSA-r4j5-9xpp-3985](tornado-cve-2026-115927.md) | tornado | 2026-10-28 | medium | medium | Tornado: Event loop blocking and excess memory use from chunked bodies with man… |
| [CVE-2026-116577, GHSA-pcg2-g6cj-q92c](tornado-cve-2026-116577.md) | tornado | 2026-10-28 | medium | medium | Tornado: Quadratic CPU usage when parsing HTTP headers with line folding |
| [GHSA-3hv7-mjh2-fv65](tornado-ghsa-3hv7-mjh2-fv65.md) | tornado | 2026-09-30 | medium | medium | Tornado: Unbounded query-string argument count allows event-loop-stalling DoS |
| [GHSA-8423-8fgw-73vq](tornado-ghsa-8423-8fgw-73vq.md) | tornado | 2026-09-01 | medium | medium | tornado: multipart split() creates huge temp list before max_parts check -> mem… |
| [GHSA-qg25-9j46-q7p4](tornado-ghsa-qg25-9j46-q7p4.md) | tornado | 2026-12-02 | medium | medium | OAuth 1.0a login can be hijacked through a relative callback_uri and a forged H… |
| [CVE-2026-35536, GHSA-fqwm-6jpj-5wxc](tornado-cve-2026-35536.md) | tornado | 2026-04-03 | high | low | Tornado has cookie attribute injection via .RequestHandler.set_cookie |
| [CVE-2026-49853, GHSA-3x9g-8vmp-wqvf](tornado-cve-2026-49853.md) | tornado | 2026-06-15 | high | low | Tornado: Authorization header forwarded across cross-origin redirects in Simple… |
| [CVE-2026-49855, GHSA-mgf9-4vpg-hj56](tornado-cve-2026-49855.md) | tornado | 2026-06-15 | high | low | tornado AsyncHTTPClient accumulates decompressed chunks without size limit (gzi… |
| [GHSA-c2m8-h5v5-343r](tornado-ghsa-c2m8-h5v5-343r.md) | tornado | 2026-09-30 | high | low | Tornado: StaticFileHandler follows symlinks outside static root (path traversal) |
| [GHSA-chx6-46f5-w4vp](tornado-ghsa-chx6-46f5-w4vp.md) | tornado | 2026-09-30 | high | low | tornado: CurlAsyncHTTPClient enforces no response-size limit — decompression bo… |
| [GHSA-78cv-mqj4-43f7](tornado-ghsa-78cv-mqj4-43f7.md) | tornado | 2026-03-11 | medium | low | Tornado has incomplete validation of cookie attributes |
| [GHSA-f7gj-7hhr-3588](tornado-ghsa-f7gj-7hhr-3588.md) | tornado | 2026-12-02 | medium | low | Denial of service through quadratic-time regular expression in tornado.escape.l… |
| [GHSA-p3r8-9mfh-25p7](tornado-ghsa-p3r8-9mfh-25p7.md) | tornado | 2026-11-09 | medium | low | NTFS Alternate Data Stream (ADS) disclosure in StaticFileHandler on Windows |
| [GHSA-pw6j-qg29-8w7f](tornado-ghsa-pw6j-qg29-8w7f.md) | tornado | 2026-06-15 | medium | low | Tornado: CurlAsyncHTTPClient leaks per-request credentials on handle reuse |
| [CVE-2026-116578, GHSA-pw9p-v7r6-gx4p](tornado-cve-2026-116578.md) | tornado | 2026-10-28 | low | low | Tornado: Open redirect in RedirectHandler via protocol-relative URLs |
| [CVE-2026-126347, GHSA-5cjw-f85j-cv6r](tornado-cve-2026-126347.md) | tornado | 2026-11-13 | low | low | Tornado: Open redirect via triple-slash redirect paths |
| [CVE-2026-49854, GHSA-cx3h-4qpv-8hc9](tornado-cve-2026-49854.md) | tornado | 2026-06-12 | low | low | Tornado has out-of-bounds memory access via C extension |
| [GHSA-c6v4-qj2h-f748](tornado-ghsa-c6v4-qj2h-f748.md) | tornado | 2026-10-22 | low | low | Cookie attribute injection via the max_age argument to set_cookie |
| [GHSA-hgp3-38vh-pv72](tornado-ghsa-hgp3-38vh-pv72.md) | tornado | 2026-12-02 | low | low | SimpleAsyncHTTPClient sends a streamed request body, unframed, to the target of… |
| [GHSA-v8g8-cp5j-42fg](tornado-ghsa-v8g8-cp5j-42fg.md) | tornado | 2026-10-22 | low | low | static_url()/get_version() hashes files outside static_path on traversal input |
| [GHSA-wwv5-g3v4-889x](tornado-ghsa-wwv5-g3v4-889x.md) | tornado | 2026-09-01 | low | low | Tornado: Incomplete fix for CVE-2026-35536: cookie attribute injection re-opene… |
| [CVE-2026-141414, GHSA-3964-798m-7ccq](urllib3-cve-2026-141414.md) | urllib3 | 2026-12-15 | high | medium | Denial of service when reading chunked responses with negative chunk sizes |
| [CVE-2026-97689, GHSA-vxq7-64xx-v4gw](urllib3-cve-2026-97689.md) | urllib3 | 2026-09-30 | high | medium | urllib3: HTTPResponse.stream()/read_chunked() buffers an unbounded chunk-size l… |
| [CVE-2026-141412, GHSA-rhw4-jf8v-p749](urllib3-cve-2026-141412.md) | urllib3 | 2026-12-15 | high | low | Sensitive proxy headers disclosed through tunnels in low-level redirects |
| [CVE-2026-141413, GHSA-8qhf-47q9-4g2j](urllib3-cve-2026-141413.md) | urllib3 | 2026-12-15 | high | low | Multi-member gzip streaming can repeat data and exhaust memory |
| [CVE-2026-21441, GHSA-38jv-5279-wg99](urllib3-cve-2026-21441.md) | urllib3 | 2026-01-07 | high | low | Decompression-bomb safeguards bypassed when following HTTP redirects (streaming… |
| [CVE-2026-44431, GHSA-qccp-gfcp-xxvc](urllib3-cve-2026-44431.md) | urllib3 | 2026-05-11 | high | low | urllib3: Sensitive headers forwarded across origins in proxied low-level redire… |
| [CVE-2026-44432, GHSA-mf9v-mfxr-j63j](urllib3-cve-2026-44432.md) | urllib3 | 2026-05-11 | high | low | urllib3: Decompression-bomb safeguards bypassed in parts of the streaming API |
| [CVE-2026-97687, GHSA-8988-9cw3-xx77](urllib3-cve-2026-97687.md) | urllib3 | 2026-09-30 | high | low | urllib3: HTTPS proxy TLS configuration may be ignored or overridden |
| [CVE-2026-141415, GHSA-c576-wqhc-7pm8](urllib3-cve-2026-141415.md) | urllib3 | 2026-12-15 | medium | low | Chunked Brotli streaming with brotlicffi can enter an infinite loop |
| [CVE-2026-97688, GHSA-gh4c-6fx4-qh6g](urllib3-cve-2026-97688.md) | urllib3 | 2026-09-30 | medium | low | urllib3: Chunked Deflate streaming can enter an infinite loop |
| [CVE-2026-44889, GHSA-fh3h-vg37-cc95](webob-cve-2026-44889.md) | webob | 2026-06-04 | medium | medium | WebOb: Location header normalization during redirect leads to open redirect - a… |
| [CVE-2026-54770, GHSA-6hx8-3wjj-gr8g](webob-cve-2026-54770.md) | webob | 2026-08-27 | medium | medium | WebOb: Open redirect in Location header normalization via leading C0 control /… |
| [CVE-2026-102598, GHSA-g6x2-hccm-hh4m](werkzeug-cve-2026-102598.md) | werkzeug | 2026-10-05 | medium | low | Werkzeug safe_join() allows Windows special device names |
| [CVE-2026-21860, GHSA-87hc-h4r5-73f7](werkzeug-cve-2026-21860.md) | werkzeug | 2026-01-08 | medium | low | Werkzeug safe_join() allows Windows special device names with compound extensio… |
| [CVE-2026-27199, GHSA-29vq-49wr-vm6x](werkzeug-cve-2026-27199.md) | werkzeug | 2026-02-19 | medium | low | Werkzeug safe_join() allows Windows special device names |

### JavaScript web stack

771 findings: Next.js, Express, Hono, Fastify, Nuxt, SvelteKit, Astro and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-59731, GHSA-vj59-8hwv-xxmv](astro-cve-2026-59731.md) | Astro | 2026-07-20 | high | high | Astro: Authorization Bypass via Decode Iteration Limit and Rewrite Path Canonic… |
| [CVE-2026-33768, GHSA-mr6q-rp88-fx84](astro-cve-2026-33768.md) | Astro | 2026-03-26 | medium | high | Astro: Unauthenticated Path Override via `x-astro-path` / `x_astro_path` |
| [CVE-2026-84376, GHSA-376h-93r7-7g6f](astro-cve-2026-84376.md) | Astro | 2026-09-08 | medium | high | Astro: Authorization bypass from missing path-segment boundary check when strip… |
| [GHSA-3285-4h5r-3q5x](astro-ghsa-3285-4h5r-3q5x.md) | Astro | 2026-12-02 | medium | high | Authorization bypass in middleware via double-encoded action names |
| [CVE-2026-102984, GHSA-qh8j-hqjv-7m4x](astro-cve-2026-102984.md) | Astro | 2026-09-30 | high | medium | Astro: Malformed port in the Host header can crash the Node adapter |
| [CVE-2026-102983, GHSA-4233-jc72-56c5](astro-cve-2026-102983.md) | Astro | 2026-09-30 | medium | medium | Astro: Netlify Image CDN allowlist bypass enables SSRF |
| [CVE-2026-27729, GHSA-jm64-8m5q-4qh8](astro-cve-2026-27729.md) | Astro | 2026-02-25 | medium | medium | Astro has memory exhaustion DoS due to missing request body size limit in Serve… |
| [CVE-2026-27829, GHSA-cj9f-h6r6-4cx2](astro-cve-2026-27829.md) | Astro | 2026-02-25 | medium | medium | Astro is vulnerable to SSRF due to missing allowlist enforcement in remote imag… |
| [CVE-2026-29772, GHSA-3rmj-9m5h-8fpv](astro-cve-2026-29772.md) | Astro | 2026-03-24 | medium | medium | Astro: Memory exhaustion DoS due to missing request body size limit in Server I… |
| [CVE-2026-41322, GHSA-c57f-mm3j-27q9](astro-cve-2026-41322.md) | Astro | 2026-04-23 | medium | medium | Astro: Cache Poisoning due to incorrect error handling when if-match header is… |
| [CVE-2026-73424, GHSA-x27w-589x-frm2](astro-cve-2026-73424.md) | Astro | 2026-07-20 | medium | medium | Astro: Unauthenticated path override in the @astrojs/vercel ISR function |
| [GHSA-26w7-cxv4-gfx2](astro-ghsa-26w7-cxv4-gfx2.md) | Astro | 2026-09-08 | critical | low | Astro: Remote code execution through AVIF image optimization |
| [CVE-2026-50146, GHSA-8hv8-536x-4wqp](astro-cve-2026-50146.md) | Astro | 2026-06-16 | high | low | Astro: Reflected XSS via unescaped slot name |
| [CVE-2026-54299, GHSA-2pvr-wf23-7pc7](astro-cve-2026-54299.md) | Astro | 2026-06-16 | high | low | Astro: Host header SSRF in prerendered error page fetch |
| [CVE-2026-114128, GHSA-98hj-9722-w3j8](astro-cve-2026-114128.md) | Astro | 2026-10-22 | medium | low | Astro: Reflected/Stored XSS via unescaped <script>/<style> tag content in JSX/M… |
| [CVE-2026-126362, GHSA-f4j9-crrj-867q](astro-cve-2026-126362.md) | Astro | 2026-10-28 | medium | low | Reflected XSS via unescaped slot names in @astrojs/svelte |
| [CVE-2026-126363, GHSA-jmv2-qgxf-f995](astro-cve-2026-126363.md) | Astro | 2026-10-28 | medium | low | Reflected XSS via unescaped slot names in @astrojs/solid-js |
| [CVE-2026-126364, GHSA-r3h5-4585-7x3w](astro-cve-2026-126364.md) | Astro | 2026-11-13 | medium | low | Astro: Image endpoint in @astrojs/node can read files from a case-variant sibli… |
| [CVE-2026-126365, GHSA-ff38-p3qj-4pmf](astro-cve-2026-126365.md) | Astro | 2026-10-28 | medium | low | XSS via unescaped code for unsupported languages in @astrojs/prism |
| [CVE-2026-25545, GHSA-qq67-mvv5-fw3g](astro-cve-2026-25545.md) | Astro | 2026-02-23 | medium | low | Astro has Full-Read SSRF in error rendering via Host: header injection |
| [CVE-2026-41067, GHSA-j687-52p2-xcff](astro-cve-2026-41067.md) | Astro | 2026-04-21 | medium | low | Astro: XSS in define:vars via incomplete </script> tag sanitization |
| [CVE-2026-54298, GHSA-jrpj-wcv7-9fh9](astro-cve-2026-54298.md) | Astro | 2026-06-16 | medium | low | Astro: XSS via Unescaped Attribute Names in Spread Props |
| [CVE-2026-54300, GHSA-529g-xq4f-cw38](astro-cve-2026-54300.md) | Astro | 2026-06-16 | medium | low | @astrojs/netlify broadens Astro image.remotePatterns in Netlify Image CDN config |
| [CVE-2026-59728, GHSA-8j5q-mfj2-5q9q](astro-cve-2026-59728.md) | Astro | 2026-07-15 | medium | low | XML injection in @astrojs/rss via unescaped source and enclosure fields |
| [CVE-2026-59729, GHSA-f48w-9m4c-m7f5](astro-cve-2026-59729.md) | Astro | 2026-07-20 | medium | low | Astro: XSS via unescaped spread attribute names in renderHTMLElement (incomplet… |
| [CVE-2026-73422, GHSA-4g3v-8h47-v7g6](astro-cve-2026-73422.md) | Astro | 2026-07-20 | medium | low | Astro: Reflected XSS via unescaped View Transition animation properties |
| [CVE-2026-73423, GHSA-8mv7-9c27-98vc](astro-cve-2026-73423.md) | Astro | 2026-07-20 | medium | low | Astro: composable `astro/hono` pipeline bypasses `security.checkOrigin` when `m… |
| [GHSA-c335-jqf9-8wmc](astro-ghsa-c335-jqf9-8wmc.md) | Astro | 2026-12-02 | medium | low | Reflected XSS via data URIs with an allow-listed host in the image endpoint |
| [GHSA-m8p5-r7qv-cx4c](astro-ghsa-m8p5-r7qv-cx4c.md) | Astro | 2026-10-12 | medium | low | Full-read SSRF in the default `/_image` endpoint via the same Host header |
| [GHSA-r7x2-725f-h4m9](astro-ghsa-r7x2-725f-h4m9.md) | Astro | 2026-12-02 | medium | low | XSS via unescaped object values in JSX and MDX elements |
| [CVE-2026-114127, GHSA-mpr7-6m5w-76rw](astro-cve-2026-114127.md) | Astro | 2026-10-22 | low | low | Astro: Arbitrary CSS injection in Astro View Transitions |
| [CVE-2026-126361, GHSA-mh32-jxcr-mh9f](astro-cve-2026-126361.md) | Astro | 2026-11-13 | low | low | Astro: XSS via attribute injection in dynamic tag names |
| [CVE-2026-33769, GHSA-g735-7g2w-hh3f](astro-cve-2026-33769.md) | Astro | 2026-03-26 | low | low | Astro: Remote allowlist bypass via unanchored matchPathname wildcard |
| [CVE-2026-41321, GHSA-88gm-j2wx-58h6](astro-cve-2026-41321.md) | Astro | 2026-04-23 | low | low | Cloudflare has SSRF via redirect following through its image-binding-transform… |
| [CVE-2026-45028, GHSA-xr5h-phrj-8vxv](astro-cve-2026-45028.md) | Astro | 2026-05-13 | low | low | Astro: Server island encrypted parameters vulnerable to cross-component replay |
| [CVE-2026-59727, GHSA-7pw4-f3q4-r2p2](astro-cve-2026-59727.md) | Astro | 2026-07-20 | low | low | Astro: Cross-site scripting via unescaped transition:* directive values on hydr… |
| [CVE-2026-59730, GHSA-r557-wffq-wvrc](astro-cve-2026-59730.md) | Astro | 2026-07-20 | low | low | @astrojs/node: Backslash-prefixed paths not recognized as internal by trailing-… |
| [CVE-2026-73425, GHSA-hp3v-mfqw-h74c](astro-cve-2026-73425.md) | Astro | 2026-07-20 | low | low | @astrojs/netlify generates an overly-broad Netlify Image CDN allowlist because… |
| [CVE-2026-73420, GHSA-7rqj-j65f-68wh](authjs-cve-2026-73420.md) | Auth.js / next-auth | 2026-07-23 | critical | high | Auth.js: Email normalizer validates the address before Unicode normalization, a… |
| [CVE-2026-73421, GHSA-8fpg-xm3f-6cx3](authjs-cve-2026-73421.md) | Auth.js / next-auth | 2026-07-23 | critical | high | Auth.js: Configuration errors can cause existence-based auth checks to fail ope… |
| [CVE-2026-73418, GHSA-xmf8-cvqr-rfgj](authjs-cve-2026-73418.md) | Auth.js / next-auth | 2026-07-23 | high | high | Auth.js: getToken() throws an uncaught exception on malformed Bearer authorizat… |
| [CVE-2026-73419, GHSA-x445-f3h2-j279](authjs-cve-2026-73419.md) | Auth.js / next-auth | 2026-07-23 | medium | high | Auth.js: OAuth state, nonce, and PKCE check cookies are not bound to the provid… |
| [CVE-2026-145493](authjs-cve-2026-145493.md) | Auth.js / next-auth | 2026-12-05 | unknown | high | next-auth 4.x withAuth middleware skips session checks for paths that merely st… |
| [CVE-2026-114607, GHSA-965c-763c-88jm](better-auth-cve-2026-114607.md) | Better Auth | 2026-10-27 | critical | high | better-auth: OAuth state can be used as a Magic Link to sign in as another user |
| [CVE-2026-53512, GHSA-pw9m-5jxm-xr6h](better-auth-cve-2026-53512.md) | Better Auth | 2026-07-07 | critical | high | Better Auth: OAuth refresh-token replay via missing client authentication on oi… |
| [CVE-2026-53513, GHSA-5rr4-8452-hf4v](better-auth-cve-2026-53513.md) | Better Auth | 2026-07-07 | critical | high | @better-auth/sso provider registration has server-side request forgery via unva… |
| [CVE-2026-67330, GHSA-rjg6-39jm-rgg4](better-auth-cve-2026-67330.md) | Better Auth | 2026-07-24 | critical | high | @better-auth/scim: account takeover and stale access via SCIM provider-id colli… |
| [CVE-2026-67337, GHSA-xg6x-h9c9-2m83](better-auth-cve-2026-67337.md) | Better Auth | 2026-04-03 | critical | high | Better Auth Has Two-Factor Authentication Bypass via Premature Session Caching… |
| [GHSA-4wq4-2ppv-q3hg](better-auth-ghsa-4wq4-2ppv-q3hg.md) | Better Auth | 2026-11-03 | critical | high | @better-auth/expo: Authorization proxy can sign values it did not issue |
| [CVE-2026-109346, GHSA-q84f-53jg-9ppm](better-auth-cve-2026-109346.md) | Better Auth | 2026-10-27 | high | high | better-auth: Device login approval does not show the requesting client or permi… |
| [CVE-2026-110864, GHSA-r4xp-prcw-77qf](better-auth-cve-2026-110864.md) | Better Auth | 2026-10-27 | high | high | better-auth: OAuth Proxy lets an attacker sign in as another user |
| [CVE-2026-41427, GHSA-xr8f-h2gw-9xh6](better-auth-cve-2026-41427.md) | Better Auth | 2026-04-16 | high | high | OAuth 2.1 Provider: Unprivileged users can register OAuth clients |
| [CVE-2026-45337, GHSA-cq3f-vc6p-68fh](better-auth-cve-2026-45337.md) | Better Auth | 2026-06-04 | high | high | Better Auth: Device authorization approve and deny accept any authenticated ses… |
| [CVE-2026-45364, GHSA-p6v2-xcpg-h6xw](better-auth-cve-2026-45364.md) | Better Auth | 2026-05-15 | high | high | Better Auth: Rate limiter keys IPv6 addresses individually and is bypassable vi… |
| [CVE-2026-53514, GHSA-fmh4-wcc4-5jm3](better-auth-cve-2026-53514.md) | Better Auth | 2026-07-07 | high | high | Better Auth vulnerable to unauthorized invitation acceptance via unverified ema… |
| [CVE-2026-53515, GHSA-gv74-j8m3-fg5f](better-auth-cve-2026-53515.md) | Better Auth | 2026-07-20 | high | high | @better-auth/sso: SSO provider may allow registration for any org member withou… |
| [CVE-2026-53516, GHSA-g38m-r43w-p2q7](better-auth-cve-2026-53516.md) | Better Auth | 2026-07-07 | high | high | Better Auth has an account takeover issue via OAuth auto-link to unverified pre… |
| [CVE-2026-53517, GHSA-392p-2q2v-4372](better-auth-cve-2026-53517.md) | Better Auth | 2026-07-07 | high | high | Better Auth: OAuth refresh-token rotation forks the token family on concurrent… |
| [CVE-2026-53518, GHSA-7w99-5wm4-3g79](better-auth-cve-2026-53518.md) | Better Auth | 2026-07-07 | high | high | @better-auth/oauth-provider's OAuth authorization-code grant allows concurrent… |
| [CVE-2026-67327, GHSA-qq9h-g4jm-xgf3](better-auth-cve-2026-67327.md) | Better Auth | 2026-07-24 | high | high | Better Auth: Account takeover via pre-account hijacking on magic-link and email… |
| [CVE-2026-67329, GHSA-h3rm-78g3-j7cp](better-auth-cve-2026-67329.md) | Better Auth | 2026-07-24 | high | high | @better-auth/stripe: cross-organization billing tampering in organization subsc… |
| [CVE-2026-67331, GHSA-j8v8-g9cx-5qf4](better-auth-cve-2026-67331.md) | Better Auth | 2026-07-07 | high | high | @better-auth/scim: Account/provider takeover via missing owner binding on non-o… |
| [CVE-2026-67333, GHSA-86j7-9j95-vpqj](better-auth-cve-2026-67333.md) | Better Auth | 2026-07-07 | high | high | Better Auth has stored XSS in the auth-server origin via javascript: redirect_u… |
| [CVE-2026-67336, GHSA-9h47-pqcx-hjr4](better-auth-cve-2026-67336.md) | Better Auth | 2026-07-07 | high | high | Better Auth has insecure cryptographic defaults in oidcProvider: alg=none adver… |
| [GHSA-8c5h-wx78-2cfg](better-auth-ghsa-8c5h-wx78-2cfg.md) | Better Auth | 2026-08-11 | high | high | @better-auth/sso: Unproven domain claims can allow account takeover or organiza… |
| [GHSA-9p5w-h4pr-fcrc](better-auth-ghsa-9p5w-h4pr-fcrc.md) | Better Auth | 2026-11-03 | high | high | @better-auth/electron: Desktop sign-in can return the server secret and skip tw… |
| [GHSA-mx9r-x6ww-qjw9](better-auth-ghsa-mx9r-x6ww-qjw9.md) | Better Auth | 2026-09-29 | high | high | @better-auth/sso: Personal SSO providers can sign in as another provider's users |
| [GHSA-prpr-5gj3-qqhg](better-auth-ghsa-prpr-5gj3-qqhg.md) | Better Auth | 2026-06-26 | high | high | @better-auth/sso: Four SSO flaws let an attacker sign in as another user |
| [GHSA-q747-mqgr-4gh7](better-auth-ghsa-q747-mqgr-4gh7.md) | Better Auth | 2026-11-03 | high | high | better-auth: Phone numbers can be claimed before they are verified |
| [CVE-2026-67332, GHSA-p2fr-6hmx-4528](better-auth-cve-2026-67332.md) | Better Auth | 2026-07-07 | medium | high | @better-auth/oauth-provider may provide access tokens for unauthorized audience… |
| [CVE-2026-67335, GHSA-wxw3-q3m9-c3jr](better-auth-cve-2026-67335.md) | Better Auth | 2026-05-15 | medium | high | Better Auth: OAuth callback accepts mismatched `state` when cookie-backed state… |
| [GHSA-2f9c-7xj7-gh55](better-auth-ghsa-2f9c-7xj7-gh55.md) | Better Auth | 2026-11-03 | medium | high | better-auth: Email OTP attempt limit can be raced and codes are loosely bound t… |
| [GHSA-9hm7-xhfp-cx58](better-auth-ghsa-9hm7-xhfp-cx58.md) | Better Auth | 2026-11-03 | medium | high | better-auth: OAuth sign-in can treat an unverified provider email as verified |
| [GHSA-fvxx-76fc-893x](better-auth-ghsa-fvxx-76fc-893x.md) | Better Auth | 2026-11-03 | medium | high | better-auth: Revoked sessions can stay valid with secondary storage or the cook… |
| [GHSA-g95c-wqvr-8c3j](better-auth-ghsa-g95c-wqvr-8c3j.md) | Better Auth | 2026-11-03 | medium | high | better-auth: Admin roles with user:update can change another user's phone number |
| [GHSA-hwq2-v29r-p69r](better-auth-ghsa-hwq2-v29r-p69r.md) | Better Auth | 2026-11-03 | medium | high | better-auth: Email-change links stay valid after the address changes hands |
| [CVE-2026-67334, GHSA-2vg6-77g8-24mp](better-auth-cve-2026-67334.md) | Better Auth | 2026-07-07 | low | high | Better Auth: Stale sessions persist after user deletion across admin, anonymous… |
| [GHSA-c85h-5mrr-mgx4](better-auth-ghsa-c85h-5mrr-mgx4.md) | Better Auth | 2026-11-03 | medium | medium | better-auth: Organization admins can invite an owner with a padded role name |
| [GHSA-x8j7-xh58-rv6x](better-auth-ghsa-x8j7-xh58-rv6x.md) | Better Auth | 2026-11-03 | medium | medium | @better-auth/stripe: Billing actions can target another customer's Stripe accou… |
| [CVE-2026-110861, GHSA-44jh-23m7-hpcf](better-auth-cve-2026-110861.md) | Better Auth | 2026-10-27 | low | medium | @better-auth/drizzle-adapter: Concurrent requests can exceed rate limits on Pos… |
| [GHSA-gv75-j3v8-3crm](better-auth-ghsa-gv75-j3v8-3crm.md) | Better Auth | 2026-11-03 | low | medium | @better-auth/passkey: Passkey verification does not enforce origin or user veri… |
| [GHSA-48c2-w96j-mv3m](better-auth-ghsa-48c2-w96j-mv3m.md) | Better Auth | 2026-11-03 | medium | low | @better-auth/kysely-adapter: MySQL serial IDs can return another request's reco… |
| [CVE-2026-111497, GHSA-663w-cv8g-jj2p](bun-cve-2026-111497.md) | Bun | 2026-10-23 | high | medium | Bundled brotli decoder has an out-of-bounds write (CVE-2026-111497) |
| [GHSA-26q8-h657-pf84](bun-ghsa-26q8-h657-pf84.md) | Bun | 2026-10-23 | high | medium | Bundled root certificates trust compromised eMudhra (emSign) intermediate CAs |
| [GHSA-cf8x-9m69-3gg3](bun-ghsa-cf8x-9m69-3gg3.md) | Bun | 2026-10-24 | high | medium | HTTP/3 QPACK amplification allows remote memory exhaustion and CPU stall |
| [GHSA-p268-p2w7-qr8x](bun-ghsa-p268-p2w7-qr8x.md) | Bun | 2026-11-19 | high | medium | Bundled LSQUIC has a use-after-free in HTTP/3 header decoding |
| [CVE-2026-41248, GHSA-vqx2-fgx2-5wq9](clerk-cve-2026-41248.md) | Clerk SDKs | 2026-04-16 | critical | high | Official Clerk JavaScript SDKs: Middleware-based route protection bypass |
| [CVE-2026-42349, GHSA-w24r-5266-9c3c](clerk-cve-2026-42349.md) | Clerk SDKs | 2026-04-30 | high | high | Clerk has an authorization bypass when combining organization, billing, or reve… |
| [GHSA-wpqf-h9rq-rg73](clerk-ghsa-wpqf-h9rq-rg73.md) | Clerk SDKs | 2026-11-12 | medium | high | @clerk/backend: OIDC ID tokens accepted as session tokens |
| [CVE-2026-34076, GHSA-gjxx-92w9-8v8f](clerk-cve-2026-34076.md) | Clerk SDKs | 2026-03-27 | high | medium | Clerk: SSRF in the opt-in clerkFrontendApiProxy feature may leak secret keys to… |
| [GHSA-5jgj-4vhf-8v76](clerk-ghsa-5jgj-4vhf-8v76.md) | Clerk SDKs | 2026-11-18 | high | low | @clerk/astro XSS through script insertion in attribute values (SDK-169) |
| [CHECKPOINT-2026-WORKERD (no CVEs assigned)](workerd-checkpoint-2026-workerd.md) | Cloudflare Workers runtime (workerd) | 2026-08-07 | critical | low | Use-after-frees in node:zlib and HTMLRewriter, URLPattern OOB reads and a Durab… |
| [CVE-2026-0933, GHSA-36p8-mvp6-cv38](cloudflare-wrangler-cve-2026-0933.md) | Cloudflare Wrangler | 2026-01-21 | high | low | Wrangler affected by OS Command Injection in `wrangler pages deploy` |
| [CVE-2026-44726, GHSA-chqv-56wv-7564](deno-cve-2026-44726.md) | Deno | 2026-05-27 | high | medium | TLS retry copies stale upgrade hook, risking plaintext traffic |
| [CVE-2026-55517, GHSA-x2qc-cmh9-f4hf](deno-cve-2026-55517.md) | Deno | 2026-06-17 | medium | medium | Denial of service via non-ASCII bytes in WebSocket response headers |
| [CVE-2026-22863, GHSA-5379-f5hf-w38v](deno-cve-2026-22863.md) | Deno | 2026-01-15 | critical | low | `node:crypto` doesn't finalize cipher |
| [CVE-2026-22864, GHSA-m3c4-prhw-mrx6](deno-cve-2026-22864.md) | Deno | 2026-01-15 | high | low | Incomplete fix for command-injection prevention on Windows — case-insensitive e… |
| [CVE-2026-27190, GHSA-hmh4-3xvx-q5hr](deno-cve-2026-27190.md) | Deno | 2026-02-19 | high | low | Command Injection via Incomplete shell metacharacter blocklist in `node:child_p… |
| [CVE-2026-32260, GHSA-4c96-w8v2-p28j](deno-cve-2026-32260.md) | Deno | 2026-03-12 | high | low | Command Injection via incomplete shell metacharacter blocklist in node:child_pr… |
| [CVE-2026-49401, GHSA-8xpq-cjcf-3wh9](deno-cve-2026-49401.md) | Deno | 2026-05-27 | high | low | Deno Permission Bypass via Unicode Normalization Mismatch on macOS (APFS) |
| [CVE-2026-49402, GHSA-7xh3-mhg9-jcw8](deno-cve-2026-49402.md) | Deno | 2026-05-27 | high | low | Command Injection via spawnSync & spawn on Windows |
| [CVE-2026-49440, GHSA-9xg4-qhm4-g43w](deno-cve-2026-49440.md) | Deno | 2026-05-27 | high | low | Miller-Rabin Primality Test Allows Zero Rounds |
| [CVE-2026-49406, GHSA-968w-xfqw-vp9q](deno-cve-2026-49406.md) | Deno | 2026-05-27 | medium | low | BYONM module resolution allows `package.json` main path traversal to bypass `--… |
| [CVE-2026-49411, GHSA-v8fw-85r8-5m23](deno-cve-2026-49411.md) | Deno | 2026-05-27 | medium | low | Deno Node TCPWrap numeric hostname aliases bypass --deny-net resolved-IP deny c… |
| [CVE-2026-49859, GHSA-cpgj-f7g3-2pp2](deno-cve-2026-49859.md) | Deno | 2026-05-27 | medium | low | `fetch()` API sandbox bypass via missing DNS resolution check |
| [CVE-2026-49860, GHSA-83pc-3rw9-qpwj](deno-cve-2026-49860.md) | Deno | 2026-05-27 | medium | low | WebSocket API sandbox bypass via missing post-DNS check |
| [CVE-2026-49983, GHSA-4c8g-jvcx-v4hv](deno-cve-2026-49983.md) | Deno | 2026-05-27 | medium | low | process.loadEnvFile() bypasses env permission checks and mutates process.env wi… |
| [CVE-2026-92708, GHSA-j22f-vq7h-c4qm](devalue-cve-2026-92708.md) | devalue (SvelteKit serializer) | 2026-10-01 | high | medium | devalue: `stringify`/`uneval` serialize shared memory |
| [CVE-2026-123562, GHSA-x5rw-q4pp-hg5g](devalue-cve-2026-123562.md) | devalue (SvelteKit serializer) | 2026-10-01 | high | low | devalue: stringifyAsync can cause an unhandled rejection despite a caught retur… |
| [CVE-2026-123563, GHSA-r9w8-h9r3-54w4](devalue-cve-2026-123563.md) | devalue (SvelteKit serializer) | 2026-10-01 | high | low | devalue: Custom ArrayBuffer revivers can bypass typed-array allocation validati… |
| [CVE-2026-123565, GHSA-mcm9-63f2-9j32](devalue-cve-2026-123565.md) | devalue (SvelteKit serializer) | 2026-10-01 | high | low | devalue: Repeated primitive strings cause quadratic expansion in uneval |
| [CVE-2026-22774, GHSA-vw5p-8cq8-m7mv](devalue-cve-2026-22774.md) | devalue (SvelteKit serializer) | 2026-01-15 | high | low | Devalue is vulnerable to denial of service due to memory exhaustion in devalue.… |
| [CVE-2026-22775, GHSA-g2pg-6438-jwpf](devalue-cve-2026-22775.md) | devalue (SvelteKit serializer) | 2026-01-15 | high | low | devalue vulnerable to denial of service due to memory/CPU exhaustion in devalue… |
| [CVE-2026-42570, GHSA-77vg-94rm-hx3p](devalue-cve-2026-42570.md) | devalue (SvelteKit serializer) | 2026-05-14 | high | low | Svelte devalue: DoS via sparse array deserialization |
| [CVE-2026-123561, GHSA-4q55-j62x-fr9h](devalue-cve-2026-123561.md) | devalue (SvelteKit serializer) | 2026-10-01 | medium | low | devalue: Malformed null-prototype object keys bypass __proto__ rejection via pr… |
| [CVE-2026-123566, GHSA-hx4r-w6wj-j8fg](devalue-cve-2026-123566.md) | devalue (SvelteKit serializer) | 2026-10-01 | medium | low | devalue: Residual sparse-array CPU amplification in uneval |
| [CVE-2026-30226, GHSA-cfw5-2vxh-hr84](devalue-cve-2026-30226.md) | devalue (SvelteKit serializer) | 2026-03-12 | medium | low | devalue has prototype pollution in devalue.parse and devalue.unflatten |
| [CVE-2026-81176, GHSA-9rgm-9g3h-6x36](devalue-cve-2026-81176.md) | devalue (SvelteKit serializer) | 2026-09-17 | medium | low | Svelte devalue: DoS via malformed input |
| [CVE-2026-123564, GHSA-wf3x-273g-mvxv](devalue-cve-2026-123564.md) | devalue (SvelteKit serializer) | 2026-10-01 | low | low | devalue: Sparse arrays emitted by uneval cause eager allocation when evaluated |
| [CVE-2026-123567, GHSA-mwv9-gp5h-frr4](devalue-cve-2026-123567.md) | devalue (SvelteKit serializer) | 2026-03-12 | low | low | Sveltejs devalue's `devalue.parse` and `devalue.unflatten` emit objects with `_… |
| [CVE-2026-123568, GHSA-8qm3-746x-r74r](devalue-cve-2026-123568.md) | devalue (SvelteKit serializer) | 2026-02-19 | low | low | devalue `uneval`ed code can create objects with polluted prototypes when `eval`… |
| [CVE-2026-123569, GHSA-33hq-fvwr-56pm](devalue-cve-2026-123569.md) | devalue (SvelteKit serializer) | 2026-02-19 | low | low | devalue affected by CPU and memory amplification from sparse arrays |
| [GHSA-mx4m-hmpr-4w39](elysia-ghsa-mx4m-hmpr-4w39.md) | Elysia | 2026-11-24 | high | high | Bun native static routes bypass onRequest authorization and route schema valida… |
| [GHSA-wc83-j7p2-6rv9](elysia-ghsa-wc83-j7p2-6rv9.md) | Elysia | 2026-11-24 | high | high | Hooks are skipped for a route registered with `mount()` when `aot` is false, so… |
| [GHSA-pxh4-839p-c8c8](elysia-ghsa-pxh4-839p-c8c8.md) | Elysia | 2026-11-24 | medium | high | Dynamic route params can smuggle a literal '/' via percent-encoding, enabling d… |
| [GHSA-mmpm-xfx6-v8p7](elysia-ghsa-mmpm-xfx6-v8p7.md) | Elysia | 2026-11-24 | low | high | Unauthenticated request-data prototype hijack in compiled route handlers (conte… |
| [GHSA-7f78-4837-6rc4](elysia-ghsa-7f78-4837-6rc4.md) | Elysia | 2026-11-24 | critical | medium | WebSocket validation auth bypass for asynchronous Standard Schema validators |
| [GHSA-2p5p-r4r9-f9jm](elysia-ghsa-2p5p-r4r9-f9jm.md) | Elysia | 2026-11-24 | high | medium | Dynamic mode fails open for Standard Schema validation results |
| [GHSA-878j-w97q-ggw5](elysia-ghsa-878j-w97q-ggw5.md) | Elysia | 2026-11-24 | high | medium | BunAdapter.ws: asynchronous Standard Schema validation is bypassed for WebSocke… |
| [GHSA-h497-rjj5-w9xr](elysia-ghsa-h497-rjj5-w9xr.md) | Elysia | 2026-11-24 | high | medium | Unauthenticated DoS via unbounded FormData array index (sparse-array allocation… |
| [GHSA-xj99-v483-474c](elysia-ghsa-xj99-v483-474c.md) | Elysia | 2026-11-24 | high | medium | Multipart parser: unbounded bracket indices enable sparse-array denial of servi… |
| [GHSA-3xqr-x7wh-2j94](elysia-ghsa-3xqr-x7wh-2j94.md) | Elysia | 2026-11-24 | medium | medium | Cookie config of a mounted plugin is dropped, so its signed cookies are no long… |
| [GHSA-6wqq-f7gp-pcm7](elysia-ghsa-6wqq-f7gp-pcm7.md) | Elysia | 2026-11-24 | medium | medium | Unauthenticated DoS via unbounded nested-key depth in FormData parser (JSON.str… |
| [GHSA-99h3-78f3-ggfr](elysia-ghsa-99h3-78f3-ggfr.md) | Elysia | 2026-11-24 | medium | medium | Deeply nested JSON body makes ValidationError's JSON.stringify block the event… |
| [GHSA-ghvf-2m42-wm6j](elysia-ghsa-ghvf-2m42-wm6j.md) | Elysia | 2026-11-24 | medium | medium | Signed-Cookie HMAC Verification Silently Falls Back to Non-Constant-Time Compar… |
| [GHSA-49jc-gq6m-2p59](elysia-ghsa-49jc-gq6m-2p59.md) | Elysia | 2026-11-24 | critical | low | Route `path` injected unescaped into `new Function()`-compiled source (RCE + Do… |
| [GHSA-7jpf-w5v7-43vw](elysia-ghsa-7jpf-w5v7-43vw.md) | Elysia | 2026-11-24 | critical | low | Code injection in `t.File` validation lets an attacker-controlled form field na… |
| [GHSA-8m2q-mx4w-gx5x](elysia-ghsa-8m2q-mx4w-gx5x.md) | Elysia | 2026-11-24 | critical | low | fileType AOT path missed in the GHSA-gmm9 fix |
| [GHSA-952m-m7x7-mg46](elysia-ghsa-952m-m7x7-mg46.md) | Elysia | 2026-11-24 | critical | low | Unauthenticated RCE via t.File schema property-name codegen |
| [GHSA-g7gw-g6xr-hc3w](elysia-ghsa-g7gw-g6xr-hc3w.md) | Elysia | 2026-11-24 | critical | low | schema property names still reach generated code unescaped via exact-mirror (RC… |
| [GHSA-gmm9-qwx3-2m3h](elysia-ghsa-gmm9-qwx3-2m3h.md) | Elysia | 2026-09-01 | critical | low | Remote Code Execution via Unescaped Schema Defaults and Property Names |
| [GHSA-mmpg-3m88-65rj](elysia-ghsa-mmpg-3m88-65rj.md) | Elysia | 2026-11-24 | critical | low | Remote Code Execution via unescaped route path in the static-route switch dispa… |
| [CVE-2026-30837, GHSA-f45g-68q3-5w8x](elysia-cve-2026-30837.md) | Elysia | 2026-03-10 | high | low | Elysia has a string URL format ReDoS |
| [CVE-2026-56669, GHSA-9643-4qgh-g8mx](elysia-cve-2026-56669.md) | Elysia | 2026-09-23 | high | low | elysia has Inefficient Algorithmic Complexity and Interpretation Conflict |
| [GHSA-46qc-v7pw-4j7j](elysia-ghsa-46qc-v7pw-4j7j.md) | Elysia | 2026-10-11 | high | low | Unbounded validation-error enumeration in Elysia allows unauthenticated Denial… |
| [GHSA-9rcf-wx52-g3qx](elysia-ghsa-9rcf-wx52-g3qx.md) | Elysia | 2026-11-24 | high | low | JIT TypeBox Boolean cookie transform is not written back to the CookieJar |
| [GHSA-hrhv-3p8p-5744](elysia-ghsa-hrhv-3p8p-5744.md) | Elysia | 2026-11-24 | high | low | Denial of Service via Unbounded Array Index in multipart/form-data Field Names |
| [GHSA-wfrv-2qh2-qjg3](elysia-ghsa-wfrv-2qh2-qjg3.md) | Elysia | 2026-11-24 | high | low | route-path template injection is code execution |
| [CVE-2026-31865, GHSA-8hq9-phh3-p2wp](elysia-cve-2026-31865.md) | Elysia | 2026-03-17 | medium | low | Elysia Cookie Value Prototype Pollution |
| [GHSA-2458-2qvh-2p36](elysia-ghsa-2458-2qvh-2p36.md) | Elysia | 2026-11-24 | medium | low | SSE frame injection via unsanitized newlines in sse() payload |
| [GHSA-297c-f888-3xh9](elysia-ghsa-297c-f888-3xh9.md) | Elysia | 2026-11-24 | medium | low | SSE event injection through unsanitized data and control fields in `sse()` |
| [GHSA-29vh-32ww-hrmg](elysia-ghsa-29vh-32ww-hrmg.md) | Elysia | 2026-11-24 | medium | low | Published npm package ships CLAUDE.md/AGENTS.md/AI_POLICY.md containing a promp… |
| [GHSA-3mvx-9fjx-ggrv](elysia-ghsa-3mvx-9fjx-ggrv.md) | Elysia | 2026-11-24 | medium | low | Dynamic signed BooleanString cookie type confusion can invert authorization dec… |
| [GHSA-jvp4-v264-6m79](elysia-ghsa-jvp4-v264-6m79.md) | Elysia | 2026-11-24 | medium | low | tee() charges a flat 64 bytes per object chunk, so the 4 MiB stream backpressur… |
| [GHSA-w2mg-29g9-g8pq](elysia-ghsa-w2mg-29g9-g8pq.md) | Elysia | 2026-11-24 | low | low | Schema default silently skipped for any property named after an Object.prototyp… |
| [CVE-2026-12590, GHSA-v422-hmwv-36x6](body-parser-cve-2026-12590.md) | Express ecosystem (body-parser) | 2026-07-20 | low | medium | body-parser vulnerable to denial of service when invalid limit value silently d… |
| [CVE-2026-111181, GHSA-27r3-jxmh-p828](body-parser-cve-2026-111181.md) | Express ecosystem (body-parser) | 2026-10-23 | high | low | body-parser vulnerable to Denial of Service via trailing bytes after a compress… |
| [CVE-2026-87776, GHSA-vc2v-76pw-4v95](compression-cve-2026-87776.md) | Express ecosystem (compression) | 2026-10-05 | high | low | compression vulnerable to Denial of Service via memory leak on premature respon… |
| [CVE-2026-113872, GHSA-q7qp-rjg7-q26m](multer-cve-2026-113872.md) | Express ecosystem (multer) | 2026-10-23 | high | low | multer vulnerable to Denial of Service via a pending asynchronous fileFilter af… |
| [CVE-2026-2359, GHSA-v52c-386h-88mc](multer-cve-2026-2359.md) | Express ecosystem (multer) | 2026-03-01 | high | low | Multer vulnerable to Denial of Service via resource exhaustion |
| [CVE-2026-3304, GHSA-xf7r-hgr6-v32p](multer-cve-2026-3304.md) | Express ecosystem (multer) | 2026-03-01 | high | low | Multer vulnerable to Denial of Service via incomplete cleanup |
| [CVE-2026-3520, GHSA-5528-5vmv-3xc2](multer-cve-2026-3520.md) | Express ecosystem (multer) | 2026-03-05 | high | low | Multer Vulnerable to Denial of Service via Uncontrolled Recursion |
| [CVE-2026-5079, GHSA-72gw-mp4g-v24j](multer-cve-2026-5079.md) | Express ecosystem (multer) | 2026-06-17 | high | low | Multer vulnerable to Denial of Service via deeply nested field names |
| [CVE-2026-77037, GHSA-qfvm-cv95-jqjf](multer-cve-2026-77037.md) | Express ecosystem (multer) | 2026-09-08 | high | low | multer vulnerable to Denial of Service via file descriptor leak on aborted uplo… |
| [CVE-2026-77078, GHSA-wc9g-mqfw-jrwm](multer-cve-2026-77078.md) | Express ecosystem (multer) | 2026-09-08 | high | low | multer vulnerable to Denial of Service via crafted multipart field names |
| [CVE-2026-82333, GHSA-535w-7cp7-47q4](multer-cve-2026-82333.md) | Express ecosystem (multer) | 2026-09-08 | high | low | multer vulnerable to Denial of Service via oversized array index in field names |
| [CVE-2026-5038, GHSA-3p4h-7m6x-2hcm](multer-cve-2026-5038.md) | Express ecosystem (multer) | 2026-06-17 | medium | low | Multer vulnerable to Denial of Service via incomplete cleanup of aborted uploads |
| [CVE-2026-88932, GHSA-3pph-fpjx-jg34](multer-cve-2026-88932.md) | Express ecosystem (multer) | 2026-09-28 | medium | low | multer vulnerable to Denial of Service via orphaned disk writes on aborted uplo… |
| [CVE-2026-77063, GHSA-qvfw-j98x-7q72](multer-cve-2026-77063.md) | Express ecosystem (multer) | 2026-09-08 | low | low | multer vulnerable to file size limit bypass via async fileFilter race condition |
| [CVE-2026-8159, GHSA-65x3-rw7q-gx94](multiparty-cve-2026-8159.md) | Express ecosystem (multiparty) | 2026-05-18 | high | medium | multiparty vulnerable to ReDoS via filename parsing |
| [CVE-2026-8162, GHSA-xh3c-6gcq-g4rv](multiparty-cve-2026-8162.md) | Express ecosystem (multiparty) | 2026-05-18 | high | medium | multiparty vulnerable to Denial of Service via Uncaught Exception in filename*… |
| [CVE-2026-8161, GHSA-qxch-whhj-8956](multiparty-cve-2026-8161.md) | Express ecosystem (multiparty) | 2026-05-18 | high | low | multiparty: Denial of Service via Prototype Pollution leads to Uncaught Excepti… |
| [CVE-2026-4867, GHSA-37ch-88jc-xwx2](path-to-regexp-cve-2026-4867.md) | Express ecosystem (path-to-regexp) | 2026-03-27 | high | low | path-to-regexp vulnerable to Regular Expression Denial of Service via multiple… |
| [CVE-2026-4926, GHSA-j3q9-mxjg-w52f](path-to-regexp-cve-2026-4926.md) | Express ecosystem (path-to-regexp) | 2026-03-27 | high | low | path-to-regexp vulnerable to Denial of Service via sequential optional groups |
| [CVE-2026-4923, GHSA-27v5-c462-wpq7](path-to-regexp-cve-2026-4923.md) | Express ecosystem (path-to-regexp) | 2026-03-27 | medium | low | path-to-regexp vulnerable to Regular Expression Denial of Service via multiple… |
| [CVE-2026-90711, GHSA-jqcg-44mw-7w3h](proxy-addr-cve-2026-90711.md) | Express ecosystem (proxy-addr) | 2026-10-05 | critical | high | proxy-addr vulnerable to IP spoofing via IPv4-mapped IPv6 trust subnet |
| [CVE-2026-110816, GHSA-6pq8-jhm2-2vcw](qs-cve-2026-110816.md) | Express ecosystem (qs) | 2026-10-27 | medium | low | qs : qs.stringify with arrayFormat 'comma' throws an uncaught TypeError on arra… |
| [CVE-2026-82417, GHSA-4mjr-xmp4-gh2g](qs-cve-2026-82417.md) | Express ecosystem (qs) | 2026-09-02 | medium | low | qs: Denial of Service via Attacker Controlled isBuffer |
| [CVE-2026-82562, GHSA-x5fp-wj9c-mxmx](qs-cve-2026-82562.md) | Express ecosystem (qs) | 2026-09-02 | medium | low | qs array-limit bypass via bracket-key comma parsing |
| [CVE-2026-8723, GHSA-q8mj-m7cp-5q26](qs-cve-2026-8723.md) | Express ecosystem (qs) | 2026-05-22 | medium | low | qs has a remotely triggerable DoS: qs.stringify crashes with TypeError on null/… |
| [CVE-2026-110910, GHSA-w4cr-vjpx-p82q](qs-cve-2026-110910.md) | Express ecosystem (qs) | 2026-10-27 | low | low | qs.stringify with allowEmptyArrays does not encode the keys of empty arrays, al… |
| [CVE-2026-2391, GHSA-w7fw-mjwx-w883](qs-cve-2026-2391.md) | Express ecosystem (qs) | 2026-02-12 | low | low | qs's arrayLimit bypass in comma parsing allows denial of service |
| [CVE-2026-133326, GHSA-xf8g-mcp2-r5vm](fastify-cve-2026-133326.md) | Fastify | 2026-12-11 | high | high | fastify vulnerable to authentication bypass via an early client disconnect duri… |
| [CVE-2026-76169, GHSA-p68q-wchp-6fh7](fastify-cve-2026-76169.md) | Fastify | 2026-09-30 | high | high | fastify vulnerable to authentication bypass via malformed URLs reaching encapsu… |
| [CVE-2026-84504, GHSA-667r-xxjv-c9mm](fastify-cve-2026-84504.md) | Fastify | 2026-09-30 | high | high | fastify vulnerable to request body replacement via an async validation result c… |
| [CVE-2026-16732, GHSA-3m5p-2c4r-xxw2](fastify-cve-2026-16732.md) | Fastify | 2026-09-02 | medium | high | fastify vulnerable to X-Forwarded-* spoofing under trustProxy hop-count |
| [CVE-2026-3635, GHSA-444r-cwp2-x5xf](fastify-cve-2026-3635.md) | Fastify | 2026-03-25 | medium | high | fastify: request.protocol and request.host Spoofable via X-Forwarded-Proto/Host… |
| [CVE-2026-135218, GHSA-5jx6-q7gq-p2vm](fastify-cve-2026-135218.md) | Fastify | 2026-12-11 | high | medium | fastify vulnerable to Denial of Service via memory amplification from tiny requ… |
| [CVE-2026-154395, GHSA-7qrp-hgc9-5878](fastify-cve-2026-154395.md) | Fastify | 2026-12-16 | high | medium | fastify vulnerable to Denial of Service via stream payloads leaked after an HTT… |
| [CVE-2026-25223, GHSA-jx2c-rxcm-jvmq](fastify-cve-2026-25223.md) | Fastify | 2026-02-02 | high | medium | Fastify's Content-Type header tab character allows body validation bypass |
| [CVE-2026-33806, GHSA-247c-9743-5963](fastify-cve-2026-33806.md) | Fastify | 2026-04-15 | high | medium | Fastify has a Body Schema Validation Bypass via Leading Space in Content-Type H… |
| [CVE-2026-84428, GHSA-9q9j-q6p8-xq58](fastify-cve-2026-84428.md) | Fastify | 2026-09-30 | high | medium | fastify vulnerable to header validation bypass via incomplete schema case norma… |
| [CVE-2026-84469, GHSA-hwr6-493r-vm6h](fastify-cve-2026-84469.md) | Fastify | 2026-09-30 | high | medium | fastify vulnerable to request validation bypass via skipped boolean false schem… |
| [CVE-2026-120216, GHSA-3qgw-9275-xf8w](fastify-cve-2026-120216.md) | Fastify | 2026-11-02 | medium | medium | fastify vulnerable to Denial of Service via uncaught exception on handlerTimeou… |
| [CVE-2026-147697, GHSA-fqjj-x8w6-f5vq](fastify-cve-2026-147697.md) | Fastify | 2026-12-11 | medium | medium | fastify vulnerable to Denial of Service via uncaught exceptions on handlerTimeo… |
| [CVE-2026-147708, GHSA-5qj4-j8jg-phhx](fastify-cve-2026-147708.md) | Fastify | 2026-12-11 | medium | medium | fastify vulnerable to header validation bypass via header schemas with a regist… |
| [CVE-2026-18504, GHSA-w2qp-rph6-63g4](fastify-cve-2026-18504.md) | Fastify | 2026-09-02 | medium | medium | fastify vulnerable to schema validation bypass via root primitive coercion mism… |
| [CVE-2026-92081, GHSA-4mh8-r7rc-xpvc](fastify-cve-2026-92081.md) | Fastify | 2026-09-30 | medium | medium | fastify vulnerable to Denial of Service via unhandled exception on HTTP/2 trail… |
| [CVE-2026-107832, GHSA-389g-gv7q-r4x8](fastify-cve-2026-107832.md) | Fastify | 2026-10-22 | low | medium | fastify is vulnerable to header validation bypass via case-sensitive propertyNa… |
| [CVE-2026-3419, GHSA-573f-x89g-hqp9](fastify-cve-2026-3419.md) | Fastify | 2026-03-05 | medium | low | Fastify's Missing End Anchor in 'subtypeNameReg' Allows Malformed Content-Types… |
| [CVE-2026-25224, GHSA-mrq3-vjjr-p77c](fastify-cve-2026-25224.md) | Fastify | 2026-02-02 | low | low | Fastify Vulnerable to DoS via Unbounded Memory Allocation in sendWebStream |
| [CVE-2026-120215, GHSA-8c3j-mm64-257c](fastify-cors-cve-2026-120215.md) | Fastify (@fastify/cors) | 2026-11-02 | low | medium | @fastify/cors vulnerable to Denial of Service on a CORS preflight with the onSe… |
| [CVE-2026-112362, GHSA-6h42-57hq-9746](fastify-express-cve-2026-112362.md) | Fastify (@fastify/express) | 2026-10-27 | critical | high | @fastify/express vulnerable to path-scoped middleware bypass via absolute-form… |
| [CVE-2026-124626, GHSA-662w-h4p6-jq4p](fastify-express-cve-2026-124626.md) | Fastify (@fastify/express) | 2026-11-20 | critical | high | @fastify/express vulnerable to middleware bypass via empty route parameters and… |
| [CVE-2026-129504, GHSA-f44m-4qwg-5587](fastify-express-cve-2026-129504.md) | Fastify (@fastify/express) | 2026-11-20 | critical | high | @fastify/express vulnerable to path-scoped middleware bypass via prefix and mou… |
| [CVE-2026-133120, GHSA-w877-hjcp-88rc](fastify-express-cve-2026-133120.md) | Fastify (@fastify/express) | 2026-11-20 | critical | high | @fastify/express vulnerable to path-scoped middleware bypass via request URL de… |
| [CVE-2026-133867, GHSA-84w6-xrf3-f8q8](fastify-express-cve-2026-133867.md) | Fastify (@fastify/express) | 2026-11-20 | critical | high | @fastify/express vulnerable to middleware bypass via RegExp mount paths under p… |
| [CVE-2026-135279, GHSA-f9qf-hfc5-7xpj](fastify-express-cve-2026-135279.md) | Fastify (@fastify/express) | 2026-11-26 | critical | high | @fastify/express vulnerable to middleware bypass via empty route parameters in… |
| [CVE-2026-33807, GHSA-hrwm-hgmj-7p9c](fastify-express-cve-2026-33807.md) | Fastify (@fastify/express) | 2026-04-16 | critical | high | @fastify/express's middleware path doubling causes authentication bypass in chi… |
| [CVE-2026-33808, GHSA-6hw5-45gm-fj88](fastify-express-cve-2026-33808.md) | Fastify (@fastify/express) | 2026-04-16 | critical | high | @fastify/express has a middleware authentication bypass via URL normalization g… |
| [CVE-2026-6556, GHSA-3wf5-7852-vcfq](fastify-express-cve-2026-6556.md) | Fastify (@fastify/express) | 2026-06-29 | critical | high | @fastify/express vulnerable to middleware bypass via non-string mount paths in… |
| [CVE-2026-129850, GHSA-6rmc-f24g-hmp6](fastify-express-cve-2026-129850.md) | Fastify (@fastify/express) | 2026-11-20 | high | high | @fastify/express vulnerable to path-scoped middleware bypass via Unicode case f… |
| [CVE-2026-135230, GHSA-x6w9-3qcm-vp2j](fastify-express-cve-2026-135230.md) | Fastify (@fastify/express) | 2026-11-26 | high | high | @fastify/express vulnerable to RegExp middleware bypass via encoded line termin… |
| [CVE-2026-135264, GHSA-wjm9-696x-9549](fastify-express-cve-2026-135264.md) | Fastify (@fastify/express) | 2026-11-26 | high | high | @fastify/express vulnerable to middleware bypass via nested arrays of mount pat… |
| [CVE-2026-135270, GHSA-j373-fcw4-2ccv](fastify-express-cve-2026-135270.md) | Fastify (@fastify/express) | 2026-11-26 | high | high | @fastify/express vulnerable to middleware bypass via mount paths starting with… |
| [CVE-2026-135280, GHSA-f446-h93m-fvr5](fastify-express-cve-2026-135280.md) | Fastify (@fastify/express) | 2026-11-26 | high | high | @fastify/express vulnerable to middleware bypass with case-insensitive routing… |
| [CVE-2026-22037, GHSA-g6q3-96cp-5r5m](fastify-express-cve-2026-22037.md) | Fastify (@fastify/express) | 2026-01-20 | high | high | @fastify/express vulnerable to Improper Handling of URL Encoding (Hex Encoding) |
| [CVE-2026-120213, GHSA-h3vp-4jfr-v364](fastify-http-proxy-cve-2026-120213.md) | Fastify (@fastify/http-proxy) | 2026-11-02 | critical | high | @fastify/http-proxy vulnerable to prefix escape via decoded route parameters |
| [CVE-2026-16117, GHSA-mx7v-qhg9-2mvv](fastify-http-proxy-cve-2026-16117.md) | Fastify (@fastify/http-proxy) | 2026-07-18 | critical | high | @fastify/http-proxy vulnerable to prefix escape via URL-encoded characters |
| [CVE-2026-129500, GHSA-q659-79j2-32h5](fastify-http-proxy-cve-2026-129500.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | high | @fastify/http-proxy vulnerable to Denial of Service via unhandled error on the… |
| [CVE-2026-129502, GHSA-29w6-p7r8-xmf9](fastify-http-proxy-cve-2026-129502.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | high | @fastify/http-proxy vulnerable to Denial of Service via a URL fragment in a Web… |
| [CVE-2026-130647, GHSA-6fhg-8r33-fcww](fastify-http-proxy-cve-2026-130647.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | high | high | @fastify/http-proxy vulnerable to Denial of Service via a pipelined WebSocket u… |
| [CVE-2026-15631, GHSA-7hrw-592w-9wh2](fastify-http-proxy-cve-2026-15631.md) | Fastify (@fastify/http-proxy) | 2026-07-18 | high | high | @fastify/http-proxy vulnerable to prefix escape via WebSocket path traversal |
| [CVE-2026-85124, GHSA-qv33-689p-2xq5](fastify-http-proxy-cve-2026-85124.md) | Fastify (@fastify/http-proxy) | 2026-09-03 | high | high | @fastify/http-proxy vulnerable to prefix escape via backslash dot-segments |
| [CVE-2026-120214, GHSA-hr26-gmr2-pwcv](fastify-http-proxy-cve-2026-120214.md) | Fastify (@fastify/http-proxy) | 2026-11-02 | medium | high | @fastify/http-proxy vulnerable to prefix escape via percent-encoded backslash d… |
| [CVE-2026-127060, GHSA-7mjf-mp6r-87p8](fastify-http-proxy-cve-2026-127060.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | medium | high | @fastify/http-proxy vulnerable to prefix escape via semicolon path-parameter do… |
| [CVE-2026-133111, GHSA-w3r4-6w5h-3vrc](fastify-http-proxy-cve-2026-133111.md) | Fastify (@fastify/http-proxy) | 2026-11-19 | medium | high | @fastify/http-proxy vulnerable to Cross-Site WebSocket Hijacking via dropped Or… |
| [CVE-2026-112712, GHSA-5p92-8765-9fv8](fastify-middie-cve-2026-112712.md) | Fastify (@fastify/middie) | 2026-10-20 | critical | high | @fastify/middie vulnerable to path-scoped middleware bypass via scope prefix mi… |
| [CVE-2026-133250, GHSA-gcf6-j9m3-p97x](fastify-middie-cve-2026-133250.md) | Fastify (@fastify/middie) | 2026-11-20 | critical | high | @fastify/middie vulnerable to path-scoped middleware bypass via request path ma… |
| [CVE-2026-14198, GHSA-2v46-jxjm-7q3v](fastify-middie-cve-2026-14198.md) | Fastify (@fastify/middie) | 2026-06-30 | critical | high | @fastify/middie vulnerable to authorization bypass via encoded slash in path pa… |
| [CVE-2026-6270, GHSA-72c6-fx6q-fr5w](fastify-middie-cve-2026-6270.md) | Fastify (@fastify/middie) | 2026-04-16 | critical | high | @fastify/middie vulnerable to middleware authentication bypass in child plugin… |
| [CVE-2026-85184, GHSA-hx87-8wv7-pjv8](fastify-middie-cve-2026-85184.md) | Fastify (@fastify/middie) | 2026-09-04 | critical | high | @fastify/middie vulnerable to path-scoped middleware bypass via absolute-form r… |
| [CVE-2026-132128, GHSA-r5h5-r25j-5vhr](fastify-middie-cve-2026-132128.md) | Fastify (@fastify/middie) | 2026-11-18 | high | high | @fastify/middie vulnerable to path-scoped middleware bypass via Unicode case fo… |
| [CVE-2026-132131, GHSA-hfwp-44m5-9364](fastify-middie-cve-2026-132131.md) | Fastify (@fastify/middie) | 2026-11-18 | high | high | @fastify/middie vulnerable to path-scoped middleware bypass via array mount-pat… |
| [CVE-2026-135205, GHSA-4c7f-6888-3vrh](fastify-middie-cve-2026-135205.md) | Fastify (@fastify/middie) | 2026-11-26 | high | high | @fastify/middie vulnerable to middleware bypass via mount paths without a leadi… |
| [CVE-2026-22031, GHSA-cxrg-g7r8-w69p](fastify-middie-cve-2026-22031.md) | Fastify (@fastify/middie) | 2026-01-20 | high | high | Fastify Middie Middleware Path Bypass |
| [CVE-2026-2880, GHSA-8p85-9qpw-fwgw](fastify-middie-cve-2026-2880.md) | Fastify (@fastify/middie) | 2026-02-28 | high | high | @fastify/middie has Improper Path Normalization when Using Path-Scoped Middlewa… |
| [CVE-2026-33804, GHSA-v9ww-2j6r-98q6](fastify-middie-cve-2026-33804.md) | Fastify (@fastify/middie) | 2026-04-16 | high | high | @fastify/middie vulnerable to middleware bypass via deprecated ignoreDuplicateS… |
| [CVE-2026-14181, GHSA-qcc9-jh8q-47vh](fastify-middie-cve-2026-14181.md) | Fastify (@fastify/middie) | 2026-06-30 | high | low | @fastify/middie standalone engine vulnerable to Denial of Service via malformed… |
| [CVE-2026-132133, GHSA-56jq-34pf-p873](fastify-middie-cve-2026-132133.md) | Fastify (@fastify/middie) | 2026-11-18 | medium | low | @fastify/middie vulnerable to path-scoped middleware bypass via duplicate-slash… |
| [CVE-2026-117531, GHSA-5849-5m6q-9632](fastify-multipart-cve-2026-117531.md) | Fastify (@fastify/multipart) | 2026-11-02 | medium | medium | @fastify/multipart vulnerable to Denial of Service via a malformed upload hangi… |
| [CVE-2026-110710, GHSA-r9rg-mfh6-f225](fastify-multipart-cve-2026-110710.md) | Fastify (@fastify/multipart) | 2026-11-16 | high | low | @fastify/multipart vulnerable to Denial of Service via temporary file leak afte… |
| [CVE-2026-124289, GHSA-gmhr-r4mc-w935](fastify-multipart-cve-2026-124289.md) | Fastify (@fastify/multipart) | 2026-11-16 | high | low | @fastify/multipart vulnerable to arbitrary file write via type confusion in sav… |
| [CVE-2026-18549, GHSA-vmph-573x-85f6](fastify-multipart-cve-2026-18549.md) | Fastify (@fastify/multipart) | 2026-08-14 | high | low | @fastify/multipart vulnerable to Denial of Service via aborted upload after fil… |
| [CVE-2026-19474, GHSA-62qx-hpj5-j6hc](fastify-multipart-cve-2026-19474.md) | Fastify (@fastify/multipart) | 2026-08-14 | high | low | @fastify/multipart vulnerable to Denial of Service via temporary file leak on a… |
| [CVE-2026-133212, GHSA-mx78-9mrq-rfm5](fastify-reply-from-cve-2026-133212.md) | Fastify (@fastify/reply-from) | 2026-11-20 | critical | high | @fastify/reply-from vulnerable to request smuggling via an unsatisfied forwarde… |
| [CVE-2026-33805, GHSA-gwhp-pf74-vj37](fastify-reply-from-cve-2026-33805.md) | Fastify (@fastify/reply-from) | 2026-04-16 | critical | high | Fastify's connection header abuse enables stripping of proxy-added headers |
| [CVE-2026-107318, GHSA-j425-jw94-m29r](fastify-reply-from-cve-2026-107318.md) | Fastify (@fastify/reply-from) | 2026-10-08 | high | high | @fastify/reply-from vulnerable to improper certificate validation in built-in H… |
| [CVE-2026-117518, GHSA-vp2r-3vgv-32g9](fastify-reply-from-cve-2026-117518.md) | Fastify (@fastify/reply-from) | 2026-11-02 | high | high | @fastify/reply-from vulnerable to path traversal via backslash dot-segment pref… |
| [CVE-2026-127064, GHSA-6mph-mjg3-f943](fastify-reply-from-cve-2026-127064.md) | Fastify (@fastify/reply-from) | 2026-11-19 | high | high | @fastify/reply-from vulnerable to path traversal via semicolon path-parameter d… |
| [CVE-2026-130886, GHSA-2ccw-8rvh-6cmg](fastify-reply-from-cve-2026-130886.md) | Fastify (@fastify/reply-from) | 2026-11-19 | high | high | @fastify/reply-from vulnerable to path traversal via scheme-prefixed encoded do… |
| [CVE-2026-16158, GHSA-v574-6498-x57v](fastify-reply-from-cve-2026-16158.md) | Fastify (@fastify/reply-from) | 2026-07-18 | high | high | @fastify/reply-from vulnerable to cross-upstream request routing via URL cache… |
| [CVE-2026-147723, GHSA-9cp3-677p-wg6w](fastify-session-cve-2026-147723.md) | Fastify (@fastify/session) | 2026-12-11 | medium | high | @fastify/session vulnerable to session cookie exposure via a missing Secure att… |
| [CVE-2026-117499, GHSA-2hw7-jxfh-4rm3](fastify-session-cve-2026-117499.md) | Fastify (@fastify/session) | 2026-10-27 | low | high | @fastify/session vulnerable to session revocation bypass via a logout race cond… |
| [CVE-2026-15074, GHSA-83w8-p2f5-377r](fastify-static-cve-2026-15074.md) | Fastify (@fastify/static) | 2026-07-24 | high | high | @fastify/static vulnerable to route guard bypass via path traversal |
| [CVE-2026-18427, GHSA-423g-23ch-w7c6](fastify-static-cve-2026-18427.md) | Fastify (@fastify/static) | 2026-08-06 | high | high | @fastify/static vulnerable to route guard bypass via non-canonical path segments |
| [CVE-2026-115515, GHSA-p497-qc9q-9hgx](fastify-static-cve-2026-115515.md) | Fastify (@fastify/static) | 2026-11-19 | medium | high | @fastify/static vulnerable to route guard bypass via default index and extensio… |
| [CVE-2026-6414, GHSA-x428-ghpx-8j92](fastify-static-cve-2026-6414.md) | Fastify (@fastify/static) | 2026-04-16 | medium | high | @fastify/static vulnerable to route guard bypass via encoded path separators |
| [CVE-2026-7120, GHSA-8pvw-jcv7-9cmj](fastify-static-cve-2026-7120.md) | Fastify (@fastify/static) | 2026-07-24 | medium | high | @fastify/static vulnerable to Authorization Bypass via Non-Canonical URL Paths |
| [CVE-2026-90982, GHSA-r799-r9gc-m956](fastify-static-cve-2026-90982.md) | Fastify (@fastify/static) | 2026-09-17 | medium | high | @fastify/static vulnerable to route guard bypass via path case-folding |
| [CVE-2026-130811, GHSA-7533-p376-8gg5](fastify-static-cve-2026-130811.md) | Fastify (@fastify/static) | 2026-11-19 | medium | low | @fastify/static vulnerable to information disclosure of denied dotfiles via dir… |
| [CVE-2026-6410, GHSA-pr96-94w5-mx2h](fastify-static-cve-2026-6410.md) | Fastify (@fastify/static) | 2026-04-16 | medium | low | @fastify/static vulnerable to path traversal in directory listing |
| [CVE-2026-47219, GHSA-c96f-x56v-gq3h](find-my-way-cve-2026-47219.md) | Fastify (find-my-way router) | 2026-07-23 | high | medium | find-my-way: DDoS with HTTP2 |
| [CVE-2026-23527, GHSA-mp2g-9vg9-f4cg](h3-cve-2026-23527.md) | h3 (Nuxt server) | 2026-01-15 | high | high | h3 v1 has Request Smuggling (TE.TE) issue |
| [CVE-2026-33131, GHSA-3vj8-jmxq-cgj5](h3-cve-2026-33131.md) | h3 (Nuxt server) | 2026-03-18 | high | high | h3 has a middleware bypass with one gadget |
| [GHSA-pcqq-8h5m-8gmc](h3-ghsa-pcqq-8h5m-8gmc.md) | h3 (Nuxt server) | 2026-12-10 | medium | high | bodyLimit bypass via spoofed Content-Length header allows memory exhaustion DoS |
| [CVE-2026-86205, GHSA-fp4x-ggrf-wmc6](h3-cve-2026-86205.md) | h3 (Nuxt server) | 2026-03-23 | medium | medium | H3 has an Open Redirect via Protocol-Relative Path in redirectBack() Referer Va… |
| [CVE-2026-33128, GHSA-22cc-p3c6-wpvm](h3-cve-2026-33128.md) | h3 (Nuxt server) | 2026-03-18 | high | low | h3 has a Server-Sent Events Injection via Unsanitized Newlines in Event Stream… |
| [CVE-2026-33129, GHSA-26f5-8h2x-34xh](h3-cve-2026-33129.md) | h3 (Nuxt server) | 2026-03-18 | medium | low | h3 has an observable timing discrepancy in basic auth utils |
| [CVE-2026-86250, GHSA-q5pr-72pq-83v3](h3-cve-2026-86250.md) | h3 (Nuxt server) | 2026-03-23 | medium | low | H3: Unbounded Chunked Cookie Count in Session Cleanup Loop may Lead to Denial o… |
| [CVE-2026-86251, GHSA-72gr-qfp7-vwhw](h3-cve-2026-86251.md) | h3 (Nuxt server) | 2026-03-20 | medium | low | h3: Double Decoding in `serveStatic` Bypasses `resolveDotSegments` Path Travers… |
| [CVE-2026-86252, GHSA-4hxc-9384-m385](h3-cve-2026-86252.md) | h3 (Nuxt server) | 2026-03-20 | medium | low | h3: SSE Event Injection via Unsanitized Carriage Return (`r`) in EventStream Da… |
| [CVE-2026-86253, GHSA-wr4h-v87w-p3r7](h3-cve-2026-86253.md) | h3 (Nuxt server) | 2026-03-18 | medium | low | h3 has a Path Traversal via Percent-Encoded Dot Segments in serveStatic Allows… |
| [CVE-2026-33490, GHSA-2j6q-whv2-gh6w](h3-cve-2026-33490.md) | h3 (Nuxt server) | 2026-03-20 | low | low | h3: Missing Path Segment Boundary Check in `mount()` Causes Middleware Executio… |
| [CVE-2026-22817, GHSA-f67f-6cw9-8mq4](hono-cve-2026-22817.md) | Hono | 2026-01-13 | high | high | Hono JWT Middleware's JWT Algorithm Confusion via Unsafe Default (HS256) Allows… |
| [CVE-2026-27700, GHSA-xh87-mx6m-69f3](hono-cve-2026-27700.md) | Hono | 2026-02-25 | high | high | Hono is Vulnerable to Authentication Bypass by IP Spoofing in AWS Lambda ALB co… |
| [CVE-2026-29045, GHSA-q5qw-h33p-qvwr](hono-cve-2026-29045.md) | Hono | 2026-03-04 | high | high | Hono vulnerable to arbitrary file access via serveStatic vulnerability |
| [CVE-2026-111757, GHSA-5r4p-p66f-jhc7](hono-cve-2026-111757.md) | Hono | 2026-10-20 | medium | high | Hono: `serveStatic` decodes the request path a second time, leading to bypass o… |
| [CVE-2026-126357, GHSA-4m76-xfj5-7975](hono-cve-2026-126357.md) | Hono | 2026-11-12 | medium | high | Hono: `mount()` and `app.mount()` can forward a path that bypasses middleware s… |
| [CVE-2026-126358, GHSA-h7mg-cq63-vhpq](hono-cve-2026-126358.md) | Hono | 2026-11-12 | medium | high | Hono: RegExpRouter skips wildcard middleware for some route sets and for paths… |
| [CVE-2026-24398, GHSA-r354-f388-2fhh](hono-cve-2026-24398.md) | Hono | 2026-01-27 | medium | high | Hono IPv4 address validation bypass in IP Restriction Middleware allows IP spoo… |
| [CVE-2026-39407, GHSA-wmmm-f939-6g9c](hono-cve-2026-39407.md) | Hono | 2026-04-08 | medium | high | Hono: Middleware bypass via repeated slashes in serveStatic |
| [CVE-2026-54289, GHSA-wgpf-jwqj-8h8p](hono-cve-2026-54289.md) | Hono | 2026-06-16 | medium | high | hono: Lambda@Edge adapter keeps only the last value of a repeated request heade… |
| [GHSA-35wx-x9pq-979x](hono-ghsa-35wx-x9pq-979x.md) | Hono | 2026-12-14 | medium | high | `app.mount()` with a trailing `/*` can forward a path that bypasses middleware… |
| [GHSA-4g8q-x826-x59j](hono-ghsa-4g8q-x826-x59j.md) | Hono | 2026-12-14 | medium | high | TrieRouter does not match a constrained parameter followed by a trailing slash,… |
| [GHSA-586x-c76g-h528](hono-ghsa-586x-c76g-h528.md) | Hono | 2026-11-26 | medium | high | TrieRouter matches a path that only starts or ends with an alternative of a con… |
| [GHSA-74fm-fwc7-3fwp](hono-ghsa-74fm-fwc7-3fwp.md) | Hono | 2026-11-11 | medium | high | `serveStatic` with `allowPercentInPath` still decodes the path a second time, b… |
| [GHSA-h25j-2p75-qj33](hono-ghsa-h25j-2p75-qj33.md) | Hono | 2026-11-11 | medium | high | `mount()` and `app.mount()` forward a wrong path when a custom `getPath` adds a… |
| [GHSA-w7f3-43qv-6mx9](hono-ghsa-w7f3-43qv-6mx9.md) | Hono | 2026-12-14 | medium | high | TrieRouter matches an empty segment at a wildcard in the middle of a path, lead… |
| [GHSA-wc4m-2pcm-27j4](hono-ghsa-wc4m-2pcm-27j4.md) | Hono | 2026-12-14 | medium | high | LinearRouter does not try a longer match of a constrained parameter, leading to… |
| [CVE-2026-126355, GHSA-46wx-v44x-9hh2](hono-cve-2026-126355.md) | Hono | 2026-11-12 | medium | medium | Hono: `csrf()` does not check requests sent by hyperlink auditing (`text/ping`) |
| [CVE-2026-24472, GHSA-6wqw-2p9w-4vw4](hono-cve-2026-24472.md) | Hono | 2026-01-27 | medium | medium | Hono cache middleware ignores 'Cache-Control: private' leading to Web Cache Dec… |
| [CVE-2026-29086, GHSA-5pq2-9x2x-5p6w](hono-cve-2026-29086.md) | Hono | 2026-03-04 | medium | medium | Hono Vulnerable to Cookie Attribute Injection via Unsanitized domain and path i… |
| [CVE-2026-39410, GHSA-r5rp-j6wh-rvv4](hono-cve-2026-39410.md) | Hono | 2026-04-08 | medium | medium | Hono: Non-breaking space prefix bypass in cookie name handling in getCookie() |
| [CVE-2026-47675, GHSA-3hrh-pfw6-9m5x](hono-cve-2026-47675.md) | Hono | 2026-06-04 | medium | medium | Hono: Cookie helper does not sanitize sameSite and priority, allowing Set-Cooki… |
| [CVE-2026-54287, GHSA-j6c9-x7qj-28xf](hono-cve-2026-54287.md) | Hono | 2026-06-16 | medium | medium | hono: AWS Lambda adapter merges multiple `Set-Cookie` headers into one value, d… |
| [CVE-2026-56762, GHSA-26pp-8wgv-hjvm](hono-cve-2026-56762.md) | Hono | 2026-04-08 | medium | medium | Hono missing validation of cookie name on write path in setCookie() |
| [CVE-2026-69207, GHSA-8j4g-w8fx-2239](hono-cve-2026-69207.md) | Hono | 2026-08-03 | medium | medium | Hono: ReDoS in CORS middleware via Access-Control-Request-Headers |
| [CVE-2026-84364, GHSA-g6gw-c38x-mqfc](hono-cve-2026-84364.md) | Hono | 2026-09-08 | medium | medium | Hono: Unbounded dot-notation nesting in `parseBody()` can cause memory exhausti… |
| [GHSA-39q9-qp46-w8xg](hono-ghsa-39q9-qp46-w8xg.md) | Hono | 2026-11-11 | medium | medium | `bodyLimit()` keeps every transfer chunk of a request body in memory, allowing… |
| [CVE-2026-44459, GHSA-hm8q-7f3q-5f36](hono-cve-2026-44459.md) | Hono | 2026-05-09 | low | medium | Hono has improper validation of NumericDate claims (exp, nbf, iat) in JWT verif… |
| [CVE-2026-22818, GHSA-3vhc-576x-3qv4](hono-cve-2026-22818.md) | Hono | 2026-01-13 | high | low | Hono JWK Auth Middleware has JWT algorithm confusion when JWK lacks 'alg' (untr… |
| [CVE-2026-54290, GHSA-88fw-hqm2-52qc](hono-cve-2026-54290.md) | Hono | 2026-06-16 | high | low | hono: CORS Middleware reflects any Origin with credentials when `origin` defaul… |
| [CVE-2026-126356, GHSA-4h7h-rv7c-7m2v](hono-cve-2026-126356.md) | Hono | 2026-11-12 | medium | low | Hono: `validator('form')` skips validation for `multipart/form-data` requests w… |
| [CVE-2026-24473, GHSA-w332-q679-j88p](hono-cve-2026-24473.md) | Hono | 2026-01-27 | medium | low | Hono has an Arbitrary Key Read in Serve static Middleware (Cloudflare Workers A… |
| [CVE-2026-24771, GHSA-9r54-q6cx-xmh5](hono-cve-2026-24771.md) | Hono | 2026-01-28 | medium | low | Hono vulnerable to XSS through ErrorBoundary component |
| [CVE-2026-29085, GHSA-p6xx-57qc-3wxr](hono-cve-2026-29085.md) | Hono | 2026-03-04 | medium | low | Hono Vulnerable to SSE Control Field Injection via CR/LF in writeSSE() |
| [CVE-2026-39408, GHSA-xf4j-xp2r-rqqx](hono-cve-2026-39408.md) | Hono | 2026-04-08 | medium | low | Hono: Path traversal in toSSG() allows writing files outside the output directo… |
| [CVE-2026-39409, GHSA-xpcf-pg52-r92g](hono-cve-2026-39409.md) | Hono | 2026-04-08 | medium | low | Hono has incorrect IP matching in ipRestriction() for IPv4-mapped IPv6 addresses |
| [CVE-2026-44455, GHSA-69xw-7hcm-h432](hono-cve-2026-44455.md) | Hono | 2026-05-06 | medium | low | hono/jsx has Unvalidated JSX Tag Names that May Allow HTML Injection |
| [CVE-2026-44456, GHSA-9vqf-7f2p-gf9v](hono-cve-2026-44456.md) | Hono | 2026-05-06 | medium | low | Hono: bodyLimit() can be bypassed for chunked / unknown-length requests |
| [CVE-2026-44457, GHSA-p77w-8qqv-26rm](hono-cve-2026-44457.md) | Hono | 2026-05-09 | medium | low | Hono's Cache Middleware ignores Vary: Authorization / Vary: Cookie leading to c… |
| [CVE-2026-44458, GHSA-qp7p-654g-cw7p](hono-cve-2026-44458.md) | Hono | 2026-05-09 | medium | low | Hono has CSS Declaration Injection via Style Object Values in JSX SSR |
| [CVE-2026-47673, GHSA-f577-qrjj-4474](hono-cve-2026-47673.md) | Hono | 2026-06-04 | medium | low | Hono: JWT middleware accepts any Authorization scheme, not only Bearer |
| [CVE-2026-47674, GHSA-xrhx-7g5j-rcj5](hono-cve-2026-47674.md) | Hono | 2026-06-04 | medium | low | Hono: IP Restriction bypasses static deny rules for non-canonical IPv6 |
| [CVE-2026-47676, GHSA-2gcr-mfcq-wcc3](hono-cve-2026-47676.md) | Hono | 2026-06-04 | medium | low | Hono: app.mount() strips mount prefix using undecoded path, causing incorrect r… |
| [CVE-2026-54286, GHSA-wwfh-h76j-fc44](hono-cve-2026-54286.md) | Hono | 2026-06-16 | medium | low | hono: Path traversal in `serve-static` on Windows via encoded backslash (`%5C`) |
| [CVE-2026-54288, GHSA-rv63-4mwf-qqc2](hono-cve-2026-54288.md) | Hono | 2026-06-16 | medium | low | hono: Body Limit Middleware can be bypassed on AWS Lambda by understating `Cont… |
| [CVE-2026-56761, GHSA-458j-xx4x-4375](hono-cve-2026-56761.md) | Hono | 2026-04-16 | medium | low | hono Improperly Handles JSX Attribute Names Allows HTML Injection in hono/jsx S… |
| [CVE-2026-56763, GHSA-v8w9-8mx6-g223](hono-cve-2026-56763.md) | Hono | 2026-03-11 | medium | low | Hono vulnerable to Prototype Pollution possible through __proto__ key allowed i… |
| [CVE-2026-59895, GHSA-w62v-xxxg-mg59](hono-cve-2026-59895.md) | Hono | 2026-07-21 | medium | low | Hono: Server-Side XSS via JSX Escaping Bypass in cx() Utility |
| [CVE-2026-59896, GHSA-hvrm-45r6-mjfj](hono-cve-2026-59896.md) | Hono | 2026-07-21 | medium | low | hono/jsx does not isolate context per request, leading to cross-request data di… |
| [CVE-2026-59897, GHSA-xgm2-5f3f-mvvc](hono-cve-2026-59897.md) | Hono | 2026-07-21 | medium | low | Hono: API Gateway v1 adapter can drop a distinct repeated request header value… |
| [CVE-2026-71848, GHSA-54fx-42gc-7vw4](hono-cve-2026-71848.md) | Hono | 2026-08-07 | medium | low | Hono: Algorithmic Complexity DoS in Language Middleware |
| [CVE-2026-71850, GHSA-f23p-vx2j-j53r](hono-cve-2026-71850.md) | Hono | 2026-08-07 | medium | low | Hono: `memo()` retains SSR output across requests, leading to cross-user data d… |
| [CVE-2026-84363, GHSA-crvj-82cr-hjcx](hono-cve-2026-84363.md) | Hono | 2026-09-08 | medium | low | Hono: Query parser reads parameters after the URL fragment, causing cache-key a… |
| [CVE-2026-84365, GHSA-gqvv-2mrq-wpjv](hono-cve-2026-84365.md) | Hono | 2026-09-08 | medium | low | Hono: Incomplete fix for CVE-2026-39408: `toSSG()` still writes files outside t… |
| [CVE-2026-93981, GHSA-hxh3-vqpv-xpqv](hono-cve-2026-93981.md) | Hono | 2026-09-30 | medium | low | hono/jsx renders plain strings unescaped in boundary components, leading to XSS |
| [GHSA-656w-x92q-369m](hono-ghsa-656w-x92q-369m.md) | Hono | 2026-11-26 | medium | low | TrieRouter treats `__proto__` as a registered HTTP method, leading to `Object.p… |
| [GHSA-92p4-j3wq-jmqx](hono-ghsa-92p4-j3wq-jmqx.md) | Hono | 2026-11-11 | medium | low | `validator()` skips validation for requests whose `Content-Type` parameters are… |
| [GHSA-j3r2-rrfw-mq2r](hono-ghsa-j3r2-rrfw-mq2r.md) | Hono | 2026-12-14 | medium | low | `validator()` skips validation for a `Content-Type` with more than one media ty… |
| [GHSA-mhwf-w6q6-q58w](hono-ghsa-mhwf-w6q6-q58w.md) | Hono | 2026-11-26 | medium | low | `getPath()` drops the first path segment when the request URL has no scheme and… |
| [CVE-2026-126359, GHSA-3gg2-335m-rxc6](hono-cve-2026-126359.md) | Hono | 2026-11-12 | low | low | Hono: `css` helper does not escape a closing tag split between the template and… |
| [CVE-2026-56764, GHSA-gq3j-xvxp-8hrf](hono-cve-2026-56764.md) | Hono | 2026-02-19 | low | low | Hono added timing comparison hardening in basicAuth and bearerAuth |
| [CVE-2026-71849, GHSA-79qm-7rj5-m7r9](hono-cve-2026-71849.md) | Hono | 2026-08-07 | low | low | Hono: Proxy Helper does not remove response headers listed in the `Connection`… |
| [GHSA-fchq-xxfc-3c5m](hono-ghsa-fchq-xxfc-3c5m.md) | Hono | 2026-12-12 | low | low | AWS Lambda adapters put the `Host` header into the request URL without a check,… |
| [CVE-2026-29087, GHSA-wc8c-qw6v-h7f6](hono-node-server-cve-2026-29087.md) | Hono (@hono/node-server) | 2026-03-04 | high | high | @hono/node-server has authorization bypass for protected static paths via encod… |
| [CVE-2026-118663, GHSA-rmxm-3fg6-px4f](hono-node-server-cve-2026-118663.md) | Hono (@hono/node-server) | 2026-10-28 | medium | high | @hono/node-server: `serveStatic` decodes the request path a second time, leadin… |
| [CVE-2026-39406, GHSA-92pp-h63x-v22m](hono-node-server-cve-2026-39406.md) | Hono (@hono/node-server) | 2026-04-08 | medium | high | @hono/node-server: Middleware bypass via repeated slashes in serveStatic |
| [GHSA-fj57-4f93-cfw6](hono-node-server-ghsa-fj57-4f93-cfw6.md) | Hono (@hono/node-server) | 2026-11-11 | medium | high | `serveStatic` with `allowPercentInPath` decodes the request path a second time,… |
| [CVE-2026-126343, GHSA-qv5m-9pm6-hqp3](hono-node-server-cve-2026-126343.md) | Hono (@hono/node-server) | 2026-11-12 | medium | medium | @hono/node-server: Unhandled `ECONNRESET` on the socket during an asynchronous… |
| [CVE-2026-126344, GHSA-7v5p-43qr-wch5](hono-node-server-cve-2026-126344.md) | Hono (@hono/node-server) | 2026-11-02 | medium | medium | WebSocket upgrade request-target starting with `//` replaces the host in `c.req… |
| [CVE-2026-73565, GHSA-9mqv-5hh9-4cgg](hono-node-server-cve-2026-73565.md) | Hono (@hono/node-server) | 2026-07-21 | medium | medium | Node.js Adapter for Hono: Unauthenticated memory-leak DoS via aborted WebSocket… |
| [GHSA-2vv2-chgx-hvvc](hono-node-server-ghsa-2vv2-chgx-hvvc.md) | Hono (@hono/node-server) | 2026-12-15 | medium | medium | Invalid response header value crashes the process when the response is returned… |
| [GHSA-8wcc-wqxr-28qp](hono-node-server-ghsa-8wcc-wqxr-28qp.md) | Hono (@hono/node-server) | 2026-11-20 | medium | medium | WebSocket upgrade listener leaves non-WebSocket `Upgrade` requests open, leadin… |
| [GHSA-qhm2-7mpr-ghjp](hono-node-server-ghsa-qhm2-7mpr-ghjp.md) | Hono (@hono/node-server) | 2026-11-20 | medium | medium | Unhandled `ECONNRESET` on a non-WebSocket `Upgrade` request crashes the process… |
| [GHSA-v58w-qm4h-mqpq](hono-node-server-ghsa-v58w-qm4h-mqpq.md) | Hono (@hono/node-server) | 2026-12-15 | medium | medium | Rejected WebSocket upgrade requests leave the response body open, leading to fi… |
| [GHSA-v7w6-2782-mvq5](hono-node-server-ghsa-v7w6-2782-mvq5.md) | Hono (@hono/node-server) | 2026-12-15 | medium | medium | Rejected Upgrade requests leave the socket half-open, leading to socket exhaust… |
| [CVE-2026-126210, GHSA-jpvv-r467-5p4w](hono-node-server-cve-2026-126210.md) | Hono (@hono/node-server) | 2026-11-12 | medium | low | @hono/node-server: Backslash in the request path is parsed as a path separator,… |
| [GHSA-2qhq-466j-6xf6](hono-node-server-ghsa-2qhq-466j-6xf6.md) | Hono (@hono/node-server) | 2026-12-15 | medium | low | Percent-encoded dot segments in the request path are resolved, bypassing path-b… |
| [GHSA-9p9w-j23h-x3px](hono-node-server-ghsa-9p9w-j23h-x3px.md) | Hono (@hono/node-server) | 2026-12-15 | medium | low | Host header check is skipped when the lengths match, letting the Host header re… |
| [GHSA-frvp-7c67-39w9](hono-node-server-ghsa-frvp-7c67-39w9.md) | Hono (@hono/node-server) | 2026-07-21 | medium | low | Node.js Adapter for Hono: Path traversal in `serve-static` on Windows via encod… |
| [GHSA-v2xw-v38h-4hcm](hono-node-server-ghsa-v2xw-v38h-4hcm.md) | Hono (@hono/node-server) | 2026-12-15 | medium | low | serveStatic without a root resolves request paths from the file system root, al… |
| [GHSA-vpwj-rpc9-pr89](hono-node-server-ghsa-vpwj-rpc9-pr89.md) | Hono (@hono/node-server) | 2026-12-15 | medium | low | serveStatic sends a file that grows while it is served past its Content-Length,… |
| [GHSA-fc93-c74h-77mv](hono-node-server-ghsa-fc93-c74h-77mv.md) | Hono (@hono/node-server) | 2026-12-15 | low | low | Errors raised while writing a response are sent to the client in the 500 respon… |
| [GHSA-6833-cxmv-fqjf](hono-oauth-providers-ghsa-6833-cxmv-fqjf.md) | Hono (@hono/oauth-providers) | 2026-08-04 | medium | high | OAuth state and PKCE code verifier are generated with Math.random() |
| [CVE-2026-81888, GHSA-fm3f-ch8h-qw8q](hono-oauth-providers-cve-2026-81888.md) | Hono (@hono/oauth-providers) | 2026-08-31 | medium | medium | @hono/oauth-providers: OAuth state check fails open on omitted state, enabling… |
| [CVE-2026-140102, GHSA-hvp5-3mrg-q5hg](http-proxy-middleware-cve-2026-140102.md) | http-proxy-middleware | 2026-12-01 | high | high | http-proxy-middleware: Unauthenticated remote gateway crash via an `Upgrade` re… |
| [CVE-2026-55603, GHSA-gcq2-9pq2-cxqm](http-proxy-middleware-cve-2026-55603.md) | http-proxy-middleware | 2026-06-18 | high | high | http-proxy-middleware: multipart/form-data field injection via unescaped CRLF i… |
| [CVE-2026-140103, GHSA-vp89-2qrg-8fwc](http-proxy-middleware-cve-2026-140103.md) | http-proxy-middleware | 2026-12-01 | medium | high | http-proxy-middleware smuggles a second request when fixRequestBody runs before… |
| [CVE-2026-55602, GHSA-64mm-vxmg-q3vj](http-proxy-middleware-cve-2026-55602.md) | http-proxy-middleware | 2026-06-18 | medium | high | http-proxy-middleware `router` host+path substring matching allows Host-header-… |
| [CVE-2026-27959, GHSA-7gcc-r8m5-44qm](koa-cve-2026-27959.md) | Koa | 2026-02-26 | high | low | Koa has Host Header Injection via ctx.hostname |
| [GHSA-xg89-7mxm-hc49](koa-ghsa-xg89-7mxm-hc49.md) | Koa | 2026-12-17 | high | low | HEAD responses end without cancelling a web ReadableStream or Response body, so… |
| [GHSA-78g3-5m3v-3pq3](koa-router-ghsa-78g3-5m3v-3pq3.md) | Koa (@koa/router) | 2026-11-24 | critical | high | Authentication bypass: pathless router.use() middleware matches case-sensitivel… |
| [GHSA-cqcx-fqf2-6364](koa-router-ghsa-cqcx-fqf2-6364.md) | Koa (@koa/router) | 2026-12-16 | high | high | Router middleware can be skipped by a prefix, a route path, the case or the enc… |
| [CVE-2026-9495, GHSA-47p6-69vm-vw6v](koa-router-cve-2026-9495.md) | Koa (@koa/router) | 2026-05-26 | medium | high | @koa/router has an Access Control Bypass |
| [GHSA-j4wm-g2pr-wg42](koa-router-ghsa-j4wm-g2pr-wg42.md) | Koa (@koa/router) | 2026-11-24 | medium | low | Pathless router middleware silently dropped when router.prefix() replaces an ex… |
| [CVE-2026-2293, GHSA-r4wm-x892-vjmx](nestjs-cve-2026-2293.md) | NestJS | 2026-03-02 | high | high | Nest has a Fastify URL Encoding Middleware Bypass |
| [CVE-2026-33011, GHSA-wf42-42fg-fg84](nestjs-cve-2026-33011.md) | NestJS | 2026-03-17 | high | high | Nest Fastify HEAD Request Middleware Bypass |
| [CVE-2026-54281, GHSA-6v32-fjc9-9qf6](nestjs-cve-2026-54281.md) | NestJS | 2026-06-15 | high | high | Nest: Middleware Bypass on Fastify via Trailing Slash |
| [GHSA-9c5c-9qcx-q35q](nestjs-ghsa-9c5c-9qcx-q35q.md) | NestJS | 2026-09-30 | high | high | @nestjs/platform-fastify: Path-scoped middleware bypass via absolute-form reque… |
| [GHSA-c987-fv5x-hmpg](nestjs-ghsa-c987-fv5x-hmpg.md) | NestJS | 2026-11-12 | high | high | Path-scoped middleware bypass on Fastify via an empty route parameter |
| [GHSA-fvjq-6m4v-mw3m](nestjs-ghsa-fvjq-6m4v-mw3m.md) | NestJS | 2026-11-12 | high | high | Path-scoped middleware bypass on Fastify via absolute-form request targets with… |
| [GHSA-hpvc-wj3g-h9p8](nestjs-ghsa-hpvc-wj3g-h9p8.md) | NestJS | 2026-11-12 | high | medium | Blocked event loop via sparse array field names on the Fastify adapter |
| [GHSA-m25w-q28w-j8fp](nestjs-ghsa-m25w-q28w-j8fp.md) | NestJS | 2026-11-12 | high | medium | Process crash via a large WebSocket message to a WsAdapter gateway |
| [GHSA-pqx8-96w4-q4w8](nestjs-ghsa-pqx8-96w4-q4w8.md) | NestJS | 2026-11-12 | high | medium | Process crash via Socket.IO error replies that echo a message's binary data |
| [GHSA-q223-fc7f-xg75](nestjs-ghsa-q223-fc7f-xg75.md) | NestJS | 2026-11-12 | high | medium | Process crash when a handler returns a stream that fails before it is read |
| [CVE-2026-102281, GHSA-m8vh-jmq9-5rjg](nestjs-cve-2026-102281.md) | NestJS | 2026-09-29 | high | low | Nest: Remote process termination via a deeply nested microservice message patte… |
| [CVE-2026-40879, GHSA-hpwf-8g29-85qm](nestjs-cve-2026-40879.md) | NestJS | 2026-04-14 | high | low | Nest Affected by DoS via Recursive handleData in JsonSocket (TCP Transport) |
| [GHSA-c8fr-c7pf-58pf](nestjs-ghsa-c8fr-c7pf-58pf.md) | NestJS | 2026-11-12 | high | low | Process crash via a multipart request with many fields on the Express and Node… |
| [GHSA-h94v-c5rc-3pxm](nestjs-ghsa-h94v-c5rc-3pxm.md) | NestJS | 2026-11-12 | high | low | Process crash via multipart fields parsed as JSON on the Fastify adapter |
| [GHSA-jgpx-8x6j-fcpf](nestjs-ghsa-jgpx-8x6j-fcpf.md) | NestJS | 2026-11-12 | high | low | Process crash via many files validated at once by ParseFilePipe |
| [CVE-2026-35515, GHSA-36xv-jgw5-4q75](nestjs-cve-2026-35515.md) | NestJS | 2026-04-06 | medium | low | @nestjs/core Improperly Neutralizes Special Elements in Output Used by a Downst… |
| [GHSA-96h4-vgxj-gvm2](nestjs-ghsa-96h4-vgxj-gvm2.md) | NestJS | 2026-09-30 | medium | low | Nest: Unbounded memory growth in the NestJS TCP microservice transport |
| [GHSA-q5wq-qfpc-x3pf](nestjs-ghsa-q5wq-qfpc-x3pf.md) | NestJS | 2026-12-16 | medium | low | Unbounded concurrent message handling in the TCP microservice transport |
| [CVE-2026-155626](netlify-cve-2026-155626.md) | Netlify (GoTrue) | 2026-12-18 | unknown | high | GoTrue confirms an attacker-pre-registered account on OAuth/SAML login without… |
| [CVE-2026-155627](netlify-cve-2026-155627.md) | Netlify (GoTrue) | 2026-12-18 | unknown | low | GoTrue admins of one audience can read, change or delete users of another audie… |
| [CVE-2026-44573, GHSA-36qx-fr4f-26g5](nextjs-cve-2026-44573.md) | Next.js | 2026-05-11 | high | high | Next.js has a Middleware / Proxy bypass in Pages Router applications using i18n |
| [CVE-2026-44574, GHSA-492v-c6pp-mqqv](nextjs-cve-2026-44574.md) | Next.js | 2026-05-11 | high | high | Next.js has a Middleware / Proxy bypass through dynamic route parameter injecti… |
| [CVE-2026-44575, GHSA-267c-6grr-h53f](nextjs-cve-2026-44575.md) | Next.js | 2026-05-11 | high | high | Next.js has a Middleware / Proxy bypass in App Router applications via segment-… |
| [CVE-2026-45109, GHSA-26hh-7cqf-hhc6](nextjs-cve-2026-45109.md) | Next.js | 2026-05-11 | high | high | Next.js has a Middleware / Proxy bypass in App Router applications via segment-… |
| [CVE-2026-64642, GHSA-6gpp-xcg3-4w24](nextjs-cve-2026-64642.md) | Next.js | 2026-07-22 | high | high | Next.js: Middleware / Proxy bypass in App Router applications using Turbopack a… |
| [CVE-2026-119348, GHSA-pc58-hwjq-p385](nextjs-cve-2026-119348.md) | Next.js | 2026-11-19 | medium | high | Next.js: Cross-client response injection and disclosure in self-hosted Next.js… |
| [CVE-2026-154809, GHSA-v3w4-h9c5-whmh](nextjs-cve-2026-154809.md) | Next.js | 2026-12-15 | medium | high | Authorization bypass in Next.js middleware (proxy) via duplicate query paramete… |
| [CVE-2026-29057, GHSA-ggv3-7p47-pfv8](nextjs-cve-2026-29057.md) | Next.js | 2026-03-17 | medium | high | Next.js: HTTP request smuggling in rewrites |
| [CVE-2026-154801, GHSA-88fg-wmqf-r2vf](nextjs-cve-2026-154801.md) | Next.js | 2026-12-15 | high | medium | Unauthenticated denial of service in Next.js automatic HEAD handling of streami… |
| [CVE-2026-44578, GHSA-c4j6-fc7j-m34r](nextjs-cve-2026-44578.md) | Next.js | 2026-05-11 | high | medium | Next.js vulnerable to server-side request forgery in applications using WebSock… |
| [CVE-2026-64649, GHSA-89xv-2m56-2m9x](nextjs-cve-2026-64649.md) | Next.js | 2026-07-22 | high | medium | Next.js: Server-Side Request Forgery in Server Actions on custom servers |
| [CVE-2026-119346, GHSA-f3mh-rxg3-f5g2](nextjs-cve-2026-119346.md) | Next.js | 2026-11-19 | medium | medium | Next.js: HttpOnly cookie exposure through internal response header on Next.js E… |
| [CVE-2026-119347, GHSA-7qx7-33qx-rqx2](nextjs-cve-2026-119347.md) | Next.js | 2026-11-19 | medium | medium | Next.js: SVG rejection bypass in the image optimization |
| [CVE-2026-27978, GHSA-mq59-m269-xvcx](nextjs-cve-2026-27978.md) | Next.js | 2026-03-17 | medium | medium | Next.js: null origin can bypass Server Actions CSRF checks |
| [CVE-2026-27979, GHSA-h27x-g6w4-24gq](nextjs-cve-2026-27979.md) | Next.js | 2026-03-17 | medium | medium | Next.js: Unbounded postponed resume buffering can lead to DoS |
| [CVE-2026-44576, GHSA-wfc6-r584-vfw7](nextjs-cve-2026-44576.md) | Next.js | 2026-05-11 | medium | medium | Next.js vulnerable to cache poisoning in React Server Component responses |
| [CVE-2026-94543, GHSA-4jqv-mc3x-m676](nextjs-cve-2026-94543.md) | Next.js | 2026-10-07 | medium | medium | Next.js has cache poisoning of SSG and ISR pages in self-hosted applications |
| [CVE-2026-44572, GHSA-3g8h-86w9-wvmq](nextjs-cve-2026-44572.md) | Next.js | 2026-05-11 | low | medium | Next.js's Middleware / Proxy redirects can be cache-poisoned |
| [CVE-2026-44582, GHSA-vfv6-92ff-j949](nextjs-cve-2026-44582.md) | Next.js | 2026-05-11 | low | medium | Next.js vulnerable to cache poisoning via collisions in React Server Component… |
| [CVE-2026-75604, GHSA-p293-qw3h-jr36](nextjs-cve-2026-75604.md) | Next.js | 2026-09-08 | critical | low | Next.js: Unauthenticated Remote Code Execution on windows-hosted servers |
| [GHSA-2464-fhr4-w9xw](nextjs-ghsa-2464-fhr4-w9xw.md) | Next.js | 2026-10-22 | critical | low | Next.js: Unauthenticated Remote Code Execution in Image Optimization API when S… |
| [GHSA-2xp9-vwfh-vxw4](nextjs-ghsa-2xp9-vwfh-vxw4.md) | Next.js | 2026-09-08 | critical | low | Next.js: Unauthenticated Remote Code Execution in Image Optimization API when A… |
| [GHSA-673q-mjm6-r5xr](nextjs-ghsa-673q-mjm6-r5xr.md) | Next.js | 2026-10-22 | critical | low | Next.js: Unauthenticated Remote Code Execution in `use cache` functions returni… |
| [GHSA-vcvr-r3jv-pc5j](nextjs-ghsa-vcvr-r3jv-pc5j.md) | Next.js | 2026-09-30 | critical | low | Next.js: Remote Code Execution in next/og ImageResponse |
| [CVE-2026-154798, GHSA-4f2j-f7g9-g3gf](nextjs-cve-2026-154798.md) | Next.js | 2026-12-15 | high | low | Platform credential disclosure via Server Action redirect chains in Next.js App… |
| [CVE-2026-154799, GHSA-7v27-pfr2-q832](nextjs-cve-2026-154799.md) | Next.js | 2026-12-15 | high | low | Denial of service in self-hosted Next.js image optimization |
| [CVE-2026-154800, GHSA-8887-pcm3-cj28](nextjs-cve-2026-154800.md) | Next.js | 2026-12-15 | high | low | Denial of service in Next.js Image Optimization via crafted TIFF image |
| [CVE-2026-154808, GHSA-rq6j-fh97-5944](nextjs-cve-2026-154808.md) | Next.js | 2026-12-15 | high | low | Unsafe distDir exposes private build artifacts and Server Action encryption keys |
| [CVE-2026-44579, GHSA-mg66-mrh9-m8jx](nextjs-cve-2026-44579.md) | Next.js | 2026-05-11 | high | low | Next.js vulnerable to Denial of Service via connection exhaustion in applicatio… |
| [CVE-2026-64641, GHSA-m99w-x7hq-7vfj](nextjs-cve-2026-64641.md) | Next.js | 2026-07-22 | high | low | Next.js: Denial of Service in App Router using Server Actions |
| [CVE-2026-64645, GHSA-p9j2-gv94-2wf4](nextjs-cve-2026-64645.md) | Next.js | 2026-07-22 | high | low | Next.js: Server-Side Request Forgery in rewrites via attacker-controlled destin… |
| [CVE-2026-94482, GHSA-p3m5-59mp-jv5r](nextjs-cve-2026-94482.md) | Next.js | 2026-10-22 | high | low | Next.js: Denial of Service in App Router using Server Actions |
| [CVE-2026-94483, GHSA-cjq9-62q9-8jv4](nextjs-cve-2026-94483.md) | Next.js | 2026-10-07 | high | low | Next.js has Server-Side Request Forgery in Image Optimization |
| [GHSA-8h8q-6873-q5fj](nextjs-ghsa-8h8q-6873-q5fj.md) | Next.js | 2026-05-11 | high | low | Next.js Vulnerable to Denial of Service with Server Components |
| [GHSA-h25m-26qc-wcjf](nextjs-ghsa-h25m-26qc-wcjf.md) | Next.js | 2026-01-28 | high | low | Next.js HTTP request deserialization can lead to DoS when using insecure React… |
| [GHSA-q4gf-8mx6-v5v3](nextjs-ghsa-q4gf-8mx6-v5v3.md) | Next.js | 2026-04-10 | high | low | Next.js has a Denial of Service with Server Components |
| [CVE-2025-59471, GHSA-9g9p-9gw9-jx7f](nextjs-cve-2025-59471.md) | Next.js | 2026-01-27 | medium | low | Next.js self-hosted applications vulnerable to DoS via Image Optimizer remotePa… |
| [CVE-2025-59472, GHSA-5f7q-jpqc-wp7h](nextjs-cve-2025-59472.md) | Next.js | 2026-01-28 | medium | low | Next.js has Unbounded Memory Consumption via PPR Resume Endpoint |
| [CVE-2026-103004, GHSA-h694-7cp9-m8p3](nextjs-cve-2026-103004.md) | Next.js | 2026-10-22 | medium | low | next.js cache leak across root param values in nested 'use cache' functions |
| [CVE-2026-119349, GHSA-rhh4-g77r-r9qj](nextjs-cve-2026-119349.md) | Next.js | 2026-11-19 | medium | low | Next.js: Cross-user cache disclosure and poisoning in Next.js use cache with bi… |
| [CVE-2026-119350, GHSA-vvgp-ww4w-46vf](nextjs-cve-2026-119350.md) | Next.js | 2026-11-19 | medium | low | Next.js: Cache poisoning of shared fallback shells in Cache Components via requ… |
| [CVE-2026-119351, GHSA-vc7v-qv4w-wrv8](nextjs-cve-2026-119351.md) | Next.js | 2026-11-17 | medium | low | Next.js: Cache leak across root param values in nested 'use cache' functions vi… |
| [CVE-2026-119790, GHSA-mfr8-8qww-v76h](nextjs-cve-2026-119790.md) | Next.js | 2026-11-16 | medium | low | Next.js: Information disclosure across root params when a 'use cache' function… |
| [CVE-2026-154807, GHSA-ccxq-p9j9-rxm5](nextjs-cve-2026-154807.md) | Next.js | 2026-12-15 | medium | low | Turbopack font fetching trusts compromised certificate authorities |
| [CVE-2026-154810, GHSA-v7pf-f7p7-pj9g](nextjs-cve-2026-154810.md) | Next.js | 2026-12-15 | medium | low | Cross-site scripting via cross-origin link prefetch in Next.js App Router |
| [CVE-2026-27980, GHSA-3x4c-7xq6-9pq8](nextjs-cve-2026-27980.md) | Next.js | 2026-03-17 | medium | low | Next.js: Unbounded next/image disk cache growth can exhaust storage |
| [CVE-2026-44577, GHSA-h64f-5h5j-jqjh](nextjs-cve-2026-44577.md) | Next.js | 2026-05-11 | medium | low | Next.js has a Denial of Service in the Image Optimization API |
| [CVE-2026-44580, GHSA-gx5p-jg67-6x7h](nextjs-cve-2026-44580.md) | Next.js | 2026-05-11 | medium | low | Next.js has cross-site scripting in beforeInteractive scripts with untrusted in… |
| [CVE-2026-44581, GHSA-ffhc-5mcf-pf4q](nextjs-cve-2026-44581.md) | Next.js | 2026-05-11 | medium | low | Next.js vulnerable to cross-site scripting in App Router applications using CSP… |
| [CVE-2026-64643, GHSA-955p-x3mx-jcvp](nextjs-cve-2026-64643.md) | Next.js | 2026-07-22 | medium | low | Next.js: Unauthenticated disclosure of internal Server Function endpoints |
| [CVE-2026-64644, GHSA-q8wf-6r8g-63ch](nextjs-cve-2026-64644.md) | Next.js | 2026-07-22 | medium | low | Next.js: Denial of Service in the Image Optimization API using SVGs |
| [CVE-2026-64646, GHSA-4c39-4ccg-62r3](nextjs-cve-2026-64646.md) | Next.js | 2026-07-22 | medium | low | Next.js: Unbounded Server Action payload in Edge runtime |
| [CVE-2026-64647, GHSA-4633-3j49-mh5q](nextjs-cve-2026-64647.md) | Next.js | 2026-07-22 | medium | low | Next.js: Cache confusion of response bodies for requests with bodies containing… |
| [CVE-2026-64648, GHSA-68g3-v927-f742](nextjs-cve-2026-64648.md) | Next.js | 2026-07-22 | medium | low | Next.js: Cache confusion of response bodies for requests with bodies |
| [CVE-2026-94484, GHSA-mcj8-r9mp-w47p](nextjs-cve-2026-94484.md) | Next.js | 2026-10-07 | medium | low | Next.js has cache poisoning in SSG/ISR rendering that leads to cross-user conte… |
| [CVE-2026-94485, GHSA-f87g-xv8r-7p7x](nextjs-cve-2026-94485.md) | Next.js | 2026-10-07 | medium | low | Next.js has information disclosure in App Router metadata image routes via dyna… |
| [CVE-2026-94544, GHSA-3w37-wq28-93x7](nextjs-cve-2026-94544.md) | Next.js | 2026-10-07 | medium | low | Next.js: Pending `use cache` fill can leak Draft Mode content into regular resp… |
| [CVE-2026-27977, GHSA-jcc7-9wpm-mj36](nextjs-cve-2026-27977.md) | Next.js | 2026-03-17 | low | low | Next.js: null origin can bypass dev HMR websocket CSRF checks |
| [CVE-2026-94486, GHSA-39w2-rjm5-chcv](nextjs-cve-2026-94486.md) | Next.js | 2026-10-07 | low | low | Next.js has information disclosure in development server's Model Context Protoc… |
| [CVE-2026-44373, GHSA-5w89-w975-hf9q](nitro-cve-2026-44373.md) | Nitro (Nuxt server) | 2026-05-06 | medium | high | Nitro has a proxy scope bypass via percent-encoded path traversal in `routeRule… |
| [GHSA-g68v-xwhh-ccp5](nitro-ghsa-g68v-xwhh-ccp5.md) | Nitro (Nuxt server) | 2026-10-29 | medium | high | Global and route-scoped middleware is skipped for routes matched by a `cache`/`… |
| [GHSA-rhhp-7488-3qwf](nitro-ghsa-rhhp-7488-3qwf.md) | Nitro (Nuxt server) | 2026-11-02 | medium | high | Proxy route rule scope bypass via empty `//` segment and prefix re-entry |
| [CVE-2026-44372, GHSA-9phm-9p8f-hw5m](nitro-cve-2026-44372.md) | Nitro (Nuxt server) | 2026-05-06 | medium | medium | Nitro has an Open Redirect via Protocol-Relative URL Bypass in Wildcard Route R… |
| [GHSA-39r7-wfcx-99xg](nitro-ghsa-39r7-wfcx-99xg.md) | Nitro (Nuxt server) | 2026-11-02 | medium | medium | Cached event handlers might share entries across HTTP methods or replay per-use… |
| [GHSA-pqxc-r4h5-jc95](nitro-ghsa-pqxc-r4h5-jc95.md) | Nitro (Nuxt server) | 2026-11-02 | medium | medium | Open redirect via backslash and control characters in wildcard `redirect` route… |
| [CVE-2026-21710](nodejs-cve-2026-21710.md) | Node.js | 2026-03-24 | high | high | Denial of Service via __proto__ header name in req.headersDistinct (Uncaught Ty… |
| [CVE-2026-58044](nodejs-cve-2026-58044.md) | Node.js | 2026-07-29 | low | high | HTTP parser header truncation can enable request smuggling |
| [CVE-2026-143945, GHSA-x786-6gw9-p85p](nodejs-cve-2026-143945.md) | Node.js | 2026-12-17 | critical | medium | Memory corruption in JSON.parse() on malformed input |
| [CVE-2025-59465](nodejs-cve-2025-59465.md) | Node.js | 2026-01-13 | high | medium | Node.js HTTP/2 server crashes with unhandled error when receiving malformed HEA… |
| [CVE-2026-111497](nodejs-cve-2026-111497.md) | Node.js | 2026-10-21 | high | medium | Node.js Brotli decoder out-of-bounds write permits remote code execution |
| [CVE-2026-123863](nodejs-cve-2026-123863.md) | Node.js | 2026-11-11 | high | medium | HTTP/2: remote abort, CHECK_EQ(current_nghttp2_memory_, 0) in ~Http2Session() |
| [CVE-2026-123865](nodejs-cve-2026-123865.md) | Node.js | 2026-11-11 | high | medium | HTTP/2 sessions never clean up if a protocol error is triggered during connecti… |
| [CVE-2026-123866](nodejs-cve-2026-123866.md) | Node.js | 2026-11-11 | high | medium | HTTP/2 stream teardown can send freed response memory to the peer |
| [CVE-2026-123874](nodejs-cve-2026-123874.md) | Node.js | 2026-11-11 | high | medium | HTTP/2: use-after-free of Http2Stream when a respondWithFile() stream is reset… |
| [CVE-2026-143941](nodejs-cve-2026-143941.md) | Node.js | 2026-12-09 | high | medium | HTTP/2: use-after-free of an in-flight file read when a respondWithFD() stream… |
| [CVE-2026-56846](nodejs-cve-2026-56846.md) | Node.js | 2026-07-29 | high | medium | HTTP/2 retained headers can bypass maxSessionMemory limits |
| [CVE-2026-56848](nodejs-cve-2026-56848.md) | Node.js | 2026-07-29 | high | medium | HTTP/2 re-entrant send can cause heap-use-after-free |
| [CVE-2026-123828](nodejs-cve-2026-123828.md) | Node.js | 2026-11-11 | medium | medium | Remote unauthenticated HTTP/2 heap-buffer-overflow in session.altsvc() with a l… |
| [CVE-2026-123868](nodejs-cve-2026-123868.md) | Node.js | 2026-11-11 | medium | medium | HTTP/2 inbound data queued on an undrained stream is charged to no session budg… |
| [CVE-2026-123875](nodejs-cve-2026-123875.md) | Node.js | 2026-11-11 | medium | medium | HTTP/2: cancelling one respondWithFile() download crashes the server (NULL dere… |
| [CVE-2026-143884](nodejs-cve-2026-143884.md) | Node.js | 2026-12-09 | medium | medium | Http2Session::HasStreamsAbandonedByNghttp2 Session Hang & Error Bypasses |
| [CVE-2026-143936](nodejs-cve-2026-143936.md) | Node.js | 2026-12-09 | medium | medium | Http2Session OnStreamAfterWrite, Pull-Mode & ReadStart maxSessionMemory Bypasses |
| [CVE-2026-144283](nodejs-cve-2026-144283.md) | Node.js | 2026-12-09 | medium | medium | An https or http2 server that refuses a client with socket.destroy() in a 'secu… |
| [CVE-2026-21712](nodejs-cve-2026-21712.md) | Node.js | 2026-03-24 | medium | medium | Assertion error in node_url.cc via malformed URL format leads to Node.js crash |
| [CVE-2026-21714](nodejs-cve-2026-21714.md) | Node.js | 2026-03-24 | medium | medium | Memory leak in Node.js HTTP/2 server via WINDOW_UPDATE on stream 0 leads to res… |
| [CVE-2026-21717](nodejs-cve-2026-21717.md) | Node.js | 2026-03-24 | medium | medium | HashDoS in V8 |
| [CVE-2026-48619](nodejs-cve-2026-48619.md) | Node.js | 2026-06-18 | medium | medium | Unbounded memory growth in node:http2 clients via attacker-controlled ORIGIN fr… |
| [CVE-2026-48937](nodejs-cve-2026-48937.md) | Node.js | 2026-06-18 | medium | medium | HTTP/2 sessions never clean up after GOAWAY on invalid protocol errors |
| [CVE-2026-58045](nodejs-cve-2026-58045.md) | Node.js | 2026-07-29 | medium | medium | node:zlib sync APIs can crash on spoofed TypedArray length |
| [CVE-2026-106070](nodejs-cve-2026-106070.md) | Node.js | 2026-10-21 | low | medium | Node.js ZipFile returns attacker-controlled prefix bytes after failed ZIP heade… |
| [CVE-2026-123862](nodejs-cve-2026-123862.md) | Node.js | 2026-11-11 | low | medium | zlib: a pending params() plus destroy() throws an uncatchable ERR_INTERNAL_ASSE… |
| [CVE-2025-55130](nodejs-cve-2025-55130.md) | Node.js | 2026-01-13 | high | low | Bypass File System Permissions using crafted symlinks |
| [CVE-2025-55131](nodejs-cve-2025-55131.md) | Node.js | 2026-01-13 | high | low | Timeout-based race conditions make Uint8Array/Buffer.alloc non-zerofilled |
| [CVE-2026-105482](nodejs-cve-2026-105482.md) | Node.js | 2026-10-21 | high | low | dns.resolve truncates names containing NUL char |
| [CVE-2026-105483](nodejs-cve-2026-105483.md) | Node.js | 2026-10-21 | high | low | TLS certificate hostname bypass when the IP is written fullwidth digits |
| [CVE-2026-106069](nodejs-cve-2026-106069.md) | Node.js | 2026-10-21 | high | low | TLS certificate hostname bypass when the host loosely resolves to an IP address |
| [CVE-2026-123864](nodejs-cve-2026-123864.md) | Node.js | 2026-11-11 | high | low | HTTPS: a zero-length TLS write re-enters llhttp_execute(), and the server copie… |
| [CVE-2026-123872](nodejs-cve-2026-123872.md) | Node.js | 2026-11-11 | high | low | TLS 1.2 renegotiation allows clients to change servername unilaterally to bypas… |
| [CVE-2026-126051](nodejs-cve-2026-126051.md) | Node.js | 2026-11-11 | high | low | Node.js is vulnerable to a remotely triggerable uncaught exception in TLS serve… |
| [CVE-2026-143942](nodejs-cve-2026-143942.md) | Node.js | 2026-12-09 | high | low | TLS clients who renegotiate to switch their client certificate leave authorized… |
| [CVE-2026-143943](nodejs-cve-2026-143943.md) | Node.js | 2026-12-09 | high | low | Incomplete fix for CVE-2026-106072: a bracketed IPv6 literal skips IP SAN match… |
| [CVE-2026-143948](nodejs-cve-2026-143948.md) | Node.js | 2026-12-09 | high | low | crypto: PEM public key with Proc-Type/DEK-Info headers makes OpenSSL read a pas… |
| [CVE-2026-21637](nodejs-cve-2026-21637.md) | Node.js | 2026-01-13 | high | low | TLS PSK/ALPN Callback Exceptions Bypass Error Handlers, Causing DoS and FD Leak |
| [CVE-2026-48618](nodejs-cve-2026-48618.md) | Node.js | 2026-06-18 | high | low | Node.js unicode dot separator handling can lead to tls wildcard-depth authentic… |
| [CVE-2026-48933](nodejs-cve-2026-48933.md) | Node.js | 2026-06-18 | high | low | Node.js WebCrypto AES Integer Overflow Leads to Remote Process Abort (DoS) |
| [CVE-2026-58043](nodejs-cve-2026-58043.md) | Node.js | 2026-07-29 | high | low | Permission Model path matching can over-grant filesystem access |
| [CVE-2025-59464](nodejs-cve-2025-59464.md) | Node.js | 2026-01-13 | medium | low | Memory leak that enables remote Denial of Service against applications processi… |
| [CVE-2025-59466](nodejs-cve-2025-59466.md) | Node.js | 2026-01-13 | medium | low | Uncatchable 'Maximum call stack size exceeded' error on Node.js via async_hooks… |
| [CVE-2026-105481](nodejs-cve-2026-105481.md) | Node.js | 2026-10-21 | medium | low | Keep-alive socket process a response that was written before the request was se… |
| [CVE-2026-106072](nodejs-cve-2026-106072.md) | Node.js | 2026-10-21 | medium | low | Improper certificate validation for non-canonical IPv4 hostnames allows DNS SAN… |
| [CVE-2026-106074](nodejs-cve-2026-106074.md) | Node.js | 2026-10-21 | medium | low | crypto.randomUUID() and randomInt() entropy caches are saved into user-land sta… |
| [CVE-2026-123867](nodejs-cve-2026-123867.md) | Node.js | 2026-11-11 | medium | low | CA-only SNI client-CA overrides fail open to the default CA, bypassing per-host… |
| [CVE-2026-123871](nodejs-cve-2026-123871.md) | Node.js | 2026-11-11 | medium | low | Proxy credentials disclosed in ERR_PROXY_INVALID_CONFIG error messages |
| [CVE-2026-123877](nodejs-cve-2026-123877.md) | Node.js | 2026-11-11 | medium | low | Certificate validation bypass in Node.js https.Agent via cross-policy TLS sessi… |
| [CVE-2026-143937](nodejs-cve-2026-143937.md) | Node.js | 2026-12-09 | medium | low | Node.js v26.13.1 PSK ticket crosses distinct per-TLSSocket authentication realm… |
| [CVE-2026-143938](nodejs-cve-2026-143938.md) | Node.js | 2026-12-09 | medium | low | ca: [] SNI context inherits the default mTLS CA |
| [CVE-2026-143940](nodejs-cve-2026-143940.md) | Node.js | 2026-12-09 | medium | low | BindSessionsToServerName and CertCbDone mTLS Resumption & SNI CRL Revocation By… |
| [CVE-2026-143946](nodejs-cve-2026-143946.md) | Node.js | 2026-12-09 | medium | low | Node.js Permission Model: fs.readFile/writeFile check a second copy of a Buffer… |
| [CVE-2026-143947](nodejs-cve-2026-143947.md) | Node.js | 2026-12-09 | medium | low | Node.js TLS external session cache resumes mTLS identities across SNI trust pol… |
| [CVE-2026-143949](nodejs-cve-2026-143949.md) | Node.js | 2026-12-09 | medium | low | net.Server blockList silently dropped on Worker transfer leads to inbound autho… |
| [CVE-2026-144275](nodejs-cve-2026-144275.md) | Node.js | 2026-12-09 | medium | low | Potential Incomplete Remediation of CVE-2026-123871: Proxy Credential Disclosur… |
| [CVE-2026-144276](nodejs-cve-2026-144276.md) | Node.js | 2026-12-09 | medium | low | Incomplete fix for CVE-2026-58040: the per-request checkServerIdentity reuse ex… |
| [CVE-2026-144277](nodejs-cve-2026-144277.md) | Node.js | 2026-12-09 | medium | low | TLS session wrap binds claimed servername after CSI failure; secure resume skip… |
| [CVE-2026-21636](nodejs-cve-2026-21636.md) | Node.js | 2026-01-13 | medium | low | Node.js permission model bypass via unchecked Unix Domain Socket connections (U… |
| [CVE-2026-21711](nodejs-cve-2026-21711.md) | Node.js | 2026-03-24 | medium | low | Node.js Permission Model bypass: UDS server bind/listen works without --allow-n… |
| [CVE-2026-21713](nodejs-cve-2026-21713.md) | Node.js | 2026-03-24 | medium | low | Timing side-channel in HMAC verification via memcmp() in crypto_hmac.cc leads t… |
| [CVE-2026-48615](nodejs-cve-2026-48615.md) | Node.js | 2026-06-18 | medium | low | Proxy credentials leaked in ERR_PROXY_TUNNEL error message |
| [CVE-2026-48928](nodejs-cve-2026-48928.md) | Node.js | 2026-06-18 | medium | low | Uppercase sni context matching can lead to mtls authorization bypass due to cas… |
| [CVE-2026-48930](nodejs-cve-2026-48930.md) | Node.js | 2026-06-18 | medium | low | Embedded-nul hostnames can lead to silent authority rebinding due to c-string t… |
| [CVE-2026-48934](nodejs-cve-2026-48934.md) | Node.js | 2026-06-18 | medium | low | TLS host identity verification bypass via session reuse with different serverna… |
| [CVE-2026-56850](nodejs-cve-2026-56850.md) | Node.js | 2026-07-29 | medium | low | HTTPS Agent can reuse mTLS identities across PFX certificates |
| [CVE-2026-58040](nodejs-cve-2026-58040.md) | Node.js | 2026-07-29 | medium | low | HTTPS Agent session reuse can skip hostname verification |
| [CVE-2026-58041](nodejs-cve-2026-58041.md) | Node.js | 2026-07-29 | medium | low | node:sqlite SQLTagStore iterator replay can re-execute writes |
| [CVE-2026-58042](nodejs-cve-2026-58042.md) | Node.js | 2026-07-29 | medium | low | dns.resolveAny() can abort on DNS responses with many A records |
| [CVE-2025-55132](nodejs-cve-2025-55132.md) | Node.js | 2026-01-13 | low | low | fs.futimes() Bypasses Read-Only Permission Model |
| [CVE-2026-106071](nodejs-cve-2026-106071.md) | Node.js | 2026-10-21 | low | low | Permission Model filesystem over-grant via wildcard radix lookup |
| [CVE-2026-106073](nodejs-cve-2026-106073.md) | Node.js | 2026-10-21 | low | low | Permission Model bypass with fs.realpathSync |
| [CVE-2026-123829](nodejs-cve-2026-123829.md) | Node.js | 2026-11-11 | low | low | Permission Model Bypass in recursive fs.watch Leaks Names of Denied Descendants |
| [CVE-2026-123873](nodejs-cve-2026-123873.md) | Node.js | 2026-12-09 | low | low | Permission Model Bypass: v8.setHeapSnapshotNearHeapLimit() Writes Heap Snapshot… |
| [CVE-2026-21715](nodejs-cve-2026-21715.md) | Node.js | 2026-03-24 | low | low | Permission Model Bypass in realpathSync.native Allows File Existence Disclosure |
| [CVE-2026-21716](nodejs-cve-2026-21716.md) | Node.js | 2026-03-24 | low | low | CVE-2024-36137 Patch Bypass - FileHandle.chmod/chown |
| [CVE-2026-48617](nodejs-cve-2026-48617.md) | Node.js | 2026-06-18 | low | low | Permission Model Bypass via process.report.writeReport() Path Misvalidation |
| [CVE-2026-48931](nodejs-cve-2026-48931.md) | Node.js | 2026-06-18 | low | low | HTTP Response Queue Poisoning via TOCTOU Race Condition in http.Agent |
| [CVE-2026-48935](nodejs-cve-2026-48935.md) | Node.js | 2026-06-18 | low | low | Permission Model bypass via FileHandle.utimes() in the promises API |
| [CVE-2026-48936](nodejs-cve-2026-48936.md) | Node.js | 2026-06-18 | low | low | Unix domain socket server bypasses --permission network restrictions (incomplet… |
| [CVE-2026-56847](nodejs-cve-2026-56847.md) | Node.js | 2026-07-29 | low | low | Permission Model allows trace events to write outside the allowlist |
| [CVE-2026-58039](nodejs-cve-2026-58039.md) | Node.js | 2026-07-29 | low | low | Permission Model allows process reports to write outside the allowlist |
| [CVE-2026-114131, GHSA-6gq8-jgmh-3ffp](nuxt-cve-2026-114131.md) | Nuxt | 2026-10-22 | medium | high | Nuxt: Route rules are matched against the raw request path, so a percent-encode… |
| [CVE-2026-114132, GHSA-vjh5-4x84-xrqp](nuxt-cve-2026-114132.md) | Nuxt | 2026-10-22 | medium | high | Nuxt: Server-side route rules (`redirect`, `headers`, `proxy`, `ssr`) are skipp… |
| [CVE-2026-119200, GHSA-9v7c-q64q-vv33](nuxt-cve-2026-119200.md) | Nuxt | 2026-10-30 | medium | high | Nuxt: Dot segments in the request path bypass `server/middleware` path checks a… |
| [CVE-2026-128077, GHSA-r99w-jh2x-3mg9](nuxt-cve-2026-128077.md) | Nuxt | 2026-11-02 | medium | high | Incomplete fix for GHSA-9v7c-q64q-vv33: a leading `//` in the request path bypa… |
| [CVE-2026-47200, GHSA-hg3f-28rg-4jxj](nuxt-cve-2026-47200.md) | Nuxt | 2026-05-29 | medium | high | Nuxt's route middleware is not enforced when rendering `.server.vue` pages via… |
| [GHSA-jxc9-w3j6-pwp2](nuxt-ghsa-jxc9-w3j6-pwp2.md) | Nuxt | 2026-11-24 | medium | high | Nuxt route rules for a page are not applied to its `_payload.json`, so redirect… |
| [GHSA-2fxj-c3j7-rr69](nuxt-ghsa-2fxj-c3j7-rr69.md) | Nuxt | 2026-10-27 | low | high | Server island endpoint does not apply `redirect` route rules to `.server.vue` p… |
| [CVE-2026-56326, GHSA-c9cv-mq2m-ppp3](nuxt-cve-2026-56326.md) | Nuxt | 2026-06-16 | medium | medium | Nuxt: URL-handling weaknesses in `navigateTo` and `reloadNuxtApp`: SSR open red… |
| [CVE-2026-46342, GHSA-g8wj-3cr3-6w7v](nuxt-cve-2026-46342.md) | Nuxt | 2026-05-19 | low | medium | Nuxt: `__nuxt_island` endpoint does not bind responses to request props, enabli… |
| [CVE-2026-71319, GHSA-279x-mwfv-vcqv](nuxt-cve-2026-71319.md) | Nuxt | 2026-08-05 | critical | low | Unauthenticated Nuxt DevTools RPC allows arbitrary command execution on the dev… |
| [CVE-2026-53721, GHSA-mm7m-92g8-7m47](nuxt-cve-2026-53721.md) | Nuxt | 2026-06-16 | high | low | Nuxt: Route-rule middleware bypass via case-sensitivity mismatch between vue-ro… |
| [CVE-2026-71314, GHSA-hxcr-hm88-mpq6](nuxt-cve-2026-71314.md) | Nuxt | 2026-08-05 | high | low | Nuxt: Unauthenticated out-of-memory crash via unbounded v-for expansion in isla… |
| [CVE-2026-71315, GHSA-hxvh-4h3w-prp9](nuxt-cve-2026-71315.md) | Nuxt | 2026-08-05 | high | low | Nuxt route rules silently dropped for mixed-case paths, bypassing appMiddleware… |
| [CVE-2026-71316, GHSA-wm8w-6qjm-cv43](nuxt-cve-2026-71316.md) | Nuxt | 2026-08-05 | high | low | Nuxt runtime payload cache discloses another user's SSR data across users and t… |
| [CVE-2026-71320, GHSA-9473-5f9j-94wq](nuxt-cve-2026-71320.md) | Nuxt | 2026-08-05 | high | low | Nuxt: Server-Side Remote Code Execution via Runtime Template Injection in Nuxt… |
| [CVE-2026-71321, GHSA-9pgf-384g-p7mv](nuxt-cve-2026-71321.md) | Nuxt | 2026-08-05 | high | low | Nuxt: Unauthenticated CPU exhaustion parsing and hashing the Nuxt island endpoi… |
| [CVE-2026-114133, GHSA-xfq5-w38q-pc2x](nuxt-cve-2026-114133.md) | Nuxt | 2026-10-22 | medium | low | Nuxt server islands render `useHeadSafe` input without sanitisation |
| [CVE-2026-119198, GHSA-x287-wcfc-q46c](nuxt-cve-2026-119198.md) | Nuxt | 2026-10-30 | medium | low | Nuxt dev server arbitrary file read through client error reports |
| [CVE-2026-119199, GHSA-648h-gw55-m2g7](nuxt-cve-2026-119199.md) | Nuxt | 2026-10-30 | medium | low | Nuxt dev server exposes private runtime config through the Nitro dev bundle |
| [CVE-2026-119201, GHSA-3xf4-9g3c-4h4w](nuxt-cve-2026-119201.md) | Nuxt | 2026-10-30 | medium | low | Nuxt dev server exposes generated appSecret through Vite file serving |
| [CVE-2026-128070, GHSA-mjrq-cffv-q4qc](nuxt-cve-2026-128070.md) | Nuxt | 2026-11-02 | medium | low | Nuxt dev server serves files from a parent directory with a stray lockfile or w… |
| [CVE-2026-128071, GHSA-f3x9-2chm-73c8](nuxt-cve-2026-128071.md) | Nuxt | 2026-11-16 | medium | low | Nuxt: Incomplete fix for GHSA-6gq8-jgmh-3ffp: an encoded slash (`%2F`) in the r… |
| [CVE-2026-128074, GHSA-r9jc-w898-3fv6](nuxt-cve-2026-128074.md) | Nuxt | 2026-11-16 | medium | low | Nuxt payload URL generation has quadratic cost for repeated slashes in the requ… |
| [CVE-2026-128075, GHSA-96x6-fvhx-49hg](nuxt-cve-2026-128075.md) | Nuxt | 2026-11-16 | medium | low | Nuxt exposes the message and data of unhandled errors thrown during server rend… |
| [CVE-2026-45669, GHSA-fx6j-w5w5-h468](nuxt-cve-2026-45669.md) | Nuxt | 2026-05-19 | medium | low | Nuxt: Reflected XSS in `navigateTo()` external redirect |
| [CVE-2026-45670, GHSA-6m52-m754-pw2g](nuxt-cve-2026-45670.md) | Nuxt | 2026-05-19 | medium | low | Nuxt: Dev server exposes built source over LAN to malicious sites (incomplete f… |
| [CVE-2026-49993, GHSA-x6qj-4h56-5rj5](nuxt-cve-2026-49993.md) | Nuxt | 2026-06-16 | medium | low | @nuxt/webpack-builder and @nuxt/rspack-builder dev server same-origin check byp… |
| [CVE-2026-53722, GHSA-934w-87qh-qr26](nuxt-cve-2026-53722.md) | Nuxt | 2026-06-16 | medium | low | Nuxt: Reflected XSS in `<NuxtLink>` via unsanitised `javascript:` or `data:` URL |
| [CVE-2026-56301, GHSA-534h-c3cw-v3h9](nuxt-cve-2026-56301.md) | Nuxt | 2026-06-16 | medium | low | Nuxt dev server vite-node IPC socket is world-connectable on Linux |
| [CVE-2026-71318, GHSA-48hr-524c-v5w3](nuxt-cve-2026-71318.md) | Nuxt | 2026-08-05 | medium | low | Nuxt: Unauthorized Component Instantiation via Server Island Props |
| [CVE-2026-72744, GHSA-7c4v-fwgw-9rf7](nuxt-cve-2026-72744.md) | Nuxt | 2026-08-07 | medium | low | Nuxt dev server discloses project root and workspace UUID via the Chrome DevToo… |
| [GHSA-vrh2-cfcx-c3fg](nuxt-ghsa-vrh2-cfcx-c3fg.md) | Nuxt | 2026-11-24 | medium | low | Incomplete fix for GHSA-f3x9-2chm-73c8: a repeated or leading encoded slash in… |
| [CVE-2026-114130, GHSA-jjm6-p2m9-9w4x](nuxt-cve-2026-114130.md) | Nuxt | 2026-10-22 | low | low | Nuxt: Incomplete fix for GHSA-934w-87qh-qr26: a `javascript:` URL prefixed with… |
| [CVE-2026-128072, GHSA-x2wv-5868-p7v2](nuxt-cve-2026-128072.md) | Nuxt | 2026-11-16 | low | low | @nuxt/webpack-builder and @nuxt/rspack-builder dev server serves built source t… |
| [CVE-2026-128076, GHSA-hf59-9xwc-2g4p](nuxt-cve-2026-128076.md) | Nuxt | 2026-11-16 | low | low | Nuxt: Colliding island props can share one `/__nuxt_island` path (incomplete fi… |
| [CVE-2026-56317, GHSA-m3q2-p4fw-w38m](nuxt-cve-2026-56317.md) | Nuxt | 2026-06-16 | low | low | Cross-site scripting via <NoScript> slot content in Nuxt's head components |
| [GHSA-h5xj-x893-p5f7](nuxt-ghsa-h5xj-x893-p5f7.md) | Nuxt | 2026-11-24 | low | low | Nuxt dev server exposes private runtime config through earlier Nitro build outp… |
| [GHSA-p4h3-4h99-9665](nuxt-ghsa-p4h3-4h99-9665.md) | Nuxt | 2026-11-02 | low | low | Nuxt Vite server builder wildcard `redirect` route rules can redirect to anothe… |
| [GHSA-rq7w-g337-39qq](nuxt-ghsa-rq7w-g337-39qq.md) | Nuxt | 2026-06-15 | low | low | Nuxt: Dev server discloses project absolute path and persistent workspace UUID… |
| [GHSA-w7gw-66vg-99gq](nuxt-ghsa-w7gw-66vg-99gq.md) | Nuxt | 2026-10-16 | low | low | `getRouterParam` from `nuxt/server` can return a different param from the one h… |
| [CVE-2026-100409, GHSA-2vc4-c4r6-p6v6](opennext-cve-2026-100409.md) | OpenNext (Next.js adapters) | 2026-10-15 | high | high | OpenNext Cloudflare: Cache interception can bypass middleware protection for en… |
| [CVE-2026-3125, GHSA-c7mq-gh6q-6q7c](opennext-cve-2026-3125.md) | OpenNext (Next.js adapters) | 2026-03-05 | high | high | opennextjs-cloudflare has SSRF vulnerability via /cdn-cgi/ path normalization b… |
| [CVE-2026-89042](passport-cve-2026-89042.md) | Passport (passport-saml-encrypted strategy) | 2026-09-10 | unknown | low | SAML signature checking depends on an optional cert option, so unsigned respons… |
| [CVE-2026-89043](passport-cve-2026-89043.md) | Passport (passport-saml-encrypted strategy) | 2026-09-10 | unknown | low | Signature check and assertion extraction use separate lookups, so a prepended u… |
| [CVE-2026-22029, GHSA-2w69-qvjg-hvjx](react-router-cve-2026-22029.md) | React Router / Remix | 2026-01-08 | high | medium | React Router vulnerable to XSS via Open Redirects |
| [CVE-2026-34077, GHSA-rxv8-25v2-qmq8](react-router-cve-2026-34077.md) | React Router / Remix | 2026-06-04 | high | medium | React Router vulnerable to Denial of Service via reflected user input in single… |
| [GHSA-qwww-vcr4-c8h2](react-router-ghsa-qwww-vcr4-c8h2.md) | React Router / Remix | 2026-07-24 | high | medium | React Router: RSC Mode CSRF Bypass Allows Action Execution Before 400 Response |
| [CVE-2026-139997, GHSA-7m2v-44vx-v55w](react-router-cve-2026-139997.md) | React Router / Remix | 2026-12-01 | medium | medium | React Router: Open redirect via tab character in redirect() paths — bypass of t… |
| [CVE-2026-139999, GHSA-8wpx-2pj4-ggvx](react-router-cve-2026-139999.md) | React Router / Remix | 2026-12-01 | medium | medium | React Router: Cross-scheme CSRF bypass in Origin validation |
| [CVE-2026-22030, GHSA-h5cw-625j-3rxh](react-router-cve-2026-22030.md) | React Router / Remix | 2026-01-08 | medium | medium | React Router has CSRF issue in Action/Server Action Request Processing |
| [CVE-2026-40181, GHSA-2j2x-hqr9-3h42](react-router-cve-2026-40181.md) | React Router / Remix | 2026-06-03 | medium | medium | React Router's same-origin redirect with path starting // causes open redirect… |
| [CVE-2026-53668, GHSA-jjmj-jmhj-qwj2](react-router-cve-2026-53668.md) | React Router / Remix | 2026-07-23 | medium | medium | React Router: Open redirect leading to XSS |
| [CVE-2026-53669, GHSA-wrjc-x8rr-h8h6](react-router-cve-2026-53669.md) | React Router / Remix | 2026-07-23 | medium | medium | React Router: Open redirect via backslash in <Link> and useNavigate (CVE-2025-6… |
| [CVE-2026-53663, GHSA-84g9-w2xq-vcv6](react-router-cve-2026-53663.md) | React Router / Remix | 2026-06-15 | low | medium | React Router: Potential CSRF via PUT/PATCH/DELETE document requests |
| [CVE-2025-61686, GHSA-9583-h5hc-x8cw](react-router-cve-2025-61686.md) | React Router / Remix | 2026-01-08 | critical | low | React Router has Path Traversal in File Session Storage |
| [CVE-2025-59057, GHSA-3cgp-3xvw-98x8](react-router-cve-2025-59057.md) | React Router / Remix | 2026-01-08 | high | low | React Router has XSS Vulnerability |
| [CVE-2026-139995, GHSA-2rq8-3rm6-2w8f](react-router-cve-2026-139995.md) | React Router / Remix | 2026-12-01 | high | low | React Router: Unauthenticated denial of service via unbounded route-manifest pa… |
| [CVE-2026-139996, GHSA-qhgm-jj2j-75wj](react-router-cve-2026-139996.md) | React Router / Remix | 2026-12-01 | high | low | React Router: Prototype Pollution via Vendored turbo-stream Deserializer |
| [CVE-2026-139998, GHSA-x8j4-g9rr-8j87](react-router-cve-2026-139998.md) | React Router / Remix | 2026-12-01 | high | low | React Router: Polynomial-time ReDoS in matchPath and matchRoutes trailing-slash… |
| [CVE-2026-21884, GHSA-8v8x-cx79-35w7](react-router-cve-2026-21884.md) | React Router / Remix | 2026-01-08 | high | low | React Router SSR XSS in ScrollRestoration |
| [CVE-2026-33245, GHSA-8646-j5j9-6r62](react-router-cve-2026-33245.md) | React Router / Remix | 2026-06-03 | high | low | React Router vulnerable to XSS in unstable RSC redirect handling via javascript… |
| [CVE-2026-42211, GHSA-49rj-9fvp-4h2h](react-router-cve-2026-42211.md) | React Router / Remix | 2026-06-03 | high | low | React Router's vendored turbo-stream v2 allows arbitrary constructor invocation… |
| [CVE-2026-42342, GHSA-8x6r-g9mw-2r78](react-router-cve-2026-42342.md) | React Router / Remix | 2026-06-03 | high | low | React Router vulnerable to DoS via unbounded path expansion in __manifest endpo… |
| [CVE-2026-55685, GHSA-chx6-hx7r-mcp5](react-router-cve-2026-55685.md) | React Router / Remix | 2026-07-24 | high | low | React Router: Unauthenticated Denial of Service via Inefficient Route Matching |
| [GHSA-mp5r-736v-j8x9](react-router-ghsa-mp5r-736v-j8x9.md) | React Router / Remix | 2026-11-18 | high | low | Denial of service in Node.js request handling |
| [CVE-2025-68470, GHSA-9jcx-v3wj-wh4m](react-router-cve-2025-68470.md) | React Router / Remix | 2026-01-08 | medium | low | React Router has unexpected external redirect via untrusted paths |
| [CVE-2026-139994, GHSA-mjj8-rxh9-q8f5](react-router-cve-2026-139994.md) | React Router / Remix | 2026-12-01 | medium | low | React Router: Cross-site Scripting due to escapeHtml use in meta refresh HTML a… |
| [CVE-2026-33244, GHSA-f22v-gfqf-p8f3](react-router-cve-2026-33244.md) | React Router / Remix | 2026-06-03 | medium | low | React Router has stored XSS via unescaped Location header in prerendered redire… |
| [CVE-2026-53666, GHSA-337j-9hxr-rhxg](react-router-cve-2026-53666.md) | React Router / Remix | 2026-07-23 | medium | low | React Router: Arbitrary Constructor Injection via deserializeErrors() in React… |
| [CVE-2026-53667, GHSA-h8fp-f39c-q6mh](react-router-cve-2026-53667.md) | React Router / Remix | 2026-07-23 | medium | low | React Router: RSCErrorHandler Missing Protocol Validation (XSS) |
| [CVE-2026-126187, GHSA-xqc2-xf4c-x3h3](react-cve-2026-126187.md) | React Server Components | 2026-11-10 | critical | low | React: Unauthenticated Remote Code Execution in React Server Components |
| [CVE-2026-130165, GHSA-h3gv-c5rc-p453](react-cve-2026-130165.md) | React Server Components | 2026-10-14 | high | low | Denial of Service in Server Functions |
| [CVE-2026-23864, GHSA-83fc-fqcc-2hmg](react-cve-2026-23864.md) | React Server Components | 2026-01-29 | high | low | React Server Components have multiple Denial of Service Vulnerabilities |
| [CVE-2026-23869, GHSA-479c-33wc-g2pg](react-cve-2026-23869.md) | React Server Components | 2026-04-10 | high | low | React Server Components have a Denial of Service Vulnerability |
| [CVE-2026-23870, GHSA-rv78-f8rc-xrxh](react-cve-2026-23870.md) | React Server Components | 2026-05-11 | high | low | Facebook React has a Denial of Service Vulnerability in React Server Components |
| [CVE-2026-44907, GHSA-wx67-qw84-cm4g, GHSA-p2w6-cmq4-qjfj](react-cve-2026-44907.md) | React Server Components | 2026-07-22 | high | low | react-server-dom: Denial of Service in Server Functions |
| [GHSA-f69q-6fp2-6fw8](remix-ghsa-f69q-6fp2-6fw8.md) | Remix | 2026-12-16 | high | medium | HTTP/2 process crash in @remix-run/node-fetch-server |
| [GHSA-g68f-5cvg-88p3](remix-ghsa-g68f-5cvg-88p3.md) | Remix | 2026-12-16 | high | medium | Denial of service in @remix-run/multipart-parser |
| [GHSA-23h2-54hc-v3v6](remix-ghsa-23h2-54hc-v3v6.md) | Remix | 2026-12-16 | medium | medium | Incorrect request URL handling in @remix-run/node-fetch-server |
| [GHSA-xvp9-f9q6-cfjf](remix-ghsa-xvp9-f9q6-cfjf.md) | Remix | 2026-12-16 | medium | medium | Request path normalization can bypass access controls in @remix-run/node-fetch-… |
| [CVE-2026-102599, GHSA-2gc4-cqfq-p2gv](socketio-cve-2026-102599.md) | Socket.IO | 2026-09-29 | high | medium | Socket.IO: Engine.IO Protocol Revision Mismatch DoS |
| [CVE-2026-137200, GHSA-v775-f652-7rv6](socketio-cve-2026-137200.md) | Socket.IO | 2026-12-01 | high | medium | Socket.IO: Engine.IO DoS via unhandled upgrade error |
| [CVE-2026-144306, GHSA-c8pq-854x-25q2](socketio-cve-2026-144306.md) | Socket.IO | 2026-12-04 | high | medium | Socket.IO: Engine.IO DoS via memory exhaustion |
| [CVE-2026-59724, GHSA-gr94-w7qr-f4j3](socketio-cve-2026-59724.md) | Socket.IO | 2026-08-31 | high | medium | Socket.IO: Engine.IO WebTransport SID DoS |
| [CVE-2026-102600, GHSA-wfpm-5gcm-94cg](socketio-cve-2026-102600.md) | Socket.IO | 2026-10-05 | high | low | Socket.IO: Prototype Pollution via Unsafe Client Session Lookup |
| [CVE-2026-33151, GHSA-677m-j7p3-52f9](socketio-cve-2026-33151.md) | Socket.IO | 2026-03-18 | high | low | socket.io allows an unbounded number of binary attachments |
| [CVE-2026-59725, GHSA-r635-g3xr-vw7x](socketio-cve-2026-59725.md) | Socket.IO | 2026-07-20 | high | low | Socket.IO: Engine.IO Polling Transport Connection Exhaustion |
| [CVE-2026-69185, GHSA-2m8v-j782-fhvr](socketio-cve-2026-69185.md) | Socket.IO | 2026-08-03 | high | low | Socket.IO: Zero-attachment Memory Exhaustion |
| [GHSA-6mgr-mcq2-29qx](svelte-ghsa-6mgr-mcq2-29qx.md) | Svelte | 2026-11-25 | medium | medium | Unbounded allocation in array destructuring of array-like values |
| [GHSA-p965-6jxv-r66x](svelte-ghsa-p965-6jxv-r66x.md) | Svelte | 2026-11-25 | low | medium | Cross-site scripting via spread attributes in the Svelte client runtime |
| [GHSA-gw32-9rmw-qwww](svelte-ghsa-gw32-9rmw-qwww.md) | Svelte | 2026-01-16 | high | low | svelte is vulnerable to XSS with textarea bind:value |
| [CVE-2025-15265, GHSA-6738-r8g5-qwp3](svelte-cve-2025-15265.md) | Svelte | 2026-01-15 | medium | low | svelte vulnerable to Cross-site Scripting |
| [CVE-2026-27119, GHSA-h7h7-mm68-gmrc](svelte-cve-2026-27119.md) | Svelte | 2026-02-19 | medium | low | Svelte affected by XSS in SSR `<option>` element |
| [CVE-2026-27121, GHSA-f7gr-6p89-r883](svelte-cve-2026-27121.md) | Svelte | 2026-02-19 | medium | low | Svelte affected by cross-site scripting via spread attributes in Svelte SSR |
| [CVE-2026-27122, GHSA-m56q-vw4c-c2cp](svelte-cve-2026-27122.md) | Svelte | 2026-02-19 | medium | low | Svelte SSR does not validate dynamic element tag names in `<svelte:element>` |
| [CVE-2026-27125, GHSA-crpf-4hrx-3jrp](svelte-cve-2026-27125.md) | Svelte | 2026-02-19 | medium | low | Svelte SSR attribute spreading includes inherited properties from prototype cha… |
| [CVE-2026-27901, GHSA-phwv-c562-gvmh](svelte-cve-2026-27901.md) | Svelte | 2026-02-26 | medium | low | Svelte vulnerable to XSS during SSR with contenteditable `bind:innerText` and `… |
| [CVE-2026-27902, GHSA-qgvg-pr8v-6rr3](svelte-cve-2026-27902.md) | Svelte | 2026-02-26 | medium | low | Svelte: XSS via HTML Comment Injection in SSR Error Boundary Hydration Markers |
| [CVE-2026-42567, GHSA-9rmh-mm8f-r9h6](svelte-cve-2026-42567.md) | Svelte | 2026-05-14 | medium | low | Svelte: ReDoS in `<svelte:element>` Tag Validation |
| [CVE-2026-42573, GHSA-rcqx-6q8c-2c42](svelte-cve-2026-42573.md) | Svelte | 2026-05-14 | medium | low | Svelte Vulnerable to XSS via DOM Clobbering of Internal Framework State |
| [CVE-2026-42599, GHSA-pr6f-5x2q-rwfp](svelte-cve-2026-42599.md) | Svelte | 2026-05-14 | medium | low | Svelte SSR vulnerable to cross-site scripting via spread attributes |
| [GHSA-f3cj-j4f6-wq85](svelte-ghsa-f3cj-j4f6-wq85.md) | Svelte | 2026-05-14 | medium | low | Svelte: SSR XSS via Insecure Promise Serialization in hydratable |
| [GHSA-ggm8-cv6q-2c35](sveltekit-ghsa-ggm8-cv6q-2c35.md) | SvelteKit | 2026-11-25 | high | medium | Stack trace handling in production can be made to read arbitrary server files,… |
| [CVE-2026-128116, GHSA-rqp5-r3wg-vg35](sveltekit-cve-2026-128116.md) | SvelteKit | 2026-11-16 | medium | medium | SvelteKit: Protocol-relative module import during server-side route resolution… |
| [CVE-2026-128123, GHSA-rqw3-x7hx-mm3p](sveltekit-cve-2026-128123.md) | SvelteKit | 2026-11-13 | medium | medium | SvelteKit: `@sveltejs/adapter-node` crashes when proxying certain requests via… |
| [CVE-2026-27118, GHSA-9pq4-5hcf-288c](sveltekit-cve-2026-27118.md) | SvelteKit | 2026-02-19 | medium | medium | Cache poisoning in @sveltejs/adapter-vercel |
| [CVE-2026-40074, GHSA-3f6h-2hrp-w5wx](sveltekit-cve-2026-40074.md) | SvelteKit | 2026-04-10 | medium | medium | @sveltejs/kit: Unvalidated redirect in handle hook causes Denial-of-Service |
| [CVE-2026-66062, GHSA-29g2-3rmr-qm68](sveltekit-cve-2026-66062.md) | SvelteKit | 2026-08-07 | medium | medium | SvelteKit: ReDoS (O(n^2)) in content negotiation — unauthenticated DoS via the… |
| [GHSA-4f37-qxr7-j52m](sveltekit-ghsa-4f37-qxr7-j52m.md) | SvelteKit | 2026-11-25 | medium | medium | Missing `Vary: Accept` on some responses from routes with both a page and an en… |
| [GHSA-59wf-wmcq-r5j8](sveltekit-ghsa-59wf-wmcq-r5j8.md) | SvelteKit | 2026-11-25 | medium | medium | Memory exhaustion when reading remote functions `form` request bodies (experime… |
| [GHSA-5r92-qw5m-rwrr](sveltekit-ghsa-5r92-qw5m-rwrr.md) | SvelteKit | 2026-11-25 | medium | medium | Unbounded array lengths in data parsed from a remote functions `form` enable DoS |
| [CVE-2026-114060, GHSA-pfhg-q3qv-9q6r](sveltekit-cve-2026-114060.md) | SvelteKit | 2026-10-23 | low | medium | SvelteKit: URL redirection to untrusted site via enhanced form submission |
| [GHSA-mqj6-p822-rq2j](sveltekit-ghsa-mqj6-p822-rq2j.md) | SvelteKit | 2026-11-25 | low | medium | SvelteKit CSRF origin check does not cover some browser-generated requests to `… |
| [CVE-2025-67647, GHSA-j62c-4x62-9r35](sveltekit-cve-2025-67647.md) | SvelteKit | 2026-01-15 | high | low | SvelteKit is vulnerable to denial of service and possible SSRF when using prere… |
| [CVE-2026-128118, GHSA-m9j8-jcmv-hp69](sveltekit-cve-2026-128118.md) | SvelteKit | 2026-11-16 | high | low | SvelteKit: Build-time server-only module import guard could fail, resulting in… |
| [CVE-2026-128120, GHSA-3r8g-jcqq-3p5j](sveltekit-cve-2026-128120.md) | SvelteKit | 2026-11-16 | high | low | SvelteKit: DoS while parsing form data from a remote functions `form` |
| [CVE-2026-22803, GHSA-j2f3-wq62-6q46](sveltekit-cve-2026-22803.md) | SvelteKit | 2026-01-15 | high | low | @sveltejs/kit has memory amplification DoS vulnerability in Remote Functions bi… |
| [CVE-2026-40073, GHSA-2crg-3p73-43xp](sveltekit-cve-2026-40073.md) | SvelteKit | 2026-04-10 | high | low | @sveltejs/adapter-node has a BODY_SIZE_LIMIT bypass |
| [GHSA-h6r2-rmf2-rm62](sveltekit-ghsa-h6r2-rmf2-rm62.md) | SvelteKit | 2026-11-25 | high | low | `@sveltejs/adapter-node` crashes when redirecting to certain prerendered pages |
| [CVE-2026-114063, GHSA-xgrj-p7pg-6vm3](sveltekit-cve-2026-114063.md) | SvelteKit | 2026-10-05 | medium | low | `vite preview` path traversal vulnerability on Windows |
| [CVE-2026-128117, GHSA-mw6w-2fmv-pvw3](sveltekit-cve-2026-128117.md) | SvelteKit | 2026-11-13 | medium | low | SvelteKit: adapter-node crashes with an unhandled URIError when `reroute` rewri… |
| [CVE-2026-128119, GHSA-6cf5-gc4q-fm3x](sveltekit-cve-2026-128119.md) | SvelteKit | 2026-11-16 | medium | low | SvelteKit: Private `query.batch` functions could collide, producing unexpected… |
| [CVE-2026-128121, GHSA-jf9x-2fg2-hx4w](sveltekit-cve-2026-128121.md) | SvelteKit | 2026-11-13 | medium | low | SvelteKit: Prerendered paths are interpreted as regular expressions in Vercel r… |
| [CVE-2026-128122, GHSA-5wg4-q3ww-283h](sveltekit-cve-2026-128122.md) | SvelteKit | 2026-11-13 | medium | low | SvelteKit: Prerendered redirect paths can inject arbitrary rules into the `_red… |
| [CVE-2026-82256, GHSA-wqjv-9729-c5q2](sveltekit-cve-2026-82256.md) | SvelteKit | 2026-07-24 | medium | low | SvelteKit: Big remote form function payloads can cause Node process to crash |
| [CVE-2026-82257, GHSA-866w-xmhq-wj7x](sveltekit-cve-2026-82257.md) | SvelteKit | 2026-07-24 | medium | low | SvelteKit: Prototype pollution in file input deletion path in remote-function f… |
| [CVE-2026-82258, GHSA-hgv7-v322-mmgr](sveltekit-cve-2026-82258.md) | SvelteKit | 2026-05-21 | medium | low | @sveltejs/kit: `query.batch` cross-talk |
| [CVE-2026-82260, GHSA-vrhm-gvg7-fpcf](sveltekit-cve-2026-82260.md) | SvelteKit | 2026-02-19 | medium | low | Memory exhaustion in SvelteKit remote form deserialization (experimental only) |
| [CVE-2026-82261, GHSA-88qp-p4qg-rqm6](sveltekit-cve-2026-82261.md) | SvelteKit | 2026-02-19 | medium | low | CPU exhaustion in SvelteKit remote form deserialization (experimental only) |
| [GHSA-c35j-4mwc-3m4j](sveltekit-ghsa-c35j-4mwc-3m4j.md) | SvelteKit | 2026-11-25 | medium | low | Repeated issue processing in remote form SSR can cause denial of service (exper… |
| [GHSA-p442-5rpj-jqg7](sveltekit-ghsa-p442-5rpj-jqg7.md) | SvelteKit | 2026-11-25 | medium | low | Private `query.live` functions could collide, returning results from a differen… |
| [GHSA-prjg-x2qj-wj3g](sveltekit-ghsa-prjg-x2qj-wj3g.md) | SvelteKit | 2026-10-05 | medium | low | SSRF via redirects in server-side self-fetch fallbacks |
| [GHSA-x35v-76jc-m8f5](sveltekit-ghsa-x35v-76jc-m8f5.md) | SvelteKit | 2026-11-25 | medium | low | ReDoS in SvelteKit route matching for routes with multiple params |
| [CVE-2026-114061, GHSA-27mw-82g8-phjj](sveltekit-cve-2026-114061.md) | SvelteKit | 2026-10-23 | low | low | SvelteKit : XSS via untrusted cache-control header in prerendered page |
| [CVE-2026-82259, GHSA-fpg4-jhqr-589c](sveltekit-cve-2026-82259.md) | SvelteKit | 2026-02-28 | low | low | SvelteKit has deserialization expansion in unvalidated `form` remote function l… |
| [GHSA-cwcj-gpp3-m57m](sveltekit-ghsa-cwcj-gpp3-m57m.md) | SvelteKit | 2026-11-25 | low | low | Responses with immutable headers crash adapter-node when `reroute` changes the… |
| [CVE-2026-109829, GHSA-4w7w-5xrc-9h26](undici-cve-2026-109829.md) | undici (Node.js fetch) | 2026-10-27 | high | medium | undici vulnerable to cache poisoning and cross-user disclosure via cross-origin… |
| [CVE-2026-116592, GHSA-mqg3-3v4r-cm32](undici-cve-2026-116592.md) | undici (Node.js fetch) | 2026-11-05 | high | medium | undici vulnerable to cache poisoning and cross-user disclosure via intermediate… |
| [CVE-2026-133890, GHSA-v75p-g438-v7rr](undici-cve-2026-133890.md) | undici (Node.js fetch) | 2026-12-04 | high | medium | undici vulnerable to cache poisoning and cross-user disclosure via a protocol-r… |
| [CVE-2026-85152, GHSA-vp8m-p9jh-q5pm](undici-cve-2026-85152.md) | undici (Node.js fetch) | 2026-09-29 | high | medium | undici vulnerable to cross-origin cache poisoning via missing origin isolation… |
| [CVE-2026-120474, GHSA-7xg3-fphp-28hg](undici-cve-2026-120474.md) | undici (Node.js fetch) | 2026-11-05 | medium | medium | undici vulnerable to cross-user cache disclosure via same-origin redirect |
| [CVE-2026-129981, GHSA-qpmw-hmf2-3j36](undici-cve-2026-129981.md) | undici (Node.js fetch) | 2026-12-04 | medium | medium | undici vulnerable to cross-user cache disclosure via mismatched-ETag 304 revali… |
| [CVE-2026-139823, GHSA-g489-q6j6-rh55](undici-cve-2026-139823.md) | undici (Node.js fetch) | 2026-12-04 | medium | medium | undici vulnerable to cache poisoning and cross-host disclosure via a mismatched… |
| [CVE-2026-139839, GHSA-hx5c-5pjj-2548](undici-cve-2026-139839.md) | undici (Node.js fetch) | 2026-12-04 | medium | medium | undici vulnerable to cross-user cache disclosure via Vary added on background 3… |
| [CVE-2026-1525, GHSA-2mjp-6q6p-2qxm](undici-cve-2026-1525.md) | undici (Node.js fetch) | 2026-03-13 | medium | medium | Undici has an HTTP Request/Response Smuggling issue |
| [CVE-2026-16728, GHSA-8xcm-r25x-g524](undici-cve-2026-16728.md) | undici (Node.js fetch) | 2026-08-03 | medium | medium | undici vulnerable to downstream response desynchronization via retry interceptor |
| [CVE-2026-84933, GHSA-2jfj-6hjv-fm6j](undici-cve-2026-84933.md) | undici (Node.js fetch) | 2026-09-29 | medium | medium | undici vulnerable to cross-user cookie disclosure via Set-Cookie caching in sha… |
| [CVE-2026-9678, GHSA-pr7r-676h-xcf6](undici-cve-2026-9678.md) | undici (Node.js fetch) | 2026-06-18 | medium | medium | undici vulnerable to cross-user information disclosure via shared cache whitesp… |
| [CVE-2026-18540, GHSA-r53p-7pc4-xj5r](undici-cve-2026-18540.md) | undici (Node.js fetch) | 2026-09-29 | low | medium | undici vulnerable to downstream response splitting via retry interceptor |
| [CVE-2026-6733, GHSA-35p6-xmwp-9g52](undici-cve-2026-6733.md) | undici (Node.js fetch) | 2026-06-19 | low | medium | undici vulnerable to HTTP response queue poisoning via keep-alive socket reuse |
| [CVE-2026-109383, GHSA-2m5v-pch6-74hx](undici-cve-2026-109383.md) | undici (Node.js fetch) | 2026-10-27 | high | low | undici vulnerable to TLS certificate validation bypass via dropped tls options… |
| [CVE-2026-109855, GHSA-qq8j-7v2v-3rwp](undici-cve-2026-109855.md) | undici (Node.js fetch) | 2026-10-27 | high | low | undici WebSocket client vulnerable to Denial of Service via failed HTTP/2 hands… |
| [CVE-2026-109869, GHSA-xjj6-f33q-929c](undici-cve-2026-109869.md) | undici (Node.js fetch) | 2026-10-23 | high | low | undici vulnerable to Denial of Service via unhandled error on excessive content… |
| [CVE-2026-12151, GHSA-vxpw-j846-p89q](undici-cve-2026-12151.md) | undici (Node.js fetch) | 2026-06-19 | high | low | undici WebSocket client vulnerable to denial of service via fragment count bypa… |
| [CVE-2026-13697, GHSA-4cwx-7wf7-3272](undici-cve-2026-13697.md) | undici (Node.js fetch) | 2026-08-03 | high | low | undici vulnerable to cross-user information disclosure and parse-time crash via… |
| [CVE-2026-137980, GHSA-8gc2-q8ww-ghwg](undici-cve-2026-137980.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to Denial of Service via unbounded cache memory from tiny res… |
| [CVE-2026-137987, GHSA-w33r-f3gw-3gch](undici-cve-2026-137987.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to Denial of Service via unbounded HTTP/2 reconnection of hel… |
| [CVE-2026-138000, GHSA-4232-7jh5-4qqf](undici-cve-2026-138000.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to Denial of Service via unhandled exception resuming tuple-a… |
| [CVE-2026-139829, GHSA-mf4q-95qj-5v8f](undici-cve-2026-139829.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to Denial of Service via unhandled exception in stream() on r… |
| [CVE-2026-139849, GHSA-5p8q-mfqp-v63m](undici-cve-2026-139849.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to improper certificate validation via EnvHttpProxyAgent drop… |
| [CVE-2026-141996, GHSA-fgj4-8x8v-fqhm](undici-cve-2026-141996.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to TLS certificate validation bypass via servername reused on… |
| [CVE-2026-141997, GHSA-h5rf-4xrf-76mc](undici-cve-2026-141997.md) | undici (Node.js fetch) | 2026-12-04 | high | low | undici vulnerable to Denial of Service via reachable assertion in the HTTP/1.1… |
| [CVE-2026-1526, GHSA-vrm6-8vpv-qv8q](undici-cve-2026-1526.md) | undici (Node.js fetch) | 2026-03-13 | high | low | Undici has Unbounded Memory Consumption in WebSocket permessage-deflate Decompr… |
| [CVE-2026-1528, GHSA-f269-vfmq-vjvj](undici-cve-2026-1528.md) | undici (Node.js fetch) | 2026-03-13 | high | low | Undici: Malicious WebSocket 64-bit length overflows parser and crashes the clie… |
| [CVE-2026-19534, GHSA-rfgv-xxqx-mfg5](undici-cve-2026-19534.md) | undici (Node.js fetch) | 2026-09-29 | high | low | undici vulnerable to Denial of Service via unrequested WebSocket subprotocol |
| [CVE-2026-2229, GHSA-v9p9-hfj2-hcw8](undici-cve-2026-2229.md) | undici (Node.js fetch) | 2026-03-13 | high | low | Undici has Unhandled Exception in WebSocket Client Due to Invalid server_max_wi… |
| [CVE-2026-6734, GHSA-hm92-r4w5-c3mj](undici-cve-2026-6734.md) | undici (Node.js fetch) | 2026-06-19 | high | low | undici vulnerable to cross-origin request routing via SOCKS5 proxy pool reuse |
| [CVE-2026-84961, GHSA-w293-vg96-wgc3](undici-cve-2026-84961.md) | undici (Node.js fetch) | 2026-09-29 | high | low | undici vulnerable to TLS certificate validation bypass via dropped connect opti… |
| [CVE-2026-87018, GHSA-qrxm-fqhp-jwvm](undici-cve-2026-87018.md) | undici (Node.js fetch) | 2026-10-27 | high | low | undici vulnerable to Denial of Service via TLS 1.2 certificate-changing renegot… |
| [CVE-2026-9675, GHSA-38rv-x7px-6hhq](undici-cve-2026-9675.md) | undici (Node.js fetch) | 2026-06-18 | high | low | undici WebSocket client vulnerable to denial of service via cumulative fragment… |
| [CVE-2026-9697, GHSA-vmh5-mc38-953g](undici-cve-2026-9697.md) | undici (Node.js fetch) | 2026-06-18 | high | low | undici vulnerable to TLS certificate validation bypass via dropped requestTls i… |
| [CVE-2026-109841, GHSA-f72v-6w45-q472](undici-cve-2026-109841.md) | undici (Node.js fetch) | 2026-10-23 | medium | low | undici vulnerable to Subresource Integrity bypass via non-lowercase algorithm t… |
| [CVE-2026-109924, GHSA-4qv8-2p9j-2685](undici-cve-2026-109924.md) | undici (Node.js fetch) | 2026-10-23 | medium | low | undici vulnerable to Denial of Service via unbounded memory in the EventSource… |
| [CVE-2026-109932, GHSA-9fm3-97px-rjf6](undici-cve-2026-109932.md) | undici (Node.js fetch) | 2026-10-27 | medium | low | undici WebSocket client vulnerable to Denial of Service via unbounded automatic… |
| [CVE-2026-116630, GHSA-5rm8-gv32-r954](undici-cve-2026-116630.md) | undici (Node.js fetch) | 2026-11-05 | medium | low | undici vulnerable to cross-user information disclosure via cross-origin redirec… |
| [CVE-2026-120222, GHSA-3g9m-rv3r-w5w2](undici-cve-2026-120222.md) | undici (Node.js fetch) | 2026-11-05 | medium | low | undici vulnerable to Denial of Service via unhandled exception in cache-interce… |
| [CVE-2026-120415, GHSA-9v6h-8rgp-m69f](undici-cve-2026-120415.md) | undici (Node.js fetch) | 2026-11-05 | medium | low | undici vulnerable to cross-origin credential disclosure via array-of-tuples hea… |
| [CVE-2026-120423, GHSA-r4pc-4jcp-7pqc](undici-cve-2026-120423.md) | undici (Node.js fetch) | 2026-11-05 | medium | low | undici vulnerable to Subresource Integrity bypass via whitespace in integrity m… |
| [CVE-2026-135194, GHSA-pj2v-wx4q-45vc](undici-cve-2026-135194.md) | undici (Node.js fetch) | 2026-12-04 | medium | low | undici vulnerable to Denial of Service via unhandled error in the dump and retr… |
| [CVE-2026-14643, GHSA-jr45-8vmc-qm54](undici-cve-2026-14643.md) | undici (Node.js fetch) | 2026-08-03 | medium | low | undici vulnerable to cross-user information disclosure via whitespace around eq… |
| [CVE-2026-15157, GHSA-m8rv-5g2x-5cg5](undici-cve-2026-15157.md) | undici (Node.js fetch) | 2026-08-03 | medium | low | undici vulnerable to CRLF Injection via blob-like body 'type' property |
| [CVE-2026-1527, GHSA-4992-7rv2-5pvq](undici-cve-2026-1527.md) | undici (Node.js fetch) | 2026-03-13 | medium | low | Undici has CRLF Injection in undici via `upgrade` option |
| [CVE-2026-16729, GHSA-v3r7-h72x-cjcm](undici-cve-2026-16729.md) | undici (Node.js fetch) | 2026-08-03 | medium | low | undici vulnerable to cookie attribute injection via unsanitized domain and unpa… |
| [CVE-2026-18149, GHSA-pmjh-fq2x-6v4x](undici-cve-2026-18149.md) | undici (Node.js fetch) | 2026-09-29 | medium | low | undici vulnerable to Denial of Service via orphaned RetryHandler response body |
| [CVE-2026-22036, GHSA-g9mf-h72j-4rw9](undici-cve-2026-22036.md) | undici (Node.js fetch) | 2026-01-14 | medium | low | Undici has an unbounded decompression chain in HTTP responses on Node.js Fetch… |
| [CVE-2026-2581, GHSA-phc3-fgpg-7m6h](undici-cve-2026-2581.md) | undici (Node.js fetch) | 2026-03-13 | medium | low | Undici has Unbounded Memory Consumption in its DeduplicationHandler via Respons… |
| [CVE-2026-84890, GHSA-3xpg-4rpp-hhhm](undici-cve-2026-84890.md) | undici (Node.js fetch) | 2026-09-29 | medium | low | undici vulnerable to Denial of Service via unbounded decompression of compresse… |
| [CVE-2026-85014, GHSA-rx4f-c7p8-82vq](undici-cve-2026-85014.md) | undici (Node.js fetch) | 2026-09-29 | medium | low | undici vulnerable to Denial of Service via WebSocketStream unclean close |
| [CVE-2026-85024, GHSA-3wwx-pv8p-q78v](undici-cve-2026-85024.md) | undici (Node.js fetch) | 2026-09-28 | medium | low | undici vulnerable to Denial of Service via unhandled error in WebSocket permess… |
| [CVE-2026-87029, GHSA-55wc-3pg8-jfw6](undici-cve-2026-87029.md) | undici (Node.js fetch) | 2026-10-27 | medium | low | undici vulnerable to Denial of Service via unhandled exception in the decompres… |
| [CVE-2026-9679, GHSA-p88m-4jfj-68fv](undici-cve-2026-9679.md) | undici (Node.js fetch) | 2026-06-19 | medium | low | undici vulnerable to HTTP header injection via Set-Cookie percent-decoding |
| [CVE-2026-11525, GHSA-g8m3-5g58-fq7m](undici-cve-2026-11525.md) | undici (Node.js fetch) | 2026-06-19 | low | low | undici vulnerable to Set-Cookie SameSite attribute downgrade via permissive sub… |
| [CVE-2026-132045, GHSA-gc94-vjfp-fm7x](undici-cve-2026-132045.md) | undici (Node.js fetch) | 2026-12-04 | low | low | undici vulnerable to Denial of Service via quadratic Cache-Control and Vary hea… |
| [CVE-2026-144348, GHSA-qfv9-2fjm-5p4m](undici-cve-2026-144348.md) | undici (Node.js fetch) | 2026-12-04 | low | low | undici vulnerable to proxy credential disclosure via a shared ProxyAgent header… |
| [CVE-2026-84947, GHSA-2gqq-gqf2-x968](undici-cve-2026-84947.md) | undici (Node.js fetch) | 2026-09-29 | low | low | undici vulnerable to response truncation via oversized chunked responses in the… |
| [CVE-2026-85008, GHSA-8436-99hf-9mmv](undici-cve-2026-85008.md) | undici (Node.js fetch) | 2026-09-29 | low | low | undici vulnerable to caching and replay of unsafe HTTP method responses |
| [GHSA-4vjq-g8w9-c789](vercel-ghsa-4vjq-g8w9-c789.md) | Vercel | 2026-12-17 | medium | high | Authentication bypass in Next.js Proxy root route protection |
| [GHSA-7wjf-49rm-77gx](vercel-ghsa-7wjf-49rm-77gx.md) | Vercel | 2026-08-28 | high | low | Arbitrary Vercel KV key read, overwrite, and delete via forged session cookie i… |
| [CVE-2026-44479, GHSA-pgf8-2hgj-grqg](vercel-cve-2026-44479.md) | Vercel | 2026-05-07 | medium | low | Vercel: Non-interactive mode includes CLI arguments in suggested command output |
| [VERCEL-2026-10-EMUDHRA (Vercel bulletin; Qualys associates CVE-2026-111943 and CVE-2026-111944)](vercel-vercel-2026-10-emudhra.md) | Vercel platform | 2026-10-27 | unknown | medium | Recoverable private keys for eight eMudhra intermediate CAs let anyone issue tr… |
| [VERCEL-2026-04-INCIDENT (no CVE or GHSA)](vercel-vercel-2026-04-incident.md) | Vercel platform | 2026-04-19 | unknown | low | Attacker reached internal Vercel systems via a compromised third-party AI tool… |
| [CVE-2026-140097, GHSA-p4f5-76q4-ffq7](vite-cve-2026-140097.md) | Vite | 2026-12-16 | critical | low | Vite: Network-exposed development server permits remote code execution |
| [CVE-2026-112942, GHSA-587h-7wmj-h5pm](vite-cve-2026-112942.md) | Vite | 2026-10-20 | high | low | launch-editor: `fs.existsSync()` existence check can be bypassed on Windows |
| [CVE-2026-39363, GHSA-p9ff-h696-f583](vite-cve-2026-39363.md) | Vite | 2026-04-06 | high | low | Vite Vulnerable to Arbitrary File Read via Vite Dev Server WebSocket |
| [CVE-2026-39364, GHSA-v2wj-q39q-566r](vite-cve-2026-39364.md) | Vite | 2026-04-06 | high | low | Vite: `server.fs.deny` bypassed with queries |
| [CVE-2026-112943, GHSA-698v-4r3x-3vcv](vite-cve-2026-112943.md) | Vite | 2026-10-20 | medium | low | launch-editor: escapeCmdArgs() omits % escaping on Windows |
| [CVE-2026-112944, GHSA-r825-w8mm-5pxw](vite-cve-2026-112944.md) | Vite | 2026-10-20 | medium | low | launch-editor: Editor CLI flag misinterpretation causing arbitrary command exec… |
| [CVE-2026-112946, GHSA-rq7h-c2jc-7f22](vite-cve-2026-112946.md) | Vite | 2026-10-21 | medium | low | Vite: Files outside `server.fs.allow` could be served when project paths match… |
| [CVE-2026-112947, GHSA-vfpm-58rq-9qcg](vite-cve-2026-112947.md) | Vite | 2026-10-21 | medium | low | Vite: First 4 bytes of files outside of `server.fs` setting is exposed by `?vit… |
| [CVE-2026-118662, GHSA-8g5g-mxqh-grgj](vite-cve-2026-118662.md) | Vite | 2026-10-29 | medium | low | Vite: `server.fs.deny` bypassed with queries |
| [CVE-2026-140098, GHSA-qppr-rxr4-jjq2](vite-cve-2026-140098.md) | Vite | 2026-12-01 | medium | low | Vite [beta only]: files otuside `server.fs.allow` and not included in `server.f… |
| [CVE-2026-39365, GHSA-4w7w-66w2-5vf9](vite-cve-2026-39365.md) | Vite | 2026-04-06 | medium | low | Vite Vulnerable to Path Traversal in Optimized Deps `.map` Handling |
| [CVE-2026-53571, GHSA-fx2h-pf6j-xcff](vite-cve-2026-53571.md) | Vite | 2026-06-15 | medium | low | vite: `server.fs.deny` bypass on Windows alternate paths |
| [CVE-2026-53632, GHSA-v6wh-96g9-6wx3](vite-cve-2026-53632.md) | Vite | 2026-06-15 | medium | low | launch-editor: NTLMv2 hash disclosure via UNC path handling on Windows |
| [CVE-2026-112945, GHSA-9jrq-w75r-8gcw](vite-cve-2026-112945.md) | Vite | 2026-10-21 | low | low | Vite: Cross origin script execution through Vite custom middleware |
| [GHSA-59pf-q495-3c99](vite-plugin-rsc-ghsa-59pf-q495-3c99.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-10-15 | critical | low | Unauthenticated Remote Code Execution in React Server Components |
| [GHSA-p2vf-5cpm-vww4](vite-plugin-rsc-ghsa-p2vf-5cpm-vww4.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-11-30 | high | low | Server function requests can exhaust memory through an unbounded cache of serve… |
| [GHSA-v457-wxvj-p9w9](vite-plugin-rsc-ghsa-v457-wxvj-p9w9.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-04-10 | high | low | @vitejs/plugin-rsc has a Denial of Service with React Server Components |
| [GHSA-w94c-4vhp-22gx](vite-plugin-rsc-ghsa-w94c-4vhp-22gx.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-05-11 | high | low | @vitejs/plugin-rsc has a Denial of Service Vulnerability in React Server Compon… |
| [GHSA-m4j9-v8m3-42rh](vite-plugin-rsc-ghsa-m4j9-v8m3-42rh.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-11-30 | medium | low | Dev server serves the server-only `virtual:vite-rsc/encryption-key` module to t… |
| [GHSA-p2jg-2fqh-56c7](vite-plugin-rsc-ghsa-p2jg-2fqh-56c7.md) | Vite RSC plugin (@vitejs/plugin-rsc) | 2026-12-01 | medium | low | Server function requests can return the source code of inline server functions |
| [CVE-2025-68458, GHSA-8fgc-7cc6-rx7x](webpack-cve-2025-68458.md) | webpack | 2026-02-05 | low | medium | webpack buildHttp: allowedUris allow-list bypass via URL userinfo (@) leading t… |
| [CVE-2025-68157, GHSA-38r7-794h-5758](webpack-cve-2025-68157.md) | webpack | 2026-02-05 | low | low | webpack buildHttp HttpUriPlugin allowedUris bypass via HTTP redirects → SSRF +… |
| [CVE-2026-112085, GHSA-cfqc-fj3v-j925](webpack-dev-server-cve-2026-112085.md) | webpack-dev-server | 2026-10-22 | high | low | webpack-dev-server vulnerable to cross-origin WebSocket access via proxied upgr… |
| [CVE-2026-76844, GHSA-g84c-rxfj-3j2c](webpack-dev-server-cve-2026-76844.md) | webpack-dev-server | 2026-09-29 | high | low | webpack-dev-middleware vulnerable to Path Traversal via non-slash-terminated pu… |
| [CVE-2026-114348, GHSA-wqhc-fvfg-56q6](webpack-dev-server-cve-2026-114348.md) | webpack-dev-server | 2026-10-22 | medium | low | webpack-dev-server vulnerable to information disclosure via Host validation byp… |
| [CVE-2026-14620, GHSA-f5vj-f2hx-8m93](webpack-dev-server-cve-2026-14620.md) | webpack-dev-server | 2026-07-20 | medium | low | webpack-dev-server vulnerable to cross-site request forgery via internal develo… |
| [CVE-2026-14631, GHSA-m28w-2pqf-7qgj](webpack-dev-server-cve-2026-14631.md) | webpack-dev-server | 2026-07-20 | medium | low | webpack-dev-server vulnerable to denial of service via a malformed Host or Orig… |
| [CVE-2026-6402, GHSA-79cf-xcqc-c78w](webpack-dev-server-cve-2026-6402.md) | webpack-dev-server | 2026-05-18 | medium | low | webpack-dev-server vulnerable to cross-origin source code exposure on non-HTTPS… |
| [CVE-2026-9595, GHSA-mx8g-39q3-5c79](webpack-dev-server-cve-2026-9595.md) | webpack-dev-server | 2026-06-17 | medium | low | webpack-dev-server vulnerable to HMR WebSocket interception via permissive user… |
| [CVE-2026-48779, GHSA-96hv-2xvq-fx4p](ws-cve-2026-48779.md) | ws | 2026-06-15 | high | medium | ws: Memory exhaustion DoS from tiny fragments and data chunks |
| [GHSA-25qv-j4h4-x525](ws-ghsa-25qv-j4h4-x525.md) | ws | 2026-12-18 | high | medium | DoS via event loop blocking when parsing WebSocket frames |
| [GHSA-w7p6-25gg-jppr](ws-ghsa-w7p6-25gg-jppr.md) | ws | 2026-12-09 | high | medium | DoS via uncaught TypeError when parsing WebSocket frames |
| [CVE-2026-45736, GHSA-58qx-3vcg-4xpx](ws-cve-2026-45736.md) | ws | 2026-05-18 | medium | medium | ws: Uninitialized memory disclosure |
| [CVE-2026-140009, GHSA-37g9-w4hg-h9qr](ws-cve-2026-140009.md) | ws | 2026-12-01 | high | low | ws: Memory exhaustion DoS via unbounded automatic pong responses |
| [GHSA-8862-65x6-997w](ws-ghsa-8862-65x6-997w.md) | ws | 2026-12-18 | high | low | DoS via unaborted decompression after payload limit exceeded |
| [GHSA-rx28-c24h-x234](ws-ghsa-rx28-c24h-x234.md) | ws | 2026-12-09 | high | low | Memory exhaustion DoS via retained backing buffers |

### HTTP libraries and runtimes (Rust, Go, Java, .NET)

325 findings: hyper, h2, Go net/http, Netty, Jetty, Tomcat, Kestrel and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [RUSTSEC-2026-0443, CVE-2026-134347, GHSA-8hcm-m7r7-frwc](actix-files-rustsec-2026-0443.md) | actix-files | 2026-11-06 | unknown | medium | actix-files: Hidden file disclosure through Windows short names (CVE-2026-13434… |
| [GHSA-8v2v-wjwg-vx6r, CVE-2026-72814](actix-files-ghsa-8v2v-wjwg-vx6r.md) | actix-files | 2026-02-06 | medium | low | actix-files: actix-files has a possible exposure of information vulnerability (… |
| [GHSA-gcqf-3g44-vc9p, CVE-2026-72813](actix-files-ghsa-gcqf-3g44-vc9p.md) | actix-files | 2026-02-06 | medium | low | actix-files: [actix-files] Panic triggered by empty Range header in GET request… |
| [GHSA-xhj4-vrgc-hr34, CVE-2026-73051](actix-http-ghsa-xhj4-vrgc-hr34.md) | actix-http | 2026-04-22 | medium | medium | actix-http: actix-http has HTTP/1.1 CL.TE Request Smuggling (CVE-2026-73051); f… |
| [RUSTSEC-2026-0446, CVE-2026-134342, GHSA-2q7f-mf9f-5qhr](actix-http-rustsec-2026-0446.md) | actix-http | 2026-11-06 | unknown | medium | actix-http: Request smuggling through malformed chunked request trailers (CVE-2… |
| [RUSTSEC-2026-0455, CVE-2026-134341, GHSA-7p9w-p5qm-5gc5](actix-http-rustsec-2026-0455.md) | actix-http | 2026-11-06 | unknown | medium | actix-http: Large-window Brotli bodies bypass decompression memory limits (CVE-… |
| [RUSTSEC-2026-0552, CVE-2026-150303, GHSA-9w4r-xc43-v236](actix-http-rustsec-2026-0552.md) | actix-http | 2026-11-16 | unknown | medium | actix-http: Bare LF in chunked trailers can consume pipelined requests or stall… |
| [RUSTSEC-2026-0553, CVE-2026-140392, GHSA-9543-cj4x-h76q](actix-http-rustsec-2026-0553.md) | actix-http | 2026-11-16 | unknown | medium | actix-http: Malformed quoted chunk extensions can end HTTP/1.1 request bodies e… |
| [RUSTSEC-2026-0554, CVE-2026-140393, GHSA-54pm-2wm5-hpmg](actix-http-rustsec-2026-0554.md) | actix-http | 2026-11-16 | unknown | medium | actix-http: Partial requests on keep-alive connections can bypass the request h… |
| [RUSTSEC-2026-0447, CVE-2026-128242, GHSA-qph8-7859-gq2f, RUSTSEC-2026-0448](actix-web-rustsec-2026-0447.md) | actix-web | 2026-11-06 | unknown | low | actix-web: Compressed request bodies can exhaust memory before extractor limits… |
| [GHSA-vhj5-x93p-67jw](actix-web-lab-ghsa-vhj5-x93p-67jw.md) | actix-web-lab | 2026-03-11 | medium | medium | actix-web-lab: actix-web-lab has host header poisoning in redirect middleware c… |
| [CVE-2026-49975](apache-httpd-cve-2026-49975.md) | apache-httpd | 2026-06-08 | high | medium | Apache httpd 2.4.17-2.4.67: HTTP/2 memory exhaustion via crafted requests (the… |
| [CVE-2026-70188, GHSA-fpq8-4vhr-rcxx](aspnetcore-cve-2026-70188.md) | aspnetcore | 2026-10-13 | critical | medium | ASP.NET Core: Kestrel accepts newline characters in HTTP/2 request trailers and… |
| [CVE-2026-88092, GHSA-rv87-ccxw-8ggf](aspnetcore-cve-2026-88092.md) | aspnetcore | 2026-10-13 | critical | medium | ASP.NET Core: An aborted Kestrel HTTP/1 connection can reparse unread request-b… |
| [CVE-2026-70181, GHSA-w5qq-qrpp-rf4c](aspnetcore-cve-2026-70181.md) | aspnetcore | 2026-10-13 | high | medium | ASP.NET Core: FileBufferingReadStream eagerly rents buffers during multipart pr… |
| [CVE-2026-109476, GHSA-xhj5-c3g8-pfj8](aspnetcore-cve-2026-109476.md) | aspnetcore | 2026-11-10 | medium | medium | ASP.NET Core: A crafted `X-Forwarded-Prefix` can inject cookie path delimiters… |
| [CVE-2026-109478, GHSA-r3qf-p3jm-8h4p](aspnetcore-cve-2026-109478.md) | aspnetcore | 2026-11-11 | medium | medium | ASP.NET Core: Processing comma-separated HTTP header values can cause excessive… |
| [CVE-2026-114150, GHSA-6vjv-7wm8-p67r](aspnetcore-cve-2026-114150.md) | aspnetcore | 2026-11-11 | medium | medium | ASP.NET Core: A reused `ResponseBufferingStream` can retain pooled tail memory… |
| [CVE-2026-70196, GHSA-57xr-hfxx-jw5x](aspnetcore-cve-2026-70196.md) | aspnetcore | 2026-10-13 | medium | medium | ASP.NET Core: Incrementally arriving form data can cause `FormPipeReader` to re… |
| [CVE-2026-133296, GHSA-c5hg-8685-jpp7](aspnetcore-cve-2026-133296.md) | aspnetcore | 2026-12-10 | low | medium | ASP.NET Core: Kestrel request-body minimum data rate enforcement for HTTP/2 and… |
| [CVE-2026-114149, GHSA-x33c-w48q-qrgc](aspnetcore-cve-2026-114149.md) | aspnetcore | 2026-11-10 | high | low | ASP.NET Core: Multipart form processing can bypass the configured header-count… |
| [CVE-2026-70186, GHSA-mf4x-w4gh-4656](aspnetcore-cve-2026-70186.md) | aspnetcore | 2026-10-13 | high | low | ASP.NET Core: An unauthenticated remote attacker can send crafted HTTP/3 reset… |
| [CVE-2026-133299, GHSA-47mj-p88x-hjwc](aspnetcore-cve-2026-133299.md) | aspnetcore | 2026-12-10 | medium | low | ASP.NET Core: SignalR WebSocket transport may not complete connection input aft… |
| [GHSA-jvxp-qmx7-gjpx, CVE-2026-16756](aws-smithy-http-server-ghsa-jvxp-qmx7-gjpx.md) | aws-smithy-http-server | 2026-07-24 | high | low | aws-smithy-http-server: Allocation of resources without limits in the default a… |
| [RUSTSEC-2026-0594, GHSA-8wcq-xq25-7fhm, CVE-2026-140014](cookie-rustsec-2026-0594.md) | cookie | 2026-11-23 | medium | low | cookie: Private cookie nonces can repeat in processes that fork (CVE-2026-14001… |
| [CVE-2026-92392, CURL-CVE-2026-92392](curl-cve-2026-92392.md) | curl | 2026-10-14 | high | low | curl/libcurl: HTTP/2 upload Use-After-Free |
| [CVE-2025-13034, CURL-CVE-2025-13034](curl-cve-2025-13034.md) | curl | 2026-01-07 | medium | low | curl/libcurl: No QUIC certificate pinning with GnuTLS |
| [CVE-2026-111483, CURL-CVE-2026-111483](curl-cve-2026-111483.md) | curl | 2026-12-09 | medium | low | curl/libcurl: GnuTLS accepts non-successful OCSP staples |
| [CVE-2026-111484, CURL-CVE-2026-111484](curl-cve-2026-111484.md) | curl | 2026-12-09 | medium | low | curl/libcurl: OpenSSL with SecTrust accepts bad OCSP staples |
| [CVE-2026-111952, CURL-CVE-2026-111952](curl-cve-2026-111952.md) | curl | 2026-12-09 | medium | low | curl/libcurl: OpenSSL provider use-after-free again |
| [CVE-2026-111954, CURL-CVE-2026-111954](curl-cve-2026-111954.md) | curl | 2026-12-09 | medium | low | curl/libcurl: upload reader failed redirect UAF |
| [CVE-2026-115528, CURL-CVE-2026-115528](curl-cve-2026-115528.md) | curl | 2026-12-09 | medium | low | curl/libcurl: wolfSSL TLS connect without cert |
| [CVE-2026-11856, CURL-CVE-2026-11856](curl-cve-2026-11856.md) | curl | 2026-06-24 | medium | low | curl/libcurl: cross-origin Digest auth state leak |
| [CVE-2026-1965, CURL-CVE-2026-1965](curl-cve-2026-1965.md) | curl | 2026-03-11 | medium | low | curl/libcurl: bad reuse of HTTP Negotiate connection |
| [CVE-2026-19931, CURL-CVE-2026-19931](curl-cve-2026-19931.md) | curl | 2026-09-02 | medium | low | curl/libcurl: Negotiate ambient user conn reuse |
| [CVE-2026-3783, CURL-CVE-2026-3783](curl-cve-2026-3783.md) | curl | 2026-03-11 | medium | low | curl/libcurl: token leak with redirect and netrc |
| [CVE-2026-5545, CURL-CVE-2026-5545](curl-cve-2026-5545.md) | curl | 2026-04-29 | medium | low | curl/libcurl: wrong reuse of HTTP Negotiate connection |
| [CVE-2026-6253, CURL-CVE-2026-6253](curl-cve-2026-6253.md) | curl | 2026-04-29 | medium | low | curl/libcurl: proxy credentials leak over redirect-to proxy |
| [CVE-2026-6429, CURL-CVE-2026-6429](curl-cve-2026-6429.md) | curl | 2026-04-29 | medium | low | curl/libcurl: netrc credential leak with reused proxy connection |
| [CVE-2026-7009, CURL-CVE-2026-7009](curl-cve-2026-7009.md) | curl | 2026-04-29 | medium | low | curl/libcurl: OCSP stapling bypass with Apple SecTrust |
| [CVE-2026-7168, CURL-CVE-2026-7168](curl-cve-2026-7168.md) | curl | 2026-04-29 | medium | low | curl/libcurl: cross-proxy Digest auth state leak |
| [CVE-2026-8927, CURL-CVE-2026-8927](curl-cve-2026-8927.md) | curl | 2026-06-24 | medium | low | curl/libcurl: env-set cross-proxy Digest auth state leak |
| [CVE-2026-9079, CURL-CVE-2026-9079](curl-cve-2026-9079.md) | curl | 2026-06-24 | medium | low | curl/libcurl: stale proxy password leak |
| [CVE-2025-14524, CURL-CVE-2025-14524](curl-cve-2025-14524.md) | curl | 2026-01-07 | low | low | curl/libcurl: bearer token leak on cross-protocol redirect |
| [CVE-2025-14819, CURL-CVE-2025-14819](curl-cve-2025-14819.md) | curl | 2026-01-07 | low | low | curl/libcurl: OpenSSL partial chain store policy bypass |
| [CVE-2026-10536, CURL-CVE-2026-10536](curl-cve-2026-10536.md) | curl | 2026-06-24 | low | low | curl/libcurl: HTTP/2 stream-dependency tree UAF |
| [CVE-2026-107928, CURL-CVE-2026-107928](curl-cve-2026-107928.md) | curl | 2026-10-14 | low | low | curl/libcurl: info leak uploading over WebSockets with GnuTLS |
| [CVE-2026-107929, CURL-CVE-2026-107929](curl-cve-2026-107929.md) | curl | 2026-10-14 | low | low | curl/libcurl: local interface connection reuse mixup |
| [CVE-2026-111480, CURL-CVE-2026-111480](curl-cve-2026-111480.md) | curl | 2026-12-09 | low | low | curl/libcurl: pause UAF from within callback |
| [CVE-2026-111481, CURL-CVE-2026-111481](curl-cve-2026-111481.md) | curl | 2026-12-09 | low | low | curl/libcurl: server-set cookie still aborts cookie jar load |
| [CVE-2026-111878, CURL-CVE-2026-111878](curl-cve-2026-111878.md) | curl | 2026-12-09 | low | low | curl/libcurl: OpenSSL provider UAF on TLS shutdown |
| [CVE-2026-111950, CURL-CVE-2026-111950](curl-cve-2026-111950.md) | curl | 2026-12-09 | low | low | curl/libcurl: TLS session cache diff scheme reuse |
| [CVE-2026-111953, CURL-CVE-2026-111953](curl-cve-2026-111953.md) | curl | 2026-12-09 | low | low | curl/libcurl: GnuTLS SecTrust OCSP staple bypass |
| [CVE-2026-11352, CURL-CVE-2026-11352](curl-cve-2026-11352.md) | curl | 2026-06-24 | low | low | curl/libcurl: QUIC zero-length UDP datagrams busy-loop |
| [CVE-2026-115529, CURL-CVE-2026-115529](curl-cve-2026-115529.md) | curl | 2026-12-09 | low | low | curl/libcurl: Schannel TLS auto client session resumption |
| [CVE-2026-11564, CURL-CVE-2026-11564](curl-cve-2026-11564.md) | curl | 2026-06-24 | low | low | curl/libcurl: Native CA trust persist |
| [CVE-2026-11586, CURL-CVE-2026-11586](curl-cve-2026-11586.md) | curl | 2026-06-24 | low | low | curl/libcurl: WS Auto-PONG memory exhaustion |
| [CVE-2026-124332, CURL-CVE-2026-124332](curl-cve-2026-124332.md) | curl | 2026-12-09 | low | low | curl/libcurl: Schannel user-specified TLS 1.3 is ignored in old Windows |
| [CVE-2026-124333, CURL-CVE-2026-124333](curl-cve-2026-124333.md) | curl | 2026-12-09 | low | low | curl/libcurl: pinning bypass with TLS early data |
| [CVE-2026-124335, CURL-CVE-2026-124335](curl-cve-2026-124335.md) | curl | 2026-12-09 | low | low | curl/libcurl: schannel refcount UAF |
| [CVE-2026-125700, CURL-CVE-2026-125700](curl-cve-2026-125700.md) | curl | 2026-12-09 | low | low | curl/libcurl: borrowed header list duphandle UAF |
| [CVE-2026-125701, CURL-CVE-2026-125701](curl-cve-2026-125701.md) | curl | 2026-12-09 | low | low | curl/libcurl: HTTP/2 proxy CONNECT leaks auth to HTTP/3 origin |
| [CVE-2026-18924, CURL-CVE-2026-18924](curl-cve-2026-18924.md) | curl | 2026-09-02 | low | low | curl/libcurl: HTTP/2 server push UAF |
| [CVE-2026-3784, CURL-CVE-2026-3784](curl-cve-2026-3784.md) | curl | 2026-03-11 | low | low | curl/libcurl: wrong proxy connection reuse with credentials |
| [CVE-2026-4873, CURL-CVE-2026-4873](curl-cve-2026-4873.md) | curl | 2026-04-29 | low | low | curl/libcurl: connection reuse ignores TLS requirement |
| [CVE-2026-6276, CURL-CVE-2026-6276](curl-cve-2026-6276.md) | curl | 2026-04-29 | low | low | curl/libcurl: stale custom cookie host causes cookie leak |
| [CVE-2026-80229, CURL-CVE-2026-80229](curl-cve-2026-80229.md) | curl | 2026-09-02 | low | low | curl/libcurl: OpenSSL provider use-after-free |
| [CVE-2026-80230, CURL-CVE-2026-80230](curl-cve-2026-80230.md) | curl | 2026-09-02 | low | low | curl/libcurl: OpenSSL pinning bypass |
| [CVE-2026-80231, CURL-CVE-2026-80231](curl-cve-2026-80231.md) | curl | 2026-09-02 | low | low | curl/libcurl: native CA store conn reuse |
| [CVE-2026-80255, CURL-CVE-2026-80255](curl-cve-2026-80255.md) | curl | 2026-09-02 | low | low | curl/libcurl: secure cookie attribute bypass with tab |
| [CVE-2026-82208, CURL-CVE-2026-82208](curl-cve-2026-82208.md) | curl | 2026-09-02 | low | low | curl/libcurl: wolfSSL CA-cache hit overrides callback |
| [CVE-2026-82209, CURL-CVE-2026-82209](curl-cve-2026-82209.md) | curl | 2026-09-02 | low | low | curl/libcurl: domain-scoped PSL domain cookie |
| [CVE-2026-8286, CURL-CVE-2026-8286](curl-cve-2026-8286.md) | curl | 2026-06-24 | low | low | curl/libcurl: wrong STARTTLS connection reuse |
| [CVE-2026-8458, CURL-CVE-2026-8458](curl-cve-2026-8458.md) | curl | 2026-06-24 | low | low | curl/libcurl: wrong reuse for different services |
| [CVE-2026-86409, CURL-CVE-2026-86409](curl-cve-2026-86409.md) | curl | 2026-10-14 | low | low | curl/libcurl: stale SigV4 headers sent unintended |
| [CVE-2026-86412, CURL-CVE-2026-86412](curl-cve-2026-86412.md) | curl | 2026-10-14 | low | low | curl/libcurl: server-set cookie erases cookie jar |
| [CVE-2026-86413, CURL-CVE-2026-86413](curl-cve-2026-86413.md) | curl | 2026-10-14 | low | low | curl/libcurl: Negotiate credentials sent to redirected origin |
| [CVE-2026-86414, CURL-CVE-2026-86414](curl-cve-2026-86414.md) | curl | 2026-10-14 | low | low | curl/libcurl: leaking host credentials to HTTP proxy |
| [CVE-2026-86415, CURL-CVE-2026-86415](curl-cve-2026-86415.md) | curl | 2026-10-14 | low | low | curl/libcurl: auto client cert connection reuse mixup |
| [CVE-2026-87861, CURL-CVE-2026-87861](curl-cve-2026-87861.md) | curl | 2026-10-14 | low | low | curl/libcurl: cross-origin reuse of a Negotiate connection |
| [CVE-2026-87862, CURL-CVE-2026-87862](curl-cve-2026-87862.md) | curl | 2026-10-14 | low | low | curl/libcurl: HSTS cache import drops longer-lived child |
| [CVE-2026-87863, CURL-CVE-2026-87863](curl-cve-2026-87863.md) | curl | 2026-10-14 | low | low | curl/libcurl: HSTS response erases persisted entries |
| [CVE-2026-87866, CURL-CVE-2026-87866](curl-cve-2026-87866.md) | curl | 2026-10-14 | low | low | curl/libcurl: wolfSSL public-key pinning bypass |
| [CVE-2026-8924, CURL-CVE-2026-8924](curl-cve-2026-8924.md) | curl | 2026-06-24 | low | low | curl/libcurl: trailing dot domain super cookie |
| [CVE-2026-8926, CURL-CVE-2026-8926](curl-cve-2026-8926.md) | curl | 2026-06-24 | low | low | curl/libcurl: password leak with netrc and user in URL |
| [CVE-2026-8932, CURL-CVE-2026-8932](curl-cve-2026-8932.md) | curl | 2026-06-24 | low | low | curl/libcurl: incomplete mTLS config matching in conn reuse |
| [CVE-2026-9080, CURL-CVE-2026-9080](curl-cve-2026-9080.md) | curl | 2026-06-24 | low | low | curl/libcurl: UAF after pause in socket callback |
| [CVE-2026-92386, CURL-CVE-2026-92386](curl-cve-2026-92386.md) | curl | 2026-10-14 | low | low | curl/libcurl: server-set cookie aborts cookie jar load |
| [CVE-2026-92387, CURL-CVE-2026-92387](curl-cve-2026-92387.md) | curl | 2026-10-14 | low | low | curl/libcurl: never-ending loop via server response omission |
| [CVE-2026-94265, CURL-CVE-2026-94265](curl-cve-2026-94265.md) | curl | 2026-10-14 | low | low | curl/libcurl: Authorization: Negotiate sent to foreign origin |
| [CVE-2026-94266, CURL-CVE-2026-94266](curl-cve-2026-94266.md) | curl | 2026-10-14 | low | low | curl/libcurl: password leak in CURLINFO_EFFECTIVE_URL |
| [CVE-2026-9545, CURL-CVE-2026-9545](curl-cve-2026-9545.md) | curl | 2026-06-24 | low | low | curl/libcurl: exposing HTTP/3 early data |
| [CVE-2026-9546, CURL-CVE-2026-9546](curl-cve-2026-9546.md) | curl | 2026-06-24 | low | low | curl/libcurl: sending old referer |
| [CVE-2026-26127, GHSA-73j8-2gch-69rq](dotnet-cve-2026-26127.md) | dotnet | 2026-03-11 | high | medium | .NET: A denial of service vulnerability exists in .NET and Microsoft.Bcl.Memory… |
| [CVE-2026-50524, GHSA-w7cw-xp7h-6j5j](dotnet-cve-2026-50524.md) | dotnet | 2026-07-20 | high | medium | .NET: A denial of service vulnerability exists in .NET 8, .NET 9, and .NET 10 w… |
| [CVE-2026-50651, GHSA-wp74-jgxh-gv4q](dotnet-cve-2026-50651.md) | dotnet | 2026-07-20 | high | medium | .NET: A denial of service vulnerability exists in .NET 8, .NET 9, and .NET 10 w… |
| [CVE-2026-57108, GHSA-rp2p-6cmp-jxj9](dotnet-cve-2026-57108.md) | dotnet | 2026-07-20 | high | medium | .NET: A denial of service vulnerability exists in the .NET 8, .NET 9, and .NET… |
| [CVE-2026-109475, GHSA-3g4v-f5gv-c7xf](dotnet-cve-2026-109475.md) | dotnet | 2026-11-10 | medium | medium | .NET: Managed `HttpListener` can recursively process an unterminated request li… |
| [CVE-2026-62899, GHSA-r6mh-95jw-g7qg](dotnet-cve-2026-62899.md) | dotnet | 2026-08-11 | medium | medium | .NET: Inconsistent interpretation of http requests ('http request/response smug… |
| [CVE-2026-133284, GHSA-qq45-j3hf-6c4j](dotnet-cve-2026-133284.md) | dotnet | 2026-12-11 | high | low | .NET: Improper OCSP response validation on Linux can allow TLS certificate auth… |
| [CVE-2026-50528, GHSA-qvw7-jm5c-6hqw](dotnet-cve-2026-50528.md) | dotnet | 2026-07-20 | high | low | .NET: A security feature bypass vulnerability exists in .NET 8, .NET 9, and .NE… |
| [CVE-2026-62901, GHSA-m93f-wj8c-rp8p](dotnet-cve-2026-62901.md) | dotnet | 2026-08-11 | high | low | .NET: An unchecked input for loop condition in .NET allows an unauthorized atta… |
| [GHSA-p3jp-9v83-76w9](dotnet-ghsa-p3jp-9v83-76w9.md) | dotnet | 2026-11-03 | high | low | .NET: A buffer overflow in the Brotli decompression library bundled with .NET c… |
| [CVE-2026-118746, GHSA-ff4h-7rhj-jrjf](dotnet-cve-2026-118746.md) | dotnet | 2026-11-10 | medium | low | .NET: Unix Negotiate authentication can accept a request when required channel-… |
| [CVE-2026-133301, GHSA-jwwr-vjj5-fwh3](dotnet-cve-2026-133301.md) | dotnet | 2026-12-11 | medium | low | .NET: Incorrect TLS channel-binding calculation on Linux can weaken authenticat… |
| [CVE-2026-66822, GHSA-wxxw-5cvc-53j7](dotnet-cve-2026-66822.md) | dotnet | 2026-10-13 | medium | low | .NET: SocketsHttpHandler can retain a `Proxy-Authorization` header across an HT… |
| [CVE-2026-70194, GHSA-fqpq-cx42-9jmm](dotnet-cve-2026-70194.md) | dotnet | 2026-10-13 | medium | low | .NET: .NET 11 post-handshake TLS client authentication can fail to verify the c… |
| [CVE-2026-32283, GO-2026-4870](go-crypto-tls-cve-2026-32283.md) | go-crypto-tls | 2026-04-07 | unknown | low | Go crypto/tls: Unauthenticated TLS 1.3 KeyUpdate record can cause persistent co… |
| [CVE-2026-42505, GO-2026-5856](go-crypto-tls-cve-2026-42505.md) | go-crypto-tls | 2026-07-07 | unknown | low | Go crypto/tls: Encrypted Client Hello privacy leak in crypto/tls |
| [CVE-2026-56862, GO-2026-6090](go-crypto-tls-cve-2026-56862.md) | go-crypto-tls | 2026-08-13 | unknown | low | Go crypto/tls: Limit handshake messages we are willing to accept post-handshake… |
| [CVE-2026-97031, GO-2026-6607](go-crypto-tls-cve-2026-97031.md) | go-crypto-tls | 2026-10-08 | unknown | low | Go crypto/tls: Reject malformed ECH outer extension references in crypto/tls |
| [CVE-2026-32280, GO-2026-4947](go-crypto-x509-cve-2026-32280.md) | go-crypto-x509 | 2026-04-07 | unknown | medium | Go crypto/x509: Unexpected work during chain building in crypto/x509 |
| [CVE-2026-111943, GO-2026-6809](go-crypto-x509-cve-2026-111943.md) | go-crypto-x509 | 2026-10-21 | unknown | low | Go crypto/x509: Distrust compromised intermediate certificates in crypto/x509 |
| [CVE-2026-27137, GO-2026-4599](go-crypto-x509-cve-2026-27137.md) | go-crypto-x509 | 2026-03-06 | unknown | low | Go crypto/x509: Incorrect enforcement of email constraints in crypto/x509 |
| [CVE-2026-27138, GO-2026-4600](go-crypto-x509-cve-2026-27138.md) | go-crypto-x509 | 2026-03-06 | unknown | low | Go crypto/x509: Panic in name constraint checking for malformed certificates in… |
| [CVE-2026-27145, GO-2026-5037](go-crypto-x509-cve-2026-27145.md) | go-crypto-x509 | 2026-06-02 | unknown | low | Go crypto/x509: Inefficient candidate hostname parsing in crypto/x509 |
| [CVE-2026-32281, GO-2026-4946](go-crypto-x509-cve-2026-32281.md) | go-crypto-x509 | 2026-04-07 | unknown | low | Go crypto/x509: Inefficient policy validation in crypto/x509 |
| [CVE-2026-33810, GO-2026-4866](go-crypto-x509-cve-2026-33810.md) | go-crypto-x509 | 2026-04-07 | unknown | low | Go crypto/x509: Case-sensitive excludedSubtrees name constraints cause Auth Byp… |
| [CVE-2026-33818, GO-2026-5972](go-encoding-asn1-cve-2026-33818.md) | go-encoding-asn1 | 2026-08-13 | unknown | low | Go encoding/asn1: Enforce maximum recursion depth in encoding/asn1 |
| [CVE-2026-97050, GO-2026-7038](go-encoding-json-cve-2026-97050.md) | go-encoding-json | 2026-12-08 | unknown | low | Go encoding/json, encoding/json/v2: Excessive memory consumption from unused JS… |
| [CVE-2026-27142, GO-2026-4603](go-html-template-cve-2026-27142.md) | go-html-template | 2026-03-06 | unknown | medium | Go html/template: URLs in meta content attribute actions are not escaped in htm… |
| [CVE-2026-32289, GO-2026-4865](go-html-template-cve-2026-32289.md) | go-html-template | 2026-04-07 | unknown | low | Go html/template: JsBraceDepth Context Tracking Bugs (XSS) in html/template |
| [CVE-2026-39823, GO-2026-4982](go-html-template-cve-2026-39823.md) | go-html-template | 2026-05-07 | unknown | low | Go html/template: Bypass of meta content URL escaping causes XSS in html/templa… |
| [CVE-2026-39826, GO-2026-4980](go-html-template-cve-2026-39826.md) | go-html-template | 2026-05-07 | unknown | low | Go html/template: Escaper bypass leads to XSS in html/template |
| [CVE-2026-56858, GO-2026-6091](go-html-template-cve-2026-56858.md) | go-html-template | 2026-08-13 | unknown | low | Go html/template: Fix Javascript regexp context tracking in html/template |
| [CVE-2026-94448, GO-2026-6599](go-html-template-cve-2026-94448.md) | go-html-template | 2026-10-08 | unknown | low | Go html/template: Reset context tracking on consecutive template expressions in… |
| [CVE-2026-97030, GO-2026-6600](go-html-template-cve-2026-97030.md) | go-html-template | 2026-10-08 | unknown | low | Go html/template: Recognize yield as regexp preceder keyword in html/template |
| [CVE-2026-42504, GO-2026-5038](go-mime-cve-2026-42504.md) | go-mime | 2026-06-02 | unknown | low | Go mime: Quadratic complexity in WordDecoder.DecodeHeader in mime |
| [CVE-2026-97048, GO-2026-7037](go-mime-multipart-cve-2026-97048.md) | go-mime-multipart | 2026-12-08 | unknown | low | Go mime/multipart, net/http, net/http/httputil: Excessive allocations in media… |
| [CVE-2026-97049, GO-2026-7039](go-mime-multipart-cve-2026-97049.md) | go-mime-multipart | 2026-12-08 | unknown | low | Go mime/multipart: Small field names can pin large Content-Disposition headers… |
| [CVE-2026-39821, GO-2026-5026](go-net-http-cve-2026-39821.md) | go-net-http | 2026-05-22 | unknown | medium | Go net/http, golang.org/x/net/idna: failure to reject ASCII-only Punycode-encod… |
| [CVE-2026-56853, GO-2026-6089](go-net-http-cve-2026-56853.md) | go-net-http | 2026-08-13 | unknown | medium | Go net/http: Apply ReadHeaderTimeout when doing unencrypted HTTP/2 check in net… |
| [CVE-2026-56866, GO-2026-6605](go-net-http-cve-2026-56866.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, net/http/httputil: HTTP/1 client connection desynchronization afte… |
| [CVE-2026-78659, GO-2026-6603](go-net-http-cve-2026-78659.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, golang.org/x/net/http2: HTTP/2 server memory exhaustion due to Tra… |
| [CVE-2026-78660, GO-2026-6610](go-net-http-cve-2026-78660.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, golang.org/x/net/http2: HTTP/2 transport accepts malformed framing… |
| [CVE-2026-78663, GO-2026-6612](go-net-http-cve-2026-78663.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, golang.org/x/net/http2: Double flow control refund on HTTP/2 serve… |
| [CVE-2026-78669, GO-2026-6611](go-net-http-cve-2026-78669.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, golang.org/x/net/http2: Excessive CPU consumption from repeated in… |
| [CVE-2026-94439, GO-2026-6613](go-net-http-cve-2026-94439.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http: HTTP/1 server connection desynchronization after 2xx CONNECT respo… |
| [CVE-2026-97032, GO-2026-6617](go-net-http-cve-2026-97032.md) | go-net-http | 2026-10-08 | unknown | medium | Go net/http, golang.org/x/net/http2: HTTP/2 server crash due to HPACK encoder r… |
| [CVE-2026-97044, GO-2026-7051](go-net-http-cve-2026-97044.md) | go-net-http | 2026-12-08 | unknown | medium | Go net/http, golang.org/x/net/idna: Excessive CPU consumption in IDNA processin… |
| [CVE-2026-97047, GO-2026-7052](go-net-http-cve-2026-97047.md) | go-net-http | 2026-12-08 | unknown | medium | Go net/http, net/http/httputil, golang.org/x/net/http2: Excessive CPU usage in… |
| [CVE-2026-97053, GO-2026-7049](go-net-http-cve-2026-97053.md) | go-net-http | 2026-12-08 | unknown | medium | Go net/http: HTTPS proxy HTTP/2 connection pooled under target authority in net… |
| [CVE-2026-78667, GO-2026-6609](go-net-http-cve-2026-78667.md) | go-net-http | 2026-10-08 | unknown | low | Go net/http: Lack of limit on size of parsed Range headers in net/http |
| [CVE-2026-97054, GO-2026-6859](go-net-http-cve-2026-97054.md) | go-net-http | 2026-11-11 | unknown | low | Go net/http: HTTP/1 server crash due to MaxBytesReader header race in net/http |
| [CVE-2026-39825, GO-2026-4976](go-net-http-httputil-cve-2026-39825.md) | go-net-http-httputil | 2026-05-07 | unknown | medium | Go net/http/httputil: ReverseProxy forwards queries with more than urlmaxqueryp… |
| [CVE-2026-42507, GO-2026-5039](go-net-textproto-cve-2026-42507.md) | go-net-textproto | 2026-06-02 | unknown | low | Go net/textproto: Arbitrary inputs are included in errors without any escaping… |
| [CVE-2026-94440, GO-2026-6608](go-net-textproto-cve-2026-94440.md) | go-net-textproto | 2026-10-08 | unknown | low | Go net/textproto, mime/multipart: Memory limit bypass when parsing MIME headers… |
| [CVE-2026-25679, GO-2026-4601](go-net-url-cve-2026-25679.md) | go-net-url | 2026-03-06 | unknown | medium | Go net/url: Incorrect parsing of IPv6 host literals in net/url |
| [CVE-2026-56860, GO-2026-6218](go-net-url-cve-2026-56860.md) | go-net-url | 2026-08-13 | unknown | medium | Go net/url: Avoid quadratic complexity in resolvePath in net/url |
| [CVE-2026-25680, GO-2026-5028](go-x-net-html-cve-2026-25680.md) | go-x-net-html | 2026-05-22 | unknown | low | Go golang.org/x/net/html: denial of service when parsing arbitrary HTML in gola… |
| [CVE-2026-25681, GO-2026-5029](go-x-net-html-cve-2026-25681.md) | go-x-net-html | 2026-05-22 | unknown | low | Go golang.org/x/net/html: incorrect handling of character references in DOCTYPE… |
| [CVE-2026-27136, GO-2026-5030](go-x-net-html-cve-2026-27136.md) | go-x-net-html | 2026-05-22 | unknown | low | Go golang.org/x/net/html: duplicate attributes can cause XSS in golang.org/x/ne… |
| [CVE-2026-42502, GO-2026-5027](go-x-net-html-cve-2026-42502.md) | go-x-net-html | 2026-05-22 | unknown | low | Go golang.org/x/net/html: incorrect handling of HTML elements in foreign conten… |
| [CVE-2026-42506, GO-2026-5025](go-x-net-html-cve-2026-42506.md) | go-x-net-html | 2026-05-22 | unknown | low | Go golang.org/x/net/html: incorrect handling of namespaced elements in foreign… |
| [CVE-2026-78661, GO-2026-6860](go-x-net-html-cve-2026-78661.md) | go-x-net-html | 2026-10-27 | unknown | low | Go golang.org/x/net/html: Avoid quadratic complexity when coalescing text nodes… |
| [CVE-2026-97045, GO-2026-6866](go-x-net-html-cve-2026-97045.md) | go-x-net-html | 2026-10-27 | unknown | low | Go golang.org/x/net/html: Check all ancestor namespace transitions when renderi… |
| [CVE-2026-27141, GO-2026-4559](go-x-net-http2-cve-2026-27141.md) | go-x-net-http2 | 2026-02-26 | unknown | medium | Go golang.org/x/net/http2: Sending certain HTTP/2 frames can cause a server to… |
| [CVE-2026-33814, GO-2026-4918](go-x-net-http2-cve-2026-33814.md) | go-x-net-http2 | 2026-05-07 | unknown | medium | Go golang.org/x/net/http2, net/http: Infinite loop in HTTP/2 transport when giv… |
| [GHSA-7v42-g35v-xrch, CVE-2026-26275](httpsig-hyper-ghsa-7v42-g35v-xrch.md) | httpsig-hyper | 2026-02-17 | high | low | httpsig-hyper: Improper Digest Verification in httpsig-hyper May Allow Message… |
| [CVE-2026-2332, GHSA-355h-qmc2-wpwf](jetty-cve-2026-2332.md) | jetty | 2026-04-14 | high | medium | Eclipse Jetty: Jetty has HTTP Request Smuggling via Chunked Extension Quoted-St… |
| [CVE-2026-10051, GHSA-f4v5-65jj-pcr2](jetty-cve-2026-10051.md) | jetty | 2026-07-22 | medium | medium | Eclipse Jetty: Cross-Request Leakage for trailers on HTTP/1.1 keep-alive connec… |
| [CVE-2026-6790, GHSA-7p3p-8qv8-m2vh](jetty-cve-2026-6790.md) | jetty | 2026-07-22 | medium | medium | Eclipse Jetty: HTTP Authority/Host mismatch |
| [CVE-2026-8384, GHSA-w7x5-g22v-xqhr](jetty-cve-2026-8384.md) | jetty | 2026-07-22 | medium | medium | Eclipse Jetty: Path parameter traversal |
| [CVE-2025-11143, GHSA-wjpw-4j6x-6rwh](jetty-cve-2025-11143.md) | jetty | 2026-03-05 | low | medium | Eclipse Jetty: org.eclipse.jetty:jetty-http has different parsing of invalid UR… |
| [CVE-2024-7708, GHSA-9299-c6m4-mjhc](jetty-cve-2024-7708.md) | jetty | 2026-07-22 | high | low | Eclipse Jetty: DoS attack triggering OutOfMemory with 100-Continue requests |
| [CVE-2026-1605, GHSA-xxh7-fcf3-rj7f](jetty-cve-2026-1605.md) | jetty | 2026-03-05 | high | low | Eclipse Jetty: The Eclipse Jetty Server Artifact has a Gzip request memory leak |
| [CVE-2026-75595, GHSA-c4c3-7fpv-j4q5](netty-cve-2026-75595.md) | netty | 2026-09-08 | critical | medium | Netty: SNI Routing Bypass via Fragmented TLS ClientHello Causing Fallback to De… |
| [CVE-2026-33870, GHSA-pwqr-wmgm-9rr8](netty-cve-2026-33870.md) | netty | 2026-03-26 | high | medium | Netty: HTTP Request Smuggling via Chunked Extension Quoted-String Parsing |
| [CVE-2026-33871, GHSA-w9fj-cfpg-grvv](netty-cve-2026-33871.md) | netty | 2026-03-26 | high | medium | Netty: Netty HTTP/2 CONTINUATION Frame Flood DoS via Zero-Byte Frame Bypass |
| [CVE-2026-42584, GHSA-57rv-r2g8-2cj3](netty-cve-2026-42584.md) | netty | 2026-05-07 | high | medium | Netty: Netty has HttpClientCodec response desynchronization |
| [CVE-2026-45416, GHSA-x4gw-5cx5-pgmh](netty-cve-2026-45416.md) | netty | 2026-06-08 | high | medium | Netty: SNI handler pre-allocates up to 16 MiB from nine attacker bytes |
| [CVE-2026-55831, GHSA-6jqx-86gh-f27w](netty-cve-2026-55831.md) | netty | 2026-07-22 | high | medium | Netty: Netty SPDY SETTINGS frame count materializes unbounded settings map |
| [CVE-2026-56745, GHSA-jppx-w49h-x2qq](netty-cve-2026-56745.md) | netty | 2026-07-22 | high | medium | Netty: [SpdyHttpDecoder] ByteBuf Reference Leak on RST_STREAM Leads to Native M… |
| [CVE-2026-56819, GHSA-93wv-jw9v-4972](netty-cve-2026-56819.md) | netty | 2026-07-31 | high | medium | Netty: HTTP/2 decompression leaks ByteBuf reference count when the decompressor… |
| [CVE-2026-41417, GHSA-v8h7-rr48-vmmv](netty-cve-2026-41417.md) | netty | 2026-05-05 | medium | medium | Netty: Start-Line Injection in DefaultHttpRequest.setUri() Allows HTTP Request… |
| [CVE-2026-42580, GHSA-m4cv-j2px-7723](netty-cve-2026-42580.md) | netty | 2026-05-07 | medium | medium | Netty: Netty vulnerable to HTTP Request Smuggling due to incorrect chunk size p… |
| [CVE-2026-42581, GHSA-xxqh-mfjm-7mv9](netty-cve-2026-42581.md) | netty | 2026-05-07 | medium | medium | Netty: Netty HTTP/1.0 TE+CL Coexistence Bypasses Smuggling Sanitization |
| [CVE-2026-42585, GHSA-38f8-5428-x5cv](netty-cve-2026-42585.md) | netty | 2026-05-07 | medium | medium | Netty: Netty vulnerable to HTTP Request Smuggling due to malformed Transfer-Enc… |
| [CVE-2026-47244, GHSA-5x3r-wrvg-rp6q](netty-cve-2026-47244.md) | netty | 2026-06-08 | medium | medium | Netty: Advertised MAX_CONCURRENT_STREAMS are not enforced |
| [CVE-2026-50560, GHSA-563q-j3cm-6jxm](netty-cve-2026-50560.md) | netty | 2026-06-15 | medium | medium | Netty: Netty susceptible to HTTP/2 Reset Attack with different on-the-wire sign… |
| [CVE-2026-59899, GHSA-q4f6-jm68-57ww](netty-cve-2026-59899.md) | netty | 2026-07-22 | medium | medium | Netty: [HttpContentEncoder] Unbounded Per-Connection Queue Growth via HTTP/1.1… |
| [CVE-2026-59900, GHSA-c69g-56f8-xwqj](netty-cve-2026-59900.md) | netty | 2026-07-22 | medium | medium | Netty: [codec-http2] Lack of Host Header Deduplication in HTTP/2→HTTP/1.x Trans… |
| [CVE-2026-75596, GHSA-fccg-mwvh-qqg4](netty-cve-2026-75596.md) | netty | 2026-09-08 | medium | medium | Netty: Fragmented ClientHello records trigger quadratic pre-handshake reassembl… |
| [CVE-2026-93566](netty-cve-2026-93566.md) | netty | 2026-09-18 | medium | medium | Netty: control characters in the chunk-size line bypass strict validation, enab… |
| [CVE-2026-42582, GHSA-2c5c-chwr-9hqw](netty-cve-2026-42582.md) | netty | 2026-05-07 | high | low | Netty: Netty HTTP/3 QPACK literal unbounded allocation |
| [CVE-2026-42583, GHSA-mj4r-2hfc-f8p6](netty-cve-2026-42583.md) | netty | 2026-05-07 | high | low | Netty: Netty Lz4FrameDecoder is vulnerable to resource exhaustion |
| [CVE-2026-42587, GHSA-f6hv-jmp6-3vwv](netty-cve-2026-42587.md) | netty | 2026-05-07 | high | low | Netty: HttpContentDecompressor maxAllocation bypass when Content-Encoding set t… |
| [CVE-2026-44249, GHSA-3qp7-7mw8-wx86](netty-cve-2026-44249.md) | netty | 2026-06-08 | high | low | Netty: Netty has an IPv6 Subnet Filter Bypass via Incorrect Comparator Masking |
| [CVE-2026-44892, GHSA-c2rx-5r8w-8xr2](netty-cve-2026-44892.md) | netty | 2026-06-08 | high | low | Netty: Netty has a Vulnerable Default Configuration Which Leads to Denial of Se… |
| [CVE-2026-44894, GHSA-cmm3-54f8-px4j](netty-cve-2026-44894.md) | netty | 2026-06-08 | high | low | Netty: Netty's Default QUIC token handler accepts any client-supplied token |
| [CVE-2026-48748, GHSA-4grm-h2qv-h6w6](netty-cve-2026-48748.md) | netty | 2026-06-15 | high | low | Netty: Netty HTTP/3 QPACK Blocked Streams Memory Exhaustion |
| [CVE-2026-50010, GHSA-c653-97m9-rcg9](netty-cve-2026-50010.md) | netty | 2026-06-15 | high | low | Netty: Wrapping plain trust manager silently disables hostname verification |
| [CVE-2026-55833, GHSA-mvh2-crg5-v77c](netty-cve-2026-55833.md) | netty | 2026-07-22 | high | low | Netty: Netty SPDY zlib header block continues decoded expansion after maxHeader… |
| [CVE-2026-56816, GHSA-hpcc-26xq-25fv](netty-cve-2026-56816.md) | netty | 2026-07-22 | high | low | Netty: Memory Exhaustion via HTTP/3 Reserved Frame Types |
| [CVE-2026-59901, GHSA-558v-64gr-wgg4](netty-cve-2026-59901.md) | netty | 2026-07-22 | high | low | Netty: [Bzip2Decoder] Infinite Loop in RLE State Machine Leads to Event-Loop Th… |
| [CVE-2026-48043, GHSA-c2gf-v879-257j](netty-cve-2026-48043.md) | netty | 2026-06-11 | medium | low | Netty: ByteBuf Reference-Count Leak in DelegatingDecompressorFrameListener Lead… |
| [CVE-2026-50009, GHSA-cq4q-cv5g-r8q5](netty-cve-2026-50009.md) | netty | 2026-06-15 | medium | low | Netty: QUIC stateless reset token material exposed through header-visible conne… |
| [CVE-2026-50020, GHSA-hvcg-qmg6-jm4c](netty-cve-2026-50020.md) | netty | 2026-06-15 | medium | low | Netty: HttpObjectDecoder skips arbitrary initial control characters when only i… |
| [CVE-2026-56746, GHSA-6cqp-g7gg-8hr5](netty-cve-2026-56746.md) | netty | 2026-07-22 | medium | low | Netty: Security Control Bypass via CORS Short-Circuit Failure |
| [CVE-2026-59898, GHSA-4mp9-239f-g9hg](netty-cve-2026-59898.md) | netty | 2026-07-22 | medium | low | Netty: WebSockets V07/V08 handshaker missing Connection/Upgrade validation |
| [CVE-2026-59903, GHSA-8c42-7qj2-3j46](netty-cve-2026-59903.md) | netty | 2026-08-17 | medium | low | Netty: Netty Vulnerable to Cache Poisoning and Information Disclosure via CORS… |
| [CVE-2026-59921, GHSA-gcjf-9mgh-3p7g](netty-cve-2026-59921.md) | netty | 2026-07-22 | medium | low | Netty: CRLF Injection via Multipart Filename in Netty HttpPostRequestEncoder |
| [CVE-2026-58055](nghttp2-cve-2026-58055.md) | nghttp2 | 2026-09-07 | medium | medium | nghttp2: ambiguous HTTP/1.1 Upgrade handling enables request smuggling and resp… |
| [CVE-2026-27135, GHSA-6933-cjhr-5qg6](nghttp2-cve-2026-27135.md) | nghttp2 | 2026-03-18 | high | low | nghttp2 <= 1.68.0 kept processing frames after terminate_session, so a malforme… |
| [CVE-2026-45445](openssl-cve-2026-45445.md) | openssl | 2026-06-09 | medium | medium | OpenSSL: AES-OCB IV Ignored on EVP_Cipher() Path |
| [CVE-2026-72897](openssl-cve-2026-72897.md) | openssl | 2026-09-29 | low | medium | OpenSSL: Out-of-Bounds Access After SSL_set_SSL_CTX() During a Handshake |
| [CVE-2026-75804](openssl-cve-2026-75804.md) | openssl | 2026-09-29 | low | medium | OpenSSL: QUIC Connection-Level Flow Control is Not Enforced for Streams |
| [CVE-2026-45447](openssl-cve-2026-45447.md) | openssl | 2026-06-09 | high | low | OpenSSL: Heap Use-After-Free in the PKCS7_verify() Function |
| [CVE-2026-84782](openssl-cve-2026-84782.md) | openssl | 2026-09-29 | high | low | OpenSSL: DTLS Retransmits Handshake Messages From a Stale Buffer Offset |
| [RUSTSEC-2026-0463, GHSA-8c75-8mhr-p7r9, CVE-2026-41678](openssl-rustsec-2026-0463.md) | openssl | 2026-04-19 | high | low | openssl: Out-of-bounds write in `aes::unwrap_key` (CVE-2026-41678); fixed in 0.… |
| [RUSTSEC-2026-0473, GHSA-pqf5-4pqq-29f5, CVE-2026-41676](openssl-rustsec-2026-0473.md) | openssl | 2026-04-19 | high | low | openssl: Buffer overflow in `Deriver::derive` and `PkeyCtxRef::derive` with Ope… |
| [RUSTSEC-2026-0474, GHSA-xp3w-r5p5-63rr, CVE-2026-42327](openssl-rustsec-2026-0474.md) | openssl | 2026-05-04 | high | low | openssl: `X509Ref::ocsp_responders` can produce a `&str` that is not valid UTF-… |
| [RUSTSEC-2026-0475, GHSA-ghm9-cr32-g9qj, CVE-2026-41681](openssl-rustsec-2026-0475.md) | openssl | 2026-04-19 | high | low | openssl: Buffer overflow in `MdCtxRef::digest_final` (CVE-2026-41681); fixed in… |
| [RUSTSEC-2026-0478, GHSA-hppc-g8h3-xhp3, CVE-2026-41898](openssl-rustsec-2026-0478.md) | openssl | 2026-04-19 | high | low | openssl: Unchecked callback lengths in PSK and cookie callbacks (CVE-2026-41898… |
| [CVE-2026-120665](openssl-cve-2026-120665.md) | openssl | 2026-12-01 | medium | low | OpenSSL: ECH Server Name Verification Bypass after HelloRetryRequest |
| [CVE-2026-120667](openssl-cve-2026-120667.md) | openssl | 2026-12-01 | medium | low | OpenSSL: Heap Buffer Overflow When Re-Encoding Cached ASN.1 Items Above INT_MAX |
| [CVE-2026-123780](openssl-cve-2026-123780.md) | openssl | 2026-12-01 | medium | low | OpenSSL: Unbounded Memory Growth in ECH Transcript Buffer From Repeated ClientH… |
| [CVE-2026-18798](openssl-cve-2026-18798.md) | openssl | 2026-08-25 | medium | low | OpenSSL: QUIC Server May Trigger Double Free When Processing INITIAL Packet |
| [CVE-2026-31790](openssl-cve-2026-31790.md) | openssl | 2026-04-07 | medium | low | OpenSSL: Incorrect Failure Handling in RSA KEM RSASVE Encapsulation |
| [CVE-2026-34183](openssl-cve-2026-34183.md) | openssl | 2026-06-09 | medium | low | OpenSSL: Unbounded Memory Growth in the QUIC PATH_CHALLENGE Handler |
| [CVE-2026-35188](openssl-cve-2026-35188.md) | openssl | 2026-06-09 | medium | low | OpenSSL: Double-free When Checking OCSP Stapled Response |
| [CVE-2026-42764](openssl-cve-2026-42764.md) | openssl | 2026-06-09 | medium | low | OpenSSL: NULL Pointer Dereference in QUIC Server Initial Packet Handling |
| [CVE-2026-84783](openssl-cve-2026-84783.md) | openssl | 2026-09-29 | medium | low | OpenSSL: Use-After-Free in X.509 Extension Cache Under Concurrent Use |
| [RUSTSEC-2026-0476, GHSA-xv59-967r-8726, CVE-2026-44662](openssl-rustsec-2026-0476.md) | openssl | 2026-05-04 | medium | low | openssl: Buffer overflow with AES key wrap with padding in `cipher_update` (CVE… |
| [RUSTSEC-2026-0477, GHSA-phqj-4mhp-q6mq, CVE-2026-45784](openssl-rustsec-2026-0477.md) | openssl | 2026-05-16 | medium | low | openssl: Buffer overflow with AES key wrap with padding in `cipher_update_inpla… |
| [CVE-2025-15468](openssl-cve-2025-15468.md) | openssl | 2026-01-27 | low | low | OpenSSL: NULL dereference in SSL_CIPHER_find() function on unknown cipher ID |
| [CVE-2025-66199](openssl-cve-2025-66199.md) | openssl | 2026-01-27 | low | low | OpenSSL: TLS 1.3 CompressedCertificate excessive memory allocation |
| [CVE-2025-69418](openssl-cve-2025-69418.md) | openssl | 2026-01-27 | low | low | OpenSSL: Unauthenticated/unencrypted trailing bytes with low-level OCB function… |
| [CVE-2026-107493](openssl-cve-2026-107493.md) | openssl | 2026-11-17 | low | low | OpenSSL: Use-After-Free in PEM_X509_INFO_read_bio_ex() when appending to a call… |
| [CVE-2026-107494](openssl-cve-2026-107494.md) | openssl | 2026-11-24 | low | low | OpenSSL: Unbounded QUIC RETIRE_CONNECTION_ID Frame Sending Queue |
| [CVE-2026-107496](openssl-cve-2026-107496.md) | openssl | 2026-11-10 | low | low | OpenSSL: Infinite Loop in CMS_encrypt() With an EC Group Order of 1 |
| [CVE-2026-120666](openssl-cve-2026-120666.md) | openssl | 2026-12-01 | low | low | OpenSSL: AES-SIV Silently Ignores Additional Authenticated Data Supplied After… |
| [CVE-2026-121482](openssl-cve-2026-121482.md) | openssl | 2026-11-24 | low | low | OpenSSL: Relative CRL Distribution Point Names Rebuilt per CRL in X.509 Verific… |
| [CVE-2026-124709](openssl-cve-2026-124709.md) | openssl | 2026-11-17 | low | low | OpenSSL: Unbounded Memory Retention in QUIC Server for Rejected Streams |
| [CVE-2026-14456](openssl-cve-2026-14456.md) | openssl | 2026-08-13 | low | low | OpenSSL: Unbounded Memory Growth in QUIC Server Incoming Channel Queue |
| [CVE-2026-14457](openssl-cve-2026-14457.md) | openssl | 2026-08-25 | low | low | OpenSSL: RPK Server Signature Algorithm Selection Can Dereference a Missing Cer… |
| [CVE-2026-22796](openssl-cve-2026-22796.md) | openssl | 2026-01-27 | low | low | OpenSSL: ASN1_TYPE Type Confusion in the PKCS7_digest_from_attributes() function |
| [CVE-2026-2673](openssl-cve-2026-2673.md) | openssl | 2026-03-13 | low | low | OpenSSL: OpenSSL TLS 1.3 server may choose unexpected key agreement group |
| [CVE-2026-28386](openssl-cve-2026-28386.md) | openssl | 2026-04-07 | low | low | OpenSSL: Out-of-bounds Read in AES-CFB-128 on X86-64 with AVX-512 Support |
| [CVE-2026-28387](openssl-cve-2026-28387.md) | openssl | 2026-04-07 | low | low | OpenSSL: Potential Use-after-free in DANE Client Code |
| [CVE-2026-28388](openssl-cve-2026-28388.md) | openssl | 2026-04-07 | low | low | OpenSSL: NULL Pointer Dereference When Processing a Delta CRL |
| [CVE-2026-34180](openssl-cve-2026-34180.md) | openssl | 2026-06-09 | low | low | OpenSSL: Heap Buffer Over-read in ASN.1 Content Parsing |
| [CVE-2026-35189](openssl-cve-2026-35189.md) | openssl | 2026-09-29 | low | low | OpenSSL: Excessive Memory Allocation in Relative CRLDP Processing |
| [CVE-2026-35190](openssl-cve-2026-35190.md) | openssl | 2026-11-17 | low | low | OpenSSL: Out-of-Bounds Read in TLS 1.3 Key-Share Processing with Suite B Certif… |
| [CVE-2026-35191](openssl-cve-2026-35191.md) | openssl | 2026-09-29 | low | low | OpenSSL: QUIC Unvalidated Amplification Credit may be Over Accounted |
| [CVE-2026-42765](openssl-cve-2026-42765.md) | openssl | 2026-06-09 | low | low | OpenSSL: NULL Dereference in Certificate Verification with OCSP Checking |
| [CVE-2026-42768](openssl-cve-2026-42768.md) | openssl | 2026-06-09 | low | low | OpenSSL: Multi-RecipientInfo Bleichenbacher Oracle in CMS_decrypt() and PKCS7_d… |
| [CVE-2026-42770](openssl-cve-2026-42770.md) | openssl | 2026-06-09 | low | low | OpenSSL: FFC-DH Peer Validation Uses Attacker-Supplied q |
| [CVE-2026-42771](openssl-cve-2026-42771.md) | openssl | 2026-06-09 | low | low | OpenSSL: Possible Out of Bounds Read in X509_VERIFY_PARAM_set1_email() |
| [CVE-2026-42772](openssl-cve-2026-42772.md) | openssl | 2026-09-29 | low | low | OpenSSL: Potential CPU DoS via O(n^2) Fragment Reassembly in QUIC |
| [CVE-2026-45446](openssl-cve-2026-45446.md) | openssl | 2026-06-09 | low | low | OpenSSL: Incorrect Tag Processing for Empty Messages in AES-GCM-SIV and AES-SIV… |
| [CVE-2026-54872](openssl-cve-2026-54872.md) | openssl | 2026-09-29 | low | low | OpenSSL: Timing Side-Channel in Scalar Multiplication for Non-NIST EC Curves |
| [CVE-2026-54873](openssl-cve-2026-54873.md) | openssl | 2026-09-29 | low | low | OpenSSL: QUIC STREAM Fragment Metadata DoS |
| [CVE-2026-54874](openssl-cve-2026-54874.md) | openssl | 2026-08-25 | low | low | OpenSSL: Excessive Memory Use Buffering DTLS Records for a Future Epoch |
| [CVE-2026-54875](openssl-cve-2026-54875.md) | openssl | 2026-09-29 | low | low | OpenSSL: Non-Constant-Time SM2 Scalar Multiplication on ARM64 and RISC-V |
| [CVE-2026-54876](openssl-cve-2026-54876.md) | openssl | 2026-08-05 | low | low | OpenSSL: Client-Side Memory Leak in OCSP Response Checking |
| [CVE-2026-63075](openssl-cve-2026-63075.md) | openssl | 2026-08-25 | low | low | OpenSSL: QUIC ACK-only Packet Retention Can Cause Memory Exhaustion |
| [CVE-2026-7383](openssl-cve-2026-7383.md) | openssl | 2026-06-09 | low | low | OpenSSL: Possible Heap Buffer Overflow in ASN.1 Multibyte String Conversion |
| [CVE-2026-75803](openssl-cve-2026-75803.md) | openssl | 2026-08-25 | low | low | OpenSSL: AEAD Forgeries with Empty Ciphertext When Using EVP_Cipher() |
| [CVE-2026-75806](openssl-cve-2026-75806.md) | openssl | 2026-09-29 | low | low | OpenSSL: Unauthenticated and Undersized DTLS 1.2 AEAD Record Causes DoS |
| [CVE-2026-77696](openssl-cve-2026-77696.md) | openssl | 2026-09-29 | low | low | OpenSSL: Timing Side-Channel in SM2 Signature Generation |
| [CVE-2026-84784](openssl-cve-2026-84784.md) | openssl | 2026-09-29 | low | low | OpenSSL: QUIC: Unbounded RETIRE_CONNECTION_ID Backlog |
| [CVE-2026-84785](openssl-cve-2026-84785.md) | openssl | 2026-11-24 | low | low | OpenSSL: Unbounded Out-of-Order Fragment Reassembly in QUIC Streams |
| [CVE-2026-84786](openssl-cve-2026-84786.md) | openssl | 2026-11-24 | low | low | OpenSSL: Possible NULL Dereference in Non-SMTP DANE Clients |
| [CVE-2026-88822](openssl-cve-2026-88822.md) | openssl | 2026-11-10 | low | low | OpenSSL: QUIC Uses Uninitialized Stack Bytes During Automated Peer Detection |
| [CVE-2026-88823](openssl-cve-2026-88823.md) | openssl | 2026-11-10 | low | low | OpenSSL: AES-GCM-SIV AAD Forgery After Zero-length Incremental AAD Update |
| [CVE-2026-95691](openssl-cve-2026-95691.md) | openssl | 2026-11-10 | low | low | OpenSSL: Retransmitted QUIC CRYPTO Frames Can Cause DoS or One-byte Disclosure |
| [CVE-2026-95692](openssl-cve-2026-95692.md) | openssl | 2026-11-10 | low | low | OpenSSL: Out-of-Bounds Read and Incorrect IV Length Handling in AES-GCM-SIV |
| [RUSTSEC-2026-0479, GHSA-xmgf-hq76-4vx2, CVE-2026-41677](openssl-rustsec-2026-0479.md) | openssl | 2026-04-19 | low | low | openssl: Out-of-bounds read when a PEM password callback returns an oversized l… |
| [RUSTSEC-2026-0035, GHSA-f93w-pcj3-rggc, CVE-2026-2836](pingora-cache-rustsec-2026-0035.md) | pingora-cache | 2026-03-04 | high | low | pingora-cache: Cache poisoning via insecure-by-default cache key (CVE-2026-2836… |
| [RUSTSEC-2026-0033, GHSA-xq2h-p299-vjwv, CVE-2026-2833](pingora-core-rustsec-2026-0033.md) | pingora-core | 2026-03-04 | critical | medium | pingora-core: HTTP Request Smuggling via Premature Upgrade (CVE-2026-2833); fix… |
| [RUSTSEC-2026-0034, GHSA-hj7x-879w-vrp7, CVE-2026-2835](pingora-core-rustsec-2026-0034.md) | pingora-core | 2026-03-04 | critical | medium | pingora-core: HTTP Request Smuggling via HTTP/1.0 and Transfer-Encoding Mispars… |
| [RUSTSEC-2026-0388, CVE-2026-105298, GHSA-mgg9-6xw2-jfgp](pingora-core-rustsec-2026-0388.md) | pingora-core | 2026-10-20 | unknown | medium | pingora-core: Pingora HTTP/2 :authority and Host header mismatch enables cache… |
| [RUSTSEC-2026-0389, CVE-2026-105297, GHSA-7gpj-mj4q-x62x](pingora-core-rustsec-2026-0389.md) | pingora-core | 2026-10-20 | unknown | medium | pingora-core: Pingora HTTP/2 server memory exhaustion through unbounded default… |
| [RUSTSEC-2026-0390, CVE-2026-105299, GHSA-vx4q-2c55-cvmg](pingora-proxy-rustsec-2026-0390.md) | pingora-proxy | 2026-10-20 | unknown | low | pingora-proxy: Pingora forwards client-nominated Connection headers to HTTP/1 u… |
| [GHSA-cjcg-cxmh-9wcr](praxis-proxy-ghsa-cjcg-cxmh-9wcr.md) | praxis-proxy | 2026-10-02 | high | medium | praxis-proxy: Praxis affected by HTTP/2 Bomb; fixed in 0.5.2 |
| [GHSA-cwv4-h3j5-w3cf](rama-ghsa-cwv4-h3j5-w3cf.md) | rama | 2026-07-07 | low | medium | rama: rama has Stored XSS in ServeDir HTML directory listing via unescaped file… |
| [GHSA-33f5-2c5q-wgwj, CVE-2026-63127](rmcp-ghsa-33f5-2c5q-wgwj.md) | rmcp | 2026-09-16 | high | medium | rmcp: Missing Resource Field Validation in OAuth Protected Resource Metadata Di… |
| [GHSA-9pj6-vhgr-3mwh, CVE-2026-63128](rmcp-ghsa-9pj6-vhgr-3mwh.md) | rmcp | 2026-09-16 | high | medium | rmcp: Unauthenticated permanent session-table leak in rmcp Streamable HTTP serv… |
| [RUSTSEC-2026-0189, GHSA-89vp-x53w-74fx, CVE-2026-42559, GHSA-fvh2-gm75-j4j7, RUSTSEC-2026-0140](rmcp-rustsec-2026-0189.md) | rmcp | 2026-04-29 | high | medium | rmcp: DNS rebinding vulnerability in rmcp Streamable HTTP server transport (CVE… |
| [GHSA-9g45-5xwm-f3wc, CVE-2026-64684](rmcp-ghsa-9g45-5xwm-f3wc.md) | rmcp | 2026-09-17 | medium | medium | rmcp: Custom HTTP headers leak to cross-origin redirect targets (CVE-2026-64684… |
| [GHSA-c9xm-49cp-xcr9](rmcp-ghsa-c9xm-49cp-xcr9.md) | rmcp | 2026-10-02 | medium | medium | rmcp: rmcp OAuth client fetches server-controlled resource_metadata URLs; fixed… |
| [RUSTSEC-2026-0457, GHSA-5p52-q7pq-9fq2](rmcp-rustsec-2026-0457.md) | rmcp | 2026-10-22 | unknown | medium | rmcp: OAuth client SSRF filter checks host strings, not resolved addresses; fix… |
| [RUSTSEC-2026-0461, GHSA-4432-vg92-fqh6](rmcp-rustsec-2026-0461.md) | rmcp | 2026-10-20 | unknown | medium | rmcp: Unbounded tool schema cache in Streamable HTTP server transport; fixed in… |
| [RUSTSEC-2026-0462, GHSA-c9f9-cp8h-jcj5](rmcp-rustsec-2026-0462.md) | rmcp | 2026-11-05 | unknown | medium | rmcp: Unbounded response body buffering in Streamable HTTP clients; fixed in 3.… |
| [GHSA-9q54-f358-3fqf, CVE-2026-10740](s2n-quic-ghsa-9q54-f358-3fqf.md) | s2n-quic | 2026-08-14 | medium | low | s2n-quic: s2n-quic has excessive memory allocation (CVE-2026-10740); fixed in 1… |
| [RUSTSEC-2026-0676, CVE-2026-150127, GHSA-9g5v-63jp-xm85](s2n-quic-rustsec-2026-0676.md) | s2n-quic | 2026-12-11 | unknown | low | s2n-quic: Resource exhaustion via crafted QUIC frames (CVE-2026-150127); fixed… |
| [GHSA-54m3-5fxr-2f3j, CVE-2026-22257](salvo-ghsa-54m3-5fxr-2f3j.md) | salvo | 2026-01-08 | high | low | salvo: Salvo is vulnerable to stored XSS in the list_html function by uploading… |
| [GHSA-f842-phm9-p4v4, CVE-2026-33242](salvo-ghsa-f842-phm9-p4v4.md) | salvo | 2026-03-19 | high | low | salvo: Salvo has a Path Traversal in salvo-proxy::encode_url_path allows API Ga… |
| [GHSA-pp9r-xg4c-8j4x, CVE-2026-33241](salvo-ghsa-pp9r-xg4c-8j4x.md) | salvo | 2026-03-19 | high | low | salvo: Salvo Affected by Denial of Service via Unbounded Memory Allocation in F… |
| [GHSA-rjf8-2wcw-f6mp, CVE-2026-22256](salvo-ghsa-rjf8-2wcw-f6mp.md) | salvo | 2026-01-08 | high | low | salvo: Salvo is vulnerable to reflected XSS in the list_html function (CVE-2026… |
| [RUSTSEC-2026-0170](tide-rustsec-2026-0170.md) | tide | 2026-06-04 | unknown | low | tide is unmaintained (RustSec informational notice) |
| [CVE-2026-41293, GHSA-r29c-68gh-xp6x](tomcat-cve-2026-41293.md) | tomcat | 2026-05-12 | critical | medium | Apache Tomcat: HTTP/2 request headers not validated |
| [CVE-2026-65637, GHSA-f525-44xv-f2qj](tomcat-cve-2026-65637.md) | tomcat | 2026-08-26 | critical | medium | Apache Tomcat: HTTP/2 no-authority bypass of strict SNI validation |
| [CVE-2026-24880, GHSA-563x-q5rq-57qp](tomcat-cve-2026-24880.md) | tomcat | 2026-04-09 | high | medium | Apache Tomcat: Apache Tomcat has an HTTP Request/Response Smuggling vulnerabili… |
| [CVE-2026-25854, GHSA-9m3c-qcxr-9x87](tomcat-cve-2026-25854.md) | tomcat | 2026-04-09 | medium | medium | Apache Tomcat: Apache Tomcat has an Open Redirect vulnerability |
| [CVE-2026-24733, GHSA-qq5r-98hh-rxc9](tomcat-cve-2026-24733.md) | tomcat | 2026-02-17 | low | medium | Apache Tomcat: Security constraint bypass with HTTP/0.9 |
| [CVE-2026-43512, GHSA-h6fc-48rj-7qqh](tomcat-cve-2026-43512.md) | tomcat | 2026-05-12 | critical | low | Apache Tomcat: Digest authenticator will authenticate any unknown user |
| [CVE-2026-43515, GHSA-5m62-pw8w-7w9f](tomcat-cve-2026-43515.md) | tomcat | 2026-05-12 | critical | low | Apache Tomcat: Security constraints not correctly applied |
| [CVE-2026-53434, GHSA-4x29-79gh-6v8q](tomcat-cve-2026-53434.md) | tomcat | 2026-06-29 | critical | low | Apache Tomcat: Apache Tomcat util accepted misconfigured CRLs |
| [CVE-2026-55276, GHSA-mqg3-r7h5-24x4](tomcat-cve-2026-55276.md) | tomcat | 2026-06-29 | critical | low | Apache Tomcat: Apache Tomcat has an Always-Incorrect Control Flow Implementatio… |
| [CVE-2026-59083, GHSA-hcjr-322h-429r](tomcat-cve-2026-59083.md) | tomcat | 2026-07-14 | critical | low | Apache Tomcat: Apache Tomcat RewriteValve URL decoding may allow security const… |
| [CVE-2026-65182, GHSA-gcx9-497g-6cp6](tomcat-cve-2026-65182.md) | tomcat | 2026-08-26 | critical | low | Apache Tomcat: Apache Tomcat has an Improper Access Control, Incorrect Authoriz… |
| [CVE-2026-65905, GHSA-9xv2-5v5q-p794](tomcat-cve-2026-65905.md) | tomcat | 2026-08-26 | critical | low | Apache Tomcat: Apache Tomcat's DIGEST authenticator has an Authentication Bypas… |
| [CVE-2026-68525, GHSA-h3x4-894j-xpx5](tomcat-cve-2026-68525.md) | tomcat | 2026-08-26 | critical | low | Apache Tomcat: Apache Tomcat's FORM authentication process has an Incorrect Aut… |
| [CVE-2026-24734, GHSA-mgp5-rv84-w37q](tomcat-cve-2026-24734.md) | tomcat | 2026-02-17 | high | low | Apache Tomcat: Apache Tomcat has an Improper Input Validation vulnerability |
| [CVE-2026-29129, GHSA-69cc-cv78-qc8g](tomcat-cve-2026-29129.md) | tomcat | 2026-04-09 | high | low | Apache Tomcat: Configured cipher preference order not preserved |
| [CVE-2026-34483, GHSA-rv64-5gf8-9qq8](tomcat-cve-2026-34483.md) | tomcat | 2026-04-09 | high | low | Apache Tomcat: Apache Tomcat has an Improper Encoding or Escaping of Output vul… |
| [CVE-2026-34487, GHSA-x4m4-345f-5h5g](tomcat-cve-2026-34487.md) | tomcat | 2026-04-09 | high | low | Apache Tomcat: Apache Tomcat vulnerable to Insertion of Sensitive Information i… |
| [CVE-2026-41284, GHSA-gx5v-xp9w-j4cg](tomcat-cve-2026-41284.md) | tomcat | 2026-05-12 | high | low | Apache Tomcat: Unbounded read in WebDAV LOCK and PROPFIND handling |
| [CVE-2026-42498, GHSA-fv25-8xcx-gqjc](tomcat-cve-2026-42498.md) | tomcat | 2026-05-12 | high | low | Apache Tomcat: WebSocket authentication header exposure |
| [CVE-2026-43513, GHSA-5mp6-jrq3-r938](tomcat-cve-2026-43513.md) | tomcat | 2026-05-12 | high | low | Apache Tomcat: LockOutRealm treats user names as case-sensitive |
| [CVE-2026-53404, GHSA-h792-v28v-ppgr](tomcat-cve-2026-53404.md) | tomcat | 2026-06-29 | high | low | Apache Tomcat: Apache Tomcat's rewrite valve has an Always-Incorrect Control Fl… |
| [CVE-2026-55957, GHSA-7895-gffq-w6jq](tomcat-cve-2026-55957.md) | tomcat | 2026-06-29 | high | low | Apache Tomcat: Apache Tomcat has a Missing Critical Step in Authentication vuln… |
| [CVE-2025-66614, GHSA-fpj8-gq4v-p354](tomcat-cve-2025-66614.md) | tomcat | 2026-02-17 | medium | low | Apache Tomcat: Client certificate verification bypass |
| [CVE-2026-32990, GHSA-8mc5-53m5-3qj2](tomcat-cve-2026-32990.md) | tomcat | 2026-04-09 | medium | low | Apache Tomcat: Apache Tomcat has an Improper Input Validation vulnerability |
| [CVE-2026-55956, GHSA-5v3h-fjv2-54fg](tomcat-cve-2026-55956.md) | tomcat | 2026-06-29 | medium | low | Apache Tomcat: Apache Tomcat has an Improper Authorization vulnerability |
| [CVE-2026-43514, GHSA-9m89-8frq-c98c](tomcat-cve-2026-43514.md) | tomcat | 2026-05-12 | low | low | Apache Tomcat: AJP secret compared in non-constant time |
| [CVE-2025-12543, GHSA-j382-5jj3-vw4j](undertow-cve-2025-12543.md) | undertow | 2026-01-07 | critical | medium | Undertow: Undertow HTTP server core doesn't properly validate the Host header i… |
| [CVE-2026-28367, GHSA-3gv6-g396-9v4r](undertow-cve-2026-28367.md) | undertow | 2026-03-27 | high | medium | Undertow: Undertow is Vulnerable to HTTP Request/Response Smuggling |
| [CVE-2026-28368, GHSA-8v4x-mgvp-p658](undertow-cve-2026-28368.md) | undertow | 2026-03-27 | high | medium | Undertow: Undertow is Vulnerable to HTTP Request/Response Smuggling |
| [CVE-2026-28369, GHSA-vqqj-9cmv-hx43](undertow-cve-2026-28369.md) | undertow | 2026-03-27 | high | medium | Undertow: Undertow is Vulnerable to HTTP Request/Response Smuggling |
| [CVE-2024-4027, GHSA-33hj-rcmx-86mv](undertow-cve-2024-4027.md) | undertow | 2026-01-30 | high | low | Undertow: Undertow Servlets Vulnerable to Remote DoS via OutOfMemoryError when… |
| [CVE-2026-3260, GHSA-3x3v-w654-m28m](undertow-cve-2026-3260.md) | undertow | 2026-03-24 | medium | low | Undertow: Denial of Service via Multipart/Form-Data Parsing on HTTP GET Requests |
| [RUSTSEC-2026-0181, GHSA-fx4f-mhw4-qm7j](vibeio-http-rustsec-2026-0181.md) | vibeio-http | 2026-06-06 | medium | medium | vibeio-http: DoS vulnerability in HTTP/1.x chunked encoding parser triggered by… |

### Crates in nauth's Cargo.lock

49 findings: advisories against crates nauth depends on; see each file for whether the locked version is affected.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [RUSTSEC-2026-0190](anyhow-rustsec-2026-0190.md) | anyhow | 2026-06-25 | unknown | low | anyhow before 1.0.103 created an aliasing-violating mutable reference in downca… |
| [CVE-2026-134056, GHSA-h63c-583w-4qfw](aws-lc-ghsa-h63c-583w-4qfw.md) | aws-lc | 2026-11-23 | medium | low | AWS-LC could write one byte past the documented minimum output buffer in multi-… |
| [RUSTSEC-2026-0044, GHSA-394x-vwmw-crm3](aws-lc-sys-rustsec-2026-0044.md) | aws-lc-sys | 2026-03-19 | high | low | AWS-LC skipped name-constraint checks for wildcard or raw UTF-8 CNs that X509_c… |
| [RUSTSEC-2026-0045, GHSA-65p9-r9h6-22vj, CVE-2026-3337, GHSA-frmv-5gcm-jwxh, RUSTSEC-2026-0043](aws-lc-sys-rustsec-2026-0045.md) | aws-lc-sys | 2026-03-02 | high | low | AWS-LC AES-CCM decryption leaked tag validity through timing; aws-lc-sys fixed… |
| [RUSTSEC-2026-0046, GHSA-vw5v-4f2q-w9xf, CVE-2026-3336, GHSA-cfwj-9wp5-wqvp](aws-lc-sys-rustsec-2026-0046.md) | aws-lc-sys | 2026-03-02 | high | low | AWS-LC PKCS7_verify skipped chain checks for all but the last signer; aws-lc-sy… |
| [RUSTSEC-2026-0047, GHSA-hfpc-8r3f-gw53, CVE-2026-3338, GHSA-jchq-39cv-q4wj](aws-lc-sys-rustsec-2026-0047.md) | aws-lc-sys | 2026-03-02 | high | low | AWS-LC PKCS7_verify did not check signatures correctly when authenticated attri… |
| [RUSTSEC-2026-0048, GHSA-9f94-5g5w-gf6r, CVE-2026-4428, RUSTSEC-2026-0042](aws-lc-sys-rustsec-2026-0048.md) | aws-lc-sys | 2026-03-19 | high | low | AWS-LC mis-scoped partitioned CRLs so revoked certificates could pass; aws-lc-s… |
| [GHSA-qwgh-2vcv-g2f7](block-buffer-ghsa-qwgh-2vcv-g2f7.md) | block-buffer | 2026-08-19 | medium | low | block-buffer 0.11.0 to 0.12.0 could corrupt its cursor if a compress callback p… |
| [RUSTSEC-2026-0007, GHSA-434x-w66g-qw3r, CVE-2026-25541](bytes-rustsec-2026-0007.md) | bytes | 2026-02-03 | medium | low | bytes BytesMut::reserve could overflow and record a capacity larger than the al… |
| [RUSTSEC-2026-0543](chrono-rustsec-2026-0543.md) | chrono | 2026-09-14 | unknown | high | RustSec marks chrono as unmaintained (all versions); locked chrono 0.4.46 is pu… |
| [RUSTSEC-2026-0204](crossbeam-epoch-rustsec-2026-0204.md) | crossbeam-epoch | 2026-07-06 | unknown | low | crossbeam-epoch 0.9.0 to 0.9.19 dereferenced the pointer when formatting Atomic… |
| [RUSTSEC-2026-0221](event-listener-rustsec-2026-0221.md) | event-listener | 2026-07-13 | unknown | low | event-listener 5.1.0 to 5.4.1 implemented Send/Sync for StackSlot unconditional… |
| [RUSTSEC-2026-0258, GHSA-q83h-524g-xf6h](h2-rustsec-2026-0258.md) | h2 | 2026-08-17 | low | medium | h2 before 0.4.16 queued empty DATA frames without limit (memory growth or panic… |
| [GHSA-698m-q5wh-jf73](jsonwebtoken-ghsa-698m-q5wh-jf73.md) | jsonwebtoken | 2026-11-13 | high | medium | jsonwebtoken <= 11.1.0 accepted zero-length HMAC keys, so tokens signed with an… |
| [GHSA-4gj5-m54m-9gq6](jsonwebtoken-ghsa-4gj5-m54m-9gq6.md) | jsonwebtoken | 2026-11-13 | medium | medium | jsonwebtoken <= 11.0.0 skipped aud/iss/sub checks when those claims had the wro… |
| [GHSA-h395-gr6q-cpjc, CVE-2026-25537](jsonwebtoken-ghsa-h395-gr6q-cpjc.md) | jsonwebtoken | 2026-02-03 | medium | medium | jsonwebtoken before 10.3.0 skipped exp/nbf checks when the claim had the wrong… |
| [GHSA-w9wp-h8wv-79jx, CVE-2026-48504](opentelemetry_sdk-ghsa-w9wp-h8wv-79jx.md) | opentelemetry_sdk | 2026-06-25 | medium | low | opentelemetry_sdk before 0.32.1 parsed oversized baggage headers without the W3… |
| [RUSTSEC-2026-0194](quick-xml-rustsec-2026-0194.md) | quick-xml | 2026-06-29 | unknown | low | quick-xml before 0.41.0 checked duplicate attributes in O(n^2); locked 0.42.0 (… |
| [RUSTSEC-2026-0195](quick-xml-rustsec-2026-0195.md) | quick-xml | 2026-06-29 | unknown | low | quick-xml before 0.41.0 allocated for every xmlns declaration before the caller… |
| [RUSTSEC-2026-0037, GHSA-6xvm-j4wr-6v98, CVE-2026-31812](quinn-proto-rustsec-2026-0037.md) | quinn-proto | 2026-03-09 | high | low | quinn-proto: panic in quic transport parameter parsing; locked 0.11.19 is fixed… |
| [RUSTSEC-2026-0185, GHSA-4w2j-m93h-cj5j, CVE-2026-25800](quinn-proto-rustsec-2026-0185.md) | quinn-proto | 2026-06-22 | high | low | quinn-proto: memory exhaustion from unbounded out-of-order stream reassembly; l… |
| [RUSTSEC-2026-0338, GHSA-465w-v9q3-7j98](quinn-proto-rustsec-2026-0338.md) | quinn-proto | 2026-09-14 | unknown | low | quinn-proto: zero-length stream frames panic unordered reads; locked 0.11.19 is… |
| [RUSTSEC-2026-0339, GHSA-hmxj-32vh-65vr](quinn-proto-rustsec-2026-0339.md) | quinn-proto | 2026-08-17 | unknown | low | quinn-proto: unbounded growth of pending connection id retirements; locked 0.11… |
| [RUSTSEC-2026-0340, CVE-2026-145176, GHSA-3g6h-r5qx-f6hq](quinn-proto-rustsec-2026-0340.md) | quinn-proto | 2026-09-14 | unknown | low | quinn-proto: peer min_ack_delay can panic when ack_frequency is enabled; locked… |
| [RUSTSEC-2026-0341, GHSA-qfwj-vfxf-92j2](quinn-proto-rustsec-2026-0341.md) | quinn-proto | 2026-08-17 | unknown | low | quinn-proto: stream reassembly memory guard bypass; locked 0.11.19 is fixed and… |
| [RUSTSEC-2026-0342, GHSA-2hv7-gw8g-gpq5](quinn-proto-rustsec-2026-0342.md) | quinn-proto | 2026-08-17 | unknown | low | quinn-proto: zero-length datagram frames bypass the receive buffer limit; locke… |
| [RUSTSEC-2026-0343, GHSA-ppcp-v39w-8jq2](quinn-proto-rustsec-2026-0343.md) | quinn-proto | 2026-09-14 | unknown | low | quinn-proto: outgoing datagram accounting can panic the sender; locked 0.11.19… |
| [RUSTSEC-2026-0523, GHSA-53rm-773f-4q8c](quinn-proto-rustsec-2026-0523.md) | quinn-proto | 2026-09-30 | unknown | low | quinn-proto: max_stream_data can open streams beyond the stream limit; locked 0… |
| [RUSTSEC-2026-0524, GHSA-wppq-2f6r-wfvm](quinn-proto-rustsec-2026-0524.md) | quinn-proto | 2026-09-30 | unknown | low | quinn-proto: long retry token can panic or exhaust memory in a client; locked 0… |
| [RUSTSEC-2026-0538, CVE-2026-145181, GHSA-6pp4-4cxf-xf88](quinn-udp-rustsec-2026-0538.md) | quinn-udp | 2026-09-30 | unknown | low | quinn-udp before 0.5.16 could spin on platforms using recvmsg after a truncated… |
| [RUSTSEC-2026-0097, GHSA-cq8v-f236-94qc](rand-rustsec-2026-0097.md) | rand | 2026-04-09 | low | low | rand was unsound when a custom logger called rand::rng() during reseeding; fixe… |
| [RUSTSEC-2026-0486, GHSA-jh2m-fhpj-3vr7](rustix-rustsec-2026-0486.md) | rustix | 2026-10-27 | unknown | low | rustix 1.0.0 to 1.1.5 set Vec length past capacity on zero-length xattr queries… |
| [RUSTSEC-2026-0285, GHSA-2mjx-qc3c-rqvc, CVE-2026-123613](rustls-rustsec-2026-0285.md) | rustls | 2026-09-14 | medium | medium | rustls 0.23.13 to 0.23.44 accepted handshake messages that spanned a key change… |
| [RUSTSEC-2026-0346, GHSA-c8m5-c952-6cm4, CVE-2026-123609](rustls-rustsec-2026-0346.md) | rustls | 2026-10-14 | medium | medium | rustls 0.21.0 to 0.23.45 derived Debug on client session values, printing maste… |
| [RUSTSEC-2026-0347, GHSA-vp88-798v-h67f, CVE-2026-123612](rustls-rustsec-2026-0347.md) | rustls | 2026-10-14 | low | medium | rustls 0.23.44-0.23.45 sent early buffered plaintext to the ECH public_name ser… |
| [RUSTSEC-2026-0348, GHSA-h2v8-394m-p7vv, CVE-2026-123610](rustls-rustsec-2026-0348.md) | rustls | 2026-10-14 | low | medium | rustls with the non-default brotli feature (0.23.9 to 0.23.45) let a 5-byte hea… |
| [RUSTSEC-2026-0349, GHSA-w44r-93j7-qv28, CVE-2026-123611](rustls-rustsec-2026-0349.md) | rustls | 2026-10-14 | low | medium | rustls before 0.23.46 cached the group from an unauthenticated ServerHello, let… |
| [RUSTSEC-2026-0104, GHSA-82j2-j2ch-gfr8, CVE-2026-93599](rustls-webpki-rustsec-2026-0104.md) | rustls-webpki | 2026-04-22 | high | medium | rustls-webpki before 0.103.13 panicked on an empty BIT STRING in a CRL IssuingD… |
| [RUSTSEC-2026-0049, GHSA-pwjx-qhcg-rvj4, CVE-2026-93602](rustls-webpki-rustsec-2026-0049.md) | rustls-webpki | 2026-03-20 | medium | medium | rustls-webpki 0.102 to 0.103.9 only matched the first CRL distribution point; l… |
| [RUSTSEC-2026-0098, GHSA-965h-392x-2mh5, CVE-2026-93600](rustls-webpki-rustsec-2026-0098.md) | rustls-webpki | 2026-04-14 | low | medium | rustls-webpki before 0.103.12 ignored URI name constraints; locked 0.103.17 is… |
| [RUSTSEC-2026-0099, GHSA-xgp8-3hg3-c2mh, CVE-2026-93601](rustls-webpki-rustsec-2026-0099.md) | rustls-webpki | 2026-04-14 | low | medium | rustls-webpki before 0.103.12 let wildcard names satisfy permitted DNS subtrees… |
| [RUSTSEC-2026-0382, CVE-2026-111943, GO-2026-6809, RUSTSEC-2026-0381](rustls-webpki-rustsec-2026-0382.md) | rustls-webpki | 2026-10-19 | unknown | medium | rustls-webpki before 0.103.16 accepted paths through emSign intermediates whose… |
| [RUSTSEC-2026-0649](serde_json-rustsec-2026-0649.md) | serde_json | 2026-12-06 | unknown | medium | serde_json 1.0.131 to 1.0.156 let a crafted map produce a RawValue that is not… |
| [RUSTSEC-2026-0650](serde_json-rustsec-2026-0650.md) | serde_json | 2026-12-06 | unknown | medium | serde_json 1.0.29 to 1.0.156 could exceed its 128-level depth limit via nested… |
| [RUSTSEC-2026-0659](serde_json-rustsec-2026-0659.md) | serde_json | 2026-12-06 | unknown | medium | serde_json 1.0.105 to 1.0.155 built a non-UTF-8 error string for bool map keys… |
| [RUSTSEC-2026-0384, GHSA-5wjr-9356-4wc8, CVE-2026-115567](tokio-rustsec-2026-0384.md) | tokio | 2026-10-21 | medium | low | tokio 1.54.0 had a race in Interval that could corrupt memory; locked 1.54.2 is… |
| [RUSTSEC-2026-0386](tokio-rustsec-2026-0386.md) | tokio | 2026-10-13 | unknown | low | tokio AsyncFd::new accepted any AsRawFd, violating I/O safety; fixed in 1.51.6/… |
| [RUSTSEC-2026-0592, GHSA-hrj5-67jp-wqp9](url-rustsec-2026-0592.md) | url | 2026-11-20 | unknown | medium | url 2.5.8 and earlier recursed once per blob: prefix in Url::origin(); locked 2… |
| [RUSTSEC-2026-0383, CVE-2026-111943, RUSTSEC-2026-0382](webpki-root-certs-rustsec-2026-0383.md) | webpki-root-certs | 2026-10-19 | unknown | low | webpki-root-certs before 1.0.10 bundled the emSign ECC Root CA - G3 that chains… |

### Commercial and closed-source products

199 findings: Cloudflare, Okta, Auth0, Entra ID, AD FS, Palo Alto, Fortinet, Ivanti, Citrix, F5, Check Point, SonicWall, Cisco and others.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-26365](akamai-ghost-cve-2026-26365.md) | Akamai Ghost (CDN edge servers) | 2026-02-23 | medium | high | Akamai edge servers mishandled custom hop-by-hop headers; a Connection: Transfe… |
| [CVE-2026-13762](aws-cloudfront-waf-cve-2026-13762.md) | Amazon CloudFront with AWS WAF | 2026-06-29 | high | medium | Fragmenting an HTTP/2 request body across frames could make AWS WAF on CloudFro… |
| [CVE-2026-85982](auth0-ad-ldap-connector-cve-2026-85982.md) | Auth0 AD/LDAP Connector | 2026-09-08 | critical | low | Directory attribute values were not HTML-encoded in the Auth0 AD/LDAP Connector… |
| [CVE-2026-126129](auth0-aspnetcore-sdk-cve-2026-126129.md) | Auth0 ASP.NET Core Authentication SDK | 2026-11-10 | high | high | The Auth0 ASP.NET Core SDK misjudged back-channel logout status, so a logged-ou… |
| [CVE-2026-130236](auth0-authorization-extension-cve-2026-130236.md) | Auth0 Authorization Extension | 2026-11-19 | high | high | The Auth0 Authorization Extension could process claims from query parameters in… |
| [CVE-2026-40155](auth0-nextjs-sdk-cve-2026-40155.md) | Auth0 Next.js SDK | 2026-04-17 | medium | low | Simultaneous requests triggering a DPoP nonce retry could make the Auth0 Next.j… |
| [CVE-2026-126128](auth0-nodejs-sdk-cve-2026-126128.md) | Auth0 Node.js SDK (Management API client) | 2026-11-10 | high | medium | The Auth0 Node.js SDK did not neutralise path parameters, so a request and its… |
| [CVE-2026-34236](auth0-php-sdk-cve-2026-34236.md) | Auth0 PHP SDK | 2026-04-01 | critical | high | Auth0-PHP encrypted session cookies with too little entropy, so attackers could… |
| [CVE-2026-50157](auth0-symfony-sdk-cve-2026-50157.md) | Auth0 Symfony SDK | 2026-09-14 | medium | medium | The Auth0 Symfony authenticator accepted OAuth bearer tokens from a token query… |
| [CVE-2026-42280](auth0-js-cve-2026-42280.md) | Auth0.js | 2026-05-27 | high | medium | Auth0.js could return user profile data using a valid access token even when a… |
| [CVE-2026-13763](aws-alb-waf-cve-2026-13763.md) | AWS Application Load Balancer with AWS WAF | 2026-06-29 | high | medium | A crafted multi-frame HTTP/2 request could make AWS WAF on ALB inspect only par… |
| [CVE-2026-152803](aws-media-resource-manager-cve-2026-152803.md) | AWS Media Resource Manager | 2026-12-15 | critical | high | The Media Resource Manager API authorizer did not verify Cognito token signatur… |
| [CVE-2026-6911](aws-ops-wheel-cve-2026-6911.md) | AWS Ops Wheel | 2026-04-24 | critical | high | AWS Ops Wheel v2 did not enforce JWT signature verification, so a forged token… |
| [CVE-2026-133199](aws-ssosync-cve-2026-133199.md) | AWS ssosync (Google Workspace to IAM Identity Center sync) | 2026-11-20 | medium | medium | ssosync matched users and groups by reusable email or name, so a new account re… |
| [CVE-2026-123039](checkpoint-gaia-os-cve-2026-123039.md) | Check Point Gaia OS | 2026-11-12 | high | low | Gaia OS's DynamicCLI daemon listened as root on a world-writable socket without… |
| [CVE-2026-48135](checkpoint-http-based-service-cve-2026-48135.md) | Check Point HTTP-based service | 2026-05-26 | medium | medium | A Check Point HTTP-based service mishandled malformed HTTP requests due to pars… |
| [CVE-2026-93616](checkpoint-management-server-cve-2026-93616.md) | Check Point Management Server | 2026-09-22 | critical | low | A directory traversal and file upload flaw let unauthenticated attackers upload… |
| [CVE-2026-85102](checkpoint-quantum-security-gateway-cve-2026-85102.md) | Check Point Quantum Security Gateway | 2026-09-09 | critical | low | Improper certificate trust validation during VPN negotiation let unauthenticate… |
| [CVE-2026-85103](checkpoint-quantum-security-gateway-cve-2026-85103.md) | Check Point Quantum Security Gateway | 2026-09-09 | critical | low | A heap buffer overflow in VPN certificate ASN.1 decoding allowed unauthenticate… |
| [CVE-2026-50751](checkpoint-remote-access-mobile-access-vpn-cve-2026-50751.md) | Check Point Remote Access / Mobile Access VPN | 2026-06-08 | critical | medium | A logic flaw in certificate validation for deprecated IKEv1 let unauthenticated… |
| [CVE-2026-62144](checkpoint-security-management-multi-domain-security-management-cve-2026-62144.md) | Check Point Security Management / Multi-Domain Security Management | 2026-07-22 | critical | low | An authentication bypass let unauthenticated attackers run admin commands on Ch… |
| [CVE-2026-18574](checkpoint-security-management-server-mds-cve-2026-18574.md) | Check Point Security Management Server / MDS | 2026-08-03 | critical | low | An unauthenticated attacker with access to management services could execute ar… |
| [CVE-2026-16232](checkpoint-smartconsole-management-server-cve-2026-16232.md) | Check Point SmartConsole / Management Server | 2026-07-22 | critical | medium | An unauthenticated attacker could obtain a SmartConsole login token with full a… |
| [CVE-2026-76460](cisco-ise-cve-2026-76460.md) | Cisco Identity Services Engine (ISE) | 2026-09-16 | critical | high | Insufficient authentication on a Cisco ISE API endpoint let unauthenticated att… |
| [CVE-2026-20241](cisco-ise-cve-2026-20241.md) | Cisco Identity Services Engine (ISE) | 2026-11-04 | medium | medium | Improper authorization checks in Cisco ISE let unauthenticated attackers obtain… |
| [CVE-2026-131524](cisco-asa-ftd-cve-2026-131524.md) | Cisco Secure Firewall ASA / FTD | 2026-12-16 | critical | high | Crafted HTTP requests to the ASA/FTD VPN web server could run code as root; Cis… |
| [CVE-2026-20039](cisco-asa-ftd-cve-2026-20039.md) | Cisco Secure Firewall ASA / FTD | 2026-03-04 | high | medium | Ineffective memory management in the ASA/FTD VPN web server let unauthenticated… |
| [CVE-2026-20103](cisco-asa-ftd-cve-2026-20103.md) | Cisco Secure Firewall ASA / FTD | 2026-03-04 | high | medium | An unauthenticated attacker could exhaust ASA/FTD memory and block new Remote A… |
| [CVE-2026-20349](cisco-asa-ftd-cve-2026-20349.md) | Cisco Secure Firewall ASA / FTD | 2026-08-11 | high | medium | Insufficient error checking on HTTP requests to the ASA/FTD Remote Access SSL V… |
| [CVE-2026-76418](cisco-asa-ftd-cve-2026-76418.md) | Cisco Secure Firewall ASA / FTD | 2026-10-28 | high | medium | Logic errors when secondary authentication is configured let unauthenticated at… |
| [CVE-2026-20069](cisco-asa-ftd-cve-2026-20069.md) | Cisco Secure Firewall ASA / FTD | 2026-03-04 | medium | medium | Improper HTTP request validation in ASA/FTD VPN web services allowed reflected… |
| [CVE-2026-20070](cisco-asa-ftd-cve-2026-20070.md) | Cisco Secure Firewall ASA / FTD | 2026-03-04 | medium | medium | Improper validation of user-supplied input in ASA/FTD VPN web services allowed… |
| [CVE-2026-20106](cisco-asa-ftd-cve-2026-20106.md) | Cisco Secure Firewall ASA / FTD | 2026-03-04 | medium | medium | ASA/FTD trusted user input without validation in SSL VPN, HTTP management and M… |
| [CVE-2026-107406](citrix-netscaler-cve-2026-107406.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-10-08 | critical | high | NetScaler configured as a SAML SP or IdP had a memory overflow leading to RCE o… |
| [CVE-2026-19490](citrix-netscaler-cve-2026-19490.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-08-19 | critical | high | An alternate-path authentication bypass in NetScaler ADC and Gateway was exploi… |
| [CVE-2026-3055](citrix-netscaler-cve-2026-3055.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-03-23 | critical | high | Insufficient input validation in NetScaler configured as a SAML IdP leaked memo… |
| [CVE-2026-8452](citrix-netscaler-cve-2026-8452.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | critical | high | A memory overflow in NetScaler Gateway and AAA virtual servers was exploited fo… |
| [CVE-2026-88771](citrix-netscaler-cve-2026-88771.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | high | Improper input validation let unauthenticated attackers run commands on NetScal… |
| [CVE-2026-88773](citrix-netscaler-cve-2026-88773.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | high | NetScaler ADC and Gateway interpreted HTTP requests inconsistently, enabling re… |
| [CVE-2026-107413](citrix-netscaler-cve-2026-107413.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | high | A memory overflow in NetScaler SAML authentication could cause erroneous behavi… |
| [CVE-2026-4368](citrix-netscaler-cve-2026-4368.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-03-23 | high | high | A race condition in NetScaler Gateway and AAA virtual servers could hand one us… |
| [CVE-2026-8451](citrix-netscaler-cve-2026-8451.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | high | high | Another input validation flaw in NetScaler as a SAML IdP led to memory overread. |
| [CVE-2026-88772](citrix-netscaler-cve-2026-88772.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | high | A memory corruption flaw in NetScaler ADC and Gateway allowed RCE or DoS and wa… |
| [CVE-2026-88774](citrix-netscaler-cve-2026-88774.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | high | Improper use of HTTP URL based policy expressions let requests bypass NetScaler… |
| [CVE-2026-88778](citrix-netscaler-cve-2026-88778.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | high | high | NetScaler generated a value that could be predicted from previous values, a wea… |
| [CVE-2026-107415](citrix-netscaler-cve-2026-107415.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | critical | medium | A memory overflow in NetScaler Email OTP authentication could cause erroneous b… |
| [CVE-2026-111334](citrix-netscaler-cve-2026-111334.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | critical | medium | A memory overflow in NetScaler Endpoint Analysis (EPA/EPAS) could cause erroneo… |
| [CVE-2026-120864](citrix-netscaler-cve-2026-120864.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | critical | medium | A memory overflow in NetScaler ICA proxy could cause erroneous behaviour or den… |
| [CVE-2026-141111](citrix-netscaler-cve-2026-141111.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-12-10 | critical | medium | Citrix bulletin CTX697390 fixed a memory buffer error (CWE-119) in NetScaler AD… |
| [CVE-2026-141112](citrix-netscaler-cve-2026-141112.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-12-10 | critical | medium | Citrix bulletin CTX697390 fixed a memory buffer error (CWE-119) in NetScaler AD… |
| [CVE-2026-141113](citrix-netscaler-cve-2026-141113.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-12-10 | critical | medium | Citrix bulletin CTX697390 fixed an out-of-bounds write (CWE-787) in NetScaler A… |
| [CVE-2026-88775](citrix-netscaler-cve-2026-88775.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | medium | One of three memory overflow flaws in NetScaler ADC and Gateway fixed in Septem… |
| [CVE-2026-88776](citrix-netscaler-cve-2026-88776.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | medium | A second September 2026 NetScaler memory overflow (CWE-119), rated CVSS 9.8. |
| [CVE-2026-88777](citrix-netscaler-cve-2026-88777.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-09-27 | critical | medium | A third September 2026 NetScaler memory overflow (CWE-119), rated CVSS 9.8. |
| [CVE-2026-107414](citrix-netscaler-cve-2026-107414.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | medium | A memory overflow in NetScaler WebAuth authentication could cause erroneous beh… |
| [CVE-2026-10816](citrix-netscaler-cve-2026-10816.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | high | medium | NetScaler allowed unauthenticated arbitrary file reads when management access w… |
| [CVE-2026-111336](citrix-netscaler-cve-2026-111336.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | medium | A memory overflow in NetScaler HTTP/2 handling could cause erroneous behaviour… |
| [CVE-2026-111340](citrix-netscaler-cve-2026-111340.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | medium | A memory overflow in NetScaler knowledge-based authentication (KBA) could cause… |
| [CVE-2026-111341](citrix-netscaler-cve-2026-111341.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | medium | A memory overflow in NetScaler client-certificate authentication could cause er… |
| [CVE-2026-111342](citrix-netscaler-cve-2026-111342.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-11-13 | high | medium | A memory overflow in NetScaler LDAP authentication could cause erroneous behavi… |
| [CVE-2026-13474](citrix-netscaler-cve-2026-13474.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-06-30 | high | medium | Malformed HTTP/2 requests could take down NetScaler when HTTP/2 is enabled on L… |
| [CVE-2026-141120](citrix-netscaler-cve-2026-141120.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-12-10 | high | medium | Citrix bulletin CTX697390 fixed an out-of-bounds read (CWE-125) in NetScaler AD… |
| [CVE-2026-141121](citrix-netscaler-cve-2026-141121.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-12-10 | high | medium | Citrix bulletin CTX697390 fixed an injection (CWE-74) in NetScaler ADC and Gate… |
| [CVE-2026-19489](citrix-netscaler-cve-2026-19489.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-08-19 | high | medium | A classic buffer overflow (CWE-120) in NetScaler ADC and Gateway was fixed alon… |
| [CVE-2026-88779](citrix-netscaler-cve-2026-88779.md) | Citrix NetScaler ADC / NetScaler Gateway | 2026-10-04 | high | medium | A memory corruption bug in NetScaler ADC and Gateway (CWE-119) was the third ex… |
| [CVE-2026-120869](citrix-netscaler-console-cve-2026-120869.md) | Citrix NetScaler Console | 2026-11-12 | critical | medium | An unauthenticated attacker could bypass authentication on the Citrix NetScaler… |
| [CVE-2026-141122](citrix-netscaler-console-cve-2026-141122.md) | Citrix NetScaler Console | 2026-12-10 | critical | low | Citrix fixed a memory buffer error in NetScaler Console before 14.1-74.36. |
| [CVE-2026-141123](citrix-netscaler-console-cve-2026-141123.md) | Citrix NetScaler Console | 2026-12-10 | critical | low | Citrix fixed an injection in NetScaler Console before 14.1-74.36. |
| [CVE-2026-141110](citrix-netscaler-svm-cve-2026-141110.md) | Citrix NetScaler SVM | 2026-12-10 | critical | low | Citrix fixed an improper authentication flaw (CWE-287) in NetScaler SDX SVM rat… |
| [CVE-2026-34076](clerk-backend-cve-2026-34076.md) | Clerk JavaScript SDKs (@clerk/backend frontend API proxy) | 2026-04-01 | high | medium | A crafted path to Clerk's frontend API proxy made it send the application's Cle… |
| [CVE-2026-41248](clerk-javascript-sdk-cve-2026-41248.md) | Clerk JavaScript SDKs (@clerk/nextjs, @clerk/nuxt, @clerk/astro) | 2026-04-24 | critical | high | Crafted requests bypassed Clerk's createRouteMatcher, so protected routes were… |
| [CVE-2026-42349](clerk-javascript-sdk-cve-2026-42349.md) | Clerk JavaScript SDKs (@clerk/shared, @clerk/nextjs, @clerk/backend) | 2026-05-11 | high | medium | Clerk's has() and auth.protect() could return true for some combined authorizat… |
| [cloudflare-access-temporary-auth-approval-bypass](cloudflare-access-temporary-auth-approval-bypass.md) | Cloudflare Access (Temporary Auth approvals) | 2026-04-06 | unknown | high | A researcher chained a self-XSS in the SAML ACS setup, cookie tossing and a pre… |
| [cloudflare-containers-cross-tenant-disk-exposure](cloudflare-containers-cross-tenant-disk-exposure.md) | Cloudflare Containers | 2026-09-24 | unknown | low | Researchers at Accomplish found Cloudflare Containers could expose residual dis… |
| [CVE-2026-14440](cloudflare-universal-ssl-cve-2026-14440.md) | Cloudflare Universal SSL / authoritative DNS | 2026-07-01 | high | low | On Universal SSL zones Cloudflare served its own permissive CAA RRset, so custo… |
| [cloudflare-acme-path-waf-bypass](cloudflare-waf-acme-path-waf-bypass.md) | Cloudflare WAF / edge (ACME HTTP-01 handling) | 2026-01-19 | unknown | high | Requests to the ACME challenge path skipped customer WAF rules and reached the… |
| [cloudflare-workers-remote-spectre-revisit](cloudflare-workers-remote-spectre-revisit.md) | Cloudflare Workers | 2026-08-19 | unknown | low | Cloudflare described new remote Spectre primitives against Workers, including c… |
| [CVE-2026-110959](descope-wordpress-plugin-cve-2026-110959.md) | Descope WordPress plugin | 2026-11-12 | critical | medium | The Descope WordPress plugin accepted any non-empty token, letting an attacker… |
| [CVE-2026-120718](f5-big-ip-cve-2026-120718.md) | F5 BIG-IP (iControl REST) | 2026-11-18 | critical | high | BIG-IP iControl REST tokens might not expire in all cases, letting an attacker… |
| [CVE-2026-41225](f5-big-ip-cve-2026-41225.md) | F5 BIG-IP (iControl REST) | 2026-05-13 | high | low | A BIG-IP user with at least the Manager role could create configuration objects… |
| [CVE-2026-66842](f5-big-ip-cve-2026-66842.md) | F5 BIG-IP (TMUI) | 2026-09-02 | high | medium | An authenticated BIG-IP user of any role could create administrative accounts t… |
| [CVE-2026-94127](f5-big-ip-cve-2026-94127.md) | F5 BIG-IP APM | 2026-09-22 | critical | high | Malicious traffic to BIG-IP APM configured as an OAuth authorization server led… |
| [CVE-2025-53521](f5-big-ip-cve-2025-53521.md) | F5 BIG-IP APM | 2026-03-27 | critical | medium | A BIG-IP APM flaw first published in October 2025 was reclassified as remote co… |
| [CVE-2026-123637](f5-big-ip-cve-2026-123637.md) | F5 BIG-IP APM | 2026-11-18 | critical | medium | Undisclosed requests to APM virtual servers using certain per-request policy ag… |
| [CVE-2026-145717](f5-big-ip-cve-2026-145717.md) | F5 BIG-IP APM | 2026-12-09 | critical | medium | Undisclosed requests to BIG-IP APM with a VDI profile let unauthenticated attac… |
| [CVE-2026-40067](f5-big-ip-cve-2026-40067.md) | F5 BIG-IP APM | 2026-05-13 | high | low | Undisclosed traffic to a virtual server with an APM access policy could termina… |
| [CVE-2026-126251](fortinet-fortiauthenticator-cve-2026-126251.md) | Fortinet FortiAuthenticator | 2026-11-11 | critical | high | An incorrect authorization flaw let an attacker bypass FortiAuthenticator authe… |
| [CVE-2026-126257](fortinet-fortiauthenticator-cve-2026-126257.md) | Fortinet FortiAuthenticator | 2026-11-11 | critical | high | A hard-coded password in FortiAuthenticator could let an unauthenticated attack… |
| [CVE-2026-126238](fortinet-fortiauthenticator-cve-2026-126238.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | high | An incorrect authorization check let unauthenticated attackers reach restricted… |
| [CVE-2026-126242](fortinet-fortiauthenticator-cve-2026-126242.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | high | A FortiAuthenticator authorization flaw allowed authentication bypass; full imp… |
| [CVE-2026-126243](fortinet-fortiauthenticator-cve-2026-126243.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | high | Another FortiAuthenticator authorization flaw allowed authentication bypass whe… |
| [CVE-2026-149138](fortinet-fortiauthenticator-cve-2026-149138.md) | Fortinet FortiAuthenticator | 2026-12-09 | critical | medium | An unauthenticated attacker could take over FortiAuthenticator user accounts th… |
| [CVE-2026-44277](fortinet-fortiauthenticator-cve-2026-44277.md) | Fortinet FortiAuthenticator | 2026-05-12 | critical | medium | An improper access control flaw in FortiAuthenticator let an attacker run unaut… |
| [CVE-2025-53379](fortinet-fortiauthenticator-cve-2025-53379.md) | Fortinet FortiAuthenticator | 2026-07-14 | high | medium | A crafted request let an unauthenticated attacker read out-of-bounds memory fro… |
| [CVE-2026-126245](fortinet-fortiauthenticator-cve-2026-126245.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | medium | An unauthenticated attacker could get code execution through an out-of-bounds w… |
| [CVE-2026-21743](fortinet-fortiauthenticator-cve-2026-21743.md) | Fortinet FortiAuthenticator | 2026-02-10 | high | medium | A read-only FortiAuthenticator user could change local users through a file upl… |
| [CVE-2026-121526](fortinet-fortiauthenticator-cve-2026-121526.md) | Fortinet FortiAuthenticator | 2026-11-11 | medium | medium | Crafted HTTP requests let an unauthenticated attacker use FortiAuthenticator as… |
| [CVE-2026-126250](fortinet-fortiauthenticator-cve-2026-126250.md) | Fortinet FortiAuthenticator | 2026-11-11 | high | low | An authorization flaw let an unauthenticated attacker cause a FortiAuthenticato… |
| [fortibleed-2026](fortinet-fortigate-fortibleed-credential-leak.md) | Fortinet FortiGate SSL VPN (customer devices) | 2026-06-18 | unknown | low | A researcher found an attacker server with FortiGate SSL VPN usernames and plai… |
| [CVE-2026-147577](fortinet-fortimanager-cve-2026-147577.md) | Fortinet FortiManager / FortiAnalyzer | 2026-12-09 | critical | medium | An unauthenticated attacker could execute unauthorised commands on FortiManager… |
| [CVE-2025-55018](fortinet-fortios-cve-2025-55018.md) | Fortinet FortiOS | 2026-02-10 | medium | high | A crafted header let an unauthenticated attacker smuggle an unlogged HTTP reque… |
| [CVE-2026-121530](fortinet-fortios-cve-2026-121530.md) | Fortinet FortiOS | 2026-11-10 | medium | medium | After entering a valid username and password, an attacker could gain access wit… |
| [CVE-2026-22153](fortinet-fortios-cve-2026-22153.md) | Fortinet FortiOS (Agentless VPN / FSSO LDAP) | 2026-02-10 | high | high | An unauthenticated attacker could bypass LDAP authentication of FortiOS Agentle… |
| [CVE-2026-71407](fortinet-fortios-cve-2026-71407.md) | Fortinet FortiOS (explicit proxy, Kerberos + SOCKS) | 2026-08-12 | high | low | An unauthenticated attacker could run code in the WAD daemon when FortiOS expli… |
| [CVE-2026-126258](fortinet-fortios-cve-2026-126258.md) | Fortinet FortiOS (proxy / ZTNA) | 2026-11-11 | high | medium | An unauthenticated attacker with access to the WAD port could crash FortiOS pro… |
| [CVE-2026-142391](fortinet-fortios-cve-2026-142391.md) | Fortinet FortiOS (SSL VPN portal) | 2026-12-09 | medium | medium | A remote attacker could bypass access control in the FortiOS SSL VPN portal via… |
| [CVE-2026-121528](fortinet-fortios-cve-2026-121528.md) | Fortinet FortiOS (SSL VPN web portal) | 2026-11-11 | high | low | FortiOS SSL VPN web mode did not validate certificates of backend sites, allowi… |
| [CVE-2025-68686](fortinet-fortios-cve-2025-68686.md) | Fortinet FortiOS (SSL VPN) | 2026-02-10 | medium | medium | Unauthenticated crafted HTTP requests could bypass Fortinet's fix for the post-… |
| [CVE-2026-24858](fortinet-forticloud-sso-cve-2026-24858.md) | Fortinet FortiOS / FortiManager / FortiAnalyzer (FortiCloud SSO) | 2026-01-27 | critical | high | An alternate-path authentication bypass in FortiCloud SSO let attackers log in… |
| [CVE-2025-61624](fortinet-fortios-fortipam-cve-2025-61624.md) | Fortinet FortiOS / FortiPAM | 2026-04-14 | medium | medium | A path traversal flaw in FortiOS and FortiPAM was exploited and added to CISA K… |
| [CVE-2026-84393](fortinet-fortios-cve-2026-84393.md) | Fortinet FortiOS / FortiProxy | 2026-09-08 | high | low | FortiOS and FortiProxy did not validate certificate hostnames properly, allowin… |
| [CVE-2025-62826](fortinet-fortios-cve-2025-62826.md) | Fortinet FortiOS / FortiProxy (captive portal) | 2026-07-14 | medium | medium | An attacker who could modify a user's captive portal authentication request cou… |
| [CVE-2025-62675](fortinet-fortios-cve-2025-62675.md) | Fortinet FortiOS / FortiProxy (web filter override) | 2026-07-14 | medium | medium | A holder of a web filter override token could inject arbitrary HTTP headers via… |
| [CVE-2025-25249](fortinet-fortios-cve-2025-25249.md) | Fortinet FortiOS / FortiSwitchManager | 2026-01-13 | critical | low | A heap-based buffer overflow in FortiOS and FortiSwitchManager allowed code exe… |
| [CVE-2026-142383](fortinet-fortiweb-cve-2026-142383.md) | Fortinet FortiWeb | 2026-12-09 | critical | high | A path traversal in the FortiWeb GUI let unauthenticated attackers run requests… |
| [CVE-2026-26035](fortinet-fortiweb-cve-2026-26035.md) | Fortinet FortiWeb | 2026-08-12 | critical | high | An unauthenticated attacker could log in to the FortiWeb GUI or CLI with an arb… |
| [CVE-2025-48840](fortinet-fortiweb-cve-2025-48840.md) | Fortinet FortiWeb | 2026-03-10 | medium | high | A crafted request let an unauthenticated attacker bypass FortiWeb hostname rest… |
| [CVE-2026-24017](fortinet-fortiweb-cve-2026-24017.md) | Fortinet FortiWeb | 2026-03-10 | high | medium | A remote unauthenticated attacker could bypass FortiWeb's authentication rate l… |
| [CVE-2026-70466](fortinet-fortiweb-cve-2026-70466.md) | Fortinet FortiWeb | 2026-08-12 | medium | medium | Crafted requests got past FortiWeb access controls because its deny list was in… |
| [CVE-2026-85267](google-cloud-shell-cve-2026-85267.md) | Google Cloud Shell | 2026-10-20 | high | medium | Cloud Shell accepted cross-site WebSocket connections, letting an attacker page… |
| [google-oauth-device-code-flow-hijack](google-identity-oauth-device-code-hijack.md) | Google Identity (OAuth 2.0 device authorization grant) | 2026-07-15 | unknown | high | Google did not bind client_id and scope to the device_code and let the sign-in… |
| [CVE-2026-104935](ivanti-connect-secure-cve-2026-104935.md) | Ivanti Connect Secure | 2026-10-13 | high | high | An authentication bypass by spoofing in Ivanti Connect Secure let unauthenticat… |
| [CVE-2026-111357](ivanti-connect-secure-cve-2026-111357.md) | Ivanti Connect Secure | 2026-10-15 | high | medium | Ivanti Connect Secure's dsinvoked broker trusted DSCache configuration data, le… |
| [CVE-2026-118527](ivanti-connect-secure-cve-2026-118527.md) | Ivanti Connect Secure | 2026-11-03 | medium | low | Ivanti Connect Secure used predictable filenames, so a remote authenticated att… |
| [CVE-2026-103956](aws-loom-cve-2026-103956.md) | Loom for AWS (AWS Labs agent orchestration) | 2026-10-02 | critical | high | Loom for AWS gave any network client super-admin authority when deployed withou… |
| [CVE-2026-96252](microsoft-ad-fs-cve-2026-96252.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | critical | high | AD FS did not properly verify a cryptographic signature, letting an unauthentic… |
| [CVE-2026-108131](microsoft-ad-fs-cve-2026-108131.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | high | medium | An unauthenticated attacker could perform spoofing against AD FS; Microsoft gav… |
| [CVE-2026-83511](microsoft-ad-fs-cve-2026-83511.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | high | medium | A weak authentication flaw in AD FS let an unauthenticated attacker spoof ident… |
| [CVE-2026-83674](microsoft-ad-fs-cve-2026-83674.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | high | medium | A weak authentication flaw in AD FS let an unauthenticated attacker spoof ident… |
| [CVE-2026-96222](microsoft-ad-fs-cve-2026-96222.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | high | medium | AD FS did not validate a certificate properly, allowing spoofing by an unauthen… |
| [CVE-2026-97788](microsoft-ad-fs-cve-2026-97788.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | high | medium | AD FS responses differed observably, letting an unauthenticated attacker learn… |
| [CVE-2026-103576](microsoft-ad-fs-cve-2026-103576.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | medium | medium | AD FS redirected users to untrusted sites, which an unauthenticated attacker co… |
| [CVE-2026-69982](microsoft-ad-fs-cve-2026-69982.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | medium | medium | AD FS weak authentication let an unauthenticated attacker bypass a security fea… |
| [CVE-2026-70005](microsoft-ad-fs-cve-2026-70005.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | medium | medium | Another AD FS weak authentication flaw let an unauthenticated attacker bypass a… |
| [CVE-2026-83646](microsoft-ad-fs-cve-2026-83646.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-10-13 | medium | medium | An authenticated attacker could use an AD FS open redirect for spoofing. |
| [CVE-2026-56155](microsoft-ad-fs-cve-2026-56155.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-07-14 | high | low | A local privilege escalation in AD FS from insufficient access control granular… |
| [CVE-2026-58529](microsoft-ad-fs-cve-2026-58529.md) | Microsoft Active Directory Federation Services (AD FS) | 2026-07-14 | high | low | An authenticated attacker could trigger an out-of-bounds read in AD FS to discl… |
| [CVE-2026-69851](microsoft-azure-active-directory-cve-2026-69851.md) | Microsoft Azure Active Directory | 2026-08-20 | critical | medium | An authenticated attacker could use server-side request forgery in Azure AD to… |
| [CVE-2026-139934](microsoft-azure-api-management-cve-2026-139934.md) | Microsoft Azure API Management | 2026-12-04 | critical | high | Azure API Management had an authorization flaw that let unauthenticated attacke… |
| [CVE-2026-24300](microsoft-azure-front-door-cve-2026-24300.md) | Microsoft Azure Front Door | 2026-02-05 | critical | medium | Another improper access control issue in Azure Front Door let an unauthenticate… |
| [CVE-2026-24306](microsoft-azure-front-door-cve-2026-24306.md) | Microsoft Azure Front Door | 2026-01-22 | critical | medium | An improper access control flaw in Azure Front Door allowed an unauthenticated… |
| [CVE-2026-118742](microsoft-azure-front-door-cve-2026-118742.md) | Microsoft Azure Front Door | 2026-11-10 | high | medium | An incorrect permission assignment for a critical resource in Azure Front Door… |
| [microsoft-entra-connect-health-api-exploitation](microsoft-entra-connect-health-2026-incident.md) | Microsoft Entra Connect Health | 2026-11-21 | unknown | medium | A flaw introduced in the Entra Connect Health API was exploited to read admin e… |
| [CVE-2026-109469](microsoft-entra-device-registration-cve-2026-109469.md) | Microsoft Entra Device Registration | 2026-11-06 | critical | high | Entra Device Registration trusted a user-controlled key, letting an unauthorise… |
| [CVE-2026-42901](microsoft-entra-id-cve-2026-42901.md) | Microsoft Entra ID | 2026-05-22 | critical | high | Entra ID failed to validate the origin of some requests, letting an unauthentic… |
| [CVE-2026-62916](microsoft-entra-id-cve-2026-62916.md) | Microsoft Entra ID | 2026-09-03 | critical | high | An alternate path in Entra ID allowed an unauthenticated attacker to bypass aut… |
| [CVE-2026-109489](microsoft-entra-id-cve-2026-109489.md) | Microsoft Entra ID | 2026-12-17 | high | high | Entra ID based a security decision on input an authenticated attacker could con… |
| [CVE-2026-62869](microsoft-entra-id-cve-2026-62869.md) | Microsoft Entra ID | 2026-08-11 | high | high | Entra ID did not sufficiently verify the authenticity of some data, letting an… |
| [CVE-2026-69836](microsoft-entra-id-cve-2026-69836.md) | Microsoft Entra ID | 2026-08-20 | critical | medium | A deserialization flaw in Entra ID could let an unauthenticated attacker run co… |
| [CVE-2026-23663](microsoft-entra-id-cve-2026-23663.md) | Microsoft Entra ID | 2026-05-22 | high | medium | Entra ID mishandled privileges, letting an unauthenticated attacker elevate pri… |
| [CVE-2026-40379](microsoft-entra-id-cve-2026-40379.md) | Microsoft Entra ID | 2026-05-12 | high | medium | Entra ID exposed sensitive information to unauthenticated attackers, which coul… |
| [CVE-2026-83941](microsoft-entra-id-cve-2026-83941.md) | Microsoft Entra ID | 2026-09-08 | high | medium | A missing authorization check in Entra ID let an authenticated attacker elevate… |
| [CVE-2026-35431](microsoft-entra-entitlement-management-cve-2026-35431.md) | Microsoft Entra ID Entitlement Management | 2026-04-23 | critical | medium | A server-side request forgery in Entra Entitlement Management allowed an unauth… |
| [CVE-2026-59115](microsoft-entra-provisioning-cve-2026-59115.md) | Microsoft Entra Provisioning Service (SyncFabric) | 2026-08-07 | critical | high | A .../...// path traversal in the Entra provisioning service let an authenticat… |
| [CVE-2026-57100](microsoft-entra-provisioning-cve-2026-57100.md) | Microsoft Entra Provisioning Service (SyncFabric) | 2026-07-02 | high | medium | The Entra provisioning service could be made to send requests to attacker-chose… |
| [CVE-2026-130235](okta-dotnet-sdk-cve-2026-130235.md) | Okta .NET SDK Abstractions | 2026-11-19 | high | medium | The Okta .NET SDK did not restrict requests to the configured org domain for so… |
| [CVE-2026-130233](okta-dotnet-sdk-cve-2026-130233.md) | Okta .NET SDK Abstractions | 2026-11-19 | medium | medium | Improper synchronisation in the Okta .NET SDK let one principal's credential be… |
| [CVE-2026-130179](okta-dotnet-sdk-cve-2026-130179.md) | Okta .NET SDK Abstractions | 2026-11-19 | high | low | The Okta .NET SDK wrote per-request credentials onto a shared HTTP client, so l… |
| [okta-sso-vishing-campaign-january-2026](okta-sso-vishing-campaign-2026.md) | Okta (customer SSO accounts) | 2026-01-23 | unknown | low | ShinyHunters claimed it voice-phished Okta single sign-on codes to get into Cru… |
| [CVE-2026-115546](okta-access-gateway-cve-2026-115546.md) | Okta Access Gateway | 2026-10-23 | high | high | Okta Access Gateway did not validate the selected authentication source at sign… |
| [CVE-2026-78560](okta-access-gateway-cve-2026-78560.md) | Okta Access Gateway | 2026-09-08 | medium | high | An optional Okta Access Gateway auth source accepted the user identity from a c… |
| [CVE-2026-78626](okta-access-gateway-cve-2026-78626.md) | Okta Access Gateway | 2026-09-08 | medium | high | Okta Access Gateway mishandled input sanitization and regex evaluation in Prote… |
| [CVE-2026-78623](okta-access-gateway-cve-2026-78623.md) | Okta Access Gateway | 2026-09-08 | critical | medium | Okta Access Gateway put SAML assertion values unsanitised into SQL in its advan… |
| [CVE-2026-78579](okta-access-gateway-cve-2026-78579.md) | Okta Access Gateway | 2026-09-08 | medium | medium | Okta Access Gateway placed SAML attribute values unsanitised into LDAP search f… |
| [CVE-2026-130153](okta-client-sdk-python-cve-2026-130153.md) | Okta Client SDK for Python (okta-client-python) | 2026-11-19 | medium | medium | Without PAR, the Okta Python SDK put client_secret or JWT assertions in the bro… |
| [CVE-2026-0265](paloalto-panos-cve-2026-0265.md) | Palo Alto Networks PAN-OS | 2026-05-13 | high | high | With CAS enabled, an unauthenticated attacker could bypass PAN-OS authenticatio… |
| [CVE-2026-0227](paloalto-panos-cve-2026-0227.md) | Palo Alto Networks PAN-OS | 2026-01-15 | high | medium | Unauthenticated requests could crash PAN-OS and, when repeated, push the firewa… |
| [CVE-2026-0310](paloalto-panos-cve-2026-0310.md) | Palo Alto Networks PAN-OS | 2026-09-10 | high | medium | A buffer overflow in PAN-OS XML processing reachable without authentication cou… |
| [CVE-2026-0279](paloalto-panos-cve-2026-0279.md) | Palo Alto Networks PAN-OS | 2026-07-09 | medium | medium | Unauthenticated users could store or execute JavaScript in PAN-OS authenticatio… |
| [CVE-2026-0331](paloalto-panos-cve-2026-0331.md) | Palo Alto Networks PAN-OS | 2026-11-11 | medium | low | Unauthenticated traffic to or through a PAN-OS dataplane interface could reveal… |
| [CVE-2026-0257](paloalto-panos-cve-2026-0257.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-05-13 | critical | high | Authentication bypass flaws in the GlobalProtect portal and gateway let attacke… |
| [CVE-2026-0319](paloalto-panos-cve-2026-0319.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-10-14 | medium | high | An authenticated GlobalProtect user could establish a session using the identit… |
| [CVE-2026-0328](paloalto-panos-cve-2026-0328.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-11-11 | low | medium | Further authentication bypass flaws in the GlobalProtect portal and gateway all… |
| [CVE-2026-0325](paloalto-panos-cve-2026-0325.md) | Palo Alto Networks PAN-OS (GlobalProtect) | 2026-11-11 | low | low | A user with valid GlobalProtect credentials could bypass IP address restriction… |
| [CVE-2026-0284](paloalto-panos-cve-2026-0284.md) | Palo Alto Networks PAN-OS (Large Scale VPN) | 2026-07-09 | critical | low | An unauthenticated attacker could inject XML into LSVPN processing, leaking or… |
| [CVE-2026-0283](paloalto-panos-cve-2026-0283.md) | Palo Alto Networks PAN-OS (Large Scale VPN) | 2026-07-09 | high | low | Attackers with network access could bypass authentication in Large Scale VPN an… |
| [CVE-2026-0322](paloalto-panos-cve-2026-0322.md) | Palo Alto Networks PAN-OS (management interface) | 2026-10-14 | high | low | An authenticated attacker with access to the PAN-OS management interface could… |
| [CVE-2026-0281](paloalto-panos-cve-2026-0281.md) | Palo Alto Networks PAN-OS (management web interface) | 2026-07-09 | high | medium | An unauthenticated attacker could obtain PAN-OS management web session tokens i… |
| [CVE-2026-0342](paloalto-panos-cve-2026-0342.md) | Palo Alto Networks PAN-OS (SAML authentication) | 2026-12-09 | high | high | An improper validation flaw in PAN-OS SAML authentication let an unauthenticate… |
| [CVE-2026-0300](paloalto-panos-cve-2026-0300.md) | Palo Alto Networks PAN-OS (User-ID Authentication Portal) | 2026-05-06 | critical | medium | A buffer overflow in the Captive Portal service gave unauthenticated attackers… |
| [CVE-2026-21391](ping-identity-pingam-cve-2026-21391.md) | Ping Identity PingAM | 2026-09-14 | critical | high | A crafted request to PingAM could set or override arbitrary or protected claims… |
| [CVE-2026-133146](ping-identity-pingam-cve-2026-133146.md) | Ping Identity PingAM (self-hosted) | 2026-12-17 | critical | high | In default self-hosted PingAM with self-service registration in the top-level r… |
| [CVE-2026-20773](ping-identity-pingfederate-cve-2026-20773.md) | Ping Identity PingFederate | 2026-09-14 | high | low | A role-based access control issue in PingFederate let some admin roles use the… |
| [CVE-2026-80326](ping-identity-pingidm-cve-2026-80326.md) | Ping Identity PingIDM | 2026-12-02 | high | medium | A lower-privileged PingIDM user could bypass field-level access controls by cop… |
| [CVE-2026-80325](ping-identity-pingidm-cve-2026-80325.md) | Ping Identity PingIDM | 2026-12-02 | critical | low | An authenticated PingIDM user could use policy object validation to run arbitra… |
| [CVE-2026-4113](sonicwall-sma1000-cve-2026-4113.md) | SonicWall SMA1000 | 2026-04-09 | high | medium | An observable response discrepancy let remote attackers enumerate SSL VPN user… |
| [CVE-2026-4116](sonicwall-sma1000-cve-2026-4116.md) | SonicWall SMA1000 | 2026-04-09 | high | medium | Improper handling of Unicode encoding let an authenticated SSLVPN user on SMA10… |
| [CVE-2026-4114](sonicwall-sma1000-cve-2026-4114.md) | SonicWall SMA1000 | 2026-04-09 | medium | low | An authenticated SSLVPN admin on SMA1000 could bypass Appliance Management Cons… |
| [CVE-2026-15410](sonicwall-sma1000-amc-cve-2026-15410.md) | SonicWall SMA1000 (AMC) | 2026-07-14 | high | low | An authenticated administrator could execute OS commands through code injection… |
| [CVE-2026-83549](sonicwall-sma1000-amc-cve-2026-83549.md) | SonicWall SMA1000 (AMC) | 2026-09-01 | high | low | An authenticated administrator could inject OS commands in SMA1000 AMC; disclos… |
| [CVE-2026-152654](sonicwall-sma1000-management-rest-api-cve-2026-152654.md) | SonicWall SMA1000 (management REST API) | 2026-12-17 | critical | medium | An unauthenticated attacker reaching the SMA1000 12.4.x management interface co… |
| [CVE-2026-102255](sonicwall-sma1000-work-place-cve-2026-102255.md) | SonicWall SMA1000 (Work Place) | 2026-10-07 | critical | medium | A third pre-auth SSRF in SMA1000 Work Place, via an alternate access path, was… |
| [CVE-2026-15409](sonicwall-sma1000-work-place-cve-2026-15409.md) | SonicWall SMA1000 (Work Place) | 2026-07-14 | critical | medium | An unauthenticated SSRF in the SMA1000 Work Place interface let attackers make… |
| [CVE-2026-83548](sonicwall-sma1000-work-place-cve-2026-83548.md) | SonicWall SMA1000 (Work Place) | 2026-09-01 | critical | medium | An unintended alternate access path in SMA1000 Work Place allowed unauthenticat… |
| [CVE-2026-19868](sonicwall-sonicos-sslvpn-cve-2026-19868.md) | SonicWall SonicOS SSLVPN | 2026-11-06 | high | high | A user with valid credentials for an alternate authentication method could bypa… |
| [vercel-april-2026-security-incident](vercel-platform-april-2026-breach.md) | Vercel platform | 2026-04-19 | unknown | medium | An employee's Google Workspace account was compromised through a third-party AI… |
| [workos-october-30-2026-data-security-incident](workos-internal-tool-october-2026-incident.md) | WorkOS (internal sales tool) | 2026-11-02 | unknown | medium | An AI penetration-testing agent reached an internal WorkOS sales tool that acce… |
| [CVE-2026-42565](workos-authkit-session-cve-2026-42565.md) | WorkOS AuthKit (@workos/authkit-session) | 2026-05-11 | medium | high | AuthKit's handleCallback returned an attacker-influenced returnPathname from th… |
| [CVE-2026-59563](zscaler-mcp-server-cve-2026-59563.md) | Zscaler MCP Server | 2026-09-28 | medium | medium | Zscaler MCP Server confirmation tokens were not bound to the target resource, s… |

### Cross-cutting research

30 findings: protocol-level findings that affect many products.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-105298, CVE-2026-59900, CVE-2026-93569, CVE-2026-6790](research-http2-authority-host-mismatch.md) | :authority vs Host mismatch: Cloudflare Pingora, Netty codec-http2, Eclipse Jetty | 2026-07-14 | high | medium | Proxies checked :authority (or the absolute-form target) but forwarded a differ… |
| [ai-vuln-discovery-2026](research-ai-driven-vulnerability-discovery-2026.md) | AI-driven vulnerability research campaigns (Claude Mythos / Project Glasswing, OpenAI Codex, XBOW, PortSwigger HTTP Terminator, Anthropic OSS scanner) | 2026-04-21 | unknown | medium | AI-assisted bug hunting drove a step change in 2026 disclosures (Epoch: ~3.5x r… |
| [CVE-2026-113796, chrome-https-first-bypass](research-browser-samesite-https-first-2026.md) | Browser-side protections nauth relies on: Electron SameSite/Sec-Fetch-Site initiator bug; Chrome HTTPS-First bypass | 2026-10-21 | medium | medium | Electron sent SameSite=Strict cookies and wrong Sec-Fetch-Site on link-opened w… |
| [CVE-2026-33870, CVE-2026-42585, CVE-2026-2332, CVE-2026-150577, CVE-2026-96458, CVE-2026-82672, CVE-2026-66338](research-chunked-te-parsing-differentials-2026.md) | Chunked / Transfer-Encoding parser differentials: Netty, Jetty, Apache Traffic Server, Eclipse Grizzly, Elixir Mint, libsoup | 2026-03-27 | critical | medium | A year of funky-chunks follow-ups: CRLF inside quoted chunk extensions, lax TE… |
| [CVE-2026-33805, CVE-2026-71849, CVE-2026-55458](research-connection-header-hop-by-hop-abuse.md) | Connection-header / hop-by-hop handling in proxies: @fastify/reply-from and @fastify/http-proxy, Hono proxy helper, Caddy | 2026-04-15 | critical | high | Clients listed proxy-added headers in Connection so the proxy stripped them aft… |
| [CVE-2026-150259, CVE-2026-9679, CVE-2026-115779, CVE-2026-128125, curl-issue-23773](research-cookie-prefix-and-parsing-2026.md) | Cookie name/prefix and Set-Cookie parsing: ngx-cookie-service, curl, undici, @effect/platform, aiohttp | 2026-06-17 | medium | medium | __Host- protections were bypassed by decoding (%5F_Host-) and case (__host-) di… |
| [CVE-2026-26196, CVE-2026-34969, CVE-2026-62386](research-tokens-in-query-strings-2026.md) | Credentials in URL query strings (CWE-598): Gogs, Nhost, Grav API plugin | 2026-03-05 | high | medium | Apps accepting or emitting tokens in ?token=/?access_token= or redirect URLs le… |
| [crlf-powered-desync](research-crlf-powered-desync.md) | CRLF-Powered Desync Attacks (PortSwigger / TurtleSec); nginx-based proxies | 2026-08-05 | high | low | Decoded CRLF in a proxied path or header turns header injection into CL.TE desy… |
| [CVE-2026-22689, CVE-2026-27977, CVE-2026-34403, CVE-2026-44985, CVE-2026-74802, CVE-2026-33252](research-cross-site-websocket-hijacking-2026.md) | Cross-site WebSocket hijacking / missing Origin checks: Mailpit, Next.js dev, nginx-ui, Dozzle, SiYuan, MCP Go SDK | 2026-01-10 | high | high | Many 2026 CSWSH bugs: upgraders accepting any Origin (or Origin: null), with co… |
| [google-devsite-oauth-secret-reuse-2026](research-google-devsite-oauth-secret-reuse.md) | Google DevSite (developers.google.com and related documentation sites) | 2026-10-12 | critical | medium | An OAuth client secret leaked in a signed-but-readable Flask session cookie was… |
| [CVE-2026-12523, CVE-2025-64702](research-qpack-header-accordions.md) | Header Accordions (FoxIO): QPACK amplification in HTTP/3 stacks | 2026-10-20 | high | low | Small QPACK HEADERS frames expand to huge decoded header sets (up to ~4000:1) i… |
| [CVE-2026-27959, CVE-2026-29199, CVE-2026-81179](research-host-header-injection-2026.md) | Host header trust: Koa ctx.hostname, phpBB, SysReptor | 2026-02-26 | high | low | Frameworks derived hostnames from an unvalidated Host header (including userinf… |
| [http-terminator](research-http-terminator-desync.md) | HTTP Terminator desync research (PortSwigger); front-end/back-end HTTP/1.1 chains | 2026-08-05 | high | medium | AI-assisted research found new HTTP/1.1 desync triggers, shared-parser confusio… |
| [CVE-2026-49975, CVE-2026-47774, CVE-2026-49160](research-http2-bomb-hpack-window-stall.md) | HTTP/2 Bomb (Calif): nginx, Apache httpd, Microsoft IIS/HTTP.sys, Envoy, Cloudflare Pingora | 2026-06-02 | high | high | 1-byte HPACK indexed references plus a zero flow-control window pin 70-4000 byt… |
| [CVE-2026-33871, CVE-2026-49754, CVE-2026-140329, CVE-2026-69218, CVE-2026-58226](research-http2-continuation-flood-2026.md) | HTTP/2 CONTINUATION / HPACK resource exhaustion: Netty, Elixir Mint, http4s Ember, hpax | 2026-03-27 | high | medium | 2026 saw repeated CONTINUATION-flood variants: zero-byte frames bypassing size… |
| [CVE-2026-111497](research-http2shell-brotli-decoder.md) | HTTP2Shell: Google Brotli decoder (Node.js, Python, Bun, Envoy, curl, Go ports and others) | 2026-10-22 | critical | low | An out-of-bounds write in the Brotli decoder let a crafted br stream corrupt me… |
| [CVE-2026-152637, CVE-2026-113703, CVE-2026-80349, CVE-2026-30975](research-underscore-and-forwarded-header-spoofing.md) | Identity/forwarding header spoofing: GoDoxy ForwardAuth, SuggestArr, TarsWeb, Sonarr | 2026-03-25 | critical | high | Auth proxies that strip X-Forwarded-For / Remote-User by exact hyphenated name… |
| [draft-ietf-oauth-security-topics-update-03](research-oauth-security-bcp-update-03.md) | IETF OAuth WG: Updates to OAuth 2.0 Security BCP (RFC 9700) | 2026-07-06 | unknown | high | Draft BCP update adds audience injection, cross-toolkit account takeover (COAT/… |
| [CVE-2026-104850, CVE-2026-115563](research-mcp-oauth-issuer-credential-binding.md) | MCP authorization: credential/issuer binding (MCP TypeScript and Python SDKs; MCP spec 2026-07-28 SEP-2468, SEP-2352) | 2026-10-06 | high | medium | A malicious MCP server could name its own authorization server in resource meta… |
| [mcp-dcr-deprecation-2026-07-28, CVE-2026-32235](research-mcp-dcr-deprecation-and-client-impersonation.md) | MCP Dynamic Client Registration abuse and deprecation (MCP spec 2026-07-28); Backstage experimental OIDC provider | 2026-03-12 | medium | high | Open DCR lets anyone register a client named like a trusted app with an attacke… |
| [evil-tokens-device-code-phishing, ghostaction, fbi-psa-i-090126](research-device-code-and-consent-phishing-2026.md) | OAuth device-code and consent phishing campaigns (Microsoft Entra, GitHub, Google) | 2026-04-06 | high | low | 2026 phishing-as-a-service kits (EvilTokens) and campaigns (GhostAction) harves… |
| [CVE-2026-4296, microsoft-oauth-redirection-abuse-2026](research-oauth-redirect-uri-validation-2026.md) | OAuth redirect_uri validation and redirect abuse: GitHub Enterprise Server; Entra ID / Google error-redirect phishing | 2026-03-02 | high | medium | A bad regex let GHES OAuth codes go to attacker domains; Microsoft documented p… |
| [CVE-2026-55075, CVE-2026-55076, CVE-2026-138408, CVE-2026-68551, CVE-2026-143989, CVE-2026-59208, CVE-2026-0953, CVE-2026-114617](research-oidc-email-verified-account-linking-2026.md) | OIDC/OAuth identity linking: Coder, Forgejo (as IdP), Budget Board, WordPress OpenID Connect Generic, n8n, Tutor LMS Pro, Authlib | 2026-03-10 | critical | high | Relying parties linked accounts by email without strict email_verified, let a n… |
| [CVE-2026-50559, CVE-2026-3125, CVE-2026-48710](research-path-normalisation-auth-bypass-2026.md) | Path normalisation differentials: Quarkus, @opennextjs/cloudflare, Starlette (BadHost), AWS API Gateway trailing slash | 2026-03-04 | high | medium | Security layers and routers disagreed on %3B matrix params, %2F/%5C, backslashe… |
| [seaweedfs-issue-12210](research-object-storage-conditional-write-races-2026.md) | S3-compatible conditional writes (If-Match / If-None-Match) on non-AWS backends: SeaweedFS | 2026-10-29 | unknown | medium | An S3-compatible store checked write conditions outside the commit lock, so a c… |
| [CVE-2026-156145, CVE-2026-153384, CVE-2026-109758, CVE-2026-61834, CVE-2026-67330, CVE-2026-67331, CVE-2026-121454](research-scim-provisioning-2026.md) | SCIM provisioning endpoints: Snipe-IT, Octopus Server, Perforce Helix Authentication Service (+ scim-patch), better-auth SCIM plugin, Padloc | 2026-08-01 | critical | high | SCIM APIs accepted any bearer token, any user API key, default shipped tokens o… |
| [CVE-2026-133772, CVE-2026-133763, CVE-2026-29514, CVE-2026-25526](research-template-sandbox-escapes-2026.md) | Template-engine sandbox escapes: Twig, Jinja2 SandboxedEnvironment in NetBox, JinJava | 2026-02-04 | critical | low | Jinja-like sandboxes were escaped via a for-tag bypass (JinJava), an environmen… |
| [CVE-2026-73420, CVE-2026-134838](research-unicode-email-normalisation-2026.md) | Unicode email normalisation/matching: NextAuth.js (Auth.js), Weblate | 2026-08-13 | critical | medium | Validating an email before NFKC let a fullwidth @ redirect magic links; locale-… |
| [web-cache-deception-path-confusion-2026](research-web-cache-deception-path-confusion-2026.md) | Web cache deception via cache/origin path parsing differentials (CDNs and caches in front of origins) | 2026-08-18 | unknown | low | Cache deception still works via delimiter, encoded-slash and newline/null key-t… |
| [CVE-2026-69243](research-websocket-upgrade-smuggling.md) | WebSocket upgrade request smuggling (aiohttp server) | 2026-08-03 | medium | medium | A WebSocket upgrade request carrying a body made the parser switch protocols ea… |

### ACME, certificate authorities and TLS termination

193 findings from every year: ACME clients (certbot, acme.sh, lego and others), servers with a built-in ACME client (Caddy, Traefik, autocert, mod_md, cert-manager), ACME servers, Let's Encrypt incidents, attacks on domain validation, and the Rust TLS stack.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [acme-dns-01-credential-exposure-2018](acme-clients-using-dns-01-acme-dns-01-credential-exposure-2018.md) | ACME clients using DNS-01 | 2018-02-26 | unknown | low | DNS-01 automation puts DNS API credentials on the machine that renews certifica… |
| [acme-http-01-reflected-xss-2018](acme-http-01-responders-acme-http-01-reflected-xss-2018.md) | ACME HTTP-01 responders (hosting providers, stateless responders) | 2018-09-04 | unknown | high | Hosting providers answered /.well-known/acme-challenge/KEY1 with KEY1.KEY2 for … |
| [acme-duplicate-signature-key-selection-2015](acme-protocol-acme-duplicate-signature-key-selection-2015.md) | ACME protocol (pre-RFC draft) / Let's Encrypt | 2015-12-02 | unknown | low | An attacker could pick an account key under which the victim's published challe… |
| [acme-rfc8555-account-key-compromise](acme-protocol-acme-rfc8555-account-key-compromise.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | medium | RFC 8555 section 11.1 states that a stolen account key is worse than a stolen c… |
| [acme-rfc8555-dns-forgery](acme-protocol-acme-rfc8555-dns-forgery.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | medium | RFC 8555 sections 10.2 and 11.2 name DNS as the common point of failure: forged… |
| [acme-rfc8555-http-01-shared-webroot-and-redirects](acme-protocol-acme-rfc8555-http-01-shared-webroot-and-redirects.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | medium | RFC 8555 section 10.2 warns that anyone who can write under .well-known, the ho… |
| [acme-rfc8555-pem-chain-key-substitution](acme-protocol-acme-rfc8555-pem-chain-key-substitution.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | high | RFC 8555 section 11.4 warns that a malicious ACME server can put a private key … |
| [acme-rfc8555-ssrf-validation](acme-protocol-acme-rfc8555-ssrf-validation.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | low | RFC 8555 section 10.4 describes how HTTP-01 validation lets any client make the… |
| [acme-rfc8555-token-entropy-naive-responder](acme-protocol-acme-rfc8555-token-entropy-naive-responder.md) | ACME protocol (RFC 8555) | 2019-03 | unknown | high | RFC 8555 section 11.3 requires 128 bits of entropy in the token so a client can… |
| [acme-caa-accounturi-validationmethods-rfc8657](acme-protocol-acme-caa-accounturi-validationmethods-rfc8657.md) | ACME protocol (RFC 8657) | 2019-11 | unknown | medium | RFC 8657 adds accounturi and validationmethods parameters to CAA so that only o… |
| [acme-ari-rfc9773](acme-protocol-acme-ari-rfc9773.md) | ACME protocol (RFC 9773) | 2023-03-23 | unknown | medium | ACME Renewal Information lets the CA tell each client when to renew a certifica… |
| [tls-sni-01-shared-hosting-2018](acme-tls-sni-01-challenge-tls-sni-01-shared-hosting-2018.md) | ACME TLS-SNI-01 challenge (certbot apache and nginx plugins, other clients) | 2018-01-11 | unknown | low | On shared hosting a customer could answer a TLS-SNI-01 challenge for another cu… |
| [acme-tiny-issue-262](acme-tiny-issue-262.md) | acme-tiny | 2021-07-04 | unknown | medium | A reporter suggested the challenge token could reach os.path.join, open and os.… |
| [acme-tiny-pr-40](acme-tiny-pr-40.md) | acme-tiny | 2015-12-11 | unknown | medium | acme-tiny called urlopen without a verifying SSL context, and older Python vers… |
| [acme.sh-issue-1123](acme-sh-issue-1123.md) | acme.sh | 2017-11-28 | unknown | medium | Installing a key with --key-file copied it to the destination with world-readab… |
| [acme.sh-issue-3127](acme-sh-issue-3127.md) | acme.sh | 2020-08-21 | unknown | medium | Generated certificate and account private keys were written world-readable (064… |
| [acme.sh-issue-4971](acme-sh-issue-4971.md) | acme.sh | 2024-01-29 | unknown | medium | The _isIPv4 check split its argument unquoted, so a name such as *.*.*.* was gl… |
| [acme.sh-pr-7172](acme-sh-pr-7172.md) | acme.sh (cleverreach deploy hook) | 2026-08-04 | high | medium | deploy/cleverreach.sh logged the OAuth access token with _debug instead of _sec… |
| [CVE-2025-32111, GHSA-qwj8-22qg-x6qf](acme-sh-cve-2025-32111.md) | acme.sh (Docker image build) | 2025-04-04 | high | low | The workflow that builds the acme.sh Docker image ran actions/checkout without … |
| [CVE-2023-38198](acme-sh-cve-2023-38198.md) | acme.sh / HiCA (ACME CA) | 2023-06-08 | unknown | medium | The HiCA certificate authority returned challenge values containing shell comma… |
| [acmetool-issue-25](acmetool-issue-25.md) | acmetool | 2015-12-07 | unknown | low | The author questioned whether storing challenge files under /var/run/acme/acme-… |
| [acmetool-issue-157](acmetool-issue-157.md) | acmetool (hlandau/acme) | 2016-04-12 | unknown | high | acmetool's OCSP checking had the same unbounded ioutil.ReadAll on an HTTP respo… |
| [CVE-2021-3618](alpaca-cve-2021-3618.md) | ALPACA (nginx, vsftpd, sendmail) | 2022-03-23 | unknown | low | ALPACA redirects a TLS connection from one service to another that has a compat… |
| [alwaysdata-shared-well-known-report-2026](alwaysdata-shared-well-known-report-2026.md) | alwaysdata (shared hosting, HTTP-01) | 2026-04-26 | high | medium | A researcher reported that a tenant who could write to a shared /.well-known/ac… |
| [CVE-2018-8011](apache-mod-md-cve-2018-8011.md) | Apache mod_md | 2018-07-18 | high | medium | A crafted HTTP request made the mod_md challenge handler dereference a NULL poi… |
| [CVE-2025-55753](apache-mod-md-cve-2025-55753.md) | Apache mod_md | 2025-12-05 | high | high | After about 30 days of failed renewals the mod_md backoff timer overflowed to 0… |
| [CVE-2022-25377](appwrite-cve-2022-25377.md) | Appwrite | 2024-02-22 | high | medium | Appwrite's ACME challenge endpoint read any local file through ../ in the reque… |
| [GHSA-xv35-xp83-5wrf](aws-lc-rs-ghsa-xv35-xp83-5wrf.md) | aws-lc-rs (AWS-LC) | 2026-11-23 | medium | medium | StreamingDecryptingKey can write past the minimum accepted output buffer when d… |
| [axum-server-first-read-no-timeout](axum-server-first-read-no-timeout.md) | axum-server (hyper-util auto connection) | 2026-02-23 | unknown | medium | axum-server issue 183: the read that detects the HTTP version has no timeout, s… |
| [cabf-sc-067-mpic-2024](cabf-sc-067-mpic-2024.md) | CA/Browser Forum Baseline Requirements | 2024-07 | unknown | medium | Ballot SC-067 requires publicly trusted CAs to perform domain validation and CA… |
| [caddyserver/caddy#5036](caddyserver-caddy-5036.md) | Caddy | 2022-09-13 | unknown | medium | An on_demand_tls 'ask' URL that expands to an empty string was treated as if no… |
| [caddyserver/caddy#6188](caddyserver-caddy-6188.md) | Caddy | 2024-03-22 | unknown | medium | Scanners that read CT logs and probe subdomains of each new certificate cause o… |
| [CVE-2018-19148, GHSA-jf2w-mq6r-56v8](caddy-cve-2018-19148.md) | Caddy | 2018-11-10 | low | low | Caddy served the certificate of a randomly chosen site when a request matched n… |
| [CVE-2018-21246](caddy-cve-2018-21246.md) | Caddy | 2022-10-06 | critical | low | Caddy before 0.10.13 mishandles TLS client authentication because it lacks a St… |
| [caddy-on-demand-tls-unrestricted](caddy-on-demand-tls-unrestricted.md) | Caddy / certmagic | unknown | unknown | medium | On-demand TLS without an 'ask' endpoint or permission module obtains a certific… |
| [CVE-2026-25518, GHSA-gx3x-vq4p-mhhv](cert-manager-cve-2026-25518.md) | cert-manager | 2026-02-02 | medium | low | A crafted DNS response cached during DNS-01 processing made cert-manager-contro… |
| [CVE-2026-62290, GHSA-8rvj-mm4h-c258](cert-manager-cve-2026-62290.md) | cert-manager | 2026-06-25 | high | low | A namespace user could create an ACME Challenge resource directly and make cert… |
| [certbot-issue-1473](certbot-issue-1473.md) | certbot | 2015-11-12 | unknown | medium | Private keys in /etc/letsencrypt/archive/<domain>/privkeyN.pem were created wit… |
| [certbot-issue-6985](certbot-issue-6985.md) | certbot (apache plugin) | 2019-04-23 | unknown | low | certbot renew started Apache when an administrator had deliberately stopped it. |
| [certbot-auto-path-permissions-2019](certbot-auto-path-permissions-2019.md) | certbot (certbot-auto script) | 2019-04-24 | unknown | low | The documented certbot-auto setup could leave the script, which a root cron job… |
| [certbot-nginx-redirect-host-header-2018](certbot-nginx-redirect-host-header-2018.md) | certbot (nginx plugin) | 2018-01-26 | unknown | high | The HTTP to HTTPS redirect that the nginx plugin wrote used $host, so a request… |
| [GHSA-9qv6-9g6h-3x7x](certbot-ghsa-9qv6-9g6h-3x7x.md) | Certbot (used by Nginx Proxy Manager and others) | 2026-11-20 | high | low | Certbot running as root could be made to chown and chmod an arbitrary file by t… |
| [certificate-transparency-hostname-exposure](certificate-transparency-hostname-exposure.md) | Certificate Transparency | unknown | unknown | low | Every certificate Let's Encrypt issues is submitted to certificate transparency… |
| [cloudflare-acme-challenge-path-waf-bypass-2025](cloudflare-acme-challenge-path-waf-bypass-2025.md) | Cloudflare (HTTP-01 challenge path handling) | 2026-01-19 | unknown | medium | Cloudflare's edge disabled WAF features for requests to the ACME challenge path… |
| [CVE-2026-50149](contour-cve-2026-50149.md) | Contour (Envoy control plane) | 2026-07-02 | medium | low | Requests with no SNI or an unrecognised SNI bypass JWT verification on virtual … |
| [CVE-2026-18369](dogtag-pki-acme-responder-cve-2026-18369.md) | Dogtag PKI ACME responder | 2026-07-30 | medium | low | Dogtag's HTTP-01 validator accepted IP literals as dns identifiers and followed… |
| [CVE-2026-45405, GHSA-j6qq-xg73-ghqg](dokku-cve-2026-45405.md) | Dokku | 2026-06-26 | high | low | certs:add and git:from-archive extracted user-supplied archives without checkin… |
| [trackjs-dangling-dns-takeover-2026](domain-validation-in-practice-trackjs-dangling-dns-takeover-2026.md) | Domain validation in practice (dangling DNS) | 2026-09 | unknown | medium | A record created around 2013 still pointed at a destroyed droplet's IP address;… |
| [bamboozling-ca-bgp-2018](domain-validation-research-bamboozling-ca-bgp-2018.md) | Domain validation research | 2018-08 | unknown | medium | A network attacker can hijack the route between a CA and a domain with BGP and … |
| [cloud-strife-stale-dns-ip-reuse-2018](domain-validation-research-cloud-strife-stale-dns-ip-reuse-2018.md) | Domain validation research | 2018-07-16 | unknown | medium | A stale DNS record pointing at a freed cloud IP address lets whoever is next al… |
| [lets-downgrade-lets-encrypt-2021](domain-validation-research-lets-downgrade-lets-encrypt-2021.md) | Domain validation research | 2021 | unknown | medium | An off-path attacker could reduce Let's Encrypt's multi-vantage-point validatio… |
| [CVE-2022-34831](ejbca-acme-server-cve-2022-34831.md) | EJBCA ACME server | 2022-09-14 | critical | low | EJBCA issued certificates containing dnsNames that were in the finalize CSR but… |
| [CVE-2020-15104](envoy-cve-2020-15104.md) | Envoy | 2020-07-08 | medium | low | A wildcard DNS SAN was allowed to match multiple subdomain labels. |
| [CVE-2020-8660](envoy-cve-2020-8660.md) | Envoy | 2020-03-03 | medium | low | A client using only TLS 1.3 was not recognised as TLS by the TLS inspector, so … |
| [CVE-2021-28683](envoy-cve-2021-28683.md) | Envoy | 2021-04-15 | high | low | Envoy crashes when a peer sends a TLS alert with an unknown code. |
| [CVE-2022-21654](envoy-cve-2022-21654.md) | Envoy | 2022-02-22 | high | low | Envoy allows mTLS session re-use without re-validation after certificate valida… |
| [CVE-2022-21656](envoy-cve-2022-21656.md) | Envoy | 2022-02-22 | low | low | SAN matching ignores the SAN type, so a DNS name encoded in an rfc822Name or UR… |
| [CVE-2022-21657](envoy-cve-2022-21657.md) | Envoy | 2022-02-22 | low | low | Envoy does not restrict peer certificates to those with the serverAuth or clien… |
| [CVE-2024-32475](envoy-cve-2024-32475.md) | Envoy | 2024-04-18 | high | low | With auto_sni on an upstream TLS cluster, a host/:authority header longer than … |
| [CVE-2025-66220](envoy-cve-2025-66220.md) | Envoy | 2025-12-03 | medium | low | The mTLS matcher match_typed_subject_alt_names treats an OTHERNAME SAN with an … |
| [CVE-2026-121434](froxlor-cve-2026-121434.md) | Froxlor | 2026-11-03 | medium | low | Customers could overwrite a Let's Encrypt managed certificate and key through t… |
| [CVE-2026-100714](froxlor-cve-2026-100714.md) | Froxlor (acme.sh integration) | 2026-09-26 | critical | low | The system.letsencryptchallengepath setting was concatenated unescaped into the… |
| [CVE-2026-10303](getssl-cve-2026-10303.md) | getssl | 2026-06-16 | high | medium | getssl used the ACME challenge token in file paths without validating it agains… |
| [getssl-issue-314](getssl-issue-314.md) | getssl | 2017-08-05 | unknown | medium | Combined files that hold the private key and certificates were created with def… |
| [getssl-issue-687](getssl-issue-687.md) | getssl | 2021-07-27 | unknown | medium | Uploads over ftpes:// ran curl with --insecure, so the FTP server's certificate… |
| [GO-2021-0154](go-crypto-go-2021-0154.md) | Go crypto/tls | 2022-05-25 | unknown | low | With SessionTicketsDisabled set and client certificate authentication on, a cli… |
| [GO-2023-1570](go-crypto-go-2023-1570.md) | Go crypto/tls | 2023-02-16 | unknown | low | Large TLS handshake records make the peer panic when it constructs its response… |
| [GO-2025-4008](go-crypto-go-2025-4008.md) | Go crypto/tls | 2025-10-29 | unknown | low | The error from a failed ALPN negotiation contains the unescaped ALPN protocols … |
| [GO-2026-4337](go-crypto-go-2026-4337.md) | Go crypto/tls | 2026-02-05 | critical | low | A resumed handshake can succeed although ClientCAs or RootCAs changed between t… |
| [GO-2026-4340](go-crypto-go-2026-4340.md) | Go crypto/tls | 2026-01-28 | unknown | low | TLS 1.3 handshake messages in records that span an encryption level boundary ma… |
| [GO-2025-4175](go-crypto-go-2025-4175.md) | Go crypto/x509 | 2025-12-02 | unknown | low | An excluded DNS subdomain constraint does not restrict a wildcard SAN in the le… |
| [autocert-nil-hostpolicy](golang-org-autocert-nil-hostpolicy.md) | golang.org/x/crypto/acme/autocert | unknown | unknown | medium | A Manager with a nil HostPolicy requests a certificate for any SNI name a clien… |
| [CVE-2022-30636, GO-2024-2961](golang-org-cve-2022-30636.md) | golang.org/x/crypto/acme/autocert | 2024-07-02 | high | medium | On Windows, autocert's HTTP-01 handler let a request path with backslashes read… |
| [golang/go#71199](golang-org-golang-go-71199.md) | golang.org/x/crypto/acme/autocert | 2025-01-09 | low | medium | Manager.GetCertificate probed the cache for challenge requests before checking … |
| [golang/go#80119](golang-org-golang-go-80119.md) | golang.org/x/crypto/acme/autocert | 2026-06-23 | low | medium | Concurrent GetCertificate calls for the same name raced on certState.locked in … |
| [CVE-2019-12276](grandnode-cve-2019-12276.md) | GrandNode | 2019-06-05 | high | medium | GrandNode's LetsEncrypt controller returned any file named in the fileName para… |
| [CVE-2021-39242](haproxy-cve-2021-39242.md) | HAProxy | 2021-08-17 | unknown | high | A mismatch between Host and authority is mishandled, leading to an attacker-con… |
| [CVE-2024-49214](haproxy-cve-2024-49214.md) | HAProxy | 2024-10-14 | unknown | low | QUIC in HAProxy allows opening a 0-RTT session with a spoofed IP address, bypas… |
| [haproxy commit 19d02b81f095](haproxy-acme-haproxy-commit-19d02b81f095.md) | HAProxy ACME | 2026-08-06 | low | medium | HAProxy wrote a newly generated ACME account key with the process umask, usuall… |
| [CVE-2026-93416](haproxy-openmanager-cve-2026-93416.md) | HAProxy OpenManager | 2026-12-10 | medium | low | The ACME test-connection endpoint requested any directory URL an administrator … |
| [CVE-2026-105818](hashicorp-vault-pki-acme-server-cve-2026-105818.md) | HashiCorp Vault PKI ACME server | 2026-10-07 | medium | low | Under the default directory policy Vault's ACME server issued certificates cont… |
| [CVE-2026-114472](hmailserver-cve-2026-114472.md) | hMailServer (Progressive Robot) | 2026-10-21 | low | medium | The HTTP-01 responder on port 80 served one connection at a time, so idle conne… |
| [hsts-absent-first-request-interception](http-strict-transport-security-hsts-absent-first-request-interception.md) | HTTP Strict Transport Security | unknown | unknown | high | A valid certificate does not protect a visitor whose first request goes over pl… |
| [RUSTSEC-2016-0002](hyper-rustsec-2016-0002.md) | hyper | 2016-05-09 | medium | medium | hyper on Windows did not verify the hostname when making HTTPS requests (CVE-20… |
| [GHSA-8x3q-h44v-5jrc](josepy-ghsa-8x3q-h44v-5jrc.md) | josepy (JOSE library used by certbot and the python acme library) | 2026-12-15 | high | low | JWS.verify(key) returned True for a JWS that contained no signatures. |
| [GHSA-9vrr-mv4r-2xhg](josepy-ghsa-9vrr-mv4r-2xhg.md) | josepy (JOSE library used by certbot and the python acme library) | 2026-12-15 | high | low | Parsing an RSA JWK that includes the private exponent d reconstructs the privat… |
| [CVE-2025-54799, GHSA-q82r-2j7m-9rv4](lego-cve-2025-54799.md) | lego (ACME library used by Traefik) | 2025-08-06 | low | medium | lego did not require HTTPS when talking to a CA as an ACME client. |
| [CVE-2026-40611, GHSA-qqx8-2xmm-jrv8](lego-cve-2026-40611.md) | lego (ACME library used by Traefik) | 2026-04-15 | high | medium | The webroot HTTP-01 provider joined the ACME token into a file path without val… |
| [lego-issue-56](lego-issue-56.md) | lego (xenolf/lego) | 2015-12-18 | unknown | high | GetOCSPForCert read the issuer certificate response with ioutil.ReadAll, so a n… |
| [CVE-2026-70666, GHSA-xpmj-wjcp-6pww](lemur-cve-2026-70666.md) | Lemur (ACME client plugin) | 2026-08-18 | high | low | Lemur's ACME client followed the newNonce, newOrder, authorization and finalize… |
| [CVE-2026-71303, GHSA-v5rc-cpwc-cfpr](lemur-cve-2026-71303.md) | Lemur (ACME client plugin) | 2026-08-18 | high | low | The ACME directory host allowlist added for CVE-2026-55166 was not applied when… |
| [acme-revocation-authority-lets-encrypt](let-s-encrypt-acme-revocation-authority-lets-encrypt.md) | Let's Encrypt / Boulder | unknown | unknown | medium | A Let's Encrypt certificate can be revoked by the account that issued it, by an… |
| [letsencrypt-45-day-and-authorization-reuse-2025](let-s-encrypt-letsencrypt-45-day-and-authorization-reuse-2025.md) | Let's Encrypt / Boulder | 2025-12-02 | unknown | medium | Let's Encrypt is cutting certificate lifetime from 90 to 45 days and the period… |
| [letsencrypt-90-days-plus-one-second-2021](let-s-encrypt-letsencrypt-90-days-plus-one-second-2021.md) | Let's Encrypt / Boulder | 2021-06-09 | unknown | medium | Boulder set notAfter exactly 2160 hours after notBefore, which under RFC 5280's… |
| [letsencrypt-caa-case-sensitive-tag-2018](let-s-encrypt-letsencrypt-caa-case-sensitive-tag-2018.md) | Let's Encrypt / Boulder | 2018-05-18 | unknown | low | Boulder matched CAA property tags case-sensitively, so a record whose tag was n… |
| [letsencrypt-caa-misissuance-2017](let-s-encrypt-letsencrypt-caa-misissuance-2017.md) | Let's Encrypt / Boulder | 2017-09-09 | unknown | low | Let's Encrypt issued two certificates that Andrew Ayer reported as contrary to … |
| [letsencrypt-caa-rechecking-2020](let-s-encrypt-letsencrypt-caa-rechecking-2020.md) | Let's Encrypt / Boulder | 2020-02-29 | unknown | medium | A Go loop-variable bug made Boulder recheck CAA for one name N times instead of… |
| [letsencrypt-crl-missing-revoked-serials-2026](let-s-encrypt-letsencrypt-crl-missing-revoked-serials-2026.md) | Let's Encrypt / Boulder | 2026-06-03 | unknown | low | Stalled database replicas that reported no lag made Let's Encrypt publish CRLs … |
| [letsencrypt-debian-weak-ec-keys-2022](let-s-encrypt-letsencrypt-debian-weak-ec-keys-2022.md) | Let's Encrypt / Boulder | 2022-09-06 | unknown | medium | Let's Encrypt issued two certificates for elliptic curve keys produced by the b… |
| [letsencrypt-dns-persist-01-2026](let-s-encrypt-letsencrypt-dns-persist-01-2026.md) | Let's Encrypt / Boulder | 2026-02-18 | unknown | medium | dns-persist-01 replaces a per-order DNS challenge with a standing TXT record th… |
| [letsencrypt-duplicate-serials-2023](let-s-encrypt-letsencrypt-duplicate-serials-2023.md) | Let's Encrypt / Boulder | 2023-06-15 | unknown | low | During a rolling restart, precertificates and final certificates were produced … |
| [letsencrypt-early-crl-removal-2025](let-s-encrypt-letsencrypt-early-crl-removal-2025.md) | Let's Encrypt / Boulder | 2025-03-18 | unknown | low | A missing minus sign made Boulder apply a 24-hour lookback in the wrong directi… |
| [letsencrypt-expiration-emails-end-2025](let-s-encrypt-letsencrypt-expiration-emails-end-2025.md) | Let's Encrypt / Boulder | 2025-01-22 | unknown | low | Let's Encrypt stopped sending certificate expiration emails on 2025-06-04, so a… |
| [letsencrypt-google-tg-2017](let-s-encrypt-letsencrypt-google-tg-2017.md) | Let's Encrypt / Boulder | 2017-11-02 | unknown | medium | An attacker who compromised the .tg registry changed NS records and obtained a … |
| [letsencrypt-http-01-validation-rules](let-s-encrypt-letsencrypt-http-01-validation-rules.md) | Let's Encrypt / Boulder | unknown | unknown | medium | Let's Encrypt starts HTTP-01 on port 80, follows up to 10 redirects, accepts on… |
| [letsencrypt-invalid-idn-2025](let-s-encrypt-letsencrypt-invalid-idn-2025.md) | Let's Encrypt / Boulder | 2025-05-14 | unknown | low | Let's Encrypt issued a certificate for a punycode label that encodes U+200E LEF… |
| [letsencrypt-key-compromise-revocation-gap-2020](let-s-encrypt-letsencrypt-key-compromise-revocation-gap-2020.md) | Let's Encrypt / Boulder | 2020-03-26 | unknown | low | Revoking a certificate for keyCompromise through the ACME API did not block the… |
| [letsencrypt-key-reuse-revocation-dos-2021](let-s-encrypt-letsencrypt-key-reuse-revocation-dos-2021.md) | Let's Encrypt / Boulder | 2021-11-23 | unknown | medium | An account that proved control only of a certificate's hostnames could revoke i… |
| [letsencrypt-keycompromise-blocking-2024](let-s-encrypt-letsencrypt-keycompromise-blocking-2024.md) | Let's Encrypt / Boulder | 2024-03-21 | unknown | low | A feature flag let keyCompromise revocations succeed without blocking the key o… |
| [letsencrypt-multi-perspective-validation-2020](let-s-encrypt-letsencrypt-multi-perspective-validation-2020.md) | Let's Encrypt / Boulder | 2020-02-19 | unknown | medium | Let's Encrypt began validating from several network perspectives, so that a BGP… |
| [letsencrypt-ocsp-cdn-wrong-response-2019](let-s-encrypt-letsencrypt-ocsp-cdn-wrong-response-2019.md) | Let's Encrypt / Boulder | 2019-08-27 | unknown | low | The CDN in front of Let's Encrypt's OCSP responders returned a valid OCSP respo… |
| [letsencrypt-ocsp-end-2025](let-s-encrypt-letsencrypt-ocsp-end-2025.md) | Let's Encrypt / Boulder | 2024-12-05 | unknown | low | Let's Encrypt ended OCSP in 2025 and publishes revocation through CRLs, because… |
| [letsencrypt-six-day-certificates-2025](let-s-encrypt-letsencrypt-six-day-certificates-2025.md) | Let's Encrypt / Boulder | 2025-01-16 | unknown | medium | Let's Encrypt offers six-day certificates that carry no OCSP or CRL URL, and ce… |
| [letsencrypt-tls-alpn-01-2022](let-s-encrypt-letsencrypt-tls-alpn-01-2022.md) | Let's Encrypt / Boulder | 2022-01-25 | unknown | low | Boulder's TLS-ALPN-01 validation did not enforce TLS 1.2 and accepted an obsole… |
| [letsencrypt-tls-alpn-01-extra-san-2022](let-s-encrypt-letsencrypt-tls-alpn-01-extra-san-2022.md) | Let's Encrypt / Boulder | 2022-01-29 | unknown | low | Boulder accepted a TLS-ALPN-01 challenge certificate that carried an extra subj… |
| [letsencrypt-tls-sni-01-2018](let-s-encrypt-letsencrypt-tls-sni-01-2018.md) | Let's Encrypt / Boulder | 2018-01-10 | unknown | low | On hosts where many customers share one IP address and may upload certificates … |
| [letsencrypt-tls-sni-01-end-of-life-2019](let-s-encrypt-letsencrypt-tls-sni-01-end-of-life-2019.md) | Let's Encrypt / Boulder | 2018-10-08 | unknown | low | Let's Encrypt removed TLS-SNI-01 for all accounts on 2019-03-13 after a staging… |
| [letsencrypt-unreviewed-boulder-code-2025](let-s-encrypt-letsencrypt-unreviewed-boulder-code-2025.md) | Let's Encrypt / Boulder | 2025-06-18 | unknown | low | A Boulder release was tagged from a developer's local branch and ran in product… |
| [letsencrypt-zombie-clients-rate-limits-2025](let-s-encrypt-letsencrypt-zombie-clients-rate-limits-2025.md) | Let's Encrypt / Boulder | 2025-01-30 | unknown | high | About half of all order attempts at Let's Encrypt came from clients that almost… |
| [jabber-ru-mitm-2023](let-s-encrypt-jabber-ru-mitm-2023.md) | Let's Encrypt / domain validation in practice | 2023-10-20 | unknown | medium | An attacker positioned in the hosting providers' networks obtained Let's Encryp… |
| [letsencrypt-tls-sni-01-shared-hosting-2018](let-s-encrypt-boulder-letsencrypt-tls-sni-01-shared-hosting-2018.md) | Let's Encrypt Boulder / ACME TLS-SNI-01 challenge | 2018-01-10 | unknown | low | On shared hosting where users can upload certificates for arbitrary names, an a… |
| [GHSA-7cq8-3jwj-3pcf](linkerd-ghsa-7cq8-3jwj-3pcf.md) | Linkerd | 2026-09-28 | high | high | HTTP route hostname matching is case-sensitive at runtime, so a mixed-case Host… |
| [lua-resty-auto-ssl-issue-64](lua-resty-auto-ssl-issue-64.md) | lua-resty-auto-ssl | 2017-05-06 | unknown | medium | When the dehydrated hook failed, nginx's error log received a shell trace that … |
| [lua-resty-auto-ssl-pr-175](lua-resty-auto-ssl-pr-175.md) | lua-resty-auto-ssl | 2019-05-01 | unknown | low | Several shell commands were called with arguments that were not properly escape… |
| [CVE-2026-55166](netflix-lemur-cve-2026-55166.md) | Netflix Lemur | 2026-08-18 | critical | low | Authenticated users could set an ACME authority's acme_url to any destination a… |
| [CVE-2014-3616](nginx-cve-2014-3616.md) | nginx | 2014-12-08 | unknown | low | With a shared ssl_session_cache or ssl_session_ticket_key for several servers, … |
| [CVE-2025-23419](nginx-cve-2025-23419.md) | nginx | 2025-02-05 | medium | low | When several server blocks share an IP address and port, session resumption can… |
| [nginx-acme v0.4.2: state file permissions](nginx-native-acme-module-nginx-acme-v0-4-2-state-file-permissions.md) | nginx native ACME module (nginx/nginx-acme) | 2026-11-09 | unknown | medium | Before 0.4.2 nginx-acme protected only the state directory, not the state files… |
| [CVE-2024-39935](nginx-proxy-manager-cve-2024-39935.md) | Nginx Proxy Manager | 2024-07-04 | high | low | An authenticated user with certificate permissions could inject OS commands thr… |
| [CVE-2024-46256](nginx-proxy-manager-cve-2024-46256.md) | Nginx Proxy Manager | 2024-09-27 | critical | low | requestLetsEncryptSsl in Nginx Proxy Manager 2.11.3 allowed command injection t… |
| [CVE-2024-46257](nginx-proxy-manager-cve-2024-46257.md) | Nginx Proxy Manager | 2024-09-27 | medium | low | requestLetsEncryptSslWithDnsChallenge in Nginx Proxy Manager 2.11.3 allowed com… |
| [CVE-2026-40519](nginx-proxy-manager-cve-2026-40519.md) | Nginx Proxy Manager | 2026-06-08 | high | low | A stored dns_provider_credentials value was interpolated into a shell command t… |
| [CVE-2026-50892](nginx-proxy-manager-cve-2026-50892.md) | Nginx Proxy Manager | 2026-06-15 | medium | medium | The Let's Encrypt certificate download endpoint let authenticated attackers obt… |
| [acme-companion-issue-1035](nginx-proxy-acme-companion-issue-1035.md) | nginx-proxy/acme-companion (Docker image) | 2023-06-10 | unknown | low | The image shipped acme.sh 2.9.0, which predates the fix for the HiCA remote cod… |
| [CVE-2026-115363, GHSA-3237-j65r-m5rp](openbao-cve-2026-115363.md) | OpenBao (ACME client for its own TLS listener) | 2026-10-01 | low | medium | The sys/config/state/sanitized endpoint returned the ACME external account bind… |
| [CVE-2025-62513, GHSA-ghfh-fmx4-26h8](openbao-pki-acme-server-cve-2025-62513.md) | OpenBao PKI ACME server | 2025-10-22 | medium | medium | A regression left raw HTTP bodies unredacted in the audit log, which leaked ACM… |
| [CVE-2026-104092, GHSA-x8fg-h69x-p28f](openbao-pki-acme-server-cve-2026-104092.md) | OpenBao PKI ACME server | 2026-09-23 | high | low | OpenBao's ACME server did not check the certificate's SANs against the complete… |
| [lua-resty-auto-ssl 0.11.0: private keys in error log](openresty-lua-resty-auto-ssl-lua-resty-auto-ssl-0-11-0-private-keys-in-error-log.md) | OpenResty lua-resty-auto-ssl | 2017-06-18 | unknown | medium | Certificate private keys could be written to nginx's error log when an unexpect… |
| [lua-resty-auto-ssl-allow-domain-true](openresty-lua-resty-auto-ssl-lua-resty-auto-ssl-allow-domain-true.md) | OpenResty lua-resty-auto-ssl | unknown | unknown | medium | An allow_domain function that returns true for every name lets bogus SNI hostna… |
| [RUSTSEC-2016-0001](openssl-rustsec-2016-0001.md) | openssl (rust-openssl) | 2016-11-05 | high | medium | rust-openssl before 0.9.0 had certificate verification off by default and no ho… |
| [RUSTSEC-2023-0044](openssl-rustsec-2023-0044.md) | openssl (rust-openssl) | 2023-06-20 | medium | low | X509VerifyParamRef::set_host reads past the buffer when given an empty string (… |
| [RUSTSEC-2025-0004](openssl-rustsec-2025-0004.md) | openssl (rust-openssl) | 2025-02-02 | medium | low | ssl::select_next_proto can return a slice into the server buffer with the lifet… |
| [RUSTSEC-2022-0014](openssl-src-rustsec-2022-0014.md) | openssl-src (OpenSSL) | 2022-03-15 | high | low | BN_mod_sqrt() can loop for ever on a non-prime modulus, reachable when parsing … |
| [CVE-2026-123025, GHSA-g9hg-38vq-jvh9](opnsense-os-acme-client-plugin-cve-2026-123025.md) | OPNsense os-acme-client plugin | 2026-11-05 | critical | low | The Google Cloud DNS validation module interpolated account and project fields … |
| [CVE-2019-12347](pfsense-acme-package-cve-2019-12347.md) | pfSense ACME package | 2019-05-29 | medium | low | The Name and Description fields of acme_accountkeys_edit.php stored script that… |
| [CVE-2020-21219](pfsense-acme-package-cve-2020-21219.md) | pfSense ACME package | 2022-12-15 | medium | low | The RootFolder field of acme_certificate_edit.php allowed cross-site scripting. |
| [CVE-2020-21487](pfsense-acme-package-cve-2020-21487.md) | pfSense ACME package | 2023-04-04 | critical | low | The RootFolder field of acme_certificates.php allowed cross-site scripting. |
| [GHSA-78m5-6mqx-vrvm](posh-acme-ghsa-78m5-6mqx-vrvm.md) | Posh-ACME | 2026-12-19 | high | medium | Posh-ACME did not check that HTTP-01 tokens use only base64url characters, so a… |
| [posh-acme-pr-713](posh-acme-pr-713.md) | Posh-ACME | 2026-11-14 | unknown | medium | Several code paths wrote DNS plugin credentials to the debug stream in clear te… |
| [RUSTSEC-2025-0009](ring-rustsec-2025-0009.md) | ring | 2025-03-06 | medium | medium | Some AES functions in ring panic when overflow checking is enabled; a crafted Q… |
| [RUSTSEC-2025-0010](ring-rustsec-2025-0010.md) | ring | 2025-03-05 | unknown | medium | ring versions before 0.17 are unmaintained. |
| [RUSTSEC-2024-0336](rustls-rustsec-2024-0336.md) | rustls | 2024-04-19 | high | medium | ConnectionCommon::complete_io never terminates when a close_notify alert arrive… |
| [RUSTSEC-2024-0399](rustls-rustsec-2024-0399.md) | rustls | 2024-11-22 | medium | medium | Acceptor::accept panics when the received ClientHello is fragmented (CVE-2024-1… |
| [RUSTSEC-2025-0134](rustls-pemfile-rustsec-2025-0134.md) | rustls-pemfile | 2025-11-28 | unknown | medium | rustls-pemfile is unmaintained; its repository has been archived since August 2… |
| [RUSTSEC-2023-0053](rustls-webpki-rustsec-2023-0053.md) | rustls-webpki | 2023-08-22 | high | low | rustls-webpki spends CPU time exponential in the number of candidate certificat… |
| [GHSA-857q-xmph-p2v5](s2n-tls-ghsa-857q-xmph-p2v5.md) | s2n-tls | 2024-08-09 | medium | low | Calling s2n_connection_set_config() before s2n_connection_set_client_auth_type(… |
| [GHSA-p7fh-jw2q-8j43](s2n-tls-ghsa-p7fh-jw2q-8j43.md) | s2n-tls | 2024-07-19 | high | low | Under multi-threaded use of one s2n_config, a session ticket may be encrypted s… |
| [simp_le-pr-34](simp-le-pr-34.md) | simp_le (kuba/simp_le) | 2015-12-05 | unknown | medium | Key files written by simp_le could be world-readable. |
| [startencrypt-domain-validation-2016](startcom-startencrypt-startencrypt-domain-validation-2016.md) | StartCom StartEncrypt (ACME-like client and CA API) | 2016-06-30 | unknown | medium | StartCom's validation let the requester choose the URL that proved control and … |
| [CVE-2026-40097, GHSA-9qq8-cgcv-qmc9](step-ca-cve-2026-40097.md) | step-ca (smallstep certificates) | 2026-04-10 | low | low | An AK certificate with an empty Extended Key Usage sequence made step-ca index … |
| [GHSA-7hr8-6hv6-mvhw](step-ca-ghsa-7hr8-6hv6-mvhw.md) | step-ca (smallstep certificates) | 2026-12-22 | critical | low | With TPM attestation, step-ca accepted any requested permanent identifier when … |
| [CVE-2025-44005](step-ca-cve-2025-44005.md) | step-ca (smallstep/certificates) | 2025-12-03 | critical | low | step-ca's ACME and SCEP provisioners accepted an unexpected provisioner token w… |
| [GHSA-cvxh-5228-pcvh](step-ca-ghsa-cvxh-5228-pcvh.md) | step-ca (smallstep/certificates) | 2026-12-23 | high | low | step-ca checked that an account owned a device-attest-01 challenge but not that… |
| [GHSA-jp6w-hg94-2qv9](step-ca-ghsa-jp6w-hg94-2qv9.md) | step-ca (smallstep/certificates) | 2026-12-22 | medium | low | step-ca buffered the whole body of any ACME POST before checking the signature,… |
| [GHSA-w789-wj6h-rww4](step-ca-ghsa-w789-wj6h-rww4.md) | step-ca (smallstep/certificates) | 2026-12-22 | high | low | step-ca read the whole http-01 response body without a size limit and followed … |
| [CVE-2026-79766](termix-cve-2026-79766.md) | Termix | 2026-09-24 | critical | low | Domain and email values stored through the ACME settings API were interpolated … |
| [RUSTSEC-2026-0009](time-rustsec-2026-0009.md) | time | 2026-02-05 | medium | medium | Parsing attacker-supplied input with the RFC 2822 format can exhaust the stack … |
| [alpaca-cross-protocol-2021](tls-alpaca-cross-protocol-2021.md) | TLS (application layer protocol confusion) | 2021-06-09 | unknown | low | ALPACA redirects a browser's HTTPS connection to another TLS service that prese… |
| [CVE-2024-28854, GHSA-2qph-qpvm-2qf7, RUSTSEC-2024-0341](tls-listener-cve-2024-28854.md) | tls-listener (Rust) | 2024-03-15 | high | medium | The default limit of 64 concurrent handshakes with a 10 second timeout let a cl… |
| [RUSTSEC-2020-0019](tokio-rustls-rustsec-2020-0019.md) | tokio-rustls | 2020-05-19 | high | medium | tokio-rustls reads buffer without limit because process_new_packets is not call… |
| [CVE-2018-15598](traefik-cve-2018-15598.md) | Traefik | 2018-08-21 | high | medium | With --api enabled and no authentication, Traefik 1.6 exposed its configuration… |
| [CVE-2020-9321, GHSA-7h6j-2268-fhcm](traefik-cve-2020-9321.md) | Traefik | 2020-03-16 | high | medium | Traefik did not remove certificate contents from provider configuration before … |
| [CVE-2022-23632](traefik-cve-2022-23632.md) | Traefik | 2022-02-16 | high | low | A request whose host is written as an FQDN with a trailing dot skips the router… |
| [CVE-2022-46153](traefik-cve-2022-46153.md) | Traefik | 2022-12-08 | medium | low | A router whose TLSOption is malformed is exposed with an empty TLSOption, so mT… |
| [CVE-2023-47124, GHSA-8g85-whqh-cr2f](traefik-cve-2023-47124.md) | Traefik | 2023-12-04 | medium | medium | The 50 second delay Traefik allowed for solving an HTTP-01 challenge could be u… |
| [CVE-2024-39321](traefik-cve-2024-39321.md) | Traefik | 2024-07-04 | high | low | IP allow-lists can be bypassed with HTTP/3 early data requests in QUIC 0-RTT ha… |
| [CVE-2024-52003](traefik-cve-2024-52003.md) | Traefik | 2024-11-29 | low | high | A client-supplied X-Forwarded-Prefix header makes the dashboard redirect to an … |
| [traefik-acme-json-permissions](traefik-acme-json-permissions.md) | Traefik | unknown | unknown | medium | Traefik refuses to use acme.json, which holds its ACME account and certificates… |
| [CVE-2024-35255, GHSA-rvj4-q8q5-8grf](traefik-cve-2024-35255.md) | Traefik (ACME DNS provider dependency) | 2024-06-20 | medium | low | Traefik shipped Azure Identity libraries affected by CVE-2024-35255, which the … |
| [trustasia-litessl-acme-authorization-reuse-2026](trustasia-litessl-acme-authorization-reuse-2026.md) | TrustAsia LiteSSL (ACME CA) | 2026-01-21 | unknown | medium | A TrustAsia release stopped filtering stored domain validations by ACME account… |
| [trustico-private-keys-2018](trustico-private-keys-2018.md) | Trustico / DigiCert (reseller key custody) | 2018-03-02 | unknown | medium | A reseller that had kept customers' private keys emailed about 23,000 of them t… |
| [uacme-issue-64](uacme-issue-64.md) | uacme (uacme.sh hook script) | 2023-02-15 | unknown | medium | The example hook uacme.sh built a file path from the server-supplied token and … |
| [CVE-2026-160447](vaultls-acme-server-cve-2026-160447.md) | VaulTLS ACME server | 2026-12-27 | medium | low | The ACME revoke-cert handler let anyone revoke another party's certificate by s… |
| [RUSTSEC-2023-0052](webpki-rustsec-2023-0052.md) | webpki | 2023-08-22 | high | low | webpki spends CPU time exponential in the number of candidate certificates when… |
| [win-acme-issue-2227](win-acme-issue-2227.md) | win-acme | 2022-10-17 | unknown | medium | Cached private keys in the ProgramData win-acme directory were protected only b… |
| [CVE-2023-7046, GHSA-wp5p-62cp-gpq5](wp-encryption-cve-2023-7046.md) | WP Encryption (WordPress ACME client plugin) | 2024-04-09 | high | medium | The plugin left TLS private key files where unauthenticated visitors could retr… |
| [CVE-2026-15786, GHSA-wm9c-p6mf-fr7c](wp-encryption-cve-2026-15786.md) | WP Encryption (WordPress ACME client plugin) | 2026-07-23 | medium | medium | An administrator could read arbitrary files through the imploded parameter. |
| [CVE-2026-3829, GHSA-59q9-p5gj-c577](wp-encryption-cve-2026-3829.md) | WP Encryption (WordPress ACME client plugin) | 2026-05-14 | medium | low | Subscribers could reset the SSL setup state and change plugin options. |
| [CVE-2026-108064](wp-encryption-cve-2026-108064.md) | WP Encryption (WordPress plugin) | 2026-10-14 | medium | medium | An unauthenticated request made the plugin overwrite the site's certificate pri… |
| [zerossl-acme-revocations-2021](zerossl-acme-revocations-2021.md) | ZeroSSL (ACME CA) | 2021-06-03 | unknown | medium | ZeroSSL's ACME API degraded in early June 2021 and ZeroSSL announced that ACME-… |
| [zerossl-web-key-generation-2021](zerossl-web-key-generation-2021.md) | ZeroSSL (Sectigo reseller) | 2021-03-19 | unknown | medium | ZeroSSL's web interface generated subscribers' private keys in the browser and … |
| [klayswap-bgp-hijack-zerossl-2022](zerossl-klayswap-bgp-hijack-zerossl-2022.md) | ZeroSSL / domain validation in practice | 2022-03-09 | unknown | medium | Attackers hijacked the IP prefixes of a host with BGP, passed HTTP-based domain… |
| [CVE-2026-105304, GHSA-w5fw-j7jw-8977](zoraxy-cve-2026-105304.md) | Zoraxy | 2026-11-24 | high | low | Zoraxy forwarded any request whose URI contained /.well-known/acme-challenge to… |

### Path matching and access rules

292 findings from 2026 in any product: proxies, gateways and WAFs (heimdall, Caddy, Skipper, Coraza, FrankenPHP), authentication middleware and frameworks (Shiro, Spring Security, Quarkus, Hono, Echo, Symfony), and applications and appliances with the same fault.

| Finding | Project | Date | Sev | Rel | Summary |
| --- | --- | --- | --- | --- | --- |
| [CVE-2026-49473, GHSA-g4w6-vmgf-xqvx](cedar-policy-authorization-for-expressjs-cve-2026-49473.md) | @cedar-policy/authorization-for-expressjs | 2026-06-30 | high | medium | Cedar Express middleware matched req.originalUrl with the query string, so /us… |
| [CVE-2026-101914, GHSA-88h9-xgvx-hvf2](grpc-grpc-js-xds-cve-2026-101914.md) | @grpc/grpc-js-xds | 2026-09-28 | medium | high | grpc-js-xds RBAC exact path matcher did a prefix match when case-insensitive,… |
| [CVE-2026-48049, GHSA-rcvq-m9j9-6f4g](hapi-inert-cve-2026-48049.md) | @hapi/inert | 2026-06-11 | medium | low | @hapi/inert confinement accepts sibling directories whose names begin with the… |
| [CVE-2026-55638, GHSA-8gmq-j984-vp4r](9router-cve-2026-55638.md) | 9router | 2026-08-28 | high | medium | 9router middleware checked the API key on the incoming path, but /codex/* was… |
| [CVE-2026-55641, GHSA-86m2-fcxq-5q7c](9router-cve-2026-55641.md) | 9router | 2026-08-28 | high | medium | 9router treated a request as local from the client-controlled Host header, so… |
| [CVE-2026-126354, GHSA-8gmh-2hhj-2hv9](addressable-cve-2026-126354.md) | Addressable (Ruby) | 2026-11-12 | medium | medium | Addressable resolves some .. sequences to a different path than RFC 3986 does. |
| [CVE-2026-141536, GHSA-qg8x-qm93-fw27](addressable-cve-2026-141536.md) | Addressable (Ruby) | 2026-12-01 | low | medium | Addressable request_uri returns control characters unencoded, allowing request… |
| [CVE-2026-107718, GHSA-2m6q-8v3h-jqww](adonisjs-cve-2026-107718.md) | AdonisJS (http-server) | 2026-10-08 | medium | low | AdonisJS builds route URLs without encoding parameters, so a leading-slash val… |
| [CVE-2026-147579, GHSA-phf3-hfc9-3jh6](aio-sandbox-cve-2026-147579.md) | AIO Sandbox (nginx API-key gateway) | 2026-12-08 | critical | medium | AIO Sandbox's nginx static-file exemption regex matched the query string, so ?… |
| [CVE-2026-85978, GHSA-6whh-7r9p-c8q2](akana-api-platform-cve-2026-85978.md) | Akana API Platform (Policy Manager console) | 2026-09-09 | critical | medium | Akana Policy Manager authenticates on a path its servlet dispatcher normalises… |
| [CVE-2026-68548, GHSA-vm84-8c4p-64hx](algernon-web-server-cve-2026-68548.md) | Algernon web server | 2026-11-12 | critical | high | Algernon matched protected URL prefixes case-sensitively, so /Admin/... bypass… |
| [CVE-2026-27738, GHSA-xh43-g2fq-wjrj](angular-ssr-cve-2026-27738.md) | Angular SSR (@angular/ssr) | 2026-02-25 | medium | high | Angular SSR builds redirects from X-Forwarded-Prefix and turns ///host into a… |
| [CVE-2026-33397, GHSA-vfx2-hv2g-xj5f](angular-ssr-cve-2026-33397.md) | Angular SSR (@angular/ssr) | 2026-03-19 | medium | high | Incomplete fix: a single backslash in X-Forwarded-Prefix still gives Angular S… |
| [CVE-2026-44437, GHSA-69xr-m8h6-h664](angular-ssr-cve-2026-44437.md) | Angular SSR (@angular/ssr) | 2026-05-06 | medium | high | Encoded dot segments in X-Forwarded-Prefix pass Angular SSR validation, giving… |
| [CVE-2026-104871, GHSA-7g7c-h8rr-7p6q](angular-ssr-cve-2026-104871.md) | Angular SSR (CommonEngine) | 2026-10-05 | medium | low | Angular SSR CommonEngine on Windows serves prerendered pages from sibling dire… |
| [CVE-2026-62314, GHSA-6wcg-mqvh-fcvg](anubis-cve-2026-62314.md) | Anubis | 2026-06-26 | medium | high | Anubis matched path policy against a client-controlled X-Original-URI header,… |
| [CVE-2026-68968, GHSA-j4jc-cq9h-xrhr](apache-airflow-cve-2026-68968.md) | Apache Airflow | 2026-08-12 | high | low | Airflow's Backfill API authorised against a caller-supplied Dag id when backfi… |
| [CVE-2026-84747, GHSA-94r6-xp5c-qwq5](apache-brpc-cve-2026-84747.md) | Apache bRPC | 2026-10-21 | high | medium | Apache bRPC dispatched paths with consecutive slashes as their collapsed form,… |
| [CVE-2026-80343, GHSA-pvjg-pwh7-34pj](apache-camel-cve-2026-80343.md) | Apache Camel (camel-netty-http) | 2026-10-19 | high | high | camel-netty-http matched its security constraint case-sensitively but routed c… |
| [CVE-2026-40022, GHSA-27vm-5vpj-rp5g](apache-camel-cve-2026-40022.md) | Apache Camel (camel-platform-http-main) | 2026-04-27 | high | medium | Camel embedded HTTP server registered authentication only on the exact context… |
| [CVE-2026-78214, GHSA-68pc-ppw3-f56j](apache-dolphinscheduler-cve-2026-78214.md) | Apache DolphinScheduler | 2026-09-29 | medium | high | DolphinScheduler matches protected Actuator paths on the undecoded path, so a… |
| [CVE-2026-73577, GHSA-qrqw-hm9g-pvrw](apache-ofbiz-cve-2026-73577.md) | Apache OFBiz | 2026-11-05 | high | high | OFBiz authorizes on the public request name and renders a protected view appen… |
| [CVE-2026-136829, GHSA-wx8w-cppj-rqwr](apache-ofbiz-cve-2026-136829.md) | Apache OFBiz | 2026-12-03 | high | high | Apache OFBiz's password-reset session check lets a reset-token holder render o… |
| [CVE-2026-23903, GHSA-c244-p6m5-vqj6](apache-shiro-cve-2026-23903.md) | Apache Shiro | 2026-02-09 | medium | high | Changing letter case in a static file path bypasses Shiro filters on case-inse… |
| [CVE-2026-114737, GHSA-x34h-946r-fv4v](apache-shiro-cve-2026-114737.md) | Apache Shiro | 2026-11-16 | low | high | Incomplete fix: a manually created ShiroFilterFactoryBean still matches paths… |
| [CVE-2026-56091, GHSA-qj64-jj84-w38j](apache-shiro-cve-2026-56091.md) | Apache Shiro (shiro-guice) | 2026-06-25 | high | low | Apache Shiro shiro-guice in a servlet context lets a specially crafted HTTP re… |
| [CVE-2026-133642, GHSA-mxcr-j5q5-7m98](apache-struts-cve-2026-133642.md) | Apache Struts | 2026-11-30 | critical | medium | Struts mapped actions from the raw request path, so a request authorized by th… |
| [CVE-2026-76183, GHSA-q4fc-3vv4-fh24](apache-tomcat-cve-2026-76183.md) | Apache Tomcat | 2026-09-23 | unknown | low | Tomcat security constraints for any WebSocket endpoint could be bypassed by an… |
| [CVE-2026-138046, GHSA-xhpq-cqmw-j4v8](apache-tomcat-cve-2026-138046.md) | Apache Tomcat | 2026-12-15 | critical | high | Tomcat WebDAV PUT/DELETE/PROPPATCH requests with a trailing slash bypass exact… |
| [CVE-2026-118028, GHSA-hjgg-fgrg-v37h](apache-tomcat-cve-2026-118028.md) | Apache Tomcat (RewriteValve) | 2026-11-20 | critical | low | Tomcat RewriteValve keeps processing after an [F], [G] or [R] rule matches (ex… |
| [CVE-2026-59954, GHSA-4w3q-qpfq-v992](apollo-configservice-cve-2026-59954.md) | Apollo ConfigService | 2026-07-13 | high | low | Apollo ConfigService skips signature verification for a non-canonical appId th… |
| [CVE-2026-126755, GHSA-pvg4-7m6q-pqg3](arangodb-cve-2026-126755.md) | ArangoDB | 2026-11-18 | critical | high | ArangoDB authenticates on the raw path and dispatches on the decoded one, so /… |
| [CVE-2026-48050, GHSA-j93g-rp6m-j32m](arc-cve-2026-48050.md) | Arc (basekick-labs) | 2026-06-11 | high | medium | Arc lists /debug/pprof as a public prefix, exposing pprof without auth; the pr… |
| [CVE-2026-114156, GHSA-8w29-6cjc-h6w4](asp-net-core-cve-2026-114156.md) | ASP.NET Core | 2026-11-11 | medium | medium | ASP.NET Core PathString.StartsWithSegments mishandles encoded backslashes, so… |
| [CVE-2026-160086, GHSA-9m75-x7w8-mxpp](authentik-proxy-outpost-cve-2026-160086.md) | authentik proxy outpost | 2026-12-26 | critical | medium | authentik's nginx forward-auth handler skips checks for paths under /outpost.g… |
| [CVE-2026-115923, GHSA-w658-mh9p-ww8f](backstage-catalog-backend-cve-2026-115923.md) | Backstage catalog backend | 2026-10-28 | medium | medium | Backstage matched catalog location rules against the raw URL, so %2e%2e segmen… |
| [CVE-2026-106491, GHSA-9ghw-48h5-v2w5](backstage-proxy-backend-cve-2026-106491.md) | Backstage proxy backend | 2026-10-07 | medium | low | A crafted URL makes Backstage proxy-backend forward a request outside the conf… |
| [CVE-2026-75627, GHSA-9v44-g22g-qfg5](bastillion-cve-2026-75627.md) | Bastillion | 2026-08-18 | critical | low | Bastillion's controller dispatcher accepts requests prefixed with arbitrary pa… |
| [GHSA-3p34-w4f6-5xh2](better-helperjs-ghsa-3p34-w4f6-5xh2.md) | better-helperjs | 2026-06-26 | high | low | better-helperjs production static server reads files in sibling directories sh… |
| [bonita-badbonita-blackhat-2026](bonita-bpm-bonita-badbonita-blackhat-2026.md) | Bonita BPM | 2026-08-05 | unknown | high | Novee's Black Hat 2026 write-up shows Bonita's auth filter reading ..; as a li… |
| [CVE-2026-41428, GHSA-8783-3wgf-jggf](budibase-cve-2026-41428.md) | Budibase | 2026-04-16 | critical | medium | Budibase matched public endpoints with unanchored regexes on the URL including… |
| [GHSA-qpp5-c9f6-ph52](bunkerweb-web-ui-ghsa-qpp5-c9f6-ph52.md) | BunkerWeb web UI | 2026-11-09 | low | high | BunkerWeb's web UI classified POST requests as read-only by path suffix, so a… |
| [CVE-2026-124738, GHSA-mrxw-pq69-7j5x](busybox-httpd-cve-2026-124738.md) | BusyBox httpd | 2026-11-11 | medium | low | BusyBox httpd checked password rules against the requested path and not the pr… |
| [CVE-2026-88829, GHSA-89f7-8rmh-f5q2](busybox-httpd-cve-2026-88829.md) | BusyBox httpd (reverse proxy) | 2026-10-14 | high | low | BusyBox httpd's reverse proxy applied its URL-prefix rule only to the first re… |
| [GHSA-78xx-29qj-496p](caddy-ghsa-78xx-29qj-496p.md) | Caddy | 2026-12-24 | high | medium | Caddy's handle_path and uri strip_prefix could produce a non-canonical path th… |
| [GHSA-88g7-23pf-hgq3](caddy-ghsa-88g7-23pf-hgq3.md) | Caddy | 2026-12-24 | medium | low | Caddy's escaped path matcher treated an exact pattern as a prefix for longer p… |
| [GHSA-jq3r-fm75-36v3](caddy-ghsa-jq3r-fm75-36v3.md) | Caddy (Windows) | 2026-12-24 | medium | medium | On Windows, Caddy's 8.3 short-name check only covered the last path component,… |
| [GHSA-c293-7rw2-3gwv](caddy-ghsa-c293-7rw2-3gwv.md) | Caddy (Windows) | 2026-12-24 | high | medium | On Windows, Caddy's path_regexp matcher did not normalise backslashes, so /pri… |
| [CVE-2026-55590, GHSA-hhpq-7wg4-36jm](cakephp-authentication-cve-2026-55590.md) | CakePHP Authentication | 2026-06-17 | medium | low | CakePHP Authentication getLoginRedirect() can be bypassed with backslashes to… |
| [CVE-2026-6540, GHSA-gm75-wg2c-p77x](calico-application-layer-policy-cve-2026-6540.md) | Calico Application Layer Policy (Dikastes) | 2026-07-30 | high | medium | Calico's Dikastes matched Prefix path rules on unnormalised paths, so traversa… |
| [CVE-2026-8100, GHSA-36qg-x8h8-59g2](chef-360-cve-2026-8100.md) | Chef 360 | 2026-06-19 | high | high | Chef 360 handled URL-encoded paths wrongly, letting an authenticated request r… |
| [CVE-2026-140180](cisa-malcolm-cve-2026-140180.md) | CISA Malcolm (nginx gateway with Lua RBAC) | 2026-12-10 | high | high | Malcolm's Lua RBAC handled a # fragment in the URI differently from nginx, let… |
| [CVE-2026-63177, GHSA-m5fr-rv3h-xg2r](cisa-malcolm-cve-2026-63177.md) | CISA Malcolm (nginx OpenResty Lua RBAC) | 2026-08-11 | high | medium | Malcolm's Lua role check read the raw request_uri while nginx routed the norma… |
| [CVE-2026-19670, GHSA-4887-2gc3-6j9r, GHSA-f2v6-8cj4-mhr6](cisa-malcolm-cve-2026-19670.md) | CISA Malcolm (nginx reverse proxy with Lua RBAC) | 2026-08-18 | medium | high | Malcolm's Lua RBAC matched the raw percent-encoded URI while nginx routed on t… |
| [CVE-2026-107333, GHSA-x76r-x5vc-mv69, GHSA-v66f-cwcm-hf73](cisa-malcolm-cve-2026-107333.md) | CISA Malcolm (nginx reverse proxy with Lua RBAC) | 2026-10-08 | high | medium | Malcolm's Lua RBAC layer and nginx normalised the request path differently, so… |
| [CVE-2026-107334, GHSA-rgrh-q687-4gc8, GHSA-jr6p-63pg-hr6g](cisa-malcolm-cve-2026-107334.md) | CISA Malcolm (nginx reverse proxy with Lua RBAC) | 2026-10-08 | medium | high | Malcolm's Lua RBAC matched the raw percent-encoded URI while nginx routed on t… |
| [CVE-2026-107336, GHSA-c366-pv2g-9685, GHSA-7j32-cf27-cp6h](cisa-malcolm-cve-2026-107336.md) | CISA Malcolm (nginx reverse proxy) | 2026-10-08 | medium | high | A Malcolm nginx location matched case-insensitively but rewrote case-sensitive… |
| [CVE-2026-129519](cisa-malcolm-cve-2026-129519.md) | CISA Malcolm (nginx reverse proxy) | 2026-12-10 | critical | high | A Malcolm nginx regex location treated dotted suffixes after /extracted-files… |
| [CVE-2026-76530, GHSA-6vr6-2g9h-34wg](cisco-cve-2026-76530.md) | Cisco (product not named on the page) | 2026-10-22 | high | medium | Cisco grouped internally found issues about non-canonical URL paths in authori… |
| [CVE-2026-76504, GHSA-xqjc-v467-8fvf](cisco-catalyst-sd-wan-manager-cve-2026-76504.md) | Cisco Catalyst SD-WAN Manager | 2026-09-30 | critical | high | Cisco Catalyst SD-WAN Manager mishandles URI encoding, letting a request bypas… |
| [CVE-2026-59335, GHSA-m647-7qf2-2rmg](cloud-foundry-uaa-cve-2026-59335.md) | Cloud Foundry UAA | 2026-08-25 | high | high | UAA compares the system zone id case-sensitively, so a zones.write holder can… |
| [CVE-2026-156160, GHSA-w2cv-jfh9-j8m9](coder-cve-2026-156160.md) | Coder | 2026-12-20 | medium | medium | Coder's CSRF middleware checks the raw path, so a doubled slash before /api/v2… |
| [CVE-2026-156156, GHSA-7v27-gpq4-28vc](coder-cve-2026-156156.md) | Coder | 2026-12-20 | medium | medium | Coder's API rate limiter keys on the raw path, so /api/v2/users//login evades… |
| [CVE-2026-121967, GHSA-c6h5-pw77-hjcp, GHSA-373r-678h-hjc6](coder-ai-gateway-cve-2026-121967.md) | Coder AI Gateway | 2026-11-04 | low | medium | Coder's AI Gateway passthrough router forwarded percent-encoded dot segments,… |
| [GHSA-g6qh-g3pq-5cpm](contour-ghsa-g6qh-g3pq-5cpm.md) | Contour | 2026-10-31 | high | low | Contour let an included HTTPProxy use a regex condition to match paths outside… |
| [GHSA-4fmh-vp5p-g4xh](contour-ghsa-4fmh-vp5p-g4xh.md) | Contour | 2026-12-20 | high | low | Contour let an included HTTPProxy use a regex to match paths that merely start… |
| [CVE-2026-105949, GHSA-ggqh-85g7-w56q](cruise-control-cve-2026-105949.md) | Cruise Control | 2026-10-20 | high | low | Cruise Control constrains exact paths but routes on the last path segment, so… |
| [CVE-2026-161351, GHSA-gh86-63p2-4qv8](cua-cve-2026-161351.md) | Cua (cua-daemon) | 2026-12-29 | medium | high | Cua daemon denylist check is evaded by %3F appended to the method path, dispat… |
| [CVE-2026-153070, GHSA-835r-rjpx-fjwc](cyberwatch-vulnerability-manager-and-compliance-manager-cve-2026-153070.md) | Cyberwatch Vulnerability Manager and Compliance Manager (bundled nginx configuration) | 2026-12-15 | medium | high | Cyberwatch's nginx auth rule did not cover /admin/sidekiq without a trailing s… |
| [CVE-2026-93709, GHSA-8fpv-59mj-6jfr](dancer2-cve-2026-93709.md) | Dancer2 | 2026-09-22 | medium | medium | Dancer2's AutoPage handler guards the layout directory by text comparison, so… |
| [CVE-2026-41491, GHSA-85gx-3qv6-4463](dapr-cve-2026-41491.md) | Dapr | 2026-04-17 | high | medium | Dapr service invocation ACLs evaluated a differently normalised method path th… |
| [CVE-2026-123991, GHSA-847p-g7jh-6x59](dataease-cve-2026-123991.md) | DataEase | 2026-11-07 | medium | high | DataEase's authentication filter exempts URIs by suffix, which left a static-r… |
| [CVE-2026-71178, GHSA-fg6m-pjhc-g6f8](dell-secure-connect-gateway-policy-manager-cve-2026-71178.md) | Dell Secure Connect Gateway Policy Manager | 2026-09-23 | low | medium | Dell SCG Policy Manager before 5.34.00.16 uses non-canonical URL paths for aut… |
| [CVE-2026-18047, GHSA-5xgg-8pvj-x39g](dogtag-pki-acme-responder-cve-2026-18047.md) | Dogtag PKI ACME responder | 2026-07-28 | medium | high | Dogtag PKI's ACME admin endpoints are protected by exact-match constraints tha… |
| [CVE-2026-126094, GHSA-rj66-q3rc-f56g](dotcms-cve-2026-126094.md) | dotCMS | 2026-12-04 | medium | high | dotCMS's back-end login interceptor matched protected paths against the raw UR… |
| [CVE-2026-81892, GHSA-g2fm-8hr4-j82h](easyadmin-cve-2026-81892.md) | EasyAdmin | 2026-09-02 | high | low | EasyAdmin swaps the controller from a routeName query parameter after access_c… |
| [CVE-2026-25766, GHSA-pgvm-wxw2-hrv9](echo-cve-2026-25766.md) | Echo (labstack/echo) | 2026-02-17 | medium | low | Echo middleware.Static on Windows serves files outside the root through ..\ se… |
| [CVE-2026-55677, GHSA-vfp3-v2gw-7wfq](echo-cve-2026-55677.md) | Echo (labstack/echo) | 2026-08-25 | high | medium | Echo routed on the encoded path but its static handler decoded %2F, so /admin%… |
| [CVE-2026-118654, GHSA-3pmx-cf9f-34xr](echo-cve-2026-118654.md) | Echo (labstack/echo) | 2026-10-28 | medium | medium | Echo 5.2.0 still let /public/%2E%2E/admin/secret.txt through the static handle… |
| [CVE-2026-118650, GHSA-375p-5qhx-8wq4](echo-cve-2026-118650.md) | Echo (labstack/echo) | 2026-10-28 | high | medium | Echo middleware.Static serves a %2F-encoded path that route or group middlewar… |
| [CVE-2026-118655, GHSA-xwq5-6cqp-vx96](echo-cve-2026-118655.md) | Echo (labstack/echo) | 2026-10-28 | medium | high | Echo static middleware decoded the path twice, rebuilding ../ from double-enco… |
| [CVE-2026-118656, GHSA-v753-g4cw-jm48](echo-cve-2026-118656.md) | Echo (labstack/echo) | 2026-10-28 | medium | low | A control character before // defeats Echo sanitizeURI and yields an open redi… |
| [CVE-2026-80515, GHSA-3hpw-g5v5-5p77](eclipse-arrowhead-cve-2026-80515.md) | Eclipse Arrowhead | 2026-09-03 | high | high | Arrowhead gates management endpoints by an undecoded "/mgmt/" substring test,… |
| [CVE-2026-15704, GHSA-86p5-cmgc-c94w](eclipse-basyx-go-components-cve-2026-15704.md) | Eclipse BaSyx Go Components | 2026-07-24 | critical | high | The BaSyx ABAC middleware evaluated the path with its trailing slash while the… |
| [CVE-2026-18661, GHSA-gvw6-wq7h-rwp3](eclipse-jetty-cve-2026-18661.md) | Eclipse Jetty (annotations) | 2026-10-15 | high | low | Jetty did not apply the precedence rules between @ServletSecurity and web.xml… |
| [CVE-2026-76184, GHSA-j5fg-j6xp-mjwf](eclipse-jetty-cve-2026-76184.md) | Eclipse Jetty (HttpClient) | 2026-10-15 | high | medium | Jetty HttpClient matches credentials on a redirect path before normalising it,… |
| [CVE-2026-137662, GHSA-vrf5-h62v-mf7h](eclipse-mojarra-cve-2026-137662.md) | Eclipse Mojarra | 2026-12-15 | medium | medium | Mojarra strips the /faces prefix inside a segment, rendering views a security… |
| [CVE-2026-1002, GHSA-cphf-4846-3xx9](eclipse-vert-x-cve-2026-1002.md) | Eclipse Vert.x (vertx-core, Vert.x Web StaticHandler) | 2026-01-15 | medium | medium | A crafted URI like /foo/bar%2F..%2Findex.html poisons the Vert.x static handle… |
| [CVE-2026-150091, GHSA-gjj9-5h78-cg42](eclipse-vert-x-web-cve-2026-150091.md) | Eclipse Vert.x Web | 2026-12-17 | high | medium | Vert.x Web matches routes on encoded separators that StaticHandler and others… |
| [CVE-2026-66835, GHSA-r4vv-vc2c-2fw6](erlang-otp-inets-httpd-cve-2026-66835.md) | Erlang/OTP inets httpd (mod_auth) | 2026-09-01 | high | medium | Erlang inets httpd did not collapse a doubled slash, so mod_auth's directory m… |
| [CVE-2026-73270, GHSA-mh78-93cr-jx8f](erlang-otp-inets-httpd-cve-2026-73270.md) | Erlang/OTP inets httpd (mod_auth) | 2026-09-01 | high | high | Erlang inets httpd matched protected directories case-sensitively, so a case v… |
| [GHSA-g7r4-m6w7-qqqr](esbuild-ghsa-g7r4-m6w7-qqqr.md) | esbuild (development server) | 2026-06-12 | low | low | esbuild dev server on Windows reads files outside servedir through backslash p… |
| [CVE-2026-104099, GHSA-4hrh-34w3-5ww8](fabio-cve-2026-104099.md) | fabio | 2026-08-09 | critical | medium | fabio selected routes from the raw path, so dot-segment, encoded-dot and doubl… |
| [CVE-2026-6321, GHSA-q3j6-qgpj-74h6](fast-uri-cve-2026-6321.md) | fast-uri | 2026-05-08 | high | medium | fast-uri decodes encoded dots and slashes before dot-segment removal, collapsi… |
| [CVE-2026-110095, GHSA-xhq7-xmqj-769h](fast-uri-cve-2026-110095.md) | fast-uri | 2026-10-23 | low | medium | fast-uri removes dot segments from relative references, changing which resourc… |
| [GHSA-65v2-g5fc-7r73](ferron-ghsa-65v2-g5fc-7r73.md) | Ferron | 2026-09-25 | high | medium | Ferron kept %2F encoded for routing but decoded it for file lookup, so /privat… |
| [GHSA-vffx-9cmr-hjmx](ferron-ghsa-vffx-9cmr-hjmx.md) | Ferron | 2026-12-24 | medium | high | Ferron's conditional matchers read the raw encoded path while file serving dec… |
| [CVE-2026-25891, GHSA-m3c2-496v-cw3v](fiber-cve-2026-25891.md) | Fiber (gofiber/fiber v3) | 2026-02-24 | high | low | Fiber v3 static middleware on Windows reads arbitrary files via encoded backsl… |
| [CVE-2026-25890, GHSA-4mh3-h929-w968](file-browser-cve-2026-25890.md) | File Browser | 2026-02-10 | high | medium | File Browser Disallow rules are bypassed by adding extra slashes to the URL pa… |
| [CVE-2026-32758, GHSA-9f3r-2vgw-m8xp](file-browser-cve-2026-32758.md) | File Browser | 2026-03-16 | medium | medium | File Browser checks copy and rename destinations against access rules before c… |
| [CVE-2026-35605, GHSA-5q48-q4fm-g3m6](file-browser-cve-2026-35605.md) | File Browser | 2026-04-08 | medium | medium | File Browser access rules match by raw string prefix, so a rule for one direct… |
| [CVE-2026-54091, GHSA-j9jx-hp4c-ghhh](file-browser-cve-2026-54091.md) | File Browser | 2026-06-12 | high | low | File Browser public shares check access rules against the path relative to the… |
| [CVE-2026-72835, GHSA-8jx5-5rq8-69m2](file-browser-cve-2026-72835.md) | File Browser | 2026-08-14 | high | high | File Browser before v2.63.21 does not canonicalise paths before evaluating acc… |
| [CVE-2026-155360, GHSA-5mf9-x5g8-g82p](floci-cve-2026-155360.md) | Floci | 2026-12-18 | high | medium | Floci checks prefix-restricted bucket policies on the literal key but stores b… |
| [CVE-2026-70636, GHSA-rm9r-9424-cccf](flowise-cve-2026-70636.md) | Flowise | 2026-08-07 | high | medium | Flowise's auth whitelist matches by prefix, so the OAuth2 credential refresh r… |
| [CVE-2026-24895, GHSA-g966-83w7-6w38](frankenphp-cve-2026-24895.md) | FrankenPHP | 2026-02-12 | high | medium | FrankenPHP computed the .php split index on a lower-cased path and applied it… |
| [CVE-2026-45062, GHSA-3g8v-8r37-cgjm](frankenphp-cve-2026-45062.md) | FrankenPHP | 2026-05-15 | high | medium | FrankenPHP's Unicode-aware search for .php in the path could treat a non-PHP f… |
| [CVE-2026-128025, GHSA-xxjp-cjxr-2x6m, GHSA-xwc7-ppx8-9c7r](frankenphp-cve-2026-128025.md) | FrankenPHP | 2026-10-04 | medium | high | FrankenPHP split CGI paths at .php inside a file name, disagreeing with Caddy'… |
| [GHSA-2x4j-r638-wxff](frankenphp-ghsa-2x4j-r638-wxff.md) | FrankenPHP | 2026-11-05 | medium | medium | FrankenPHP split the raw path at the first .php while Caddy matchers resolved… |
| [GHSA-hg2f-3j3f-v3r3](frankenphp-ghsa-hg2f-3j3f-v3r3.md) | FrankenPHP | 2026-12-03 | medium | high | A FrankenPHP worker with a match rule took PATH_INFO after any .php segment, s… |
| [GHSA-wqvh-58pc-qfx4](frankenphp-ghsa-wqvh-58pc-qfx4.md) | FrankenPHP | 2026-12-17 | medium | medium | FrankenPHP passed the raw request URI with its query to webPhar apps, letting… |
| [GHSA-3qrj-qhp9-8p3c](frankenphp-ghsa-3qrj-qhp9-8p3c.md) | FrankenPHP | 2026-12-17 | medium | medium | FrankenPHP passed an opaque request target to PHP as REQUEST_URI, though Caddy… |
| [GHSA-8m4q-mprv-2j9v](frankenphp-ghsa-8m4q-mprv-2j9v.md) | FrankenPHP | 2026-12-17 | medium | medium | FrankenPHP's default try_files rewrite hid escaped paths from its check, so en… |
| [GHSA-qvv6-x7vg-cj95](frankenphp-ghsa-qvv6-x7vg-cj95.md) | FrankenPHP | 2026-12-24 | medium | medium | FrankenPHP served PHP source for a path with a trailing dot when the document… |
| [GHSA-m6v8-q55p-j4jm](frankenphp-ghsa-m6v8-q55p-j4jm.md) | FrankenPHP (Windows) | 2026-12-17 | medium | medium | On Windows, FrankenPHP kept components of encoded dots or spaces that Caddy's… |
| [GHSA-666g-qv9m-jw4j](frankenphp-ghsa-666g-qv9m-jw4j.md) | FrankenPHP (Windows) | 2026-12-17 | medium | medium | On Windows, DOS wildcard characters in the script path resolved to a protected… |
| [CVE-2026-43945, GHSA-p69w-mmfv-xrfj](fuxa-cve-2026-43945.md) | FUXA | 2026-05-26 | high | medium | FUXA's auth middleware excluded paths by substring match on the full URL inclu… |
| [CVE-2026-13207, GHSA-cgxf-x59w-2x25](fuxa-cve-2026-13207.md) | FUXA | 2026-06-30 | high | medium | FUXA applies authentication middleware before normalising dot segments, so /ap… |
| [CVE-2026-129243](geoserver-cve-2026-129243.md) | GeoServer | 2026-11-30 | high | low | GeoServer service security checked the unresolved service name x/WFS, so no ru… |
| [CVE-2026-103276, GHSA-v575-g66p-vj84](ghost-cve-2026-103276.md) | Ghost | 2026-10-01 | medium | high | Ghost's theme file extension filter is bypassed with URL encoding, exposing th… |
| [CVE-2026-158803, GHSA-48h9-h626-q23x](gitolite-cve-2026-158803.md) | Gitolite | 2026-12-23 | high | medium | Gitolite deny rules are bypassed by requesting a repository with // or /./ in… |
| [CVE-2025-69725, GHSA-mqqf-5wvp-8fh8](go-chi-chi-cve-2025-69725.md) | go-chi/chi | 2026-01-14 | medium | low | chi RedirectSlashes middleware redirects to /\host paths, which browsers treat… |
| [CVE-2026-118681, GHSA-r83h-4mhv-9p8m](go-chi-chi-cve-2026-118681.md) | go-chi/chi | 2026-10-28 | medium | low | chi middleware.SupressNotFound leaves mount state in the routing context, so a… |
| [CVE-2026-122132, GHSA-27h9-x5w9-37mx](go-chi-chi-cve-2026-122132.md) | go-chi/chi | 2026-11-04 | medium | low | A tab character in the path bypasses the chi RedirectSlashes fix for CVE-2025-… |
| [CVE-2026-159177, GHSA-53h4-wjv8-jfhv, GHSA-5pqf-4ghr-v979](godoxy-cve-2026-159177.md) | GoDoxy | 2026-12-22 | high | high | GoDoxy's path-dependent middleware exemptions could disagree with upstream rou… |
| [GHSA-2x5w-724c-prfh](godoxy-ghsa-2x5w-724c-prfh.md) | GoDoxy | 2026-12-27 | medium | medium | GoDoxy's path-based middleware exemptions could fire for a path the upstream r… |
| [GHSA-g5ph-6r2m-mqm3](godoxy-ghsa-g5ph-6r2m-mqm3.md) | GoDoxy | 2026-12-27 | high | medium | GoDoxy evaluated path rules on a different path than the upstream received for… |
| [CVE-2026-160570, GHSA-x4h6-rx8q-75w2](godoxy-cve-2026-160570.md) | GoDoxy | 2026-12-27 | high | medium | GoDoxy parseOnAtom() matches bypass exemptions on non-canonical paths that ups… |
| [CVE-2026-66064, GHSA-964w-f6gj-5236](goshs-cve-2026-66064.md) | goshs | 2026-07-28 | medium | high | goshs derived the file name from the raw path, so a trailing slash emptied it… |
| [CVE-2026-160553, GHSA-5f3p-gf6r-9g38](gossa-cve-2026-160553.md) | Gossa | 2026-12-27 | high | low | Gossa's enforcePath() hidden-file restriction is bypassed by omitting the lead… |
| [CVE-2026-22641, GHSA-9r7m-2qj2-8f7h](grafana-cve-2026-22641.md) | Grafana | 2026-01-15 | medium | medium | Grafana datasource proxy authorization is bypassed by adding an extra slash to… |
| [CVE-2026-62230, GHSA-5mv9-76r9-rprq](grav-cve-2026-62230.md) | Grav | 2026-07-17 | high | high | Grav's default .htaccess blocks sensitive extensions case-sensitively, so .YAM… |
| [CVE-2026-100669, GHSA-cxcx-pfx3-w4vx, GHSA-pg8v-xw58-frq8](grav-cve-2026-100669.md) | Grav (shipped IIS web.config) | 2026-09-26 | high | high | Grav's sample IIS configuration matched its deny rules case-sensitively, so a… |
| [CVE-2026-158935, GHSA-9m53-rwq3-2j8m](gravitee-api-management-gateway-cve-2026-158935.md) | Gravitee API Management Gateway | 2026-12-23 | medium | medium | Gravitee Gateway matched /open/../protected/data to a keyless API, and the sha… |
| [CVE-2026-48599, GHSA-mwr4-5g34-j5cq](grpc-cve-2026-48599.md) | grpc (Elixir Hex package) | 2026-08-25 | high | low | The grpc Hex transcoder let query or body fields overwrite path-bound fields,… |
| [CVE-2026-37236, GHSA-6gx8-r37x-4vw8](grpc-gateway-cve-2026-37236.md) | grpc-gateway | 2026-08-28 | critical | low | grpc-gateway rewrote the method from X-HTTP-Method-Override before routing, by… |
| [GHSA-5w9x-ppq4-vc54](h2o-ghsa-5w9x-ppq4-vc54.md) | h2o | 2026-12-08 | high | medium | h2o routed on the normalised path but built the upstream path from the raw one… |
| [CVE-2026-150515, GHSA-r8fw-p94j-93mp](hacdias-webdav-cve-2026-150515.md) | hacdias/webdav | 2026-12-12 | high | medium | hacdias webdav matches path rules on unresolved paths, so /public/%2e%2e/secre… |
| [CVE-2026-15970, GHSA-h928-jqxm-5f3x](hashicorp-consul-cve-2026-15970.md) | HashiCorp Consul | 2026-08-07 | medium | low | A Consul service proxy with a custom public listener does not enforce path-bas… |
| [CVE-2026-93335, GHSA-fr98-98p8-3mxf](hashicorp-vault-cve-2026-93335.md) | HashiCorp Vault | 2026-11-13 | medium | high | Vault did not apply explicit ACL deny rules to paths differing only by a trail… |
| [CVE-2026-42272, GHSA-43jv-5j4x-qv67](heimdall-cve-2026-42272.md) | heimdall | 2026-04-21 | high | medium | heimdall recognised only upper-case %2F as an encoded slash, so %2f got throug… |
| [CVE-2026-42274, GHSA-3q34-rx83-r6mq](heimdall-cve-2026-42274.md) | heimdall | 2026-04-21 | high | medium | heimdall matched rules on the raw path, so /user/../admin was authorised under… |
| [CVE-2026-42273, GHSA-72h4-mxfc-jx37](heimdall-cve-2026-42273.md) | Heimdall | 2026-04-25 | high | medium | Heimdall matched hosts case-sensitively, so a Host differing only in letter ca… |
| [CVE-2026-158307, GHSA-9q28-xj2j-qpv8](heimdall-cve-2026-158307.md) | heimdall | 2026-08-03 | high | high | heimdall treated ..; as an ordinary segment while servlet containers strip the… |
| [GHSA-j7gq-v6c3-938j](heimdall-ghsa-j7gq-v6c3-938j.md) | heimdall | 2026-08-05 | high | high | heimdall matched routes on paths with percent-encoded unreserved characters as… |
| [GHSA-r9fw-vxmp-hwf2](heimdall-ghsa-r9fw-vxmp-hwf2.md) | heimdall | 2026-08-13 | high | medium | heimdall's use of EscapedPath() could rebuild a path from its decoded form, ch… |
| [GHSA-5gqf-g35x-qxgp](heimdall-ghsa-5gqf-g35x-qxgp.md) | heimdall | 2026-11-04 | high | high | heimdall parsed an X-Forwarded-Uri starting with // as host plus path, losing… |
| [GHSA-r382-jfx6-4jcg](heimdall-ghsa-r382-jfx6-4jcg.md) | heimdall | 2026-11-23 | high | high | heimdall dropped an unparseable X-Forwarded-Uri silently and authorised its ow… |
| [GHSA-35vc-8j7v-h2qg](heimdall-ghsa-35vc-8j7v-h2qg.md) | heimdall | 2026-11-26 | high | high | heimdall read a # in X-Forwarded-Uri as part of the path, so a rule for a stat… |
| [CVE-2026-32811, GHSA-r8x2-fhmf-6mxp](heimdall-cve-2026-32811.md) | heimdall (Envoy gRPC decision API) | 2026-03-16 | high | medium | heimdall encoded the path wrongly in Envoy gRPC mode when a query string was p… |
| [GHSA-647x-xcgh-6rpq](heimdall-ghsa-647x-xcgh-6rpq.md) | heimdall (Envoy gRPC decision API) | 2026-08-05 | high | medium | heimdall did not normalise duplicate slashes in Envoy gRPC decision mode, so a… |
| [CVE-2026-109955, GHSA-3g9q-qwv8-cxpf](hono-cve-2026-109955.md) | Hono | 2026-10-13 | medium | high | Hono serveStatic decodes the path a second time, so encoded paths skip prefix… |
| [CVE-2026-137483, GHSA-8844-p97h-2mrg](hono-cve-2026-137483.md) | Hono | 2026-11-26 | medium | high | Hono serveStatic with allowPercentInPath decodes the path a second time, so en… |
| [CVE-2026-137486, GHSA-mgmq-qvj5-cf4j](hono-cve-2026-137486.md) | Hono | 2026-11-26 | medium | medium | Hono mount() forwards a wrong path with a prefixing getPath, bypassing path-sc… |
| [CVE-2026-150302, GHSA-hvxw-79fj-vxcv](hono-cve-2026-150302.md) | Hono (on Bun) | 2026-12-11 | medium | medium | Hono on Bun drops the first path segment when the URL has no host, so requests… |
| [CVE-2026-150300, GHSA-rf49-p335-vg5x](hono-cve-2026-150300.md) | Hono (TrieRouter) | 2026-12-11 | medium | low | Hono TrieRouter anchors parameter regex alternations wrongly, letting paths sk… |
| [CVE-2026-116130, GHSA-qgp9-frp4-99qf](http-parser-xs-cve-2026-116130.md) | HTTP::Parser::XS (Perl) | 2026-10-30 | critical | medium | HTTP::Parser::XS cut PATH_INFO at a decoded %00, so the application routed on… |
| [CVE-2026-69201, GHSA-crq5-92j2-j7wv](http4s-cve-2026-69201.md) | http4s | 2026-09-15 | medium | low | http4s static handlers allow escaping the base directory with a percent-encode… |
| [CVE-2026-156564, GHSA-cvvj-vrq9-pc2p](hyvor-relay-cve-2026-156564.md) | Hyvor Relay | 2026-12-21 | medium | high | Hyvor Relay's rate-limit and idempotency listeners validate the raw path, so /… |
| [CVE-2026-17409, GHSA-82w4-f9hp-qfh6](ibm-api-connect-cve-2026-17409.md) | IBM API Connect | 2026-11-07 | critical | high | IBM API Connect does not apply access controls to all case variations of a req… |
| [CVE-2026-156926, GHSA-2w3v-4822-98f7](ikaros-cve-2026-156926.md) | Ikaros | 2026-12-22 | high | low | Ikaros authorizes by substring path matching, so a narrow /api/v1/user/** gran… |
| [CVE-2026-137189, GHSA-f8rf-rcrx-h6r9](jupyter-mcp-server-cve-2026-137189.md) | Jupyter MCP Server | 2026-11-30 | critical | medium | Jupyter MCP Server guarded management routes by the Host-derived hostname, so… |
| [CVE-2026-100351, GHSA-23vg-4cjm-66q5](kin-openapi-cve-2026-100351.md) | kin-openapi | 2026-10-15 | high | medium | kin-openapi validates the decoded path while gorilla/mux routes on the encoded… |
| [CVE-2026-142245, GHSA-x45w-3qcq-682f](kin-openapi-cve-2026-142245.md) | kin-openapi | 2026-12-02 | critical | high | kin-openapi matches percent-encoded paths to a public operation while the rout… |
| [CVE-2026-102679, GHSA-c534-2w9c-x7fm](kite-cve-2026-102679.md) | Kite (Kubernetes dashboard proxy) | 2026-12-21 | medium | medium | Kite checked RBAC on a Kubernetes proxy request before normalising the upstrea… |
| [CVE-2025-67039, GHSA-cfv5-944v-wgjm](lantronix-eds3000ps-cve-2025-67039.md) | Lantronix EDS3000PS | 2026-03-11 | critical | high | Lantronix EDS3000PS management page authentication is bypassed by appending a… |
| [GHSA-crmm-hgp2-wgrp](laravel-framework-ghsa-crmm-hgp2-wgrp.md) | Laravel Framework | 2026-06-17 | medium | low | Laravel local-disk temporary signed URLs can be parsed ambiguously, bypassing… |
| [CVE-2026-95811, GHSA-3rh3-f3vh-mgjh](lemonldap-ng-handler-cve-2026-95811.md) | LemonLDAP::NG Handler | 2026-09-25 | medium | high | LemonLDAP::NG matches locationRules on the raw request URI, so percent-encoded… |
| [CVE-2026-63385, GHSA-jcwh-pvf2-73p2](libevent-cve-2026-63385.md) | libevent (evhttp) | 2026-08-20 | critical | medium | libevent decoded %00 into a NUL byte in URIs, so C string handling could trunc… |
| [CVE-2026-159159, GHSA-mxp4-47hq-3j5x](libopenapi-validator-cve-2026-159159.md) | libopenapi-validator | 2026-12-24 | critical | high | libopenapi-validator matches undecoded path segments, so percent-encoded paths… |
| [CVE-2026-159160, GHSA-6c7v-9v63-cw3q](libopenapi-validator-cve-2026-159160.md) | libopenapi-validator | 2026-12-24 | critical | medium | libopenapi-validator strips the server base path without a segment boundary, s… |
| [CVE-2026-93903, GHSA-8x5w-4247-99g6](litespeed-web-server-cve-2026-93903.md) | LiteSpeed Web Server | 2026-09-30 | critical | high | LiteSpeed Web Server double-decoded %252e%252e when validating internal redire… |
| [CVE-2026-67448, GHSA-8r62-w5wh-fc5m](mailpit-cve-2026-67448.md) | Mailpit | 2026-08-20 | medium | high | Mailpit's WebSocket origin check was gated on a raw-URI prefix test, so a perc… |
| [CVE-2026-149986, GHSA-rh6c-qmrj-8rcf, GHSA-qvh9-7593-8r84](mailu-cve-2026-149986.md) | Mailu (nginx configuration) | 2026-12-10 | high | low | Mailu's unanchored nginx location ~ /api matched /internal/... paths containin… |
| [CVE-2026-144967, GHSA-gm3v-h5h9-9g2h](mediamtx-cve-2026-144967.md) | MediaMTX | 2026-12-04 | medium | low | MediaMTX trailing-slash redirect keeps an encoded tab, producing protocol-rela… |
| [CVE-2026-105519, GHSA-h493-m329-h2qp](microsoft-internet-information-services-cve-2026-105519.md) | Microsoft Internet Information Services | 2026-12-10 | high | low | IIS improper resolution of path equivalence allows unauthorised code execution… |
| [CVE-2026-85710, GHSA-qh3v-q696-68m4](middleware-if-unless-cve-2026-85710.md) | middleware-if-unless | 2026-12-11 | high | low | middleware-if-unless cached routers by list length, first and last endpoint, s… |
| [CVE-2026-160790, GHSA-qq67-5hh9-95qr](mikopbx-cve-2026-160790.md) | MikoPBX (nginx location with Lua) | 2026-12-28 | high | medium | MikoPBX validated a path parameter and then stripped the document root from it… |
| [GHSA-p9mv-4x95-hm55](modsecurity-ghsa-p9mv-4x95-hm55.md) | ModSecurity (libmodsecurity3) | 2026-12-21 | medium | medium | libModSecurity v3 set REQUEST_URI and REQUEST_FILENAME wrongly for absolute-fo… |
| [GHSA-367x-ppw2-2mrv](modsecurity-ghsa-367x-ppw2-2mrv.md) | ModSecurity (v2 and libmodsecurity3) | 2026-12-14 | medium | medium | ModSecurity's normalizePath transformations dropped path segments that only en… |
| [CVE-2026-124306, GHSA-jxcx-rhqf-4r8c](net-server-http-cve-2026-124306.md) | Net::Server::HTTP (Perl) | 2026-11-29 | critical | medium | Net::Server::HTTP dispatched on the unnormalised path, so /admin/../pub ran th… |
| [CVE-2026-111712, GHSA-5r7c-rr63-2rwm](netcore-nr256cn-cve-2026-111712.md) | Netcore NR256CN | 2026-10-16 | medium | medium | Netcore NR256CN treats a URI prefixed with a public route such as l7_web_auth.… |
| [CVE-2026-100663, GHSA-qmrm-mg2w-2mpw](netty-cve-2026-100663.md) | Netty (netty-codec-http3) | 2026-09-26 | high | medium | Netty HTTP/1 to HTTP/3 conversion mishandles CONNECT authority-form targets, t… |
| [CVE-2026-53519, GHSA-5c25-7vpj-9mqh](nezha-monitoring-cve-2026-53519.md) | Nezha Monitoring | 2026-06-26 | critical | medium | Nezha accepted /dashboard../data/config.yaml as a frontend asset by raw prefix… |
| [GHSA-2phx-h598-cv4x](nginx-ui-ghsa-2phx-h598-cv4x.md) | Nginx UI (cluster proxy) | 2026-12-01 | medium | medium | Nginx UI's cluster proxy authorised by the matched route but forwarded non-can… |
| [CVE-2023-54419, GHSA-m5x6-fgfq-47j7](nginxwebui-cve-2023-54419.md) | nginxWebUI | 2026-11-18 | critical | high | nginxWebUI login filter matched /adminPage/ case-sensitively, so /AdminPage/co… |
| [CVE-2026-102738, GHSA-wj85-328x-ww6r](npmplus-cve-2026-102738.md) | NPMplus (Nginx Proxy Manager fork) | 2026-12-22 | critical | low | Inconsistent trailing slashes on an nginx alias in NPMplus let unauthenticated… |
| [CVE-2026-120309, GHSA-r8g5-gwcc-5r5r](nuxt-cve-2026-120309.md) | Nuxt | 2026-11-02 | medium | high | An encoded ? in the path makes Nuxt getRouterParam disagree with the parameter… |
| [CVE-2026-147610, GHSA-fh3h-2pm3-gwx2](nuxt-cve-2026-147610.md) | Nuxt | 2026-12-10 | medium | medium | Nuxt matches route rules without collapsing repeated or encoded slashes, so //… |
| [CVE-2026-26205, GHSA-9f29-v6mm-pw6w](opa-envoy-plugin-cve-2026-26205.md) | OPA Envoy plugin | 2026-02-18 | high | medium | opa-envoy-plugin parsed paths starting with // as URIs with an authority, drop… |
| [CVE-2026-1616, GHSA-4mf9-4xp5-f638](open-security-issue-management-nginx-configuration-cve-2026-1616.md) | Open Security Issue Management (OSIM) nginx configuration | 2026-01-29 | high | medium | OSIM's nginx configuration concatenated $uri$args, allowing path traversal thr… |
| [CVE-2026-59221, GHSA-frvj-c5qp-xj4w](open-webui-cve-2026-59221.md) | Open WebUI | 2026-07-24 | high | high | Open WebUI's terminal proxy path guard stops decoding after eight passes, so a… |
| [CVE-2026-55775, GHSA-mwr2-wmgp-crj6](openbao-cve-2026-55775.md) | OpenBao | 2026-06-19 | low | low | OpenBao canonicalises the namespace path "root" to empty, letting a namespace… |
| [CVE-2026-126312, GHSA-p45h-4w5c-x9r9](openbao-cve-2026-126312.md) | OpenBao | 2026-11-13 | high | medium | OpenBao auth methods canonicalise paths implicitly, so non-canonical request p… |
| [CVE-2026-32004, GHSA-v865-p3gq-hw6m](openclaw-cve-2026-32004.md) | OpenClaw | 2026-03-03 | high | high | OpenClaw plugin route auth for /api/channels/* could be skipped with deeply en… |
| [CVE-2026-32036, GHSA-mwxv-35wr-4vvj](openclaw-cve-2026-32036.md) | OpenClaw | 2026-03-03 | high | medium | OpenClaw gateway auth for /api/channels could be bypassed with encoded dot-seg… |
| [CVE-2026-32031, GHSA-8j2w-6fmm-m587](openclaw-cve-2026-32031.md) | OpenClaw | 2026-03-12 | medium | medium | OpenClaw applied gateway auth to /api/channels only on an exact raw-path match… |
| [CVE-2026-0650, GHSA-rwp9-5g7q-73q3](openflagr-cve-2026-0650.md) | OpenFlagr | 2026-01-07 | critical | medium | OpenFlagr's auth middleware whitelist mishandles path normalisation, so crafte… |
| [CVE-2026-54650, GHSA-fh2f-xfxc-q9cc](openhole-cve-2026-54650.md) | openhole | 2026-07-28 | high | medium | openhole-server forwarded the decoded path, turning %2e and %2f into dot segme… |
| [GHSA-p6ph-3jx2-3337](openlist-ghsa-p6ph-3jx2-3337.md) | OpenList | 2026-07-24 | medium | medium | OpenList search checked BasePath by plain string prefix, exposing metadata of… |
| [CVE-2026-69160, GHSA-86cx-wwf4-phq4](openlist-cve-2026-69160.md) | OpenList | 2026-07-24 | medium | medium | OpenList share creation checked BasePath by plain string prefix, so users coul… |
| [CVE-2026-111235, GHSA-f5w5-g5cw-7w6g](opennms-meridian-and-horizon-cve-2026-111235.md) | OpenNMS Meridian and Horizon | 2026-10-15 | critical | low | OpenNMS REST filter chains compare the HTTP method case-sensitively with no fi… |
| [CVE-2026-140330, GHSA-7wqc-48c8-x8g8](openshift-oauth-proxy-cve-2026-140330.md) | OpenShift oauth-proxy | 2026-12-01 | high | medium | oauth-proxy matched skip-auth rules on the decoded path but forwarded the enco… |
| [CVE-2026-107825, GHSA-x26q-wvhg-fh4m](owasp-coraza-waf-cve-2026-107825.md) | OWASP Coraza WAF | 2026-10-09 | medium | medium | Coraza left query variables empty when it could not parse the request URI, so… |
| [GHSA-jmf7-m387-vqrx](owasp-coraza-waf-ghsa-jmf7-m387-vqrx.md) | OWASP Coraza WAF | 2026-12-16 | medium | medium | Coraza's t:normalizePath dropped the trailing slash after a final dot segment,… |
| [GHSA-r8gj-8pmq-7c8v](owasp-coraza-waf-ghsa-r8gj-8pmq-7c8v.md) | OWASP Coraza WAF | 2026-12-16 | medium | medium | Coraza's t:normalizePathWin dropped a leading blank and slash, so rules matchi… |
| [GHSA-mx2h-372h-vvhr](owasp-coraza-waf-ghsa-mx2h-372h-vvhr.md) | OWASP Coraza WAF | 2026-12-16 | medium | high | Coraza's @restpath cut a path parameter at a decoded %3F, hiding the rest of t… |
| [GHSA-6vgf-w5jm-c73f](owasp-coraza-waf-ghsa-6vgf-w5jm-c73f.md) | OWASP Coraza WAF | 2026-12-16 | medium | medium | Coraza's t:normalizePathWin removed the .. from a drive-relative path, so trav… |
| [GHSA-2vq9-cx49-g4gr](owasp-coraza-waf-ghsa-2vq9-cx49-g4gr.md) | OWASP Coraza WAF | 2026-12-16 | medium | low | Coraza's @restpath matched its path template anywhere in the value, so a rule… |
| [GHSA-f93x-hc58-5f9r](owasp-coraza-waf-ghsa-f93x-hc58-5f9r.md) | OWASP Coraza WAF | 2026-12-16 | medium | medium | Coraza kept the scheme and host in REQUEST_URI for absolute-form targets, so r… |
| [GHSA-rxjg-vxh2-gw26](owasp-coraza-waf-ghsa-rxjg-vxh2-gw26.md) | OWASP Coraza WAF | 2026-12-16 | medium | low | Coraza's @restpath passed template text to the regex compiler unescaped, so so… |
| [GHSA-5cfh-hv76-qvwv](owasp-coraza-waf-ghsa-5cfh-hv76-qvwv.md) | OWASP Coraza WAF (HTTP middleware) | 2026-12-16 | medium | medium | Coraza's HTTP middleware rebuilt a path starting with // as an absolute URI, s… |
| [CVE-2026-42882, GHSA-rfgq-wgg8-662p](oxyno-zeta-s3-proxy-cve-2026-42882.md) | oxyno-zeta/s3-proxy | 2026-05-11 | critical | high | s3-proxy matched auth rules on the encoded URI and served the decoded path, an… |
| [CVE-2026-81578](papercut-ng-mf-cve-2026-81578.md) | PaperCut NG/MF | 2026-10-09 | unknown | low | watchTowr: PaperCut authorises only the root page of a Tapestry service parame… |
| [CVE-2026-17559, GHSA-w4ph-xfmv-g57q](passster-cve-2026-17559.md) | Passster (WordPress plugin) | 2026-08-21 | medium | low | Passster matches its public REST endpoints as a substring of the request URI,… |
| [CVE-2026-57920, GHSA-69xh-mqwf-cxv2](peplink-incontrol-2-cve-2026-57920.md) | Peplink InControl 2 | 2026-06-26 | high | high | A semicolon in the path bypasses access-control rules on some /rest/o/{orgId}… |
| [CVE-2026-72533, GHSA-588v-59vc-3xh9](portainer-ce-cve-2026-72533.md) | Portainer CE (Docker proxy) | 2026-08-11 | high | medium | Portainer's Docker proxy applied authorisation before normalising the path, so… |
| [CVE-2026-152629, GHSA-25h5-49q2-8hxc](powerdns-admin-cve-2026-152629.md) | PowerDNS-Admin | 2026-12-15 | high | medium | PowerDNS-Admin checks the zone id before the forwarded path is collapsed, so d… |
| [CVE-2026-158892, GHSA-vg4r-h47r-f9gp](presenton-cve-2026-158892.md) | Presenton (nginx configuration) | 2026-12-23 | medium | medium | Presenton's nginx /static alias lacked a trailing slash, so /static../server.p… |
| [CVE-2026-39852, GHSA-rc95-pcm8-65v9](quarkus-cve-2026-39852.md) | Quarkus | 2026-05-04 | high | high | Appending ;text to a path bypasses Quarkus HTTP path-based authorization while… |
| [CVE-2026-87743, GHSA-pw2v-hfg7-72m6](quarkus-cve-2026-87743.md) | Quarkus | 2026-09-18 | high | medium | Quarkus HTTP security normalises paths differently from the request dispatcher… |
| [CVE-2026-121844, GHSA-35q5-8wj7-cjg7](quarkus-cve-2026-121844.md) | Quarkus | 2026-12-11 | critical | high | Quarkus HTTP security and the router read encoded slashes and matrix parameter… |
| [CVE-2026-107912, GHSA-4547-585x-4r9w](quarkus-cve-2026-107912.md) | Quarkus (quarkus-vertx-http management interface) | 2026-11-05 | high | low | Quarkus management interface applies permission rules to the wrong paths. |
| [CVE-2026-25149, GHSA-92j7-wgmg-f32m](qwik-city-cve-2026-25149.md) | Qwik City | 2026-02-03 | low | low | Qwik City fixTrailingSlash issues a 301 to a protocol-relative URL built from… |
| [CVE-2026-22860, GHSA-mxw3-3hh2-x2mh](rack-cve-2026-22860.md) | Rack (Rack::Directory) | 2026-02-17 | high | low | Rack::Directory lists sibling directories whose names start with the root dire… |
| [CVE-2026-142593, GHSA-mhj6-xc86-54m8](rack-cve-2026-142593.md) | Rack (Rack::Directory) | 2026-12-03 | medium | low | Rack::Directory lists directories outside the root when .. follows a symlinked… |
| [CVE-2026-34785, GHSA-h2jq-g4cq-5ppq](rack-cve-2026-34785.md) | Rack (Rack::Static) | 2026-04-02 | high | medium | Rack::Static serves any file under the root whose name merely begins with a co… |
| [CVE-2026-34786, GHSA-q4qf-9j86-f5mh](rack-cve-2026-34786.md) | Rack (Rack::Static) | 2026-04-02 | medium | high | A percent-encoded variant of a static path is served by Rack::Static without t… |
| [CVE-2026-125110, GHSA-wvg4-6p58-3gh3](rack-cve-2026-125110.md) | Rack (Rack::Static) | 2026-11-10 | medium | medium | Dot segments let a request get a Rack::Static file without the header_rules co… |
| [CVE-2026-59733, GHSA-fqj9-69pf-6pjg](rclone-serve-restic-cve-2026-59733.md) | rclone serve restic | 2026-08-05 | high | medium | rclone serve restic --private-repos lets an authenticated user reach other use… |
| [CVE-2026-78153, GHSA-2hp9-5v75-v9jj](restrict-user-access-cve-2026-78153.md) | Restrict User Access (WordPress plugin) | 2026-09-02 | medium | medium | Restrict User Access does not normalise the REST route before matching it, so… |
| [CVE-2025-71399, GHSA-9fq7-6g6p-g9rm](rou3-cve-2025-71399.md) | rou3 (via Better Auth / better-call) | 2026-08-02 | high | medium | rou3 collapses repeated slashes, letting //path bypass Better Auth disabledPat… |
| [CVE-2026-45567, GHSA-4fcm-qgg8-w2vf](roxy-wi-cve-2026-45567.md) | Roxy-WI (HAProxy management UI) | 2026-05-15 | high | medium | Roxy-WI skipped authentication for any URL containing "api", including in the… |
| [CVE-2026-142209, GHSA-8vv9-w42m-gh2j](sabre-dav-cve-2026-142209.md) | sabre/dav | 2026-12-02 | high | medium | sabre/dav filesystem backend lets %2e%2e segments escape the configured root. |
| [CVE-2026-120011, GHSA-c88h-53qv-x5m7](sap-netweaver-application-server-java-cve-2026-120011.md) | SAP NetWeaver Application Server Java (Web Container) | 2026-12-08 | medium | medium | SAP NetWeaver AS Java applies URL authorization before normalising the path, l… |
| [CVE-2026-84860, GHSA-4vrr-rhf8-cpc9](scadalts-cve-2026-84860.md) | ScadaLTS | 2026-09-16 | high | low | ScadaLTS gates DWR endpoints by URL pattern, but DWR dispatches on POST body p… |
| [CVE-2026-32716, GHSA-w8fp-g9rh-34jh](scitokens-cve-2026-32716.md) | SciTokens (Python) | 2026-03-31 | high | medium | SciTokens Enforcer compared scope paths with startswith, so a token scoped to… |
| [CVE-2026-32727, GHSA-3x2w-63fp-3qvw](scitokens-cve-2026-32727.md) | SciTokens (Python) | 2026-03-31 | high | medium | SciTokens normalised a scope like /home/user1/.. to /home before comparing, wi… |
| [CVE-2026-72921, GHSA-gv5w-hfx8-8cwq](seaweedfs-cve-2026-72921.md) | SeaweedFS | 2026-09-02 | high | medium | SeaweedFS filer JWT allowed_prefixes used a literal prefix match, giving a tok… |
| [CVE-2026-54917, GHSA-w62w-66v9-vvgv](seaweedfs-s3-and-iceberg-rest-gateways-cve-2026-54917.md) | SeaweedFS S3 and Iceberg REST gateways | 2026-06-25 | high | medium | SeaweedFS gateways routed with path cleaning off, so /bucket-A/../evil-bucket/… |
| [CVE-2026-114139, GHSA-mchm-gjx6-7h55](sentry-javascript-sdk-cve-2026-114139.md) | Sentry JavaScript SDK (@sentry/nextjs) | 2026-10-22 | critical | medium | Sentry Next.js tunnelRoute skipped middleware for all paths under the tunnel p… |
| [CVE-2026-30914, GHSA-x8qh-7475-c5mp](sftpgo-cve-2026-30914.md) | SFTPGo | 2026-03-13 | medium | medium | SFTPGo normalised paths differently in protocol handlers and virtual filesyste… |
| [GHSA-q9xq-w3q4-p9jc](skipper-ghsa-q9xq-w3q4-p9jc.md) | Skipper | 2026-11-09 | critical | medium | Skipper's opaAuthorizeRequest gave OPA the raw request target, so one extra sl… |
| [GHSA-xvw4-g78j-mxv7](skipper-ghsa-xvw4-g78j-mxv7.md) | Skipper | 2026-12-07 | medium | medium | Skipper's cache() filter keyed on the decoded path, so the backend's answer fo… |
| [GHSA-8mcj-74f6-xg72](skipper-ghsa-8mcj-74f6-xg72.md) | Skipper | 2026-12-07 | high | high | Skipper's route matching did not treat ..;x as a dot segment, so such paths ma… |
| [CVE-2026-59414, GHSA-qrf8-rpgm-gx6r](spring-boot-cve-2026-59414.md) | Spring Boot | 2026-12-02 | critical | high | Spring Boot EndpointRequest and PathRequest matchers can miss paths with a tra… |
| [CVE-2026-22733, GHSA-mgvc-8q2h-5pgc](spring-boot-cve-2026-22733.md) | Spring Boot (Actuator, Cloud Foundry) | 2026-03-20 | high | low | An authenticated endpoint under the Cloud Foundry actuator path can be reached… |
| [CVE-2026-22731, GHSA-8hfc-fq58-r658](spring-boot-cve-2026-22731.md) | Spring Boot (Actuator) | 2026-03-20 | high | low | An authenticated endpoint under an Actuator health group additional path can b… |
| [CVE-2026-40982, GHSA-6g23-24mc-hx6x](spring-cloud-config-server-cve-2026-40982.md) | Spring Cloud Config Server | 2026-05-07 | critical | low | Spring Cloud Config Server file-serving endpoints allow directory traversal th… |
| [CVE-2026-41843, GHSA-72pg-x5f8-j25j](spring-framework-cve-2026-41843.md) | Spring Framework (MVC, WebFlux) | 2026-06-09 | medium | low | Spring MVC and WebFlux versioned static resource resolution allows path traver… |
| [CVE-2026-41844, GHSA-h3qp-gqrc-q736](spring-framework-cve-2026-41844.md) | Spring Framework (MVC, WebFlux) | 2026-06-09 | medium | low | A /** mapping without an explicit view name lets a crafted link trigger a redi… |
| [CVE-2026-47883, GHSA-j94g-vwjh-xffq](spring-framework-cve-2026-47883.md) | Spring Framework (UrlHandlerFilter) | 2026-08-27 | medium | low | Spring UrlHandlerFilter with broad patterns can be used for an open redirect. |
| [CVE-2026-59394, GHSA-p2q3-v5jj-r9v7](spring-framework-cve-2026-59394.md) | Spring Framework (UrlHandlerFilter) | 2026-12-02 | medium | low | Follow-up: Spring UrlHandlerFilter trailing-slash redirects can point browsers… |
| [CVE-2026-41847, GHSA-vqgp-pf68-6947](spring-framework-cve-2026-41847.md) | Spring Framework (WebFlux Kotlin Router DSL) | 2026-06-09 | medium | low | Spring WebFlux 5.3 applications using the Kotlin Router DSL may allow a securi… |
| [CVE-2026-22754, GHSA-4vrc-j85c-598c](spring-security-cve-2026-22754.md) | Spring Security | 2026-04-22 | high | low | Spring Security 7 XML intercept-url rules with servlet-path do not include the… |
| [CVE-2026-22753, GHSA-4wrg-8wpc-h923](spring-security-cve-2026-22753.md) | Spring Security | 2026-04-22 | high | low | Spring Security 7 securityMatchers with a servlet-path builder may not match,… |
| [CVE-2026-33732, GHSA-p36q-q72m-gchr](srvx-cve-2026-33732.md) | srvx | 2026-03-26 | medium | medium | An absolute URI with a ? before the first slash makes srvx middleware and rout… |
| [GHSA-fxx3-grv2-2jq9](static-web-server-ghsa-fxx3-grv2-2jq9.md) | static-web-server | 2026-12-16 | medium | medium | static-web-server matched custom header rules on the path as sent, so equivale… |
| [GHSA-g9v4-w3mr-5x24](static-web-server-ghsa-g9v4-w3mr-5x24.md) | static-web-server | 2026-12-16 | medium | medium | static-web-server matched redirect and rewrite rules on the raw path, so equiv… |
| [GHSA-7pc4-pqgp-p457](static-web-server-ghsa-7pc4-pqgp-p457.md) | static-web-server | 2026-12-16 | medium | low | static-web-server skipped redirect and rewrite rules for paths over 8 KiB, so… |
| [CVE-2026-123977, GHSA-vhpg-whvh-x2f6](strapi-plugin-oidc-cve-2026-123977.md) | strapi-plugin-oidc | 2026-12-10 | medium | high | strapi-plugin-oidc blocks native admin auth routes by case-sensitive path matc… |
| [CVE-2026-45075, GHSA-6439-2f28-8p8q](symfony-cve-2026-45075.md) | Symfony | 2026-05-27 | high | low | Symfony skipped #[IsGranted] with methods: ['GET'] for HEAD requests, although… |
| [CVE-2026-135801, GHSA-hjm2-6vvq-c899](symfony-cve-2026-135801.md) | Symfony (HttpFoundation) | 2026-11-24 | unknown | medium | Symfony getPathInfo() turns /index.phpadmin into /admin, bypassing rules enfor… |
| [CVE-2026-135802, GHSA-x625-mp64-q79h](symfony-cve-2026-135802.md) | Symfony (HttpFoundation) | 2026-11-24 | unknown | low | A request URI starting with //host makes Symfony getBaseUrl() and generated UR… |
| [CVE-2026-118516, GHSA-xqw3-x93m-887x](symfony-cve-2026-118516.md) | Symfony (Routing CompiledUrlMatcher) | 2026-12-01 | medium | low | A Symfony host placeholder can swallow the start of the path, so path-based ac… |
| [CVE-2026-45065, GHSA-72xp-p242-47p9](symfony-cve-2026-45065.md) | Symfony (Routing UrlGenerator) | 2026-05-27 | medium | low | Symfony UrlGenerator accepts parameter values through unanchored alternations… |
| [CVE-2026-48784, GHSA-h5x3-xfc9-m39h](symfony-cve-2026-48784.md) | Symfony (Routing UrlGenerator) | 2026-06-15 | medium | low | Symfony UrlGenerator leaves every other chained ../ unencoded, so the URL coll… |
| [CVE-2026-152735, GHSA-m72r-4qhm-4mhr](temporal-ui-server-cve-2026-152735.md) | Temporal UI Server | 2026-12-17 | medium | medium | Temporal UI write-disable middleware tests the decoded path for /workflows/ an… |
| [CVE-2026-85989, GHSA-8q4p-mhxr-fq83](tinyhttp-cve-2026-85989.md) | tinyhttp (@tinyhttp/res) | 2026-12-11 | medium | low | tinyhttp keeps backslashes in Location, allowing open redirects where Express… |
| [CVE-2026-85722, GHSA-6j45-w2wp-gg6g](tinyhttp-cve-2026-85722.md) | tinyhttp (@tinyhttp/send) | 2026-12-11 | medium | low | tinyhttp res.sendFile() without root does not reject ../ and can read any file. |
| [CVE-2026-114656, GHSA-rq4g-2h45-7vgr](traefik-cve-2026-114656.md) | Traefik | 2026-10-22 | medium | low | Traefik counts negated Host matchers as served domains, so a !Host() rule make… |
| [CVE-2026-137481, GHSA-chc6-2c37-rh77](traefik-cve-2026-137481.md) | Traefik | 2026-11-26 | high | high | Traefik sanitizePath leaves /..;x/ unresolved, so /public/..;x/admin matches a… |
| [CVE-2026-88877, GHSA-9rch-gvf7-hrfc](traefik-cve-2026-88877.md) | Traefik (Kubernetes ingress-nginx provider) | 2026-09-10 | critical | medium | Traefik ingress-nginx provider builds a redirect-only sibling router; Host www… |
| [CVE-2026-71518, GHSA-rw94-73mp-v8hw](typemill-cve-2026-71518.md) | Typemill | 2026-08-17 | high | medium | Typemill checks media download restrictions on the literal path, so ./, // or… |
| [CVE-2026-114370, GHSA-fg56-q742-gmvf](undertow-cve-2026-114370.md) | Undertow (PathResourceManager) | 2026-10-21 | low | low | Undertow PathResourceManager accepts symlink targets in sibling directories th… |
| [CVE-2026-144952, GHSA-w4w6-4ccc-9rjq](unleash-cve-2026-144952.md) | Unleash | 2026-12-04 | medium | high | Unleash rate limits are evaded with case-variant paths such as /AUTH/SIMPLE/lo… |
| [CVE-2026-2742, GHSA-rjgh-wgc7-m37j](vaadin-cve-2026-2742.md) | Vaadin | 2026-03-10 | medium | high | Requesting /VAADIN without the trailing slash bypasses Spring Security filters… |
| [CVE-2026-147838, GHSA-4grf-mr92-pg7v](velociraptor-cve-2026-147838.md) | Velociraptor (product not named on the page) | 2026-12-18 | high | high | A deny list for the fs accessors is checked case-sensitively, then a retry res… |
| [GHSA-88xv-fc8r-rm67](voidauth-ghsa-88xv-fc8r-rm67.md) | VoidAuth (ProxyAuth with NGINX) | 2026-11-24 | high | medium | VoidAuth tested its self-URL path boundary on the raw URI while NGINX routed t… |
| [GHSA-32m8-9wxx-jx87](voidauth-ghsa-32m8-9wxx-jx87.md) | VoidAuth (ProxyAuth with NGINX) | 2026-12-15 | high | medium | VoidAuth and NGINX resolved /auth//../admin differently, letting an unauthenti… |
| [CVE-2026-134802, GHSA-x6jf-79r5-273h](voidauth-cve-2026-134802.md) | VoidAuth (ProxyAuth) | 2026-11-22 | high | medium | VoidAuth matched ProxyAuth rules on paths with encoded separators left as they… |
| [GHSA-43j8-4vp9-fx78](voidauth-ghsa-43j8-4vp9-fx78.md) | VoidAuth (ProxyAuth) | 2026-12-20 | high | high | VoidAuth compared the raw path with ProxyAuth rules, so /%61dmin matched the w… |
| [CVE-2026-119130, GHSA-pr9x-c379-2x4g](wasmtime-cve-2026-119130.md) | Wasmtime (wasmtime-wasi-http) | 2026-10-29 | low | medium | Wasmtime wasi-http lets a guest set an absolute URL as the request target, rea… |
| [CVE-2026-145190, GHSA-5q7j-cp69-5qqr](wiki-js-cve-2026-145190.md) | Wiki.js | 2026-12-04 | medium | high | Wiki.js checks page rules case-sensitively before lower-casing the path, so a… |
| [CVE-2026-145189, GHSA-9559-r998-c35x](wiki-js-cve-2026-145189.md) | Wiki.js | 2026-12-04 | high | high | Wiki.js asset API applies case-sensitive START rules, so a folder path with al… |
| [CVE-2026-145192, GHSA-m338-9768-373h](wiki-js-cve-2026-145192.md) | Wiki.js | 2026-12-04 | medium | high | Wiki.js normalises page paths after the case-sensitive write:pages check, so c… |
| [CVE-2026-109586, GHSA-33gp-r9rq-c9mx](wp-staging-cve-2026-109586.md) | WP STAGING (WordPress plugin) | 2026-11-26 | high | medium | WP STAGING skips its staging-site login gate for any REST-looking REQUEST_URI,… |
| [CVE-2026-48099, GHSA-wxq4-cc2q-338q](wsgidav-cve-2026-48099.md) | WsgiDAV | 2026-06-11 | high | low | WsgiDAV 4.3.3 lets an encoded .. segment reach a sibling directory that shares… |
| [CVE-2026-49342, GHSA-pxcc-8665-phx8](yard-cve-2026-49342.md) | YARD (yard server) | 2026-06-26 | medium | low | YARD server static cache reads ../ paths before sanitisation, exposing sibling… |
| [CVE-2026-138658, GHSA-frpq-wxv6-fhj4](zenitel-vsft-cve-2026-138658.md) | Zenitel VSFT (ipstweb) | 2026-12-15 | critical | high | Zenitel VSFT looks up access limits after stripping the trailing delimiter and… |
| [CVE-2026-138660, GHSA-r9g8-3gmc-mjjh](zenitel-vsft-cve-2026-138660.md) | Zenitel VSFT (ipstweb) | 2026-12-15 | high | high | Zenitel VSFT checks access limits on the raw path and serves the decoded one,… |
| [CVE-2026-108899, GHSA-6qcv-qc7g-33wv, GHSA-fg3f-435c-7j44](zoraxy-cve-2026-108899.md) | Zoraxy | 2026-10-12 | medium | medium | Zoraxy's basic-auth path exception matcher evaluated PathPrefix rules wrongly,… |
