# Request headers

Before forwarding, nauth removes `Authorization`, any client-sent `Nauth-Jwt-Assertion`, the `auth` query parameter, its
own cookies, hop-by-hop headers and every `X-Forwarded-*` and `Forwarded` header.
It also removes every header whose name has a character other than a letter, a digit or `-` (CGI-style servers read
`X_Forwarded_For` as `X-Forwarded-For`, and PHP reads `X.Forwarded.For` as that too), and the headers some frameworks
take in place of the request's own client address, host, path or method.
The client address headers are `X-Real-IP`, `X-Client-IP`, `Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`,
`X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `X-Forwarded` and `Forwarded-For`.
The host headers are `X-Host`, `X-Original-Host` and `X-HTTP-Host-Override`.
The path and method headers are `X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`, `X-Original-Method`,
`X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`.
A `_method` parameter in a query or form is the application's to refuse.

nauth also removes headers that an application may trust because another proxy, a platform or its own framework sets
them.
They say who the person is according to another authenticating proxy (`Remote-User`, `X-Auth-Request-Email`,
`Cf-Access-Jwt-Assertion`), carry a client certificate, give the client's address, scheme or location as a platform saw
it, or are read by a framework in place of the request's own path or to skip its middleware (`X-Astro-Path`,
`X-Script-Name`, `X-Middleware-Subrequest`).

**This list is a best effort and is not complete.** It has the names found in the documentation of the about 70 products
we read.
The header of a product we did not read is forwarded as the client sent it, so do not rely on the list: the application
must take who the person is from `Nauth-Jwt-Assertion` and from no other header.
A name that ends in `*` stands for every header whose name starts with the text before it.

<!-- known headers -->

```text
remote-user remote-groups remote-name remote-email remote-role remote-sub x-remote-user x-remote-group x-user
x-userinfo x-id-token x-jwt-assertion x-auth-user x-auth-userid x-auth-username x-auth-email x-auth-name
x-auth-given-name x-auth-family-name x-auth-groups x-auth-roles x-auth-subject x-auth-expiresin
x-authenticated-user x-authenticated-userid x-authenticated-scope x-credential-identifier x-anonymous-consumer
x-endpoint-api-userinfo x-apigateway-api-userinfo teleport-jwt-assertion x-goog-iap-jwt-assertion client-cert
client-cert-chain x-arr-clientcert
cf-connecting-ip true-client-ip cf-connecting-ipv6 cf-pseudo-ipv4 cf-visitor cf-ipcountry cf-worker fly-client-ip
fly-forwarded-port cloudfront-forwarded-proto x-arr-ssl x-appservice-proto
x-script-name x-scheme x-url-scheme x-waws-unencoded-url x-sendfile-type x-accel-mapping x-matched-path
x-now-route-matches x-middleware-subrequest x-middleware-subrequest-id x-middleware-invoke
x-middleware-rewrite x-middleware-redirect x-middleware-next x-middleware-override-headers
x-middleware-set-cookie x-middleware-skip x-react-router-prerender-data x-react-router-spa-mode
x-auth-request-* x-authentik-* x-pomerium-* x-vouch-* x-webauth-* cf-access-* cf-client-cert-* cf-cert-*
x-goog-authenticated-user-* x-amzn-oidc-* x-amzn-ava-* x-amzn-mtls-* x-ms-client-principal* x-ms-token-*
ms-aspnetcore-* tailscale-* x-consumer-* x-remote-extra-* x-appengine-* cloudfront-viewer-* x-azure-* x-vercel-*
x-nf-* ssl-client-* x-ssl-client-* x-client-cert* x-envoy-* l5d-* x-astro-* x-invoke-*
```

Three settings under `[upstream]` change what is removed. nauth removes `X-Forwarded-*`, `Forwarded`, the names with a
character other than a letter, a digit or `-`, and the client address, host, path and method headers whatever the three
settings are.
In `allow_headers` and `block_headers` an entry is a whole name, or the start of one and a `*` for every header whose
name starts with that text, in any letter case.
A `*` is allowed only at the end, and not alone.

- `allow_headers = ["cf-connecting-ip", "cf-visitor", "cf-access-*"]` forwards those headers of the list above.
  Use it when nauth runs behind the proxy or platform that sets them.
  For the client's address, use [`behind_proxy`](../usage/deployment.md#behind-another-proxy).
  That proxy must replace the header on every request, and no client may reach nauth except through it: otherwise the
  application reads what a client sent. nauth refuses an entry that is not in the list above or within one of its
  families, so `x-real-ip` and `x-forwarded-for` cannot be allowed.
- `block_known_headers = false` forwards every header in the list above.
- `block_headers = ["x-tenant-id", "x-acme-*"]` removes more headers.
  Use it for a header that your application trusts and the list does not have.
  It removes a name that `allow_headers` has too. nauth refuses `host`, `x-forwarded-for`, `x-forwarded-host`,
  `x-forwarded-proto`, `nauth-jwt-assertion` and `traceparent`, which it sets itself after removing the client's.

It then sets `X-Forwarded-Proto` and `X-Forwarded-Host` from `site.url`, `X-Forwarded-For` to the connection's address
or the one that [the proxy in front of nauth](../usage/deployment.md#behind-another-proxy) gives, and `traceparent`.
The upstream cannot set a cookie named `__Host-nauth*`, nor one with no name whose value starts with that.
