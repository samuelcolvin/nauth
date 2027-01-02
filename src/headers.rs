//! Header and query rewriting between the client and the upstream.
//!
//! [`to_upstream`] removes hop-by-hop headers, `Authorization`, nauth's cookies and every forwarding or override
//! header a client could have set, then adds `X-Forwarded-*`, the identity JWT and `traceparent`.
//! [`Blocked`] holds what the configuration adds to that: the headers of other proxies and frameworks in
//! `known_names!`, which is a best-effort list, less those in `upstream.allow_headers`, and the names in
//! `upstream.block_headers`.
//! [`to_client`] removes hop-by-hop headers and any `Set-Cookie` for one of nauth's cookies from the response.
//! [`split_auth_param`] takes the `auth` parameter out of the query.

use std::borrow::Cow;
use std::net::SocketAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::front::BehindProxy;

pub const JWT_HEADER: &str = "nauth-jwt-assertion";
pub const COOKIE_NAME: &str = "__Host-nauth";

/// Headers that only a proxy in front should set, which some frameworks read in place of the request's own method,
/// path, host or client: IIS and Symfony (`X-Original-URL`, `X-Rewrite-URL`), nginx auth_request setups
/// (`X-Original-URI`, `X-Original-Method`), method overrides (Express, Rails, Laravel and others), host overrides,
/// and the client address headers that servers and client-address libraries read when `X-Forwarded-For` holds a
/// private address. A link is limited to its methods, so a GET link must not become a POST.
const OVERRIDES: [&str; 20] = [
    "x-original-url",
    "x-rewrite-url",
    "x-original-uri",
    "x-original-method",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-real-ip",
    "x-client-ip",
    "x-forwarded",
    "forwarded-for",
    "client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-host",
    "x-original-host",
    "x-http-host-override",
];

/// Defines `is_known_name`, a `match` on the names, and for the tests `KNOWN`, an array of the same names.
macro_rules! known_names {
    ($(#[$doc:meta])* $($name:literal,)*) => {
        $(#[$doc])*
        fn is_known_name(name: &str) -> bool {
            matches!(name, $($name)|*)
        }

        /// The names that `is_known_name` matches.
        #[cfg(test)]
        const KNOWN: &[&str] = &[$($name),*];
    };
}

known_names! {
    /// Whether a header name, in lower case, is one that an application may trust because another proxy, a platform
    /// or its own framework sets it. nauth sets none of them, and `upstream.block_known_headers` removes them. With
    /// [`KNOWN_PREFIXES`] this is a best effort and not a complete list: it has the names found in the documentation
    /// of the products read for it, and a product nobody read is not in it. `docs.md` has the same names, which a test
    /// checks.
    // The comment on each name says which product sets or reads it, and what it holds. In order: who the person is,
    // an assertion about them or a client certificate, from an authenticating proxy, a gateway or a platform; the
    // client's address, scheme or location from a platform; and the headers a framework reads in place of the
    // request's own path, or to skip its own middleware.
    // Authelia, tinyauth and Pangolin: the username
    "remote-user",
    // Authelia and tinyauth: the user's groups
    "remote-groups",
    // Authelia, tinyauth and Pangolin: the display name
    "remote-name",
    // Authelia, tinyauth and Pangolin: the email address
    "remote-email",
    // Pangolin: the user's role
    "remote-role",
    // tinyauth: the user's subject id
    "remote-sub",
    // Kubernetes API server: the username, from an authenticating proxy
    "x-remote-user",
    // Kubernetes API server: a group, from an authenticating proxy
    "x-remote-group",
    // Ory Oathkeeper: the subject id, in the documented example of its header mutator
    "x-user",
    // Apache APISIX and the kong-oidc plugin: the claims from the userinfo endpoint
    "x-userinfo",
    // Apache APISIX and the kong-oidc plugin: the ID token
    "x-id-token",
    // WSO2 API Manager: a signed JWT about the caller
    "x-jwt-assertion",
    // the username, in examples for Traefik's BasicAuth and Django's RemoteUserMiddleware
    "x-auth-user",
    // louketo-proxy: the user id, from the user's token
    "x-auth-userid",
    // louketo-proxy: the username, from the user's token
    "x-auth-username",
    // louketo-proxy: the email address, from the user's token
    "x-auth-email",
    // louketo-proxy: the full name, from the user's token
    "x-auth-name",
    // louketo-proxy: the given name, from the user's token
    "x-auth-given-name",
    // louketo-proxy: the family name, from the user's token
    "x-auth-family-name",
    // louketo-proxy: the groups, from the user's token
    "x-auth-groups",
    // louketo-proxy: the roles, from the user's token
    "x-auth-roles",
    // louketo-proxy: the subject id, from the user's token
    "x-auth-subject",
    // louketo-proxy: when the user's token expires
    "x-auth-expiresin",
    // Traefik ForwardAuth: the username, in the example of GHSA-rf44-j88r-hh8c
    "x-authenticated-user",
    // Kong's OAuth 2.0 plugin: the id of the user who granted permission
    "x-authenticated-userid",
    // Kong's OAuth 2.0 plugin: the scopes the user granted
    "x-authenticated-scope",
    // Kong and Apache APISIX: the id of the credential the request used
    "x-credential-identifier",
    // Kong: true when authentication failed and the anonymous consumer was used
    "x-anonymous-consumer",
    // Google Cloud Endpoints: the result of authentication, as base64url JSON
    "x-endpoint-api-userinfo",
    // Google API Gateway: the payload of the caller's JWT, as base64url
    "x-apigateway-api-userinfo",
    // Teleport: a signed JWT with the user, roles and traits
    "teleport-jwt-assertion",
    // Google IAP: a signed JWT about the user
    "x-goog-iap-jwt-assertion",
    // RFC 9440, which Cloudflare can send: the client certificate, from the proxy that ended TLS
    "client-cert",
    // RFC 9440: the chain of the client certificate
    "client-cert-chain",
    // Azure App Service: the client certificate
    "x-arr-clientcert",
    // Cloudflare: the client's address
    "cf-connecting-ip",
    // Cloudflare Enterprise and Akamai: the client's address
    "true-client-ip",
    // Cloudflare: the client's IPv6 address when Pseudo IPv4 is on
    "cf-connecting-ipv6",
    // Cloudflare: the IPv4 address it makes up for an IPv6 client when Pseudo IPv4 adds a header
    "cf-pseudo-ipv4",
    // Cloudflare: JSON with the scheme the visitor used
    "cf-visitor",
    // Cloudflare: the visitor's country, which applications that block by country read
    "cf-ipcountry",
    // Cloudflare: the host of the Worker that sent the request
    "cf-worker",
    // Fly.io: the client's address
    "fly-client-ip",
    // Fly.io: the port the client connected to
    "fly-forwarded-port",
    // AWS CloudFront: the scheme the client used
    "cloudfront-forwarded-proto",
    // Azure App Service: set when the client used TLS, in Microsoft's posts on redirecting to HTTPS
    "x-arr-ssl",
    // Azure App Service: the scheme the client used. Seen on its requests, and not in its documentation
    "x-appservice-proto",
    // pgAdmin's container: the path prefix the application is served under
    "x-script-name",
    // pgAdmin's container: the scheme of the URLs it generates
    "x-scheme",
    // Echo: the scheme, which its HTTPS redirect trusted (GHSA-2ffq-g2xg-c22p)
    "x-url-scheme",
    // Azure App Service: the raw URL, which applications route on
    "x-waws-unencoded-url",
    // Rack::Sendfile: how the proxy sends files, which a client could set (GHSA-r657-rxjc-j557)
    "x-sendfile-type",
    // Rack::Sendfile: maps a file path to an internal nginx location (GHSA-r657-rxjc-j557)
    "x-accel-mapping",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-matched-path",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-now-route-matches",
    // Next.js: made it skip the application's middleware (GHSA-f82v-jwr5-mffw)
    "x-middleware-subrequest",
    // Next.js: an internal id added with the fix for x-middleware-subrequest
    "x-middleware-subrequest-id",
    // Next.js 13.5: marks the request as a call of the middleware
    "x-middleware-invoke",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-rewrite",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-redirect",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-next",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-override-headers",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-set-cookie",
    // Next.js: in its INTERNAL_HEADERS, which it does not accept from outside
    "x-middleware-skip",
    // React Router: the pre-rendered data put in the page (GHSA-cpj6-fhp6-mr6j)
    "x-react-router-prerender-data",
    // React Router: forces SPA mode, and an error a cache could store (GHSA-f46r-rw29-r322)
    "x-react-router-spa-mode",
}

/// The start of the names of the header families that [`is_known_name`] describes: every header whose name starts
/// with one is removed. `x-auth-`, `x-goog-` and `x-middleware-` are not here, because clients send `X-Auth-Token`,
/// `X-Goog-Api-Key` and `X-Middleware-Prefetch` themselves.
const KNOWN_PREFIXES: [&str; 30] = [
    // oauth2-proxy: the user, email address and groups, for nginx auth_request
    "x-auth-request-",
    // authentik's proxy provider: the username, groups, email address and others
    "x-authentik-",
    // Pomerium: a signed JWT about the user, and the host before a rewrite
    "x-pomerium-",
    // vouch-proxy: the user, and the identity provider's claims and tokens
    "x-vouch-",
    // Grafana's auth proxy and Tailscale's nginx-auth: the user
    "x-webauth-",
    // Cloudflare Access: a signed JWT about the user, and the email address
    "cf-access-",
    // Cloudflare mTLS: the client certificate and its fingerprint
    "cf-client-cert-",
    // Cloudflare's managed transform for mTLS: whether a client certificate was presented and verified, and its fields
    "cf-cert-",
    // Google IAP: the email address and id, unsigned
    "x-goog-authenticated-user-",
    // AWS ALB: the user's claims as a signed JWT, the subject and the access token
    "x-amzn-oidc-",
    // AWS Verified Access: the user's claims as a signed JWT
    "x-amzn-ava-",
    // AWS ALB: the client certificate and its fields
    "x-amzn-mtls-",
    // Azure App Service: the user's claims, and with a suffix the id, name and provider
    "x-ms-client-principal",
    // Azure App Service: the identity provider's tokens
    "x-ms-token-",
    // ASP.NET Core behind IIS: the pairing token, Windows user token and client certificate
    "ms-aspnetcore-",
    // Tailscale Serve: the login, display name, picture and app capabilities
    "tailscale-",
    // Kong: the id, custom id and username of the consumer
    "x-consumer-",
    // Kubernetes API server: further attributes of the user, from an authenticating proxy
    "x-remote-extra-",
    // Google App Engine: the user, whether they are an admin, cron requests and the client's address
    "x-appengine-",
    // AWS CloudFront: the client's address and port, location, TLS version and fingerprints
    "cloudfront-viewer-",
    // Azure Front Door: the client's address and the id of the Front Door
    "x-azure-",
    // Vercel: the client's address and location, the deployment and a signature
    "x-vercel-",
    // Netlify: the client's address and location, the account and the site
    "x-nf-",
    // ingress-nginx: the client certificate, its subject and whether it was verified
    "ssl-client-",
    // HAProxy's documented mTLS configuration and the OpenShift router: the client certificate's fields
    "x-ssl-client-",
    // Kong's mTLS plugin: the certificate's name and SAN (`-dn`, `-san`)
    "x-client-cert",
    // Envoy: the client's address, whether a request is internal, retries and the original path
    "x-envoy-",
    // Linkerd: where its proxy sends the request in ingress mode (`l5d-dst-override`)
    "l5d-",
    // Astro's Vercel adapter: the path to render, the locals and the middleware secret
    "x-astro-",
    // Next.js 13.5: the path, query, status and error to render
    "x-invoke-",
];

/// The headers that nauth sets after it has removed the client's, so a setting cannot remove them.
const SET_BY_NAUTH: [&str; 6] =
    ["host", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", JWT_HEADER, "traceparent"];

/// The entries of `upstream.allow_headers` or `upstream.block_headers`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Names {
    /// the entries that are whole names
    whole: Vec<HeaderName>,
    /// the entries that end in `*`, without it and in lower case: the start of the names of a family
    prefixes: Vec<String>,
}

impl Names {
    const fn new() -> Self {
        Self { whole: Vec::new(), prefixes: Vec::new() }
    }

    /// Reads the entries of `setting`. An entry is a header name, or the start of one and a `*` for every header
    /// whose name starts with it. The error says which entry is neither, or which entry `refuse` gave a reason for.
    ///
    /// # Arguments
    /// * `refuse` - takes an entry in lower case without its `*`, and whether it had one; returns why the setting
    ///   may not hold it
    fn parse(
        setting: &str,
        entries: &[String],
        refuse: impl Fn(&str, bool) -> Option<&'static str>,
    ) -> Result<Self, String> {
        let mut names = Self::new();
        for entry in entries {
            let (text, family) = entry.strip_suffix('*').map_or((entry.as_str(), false), |start| (start, true));
            // a header name may have a `*`, so one elsewhere would be read as part of the name
            let name = if text.contains('*') {
                Err("may have a * only at its end, as in x-acme-*")
            } else if family && text.is_empty() {
                Err("stands for every header")
            } else {
                HeaderName::from_bytes(text.as_bytes()).map_err(|_| "is not a header name")
            }
            .and_then(|name| refuse(name.as_str(), family).map_or(Ok(name), Err))
            .map_err(|why| format!("upstream.{setting} entry {entry:?} {why}"))?;
            if family {
                names.prefixes.push(name.as_str().to_string());
            } else {
                names.whole.push(name);
            }
        }
        Ok(names)
    }

    /// Whether an entry is this name, which is in lower case, or a family that the name is in.
    fn contains(&self, name: &str) -> bool {
        self.whole.iter().any(|whole| whole == name) || self.prefixes.iter().any(|prefix| name.starts_with(prefix))
    }

    /// The entries in lower case: the whole names, then the families with their `*`.
    fn list(&self) -> Vec<String> {
        let families = self.prefixes.iter().map(|prefix| format!("{prefix}*"));
        self.whole.iter().map(ToString::to_string).chain(families).collect()
    }
}

/// Which request headers nauth removes beyond those it always removes: `upstream.block_known_headers`,
/// `upstream.allow_headers` and `upstream.block_headers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// whether the headers of [`is_known_name`] and [`KNOWN_PREFIXES`] are removed
    known: bool,
    /// `upstream.allow_headers`: the known headers that are forwarded all the same
    allowed: Names,
    /// `upstream.block_headers`: the headers removed beside the known ones
    more: Names,
}

impl Blocked {
    /// What nauth removes with none of the settings: the known headers, and no others.
    pub const fn known() -> Self {
        Self { known: true, allowed: Names::new(), more: Names::new() }
    }

    /// Reads the three settings. An entry of `allow` or `more` is a header name, or the start of one and a `*`.
    /// `allow` takes only known headers, so it cannot forward a header nauth always removes, and `more` takes no
    /// whole name in `SET_BY_NAUTH`, which nauth would set again. The error names the entry.
    ///
    /// # Arguments
    /// * `known` - `upstream.block_known_headers`
    /// * `allow` - `upstream.allow_headers`
    /// * `more` - `upstream.block_headers`
    pub fn parse(known: bool, allow: &[String], more: &[String]) -> Result<Self, String> {
        let allowed = Names::parse("allow_headers", allow, |name, family| {
            let removed = if family { KNOWN_PREFIXES.iter().any(|p| name.starts_with(p)) } else { is_known(name) };
            (!removed).then_some("is not a header, or within a family of headers, that block_known_headers removes")
        })?;
        let more = Names::parse("block_headers", more, |name, family| {
            (!family && SET_BY_NAUTH.contains(&name)).then_some("is a header nauth sets itself, so it is always sent")
        })?;
        Ok(Self { known, allowed, more })
    }

    /// `upstream.block_known_headers`.
    pub fn known_blocked(&self) -> bool {
        self.known
    }

    /// `upstream.allow_headers` in lower case: the whole names, then the families with their `*`.
    pub fn allowed(&self) -> Vec<String> {
        self.allowed.list()
    }

    /// `upstream.block_headers` in lower case: the whole names, then the families with their `*`.
    pub fn more(&self) -> Vec<String> {
        self.more.list()
    }

    /// Whether a header of this name, in lower case, is removed. `upstream.block_headers` removes a name that
    /// `upstream.allow_headers` has too.
    fn removes(&self, name: &str) -> bool {
        (self.known && is_known(name) && !self.allowed.contains(name)) || self.more.contains(name)
    }

    /// Removes the blocked headers from a request.
    fn remove(&self, headers: &mut HeaderMap) {
        let found: Vec<HeaderName> = headers.keys().filter(|k| self.removes(k.as_str())).cloned().collect();
        for k in found {
            headers.remove(k);
        }
    }
}

/// Whether a header name, in lower case, is one of the known names or starts with one of [`KNOWN_PREFIXES`].
fn is_known(name: &str) -> bool {
    is_known_name(name) || KNOWN_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Hop-by-hop headers (RFC 9110 section 7.6.1), plus the proxy ones that have no business at an origin.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Removes the headers in [`HOP_BY_HOP`] and every header named in `Connection`.
fn remove_hop_by_hop(headers: &mut HeaderMap) {
    // headers named in Connection are hop-by-hop too
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for n in named {
        headers.remove(n);
    }
    for h in HOP_BY_HOP {
        headers.remove(h);
    }
}

/// Whether this is a WebSocket handshake: a GET over HTTP/1.1 with no body asking to upgrade to `websocket`.
/// HTTP/1.0 has no upgrade, and a client of that version could not use the connection after a 101.
///
/// Nothing else is upgraded. Any other `Upgrade` (`h2c` above all) is removed as a hop-by-hop header, because
/// after a 101 nauth only copies bytes: an upstream that switched to HTTP/2 would take any number of further
/// requests, for any path, that nauth never sees.
pub fn is_websocket_upgrade(method: &http::Method, version: http::Version, headers: &HeaderMap) -> bool {
    let wants = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let websocket = headers.get_all(header::UPGRADE).iter().count() == 1
        && headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let no_body = !headers.contains_key(header::TRANSFER_ENCODING)
        && headers.get(header::CONTENT_LENGTH).is_none_or(|v| v.as_bytes() == b"0");
    *method == http::Method::GET && version == http::Version::HTTP_11 && wants && websocket && no_body
}

/// Whether a cookie name is one of nauth's. Cookie names are case-sensitive and never decoded by browsers, but some
/// application frameworks lowercase or percent-decode them (`%5F_Host-nauth`), so this errs towards nauth's.
/// The name is bytes because a header value may hold bytes that are not ASCII, and those must not hide a name.
fn is_nauth_cookie(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name);
    let decoded = percent_encoding::percent_decode_str(name.trim().trim_matches('"')).decode_utf8_lossy();
    decoded.as_bytes().get(..COOKIE_NAME.len()).is_some_and(|start| start.eq_ignore_ascii_case(COOKIE_NAME.as_bytes()))
}

/// Whether a browser would store a `Set-Cookie` value under one of nauth's names. The name is what precedes the
/// first `=` of the part before the first `;`. With an empty name (`=__Host-nauth=x`) older browsers send the
/// value back as the whole pair, so the value is checked in its place.
fn sets_nauth_cookie(value: &[u8]) -> bool {
    let pair = value.split(|b| *b == b';').next().unwrap_or_default();
    let mut parts = pair.splitn(2, |b| *b == b'=');
    let name = parts.next().unwrap_or_default();
    if name.trim_ascii().is_empty() { is_nauth_cookie(parts.next().unwrap_or_default()) } else { is_nauth_cookie(name) }
}

/// Removes nauth's cookies from `Cookie`, keeping every other pair as it was.
pub fn strip_session_cookie(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::COOKIE);
    let mut kept: Vec<&[u8]> = Vec::new();
    for v in &values {
        // split as bytes: a cookie with a byte that is not ASCII neither hides nauth's nor costs the other cookies
        for pair in v.as_bytes().split(|b| *b == b';') {
            // the session and the sign-in state: every cookie nauth sets starts with this. Parsers that follow
            // RFC 2109 (Java's legacy one) also split on ',', so a pair is dropped if any part of it is nauth's.
            let nauths =
                pair.split(|b| *b == b',').any(|p| is_nauth_cookie(p.split(|b| *b == b'=').next().unwrap_or_default()));
            let pair = pair.trim_ascii();
            if !nauths && !pair.is_empty() {
                kept.push(pair);
            }
        }
    }
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
    {
        headers.insert(header::COOKIE, v);
    }
}

/// The value of nauth's session cookie, if one was sent. Two values is treated as none (and as tampering).
pub fn session_cookie(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let mut found = None;
    for v in headers.get_all(header::COOKIE) {
        for (name, value) in cookie_pairs(v) {
            if name == COOKIE_NAME.as_bytes() {
                if found.is_some() {
                    return None;
                }
                found = Some(match String::from_utf8_lossy(value) {
                    Cow::Borrowed(v) => Cow::Borrowed(v.trim_matches('"')),
                    Cow::Owned(v) => Cow::Owned(v.trim_matches('"').to_string()),
                });
            }
        }
    }
    found
}

/// The `name=value` pairs of one `Cookie` header value, each side trimmed of ASCII whitespace. The value is split
/// as bytes, so a cookie with a byte that is not ASCII does not hide the pairs beside it.
pub fn cookie_pairs(value: &HeaderValue) -> impl Iterator<Item = (&[u8], &[u8])> {
    value.as_bytes().split(|b| *b == b';').filter_map(|pair| {
        let i = pair.iter().position(|b| *b == b'=')?;
        Some((pair[..i].trim_ascii(), pair[i + 1..].trim_ascii()))
    })
}

pub struct Forwarding<'a> {
    pub proto: &'a str,
    pub host: &'a str,
    pub peer: SocketAddr,
    /// `upstream.behind_proxy`: `peer` is that proxy, and one of its headers has the client's address
    pub behind: Option<BehindProxy>,
    pub jwt: Option<&'a str>,
    pub traceparent: Option<&'a str>,
    /// keep `Connection: upgrade` and `Upgrade: websocket` for a WebSocket handshake
    pub websocket: bool,
    /// the headers that the configuration removes
    pub blocked: &'a Blocked,
}

/// Whether a header name has only letters, digits and hyphens, so that no upstream reads it as another name.
fn is_plain(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Rewrites a client's request headers for the upstream.
///
/// Removes hop-by-hop headers, `Authorization`, `Expect`, `Proxy`, nauth's cookies, and the headers only nauth or a
/// proxy sets: `Forwarded`, `X-Forwarded-*`, the identity header, `traceparent`, `tracestate`, those in `OVERRIDES`
/// and any name with a character other than a letter, a digit or `-`. Removes what `f.blocked` names, see [`Blocked`].
/// Then sets `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For`, and the identity JWT and `traceparent`
/// when `f` has them. `X-Forwarded-For` is one address: the one that `f.behind` gives, or else `f.peer`.
pub fn to_upstream(headers: &mut HeaderMap, f: &Forwarding<'_>) {
    // read before any header is removed
    let client = f.behind.and_then(|proxy| proxy.client(headers));
    remove_hop_by_hop(headers);
    // may hold a nauth key the upstream must never see
    headers.remove(header::AUTHORIZATION);
    // nauth has asked the client for the body itself
    headers.remove(header::EXPECT);
    // CGI passes it on as HTTP_PROXY, which many HTTP clients take as the proxy to use ("httpoxy")
    headers.remove("proxy");
    // only nauth sets these
    headers.remove(JWT_HEADER);
    headers.remove("traceparent");
    headers.remove("tracestate");
    // trust no forwarding header, whoever sent it
    let forwarded: Vec<HeaderName> =
        headers.keys().filter(|k| k.as_str().starts_with("x-forwarded-")).cloned().collect();
    for k in forwarded {
        headers.remove(k);
    }
    headers.remove(header::FORWARDED);
    for h in OVERRIDES {
        headers.remove(h);
    }
    // CGI, WSGI, PHP and others turn `-` into `_`, and PHP turns `.` into `_` too, so `X_Forwarded_For` or
    // `Remote.User` would reach the application as the header nauth removed. nginx drops these names by default too.
    let aliases: Vec<HeaderName> = headers.keys().filter(|k| !is_plain(k.as_str())).cloned().collect();
    for k in aliases {
        headers.remove(k);
    }
    f.blocked.remove(headers);
    if f.behind == Some(BehindProxy::Cloudflare) && client.is_none() {
        // two of them, or no address: the application would not read the address that nauth sends
        headers.remove("cf-connecting-ip");
    }
    strip_session_cookie(headers);

    if let Ok(v) = HeaderValue::from_str(f.proto) {
        headers.insert("x-forwarded-proto", v);
    }
    if let Ok(v) = HeaderValue::from_str(f.host) {
        headers.insert("x-forwarded-host", v);
    }
    if let Ok(v) = HeaderValue::try_from(client.unwrap_or(f.peer.ip()).to_string()) {
        headers.insert("x-forwarded-for", v);
    }
    if let Some(jwt) = f.jwt
        && let Ok(v) = HeaderValue::from_str(jwt)
    {
        headers.insert(JWT_HEADER, v);
    }
    if let Some(tp) = f.traceparent
        && let Ok(v) = HeaderValue::from_str(tp)
    {
        headers.insert("traceparent", v);
    }
    if f.websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

/// Rewrites the upstream's response headers for the client: removes hop-by-hop headers and any `Set-Cookie`
/// whose name is one of nauth's. With `websocket`, sets `Connection: upgrade` and `Upgrade: websocket` for the 101.
pub fn to_client(headers: &mut HeaderMap, websocket: bool) {
    remove_hop_by_hop(headers);
    if websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    // the upstream may not set nauth's cookie (that would let it fix a session)
    let cookies: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().cloned().collect();
    if !cookies.is_empty() {
        headers.remove(header::SET_COOKIE);
        for c in cookies {
            if !sets_nauth_cookie(c.as_bytes()) {
                headers.append(header::SET_COOKIE, c);
            }
        }
    }
}

/// One form-encoded name or value, decoded: `+` is a space, then the percent escapes, with invalid UTF-8 replaced.
/// Borrows `s` when it has neither.
fn form_decode(s: &str) -> Cow<'_, str> {
    if s.contains('+') {
        Cow::Owned(percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().into_owned())
    } else {
        percent_encoding::percent_decode_str(s).decode_utf8_lossy()
    }
}

/// Removes every `auth` parameter from a raw query. Each pair that is kept is unchanged, and empty pairs (`a&&b`,
/// a trailing `&`) are dropped. Returns the new query (`None` when empty) and the `auth` values found.
/// The query is borrowed when no pair was dropped.
pub fn split_auth_param(query: Option<&str>) -> (Option<Cow<'_, str>>, Vec<String>) {
    let Some(q) = query else {
        return (None, Vec::new());
    };
    let mut kept = Vec::new();
    let mut found = Vec::new();
    for pair in q.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if form_decode(name) == "auth" {
            found.push(form_decode(value).into_owned());
        } else if pair.contains(';')
            && pair.split(';').any(|p| form_decode(p.split('=').next().unwrap_or("")) == "auth")
        {
            // Rack and older Python split a query on ';' too, which would make this an `auth` parameter the
            // upstream sees. It is dropped, and counts as a credential that is not valid.
            found.push(String::new());
        } else if !pair.is_empty() {
            kept.push(pair);
        }
    }
    let q = if kept.is_empty() {
        None
    } else if kept.len() == q.split('&').count() {
        Some(Cow::Borrowed(q))
    } else {
        Some(Cow::Owned(kept.join("&")))
    };
    (q, found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        m
    }

    fn fwd<'a>() -> Forwarding<'a> {
        Forwarding {
            proto: "https",
            host: "app.example.com",
            peer: "10.0.0.1:5555".parse().unwrap(),
            behind: None,
            jwt: Some("jwt.value.here"),
            traceparent: Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
            websocket: false,
            blocked: &KNOWN_ONLY,
        }
    }

    static KNOWN_ONLY: Blocked = Blocked::known();

    /// The headers of other proxies, platforms and frameworks are removed unless `upstream.block_known_headers` is
    /// off, and a name that only looks like one of them stays.
    #[test]
    fn known_headers_removed() {
        let family: Vec<String> = KNOWN_PREFIXES.iter().flat_map(|p| [format!("{p}x"), (*p).to_string()]).collect();
        let names: Vec<&str> = KNOWN.iter().copied().chain(family.iter().map(String::as_str)).collect();
        let kept = [
            "x-auth-token",
            "x-auth-request",
            "x-access-token",
            "x-goog-api-key",
            "x-goog-authenticated-user",
            "x-amzn-trace-id",
            "x-ms-request-id",
            "x-middleware-prefetch",
            "x-nextjs-data",
            "x-user-agent",
            "remote-user-agent",
            "cf-ray",
            "tailscale",
            "x-client-version",
            "user-agent",
        ];
        let sent = || {
            let mut m = HeaderMap::new();
            for n in names.iter().chain(&kept) {
                m.insert(HeaderName::from_bytes(n.as_bytes()).unwrap(), HeaderValue::from_static("the client's"));
            }
            m
        };
        let mut m = sent();
        to_upstream(&mut m, &fwd());
        for n in &names {
            assert!(m.get(*n).is_none(), "{n}");
        }
        for n in kept {
            assert_eq!(m.get(n).unwrap(), "the client's", "{n}");
        }

        let off = Blocked::parse(false, &[], &[]).unwrap();
        let mut m = sent();
        to_upstream(&mut m, &Forwarding { blocked: &off, ..fwd() });
        for n in names.iter().chain(&kept) {
            assert_eq!(m.get(*n).unwrap(), "the client's", "{n}");
        }
        // what nauth always removes does not depend on the setting
        let mut m = h(&[("x-real-ip", "6.6.6.6"), ("x-forwarded-user", "admin"), ("remote_user", "admin")]);
        to_upstream(&mut m, &Forwarding { blocked: &off, ..fwd() });
        assert!(m.get("x-real-ip").is_none() && m.get("x-forwarded-user").is_none() && m.get("remote_user").is_none());
    }

    /// `upstream.block_headers` names whole headers, or a family with a `*` at the end, in any letter case, and
    /// works with the known headers off.
    #[test]
    fn more_headers_removed() {
        let more = ["X-Tenant", "x-debug-user", "X-Acme-*", "x-gw*"].map(String::from);
        for known in [true, false] {
            let blocked = Blocked::parse(known, &[], &more).unwrap();
            assert_eq!(blocked.more(), ["x-tenant", "x-debug-user", "x-acme-*", "x-gw*"]);
            assert_eq!(blocked.known_blocked(), known);
            let gone = ["x-tenant", "X-Debug-User", "x-acme-user", "X-Acme-", "x-gw", "x-gwy-id"];
            let kept = ["x-tenant-id", "x-acme", "x-g", "ax-acme-user"];
            let mut m = HeaderMap::new();
            for n in gone.iter().chain(&kept).chain(&["remote-user"]) {
                m.insert(HeaderName::from_bytes(n.as_bytes()).unwrap(), HeaderValue::from_static("1"));
            }
            to_upstream(&mut m, &Forwarding { blocked: &blocked, ..fwd() });
            for n in gone {
                assert!(m.get(n).is_none(), "{n} with {known}");
            }
            for n in kept {
                assert!(m.get(n).is_some(), "{n} with {known}");
            }
            assert_eq!(m.contains_key("remote-user"), !known);
        }
        assert_eq!(Blocked::parse(true, &[], &[]).unwrap(), Blocked::known());
        assert_eq!(Blocked::known().more(), Vec::<String>::new());
        assert_eq!(Blocked::known().allowed(), Vec::<String>::new());
        for (bad, why) in [
            ("x tenant", "is not a header name"),
            ("", "is not a header name"),
            ("x tenant*", "is not a header name"),
            ("x-*-id", "may have a * only at its end, as in x-acme-*"),
            ("x-app-**", "may have a * only at its end, as in x-acme-*"),
            ("*", "stands for every header"),
        ] {
            for (setting, parsed) in [
                ("allow_headers", Blocked::parse(true, &[bad.to_string()], &[])),
                ("block_headers", Blocked::parse(true, &[], &[bad.to_string()])),
            ] {
                assert_eq!(parsed.unwrap_err(), format!("upstream.{setting} entry {bad:?} {why}"));
            }
        }
    }

    /// `upstream.block_headers` refuses a whole name that nauth sets after the removal, which it could not remove.
    #[test]
    fn headers_nauth_sets_are_not_blocked() {
        for name in SET_BY_NAUTH.iter().copied().chain(["Host", "X-Forwarded-For"]) {
            let e = Blocked::parse(true, &[], &[name.to_string()]).unwrap_err();
            assert_eq!(
                e,
                format!("upstream.block_headers entry {name:?} is a header nauth sets itself, so it is always sent")
            );
        }
        // a family may cover one of them, and a name beside them is an ordinary one
        let blocked = Blocked::parse(true, &[], &["x-forwarded-*", "x-forwarded-port", "trace*"].map(String::from));
        let mut m = h(&[("x-forwarded-for", "6.6.6.6"), ("traceparent", "forged"), ("trace-id", "1")]);
        to_upstream(&mut m, &Forwarding { blocked: &blocked.unwrap(), ..fwd() });
        assert_eq!(m.get("x-forwarded-for").unwrap(), "10.0.0.1");
        assert_eq!(m.get("traceparent").unwrap(), fwd().traceparent.unwrap());
        assert!(m.get("trace-id").is_none());
    }

    /// `upstream.allow_headers` forwards the known headers it names and no others, in any letter case, and
    /// `upstream.block_headers` removes a name that both have.
    #[test]
    fn allowed_headers_forwarded() {
        let allow = ["CF-Visitor", "cf-access-*", "X-Ms-Client-Principal*", "cf-connecting-ip"].map(String::from);
        let more = ["cf-access-authenticated-user-email", "x-tenant"].map(String::from);
        let blocked = Blocked::parse(true, &allow, &more).unwrap();
        assert_eq!(blocked.allowed(), ["cf-visitor", "cf-connecting-ip", "cf-access-*", "x-ms-client-principal*"]);
        let kept = ["cf-visitor", "cf-access-jwt-assertion", "x-ms-client-principal", "x-ms-client-principal-id"];
        let kept = kept.into_iter().chain(["cf-connecting-ip", "x-kept"]);
        let gone =
            ["cf-access-authenticated-user-email", "x-tenant", "cf-ipcountry", "cf-worker", "cf-client-cert-sha256"];
        let gone = gone.into_iter().chain(["true-client-ip", "x-ms-token-aad-id-token", "remote-user", "x-real-ip"]);
        let mut m = HeaderMap::new();
        for n in kept.clone().chain(gone.clone()) {
            m.insert(HeaderName::from_bytes(n.as_bytes()).unwrap(), HeaderValue::from_static("1"));
        }
        to_upstream(&mut m, &Forwarding { blocked: &blocked, ..fwd() });
        for n in kept {
            assert!(m.get(n).is_some(), "{n}");
        }
        for n in gone {
            assert!(m.get(n).is_none(), "{n}");
        }
        // with the known headers forwarded the entries change nothing, and are checked all the same
        assert_eq!(Blocked::parse(false, &allow, &[]).unwrap().allowed(), blocked.allowed());
        let why = "is not a header, or within a family of headers, that block_known_headers removes";
        let always = ["x-real-ip", "x-forwarded-for", "X-Forwarded-*", "x-http-method-override", "authorization"];
        // `cf-*` and `x-middleware-*` cover headers that are not known, and `x-tenant` is no known header
        for bad in always.into_iter().chain([JWT_HEADER, "cookie", "host", "cf-*", "x-middleware-*", "x-tenant", "x*"])
        {
            for known in [true, false] {
                let e = Blocked::parse(known, &[bad.to_string()], &[]).unwrap_err();
                assert_eq!(e, format!("upstream.allow_headers entry {bad:?} {why}"));
            }
        }
    }

    /// `docs.md` lists every known header, a family as its prefix and a `*`.
    #[test]
    fn docs_list_the_known_headers() {
        let docs = include_str!("../docs.md");
        let listed: Vec<&str> = docs
            .split("<!-- known headers -->")
            .nth(1)
            .and_then(|rest| rest.split("```").nth(1))
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        let known: Vec<String> =
            KNOWN.iter().map(ToString::to_string).chain(KNOWN_PREFIXES.iter().map(|p| format!("{p}*"))).collect();
        for name in &known {
            assert!(listed.contains(&name.as_str()), "docs.md does not list {name}");
        }
        for name in &listed[1..] {
            assert!(known.iter().any(|k| k == name), "docs.md lists {name}, which nauth does not remove");
        }
    }

    #[test]
    fn strips_and_sets() {
        let mut m = h(&[
            ("authorization", "Bearer nauth_token_x"),
            ("nauth-jwt-assertion", "forged"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-host", "evil.com"),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-prefix", "/x"),
            ("forwarded", "for=1.2.3.4"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "hop"),
            ("keep-alive", "timeout=5"),
            ("te", "trailers"),
            ("traceparent", "00-11111111111111111111111111111111-2222222222222222-01"),
            ("cookie", "a=1; __Host-nauth=nauth_session_x; b=2"),
            ("accept", "text/html"),
            ("x_forwarded_for", "6.6.6.6"),
            ("nauth_jwt_assertion", "forged"),
            ("x.forwarded.for", "6.6.6.6"),
            ("nauth.jwt-assertion", "forged"),
            ("remote.user", "admin"),
            ("remote~user", "admin"),
            ("x-original-url", "/admin"),
            ("x-http-method-override", "DELETE"),
            ("x-real-ip", "6.6.6.6"),
        ]);
        to_upstream(&mut m, &fwd());
        for gone in [
            "x_forwarded_for",
            "nauth_jwt_assertion",
            "x.forwarded.for",
            "nauth.jwt-assertion",
            "remote.user",
            "remote~user",
            "x-original-url",
            "x-http-method-override",
            "x-real-ip",
        ] {
            assert!(m.get(gone).is_none(), "{gone}");
        }
        assert!(m.get("authorization").is_none());
        assert_eq!(m.get("nauth-jwt-assertion").unwrap(), "jwt.value.here");
        assert_eq!(m.get("x-forwarded-for").unwrap(), "10.0.0.1");
        assert_eq!(m.get("x-forwarded-host").unwrap(), "app.example.com");
        assert_eq!(m.get("x-forwarded-proto").unwrap(), "https");
        assert!(m.get("x-forwarded-prefix").is_none());
        assert!(m.get("forwarded").is_none());
        assert!(m.get("connection").is_none());
        assert!(m.get("x-secret").is_none());
        assert!(m.get("keep-alive").is_none());
        assert!(m.get("te").is_none());
        assert_eq!(m.get("traceparent").unwrap(), "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01");
        assert_eq!(m.get("cookie").unwrap(), "a=1; b=2");
        assert_eq!(m.get("accept").unwrap(), "text/html");
    }

    #[test]
    fn no_jwt_no_header() {
        let mut m = h(&[("nauth-jwt-assertion", "forged")]);
        let mut f = fwd();
        f.jwt = None;
        f.traceparent = None;
        to_upstream(&mut m, &f);
        assert!(m.get("nauth-jwt-assertion").is_none());
        assert!(m.get("traceparent").is_none());
    }

    #[test]
    fn cookie_only_session_removed_entirely() {
        let mut m = h(&[("cookie", "__Host-nauth=abc")]);
        strip_session_cookie(&mut m);
        assert!(m.get("cookie").is_none());
        let mut m = h(&[("cookie", "x=1"), ("cookie", "__Host-nauth=abc; __Host-nauth-signin=s")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1");
        // RFC 2109 parsers split on ',' as well
        let mut m = h(&[("cookie", "x=1; a=b,__Host-nauth=abc; y=2")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1; y=2");
        // frameworks that lowercase or percent-decode cookie names would read these as nauth's
        let mut m = h(&[("cookie", "x=1; %5F_Host-nauth=abc; __host-NAUTH=d; y=2")]);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap(), "x=1; y=2");
    }

    #[test]
    fn session_cookie_read() {
        assert_eq!(session_cookie(&h(&[("cookie", "a=1; __Host-nauth=abc")])).as_deref(), Some("abc"));
        assert_eq!(session_cookie(&h(&[("cookie", "a=1")])), None);
        assert_eq!(session_cookie(&h(&[("cookie", "__Host-nauth=a; __Host-nauth=b")])), None);
        assert_eq!(session_cookie(&h(&[("cookie", "x__Host-nauth=a")])), None);
    }

    const V11: http::Version = http::Version::HTTP_11;

    #[test]
    fn websocket_kept() {
        let get = http::Method::GET;
        let mut m = h(&[("connection", "Upgrade"), ("upgrade", "WebSocket")]);
        assert!(is_websocket_upgrade(&get, V11, &m));
        for other in [http::Version::HTTP_10, http::Version::HTTP_09, http::Version::HTTP_2, http::Version::HTTP_3] {
            assert!(!is_websocket_upgrade(&get, other, &m), "{other:?}");
        }
        let mut f = fwd();
        f.websocket = true;
        to_upstream(&mut m, &f);
        assert_eq!(m.get("connection").unwrap(), "upgrade");
        assert_eq!(m.get("upgrade").unwrap(), "websocket");
        assert!(!is_websocket_upgrade(&get, V11, &h(&[("upgrade", "websocket")])), "no Connection: upgrade");
    }

    #[test]
    fn only_websocket_upgrades() {
        let get = http::Method::GET;
        let up = |extra: &[(&str, &str)]| {
            let mut pairs = vec![("connection", "upgrade")];
            pairs.extend_from_slice(extra);
            h(&pairs)
        };
        assert!(!is_websocket_upgrade(&get, V11, &up(&[("upgrade", "h2c")])));
        assert!(!is_websocket_upgrade(&get, V11, &up(&[("upgrade", "websocket, h2c")])));
        assert!(!is_websocket_upgrade(&get, V11, &up(&[("upgrade", "websocket"), ("upgrade", "h2c")])));
        assert!(!is_websocket_upgrade(&http::Method::POST, V11, &up(&[("upgrade", "websocket")])));
        assert!(!is_websocket_upgrade(&get, V11, &up(&[("upgrade", "websocket"), ("content-length", "5")])));
        assert!(!is_websocket_upgrade(&get, V11, &up(&[("upgrade", "websocket"), ("transfer-encoding", "chunked")])));
        assert!(is_websocket_upgrade(&get, V11, &up(&[("upgrade", "websocket"), ("content-length", "0")])));
        // anything else is a plain request: Connection and Upgrade go as hop-by-hop headers
        let mut m = up(&[("upgrade", "h2c"), ("http2-settings", "AAMAAABkAAQAAP__")]);
        m.insert(header::CONNECTION, HeaderValue::from_static("Upgrade, HTTP2-Settings"));
        to_upstream(&mut m, &fwd());
        assert!(m.get("upgrade").is_none());
        assert!(m.get("http2-settings").is_none());
    }

    #[test]
    fn response_cookie_filtered() {
        let mut m = h(&[
            ("set-cookie", "__Host-nauth=fixated; Path=/"),
            ("set-cookie", "__Host-nauth-signin=x; Path=/"),
            ("set-cookie", "__host-NAUTH=x; Path=/"),
            ("set-cookie", "app=1"),
            ("connection", "close"),
            ("transfer-encoding", "chunked"),
        ]);
        to_client(&mut m, false);
        let cookies: Vec<_> = m.get_all("set-cookie").iter().collect();
        assert_eq!(cookies, vec!["app=1"]);
        assert!(m.get("connection").is_none());
        assert!(m.get("transfer-encoding").is_none());
    }

    #[test]
    fn auth_param() {
        assert_eq!(split_auth_param(None), (None, vec![]));
        assert_eq!(split_auth_param(Some("auth=k")), (None, vec!["k".to_string()]));
        assert_eq!(split_auth_param(Some("a=1&auth=k&b=%20x")), (Some("a=1&b=%20x".into()), vec!["k".to_string()]));
        assert_eq!(split_auth_param(Some("au%74h=k")).1, vec!["k".to_string()], "encoded name still counts");
        // an `auth` parameter to parsers that split on ';' is removed, and is not a usable credential
        assert_eq!(split_auth_param(Some("a=1&x=1;auth=k")), (Some("a=1".into()), vec![String::new()]));
        assert_eq!(split_auth_param(Some("a=1;b=2")), (Some("a=1;b=2".into()), vec![]));
        assert_eq!(split_auth_param(Some("auth=a&auth=b")).1.len(), 2);
        assert_eq!(split_auth_param(Some("authx=1&xauth=2")), (Some("authx=1&xauth=2".into()), vec![]));
    }

    /// A header map with one value given as bytes, for values that are not ASCII.
    fn hb(name: &'static str, value: &[u8]) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.append(name, HeaderValue::from_bytes(value).unwrap());
        m
    }

    #[test]
    fn set_cookie_filter_reads_bytes() {
        let nauths: [&[u8]; 8] = [
            b"__Host-nauth=fixated; Path=/; Secure",
            // a byte that is not ASCII anywhere in the line must not let it through
            b"__Host-nauth=fixated; Path=/; Secure; x=\xff",
            b"__Host-nauth=\xc3\xa9",
            b"__Host-nauth\xff=x",
            b"__Host-nauth-signin=s",
            b"__Host-nauth",
            // no name: older browsers send the value back as the whole pair
            b"=__Host-nauth=x",
            b" = __Host-nauth=x; Path=/",
        ];
        for value in nauths {
            let mut m = hb("set-cookie", value);
            to_client(&mut m, false);
            assert!(m.get("set-cookie").is_none(), "{:?}", String::from_utf8_lossy(value));
        }
        let kept: [&[u8]; 5] =
            [b"app=1; x=\xff", b"=plain", b"a=__Host-nauth=x", b"x__Host-nauth=1", b"a=1; __Host-nauth=x"];
        for value in kept {
            let mut m = hb("set-cookie", value);
            to_client(&mut m, false);
            assert_eq!(m.get("set-cookie").unwrap().as_bytes(), value);
        }
    }

    #[test]
    fn cookies_that_are_not_ascii() {
        // such a cookie beside nauth's neither hides the session nor costs the application its other cookies
        let mut m = hb("cookie", b"lang=\xc3\xa9; __Host-nauth=abc; b=2");
        assert_eq!(session_cookie(&m).as_deref(), Some("abc"));
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap().as_bytes(), b"lang=\xc3\xa9; b=2");
        // and one in the name of nauth's cookie does not get it past the filter
        let mut m = hb("cookie", b"__Host-nauth\xff=abc; a=\xff");
        assert_eq!(session_cookie(&m), None);
        strip_session_cookie(&mut m);
        assert_eq!(m.get("cookie").unwrap().as_bytes(), b"a=\xff");
        // two session cookies are still none, whatever is beside them
        assert_eq!(session_cookie(&hb("cookie", b"__Host-nauth=a; x=\xff; __Host-nauth=b")), None);
    }

    #[test]
    fn cookie_pairs_split() {
        let v = HeaderValue::from_bytes(b" a=1 ;b = 2=3; novalue; =x; c=\xff").unwrap();
        let pairs: Vec<(&[u8], &[u8])> = cookie_pairs(&v).collect();
        let want: [(&[u8], &[u8]); 4] = [(b"a", b"1"), (b"b", b"2=3"), (b"", b"x"), (b"c", b"\xff")];
        assert_eq!(pairs, want);
    }

    #[test]
    fn host_and_client_address_headers_removed() {
        let names = [
            "x-forwarded",
            "forwarded-for",
            "client-ip",
            "x-cluster-client-ip",
            "cf-connecting-ip",
            "fastly-client-ip",
            "x-originating-ip",
            "x-remote-ip",
            "x-remote-addr",
            "x-host",
            "x-original-host",
            "x-http-host-override",
            "x-rewrite-url",
            "x-original-uri",
            "x-original-method",
            "x-http-method",
            "x-method-override",
            "x-client-ip",
            "true-client-ip",
            "proxy-authorization",
        ];
        let mut m = HeaderMap::new();
        for n in names {
            m.insert(n, HeaderValue::from_static("6.6.6.6"));
        }
        m.insert("x-custom", HeaderValue::from_static("kept"));
        to_upstream(&mut m, &fwd());
        for n in names {
            assert!(m.get(n).is_none(), "{n}");
        }
        assert_eq!(m.get("x-custom").unwrap(), "kept");
    }

    #[test]
    fn proxy_authenticate_not_passed_to_the_client() {
        let mut m = h(&[("proxy-authenticate", "Basic"), ("www-authenticate", "Basic")]);
        to_client(&mut m, false);
        assert!(m.get("proxy-authenticate").is_none());
        assert!(m.get("www-authenticate").is_some());
    }
}
