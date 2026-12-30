# Deployment

Before deploying, set at least these:

- `site.url`, the public `https` address of the site. nauth answers no request for another host.
- `store.url`, an `s3://`, `gs://` or `az://` store, or a directory on a disk that outlives the container.
- `NAUTH_SECRET`, in the environment.
  Keep a copy: [losing it](configuration.md#losing-nauth_secret) ends every session and deletes every token and admin.

nauth serves plain HTTP, so terminate TLS in front of it.

## Docker

To run nauth and the application in one container, add nauth to the application's image:

```dockerfile title="Dockerfile"
FROM ghcr.io/astral-sh/uv:python3.14-trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN uv pip install --system nauth
WORKDIR /app
COPY server.py nauth.toml ./
CMD ["nauth", "serve"]
```

The command reads `nauth.toml` from `/app`, and starts the application that `[upstream] command` names.
Pass `NAUTH_SECRET` and the other secrets when the container starts, and do not put them in the image.
If the platform sets `PORT`, nauth listens on that port.

To run nauth in a container of its own, give it the application's address as `[upstream] url`, and see
[`examples/docker-proxy/Dockerfile`](https://github.com/samuelcolvin/nauth/blob/main/examples/docker-proxy/Dockerfile).
Let only nauth reach the application's port.

Create the first admin inside the container, as [The admin key](administration.md#the-admin-key) shows.

## Running the application

With `command`, nauth starts `processes` copies, each with `PORT` set to a free loopback port, and sends requests to
them in turn.
A copy that exits is restarted, with a longer delay each time it keeps failing. nauth picks the port, closes it and
passes the number on, and takes the copy as ready once anything accepts a connection there.
So another process on the machine that binds the port first receives the requests, with their identity JWTs, until the
copy exits because it cannot bind: run nauth with a `command` only where every local process is trusted.
The copies get nauth's environment without its `NAUTH_*` variables, which hold every secret nauth uses.
That keeps the secrets out of the application's logs and error pages, but not from an application an attacker has taken
over: it runs as the same operating-system user, so it can read nauth's environment and use whatever the machine's cloud
identity can.
Run an application you do not trust as another user or in another container, and give nauth its `url`.
On `SIGTERM` nauth stops accepting, waits up to 30 seconds for requests in flight, sends `SIGTERM` to the copies and
kills any still running after 10 seconds.

## The store

At start, `nauth serve` and `nauth check` test that the store enforces conditional writes, and refuse to run if it does
not.
GCS through its S3-compatible API ignores them, so use a `gs://` URL for GCS.
A `file://` store is for one instance. nauth and its commands lock the file `.lock` in the directory while they update
or delete a record, so the file system must support file locks. nauth creates the directory, if it does not exist, with
mode `0700`.

nauth keeps the records it uses in memory for `lifetimes.cache`.
After that, the next request that needs one makes nauth list the store, once for all the records in memory, and read
again only the records that changed.
Without requests nauth sends the store nothing, apart from a sweep.
A listing takes one request for each 1,000 objects.
With more than 5,000 objects, or when a listing would take as many requests as there are records in use, nauth reads
each record in use again instead.

Once a day one of the instances sweeps the store: it deletes expired tokens and links, OAuth grants in which every key
is used or expired, apps that registered themselves and are no longer used, signing keys that were rotated out, and what
earlier versions of nauth left in the store.
An expired credential is refused whether or not it has been swept.

## Certificates

nauth verifies outbound TLS with the operating system's certificates.
In a minimal container image, install `ca-certificates`, as
[`examples/docker-proxy/Dockerfile`](https://github.com/samuelcolvin/nauth/blob/main/examples/docker-proxy/Dockerfile)
does.

## Rate limits

nauth has no rate limits: put them in the load balancer or CDN, which sees the client's address.
Let it limit connections per client too: nauth closes an idle HTTP/1 connection after `limits.header_timeout` (10 s),
but an idle HTTP/2 connection whose client answers pings stays open.
The number of clients that dynamic registration may create is capped at 10,000 (`registered_clients` under `[limits]`),
and a registered client that gets no token within a day is deleted.

At most `limits.concurrency` requests (1000) are in flight at once, and further ones get a 503.
A request counts until the last part of its response body is ready to send, and an open WebSocket counts until it
closes.
A request to one of nauth's own endpoints may have a body of at most 64 KiB, which must arrive within
`limits.header_timeout`; the admin API checks who is calling before it reads the body. nauth does not time out a client
that reads a response from the application slowly or not at all: that request counts until the connection closes, so let
the load balancer limit it.

## Behind another proxy

Behind a CDN or a load balancer every connection comes from that proxy, so `X-Forwarded-For` would have the proxy's
address for every client.
`behind_proxy` under `[upstream]` names the header that has the client's address, and is off by default:

```toml
[upstream]
behind_proxy = "cloudflare"
```

```toml
[upstream]
behind_proxy = "x-forwarded-for"
proxy_addresses = ["10.0.0.0/8"]       # where the load balancer connects from: addresses and ranges
```

- `"cloudflare"` takes the address from `CF-Connecting-IP`, and forwards `CF-Connecting-IP` and `CF-Visitor`, which
  Cloudflare sets on every request.
  The other headers of Cloudflare are still removed by default, because they depend on a setting there.
  Once `CF-IPCountry` is turned on in Cloudflare, for example, `allow_headers = ["cf-ipcountry"]` forwards it.
- `"gcp-application-lb"` takes the address before the last in `X-Forwarded-For`, because Google Cloud's Application Load
  Balancers, external and internal, add the client's address and then their own.
  `proxy_addresses` needs the ranges that Google
  [documents](https://docs.cloud.google.com/load-balancing/docs/firewall-rules) for the kind of load balancer.
  For a global external one that connects over IPv4 they are `35.191.0.0/16` and `130.211.0.0/22`, and for a regional or
  internal one your proxy-only subnet.
  Health checks of a regional or internal one can come from `35.191.0.0/16` too, and get a 403 if it is not listed.
- `"x-forwarded-for"` takes the last address in `X-Forwarded-For`.
  Use it for a proxy that adds the client's address at the end of the header or replaces the header with it, such as an
  AWS Application Load Balancer with its default settings.
  Do not use it with that load balancer's `routing.http.xff_header_processing.mode` set to `preserve`, which passes on
  what the client sent.
  With two proxies in front, the last address is that of the first proxy.

A client can send addresses in `X-Forwarded-For` too, which come before those that the proxy adds.

The application gets that one address in `X-Forwarded-For`.
It gets the address of the connection instead if the header is missing or its value is not an address, if
`CF-Connecting-IP` is there twice, or if, with `"gcp-application-lb"`, the last line of the header does not end with two
addresses.
With `"cloudflare"` nauth then also removes `CF-Connecting-IP`.

With `behind_proxy` nauth answers only the proxy.
A connection from any address but those in `proxy_addresses`, or Cloudflare's ranges when that is not set, gets a 403.
So nobody can send these headers to nauth directly, or go around the proxy's firewall and rate limits.
The one exception is a `GET` of the JWKS from this machine, which the application that nauth runs needs.
The refused address is in nauth's trace.
Two kinds of request that do not come through the proxy are refused too:

- a health check that connects to nauth directly, unless it is from one of those addresses;
- a request from the application to nauth's own endpoints on loopback: send it to `site.url`, or add `127.0.0.1` to
  `proxy_addresses`.

With `"cloudflare"` and no `proxy_addresses`, `serve` reads the ranges from
[`cloudflare.com/ips-v4`](https://www.cloudflare.com/ips-v4) and [`ips-v6`](https://www.cloudflare.com/ips-v6) when it
starts, and exits with an error if it cannot. nauth reads them only then: if Cloudflare adds a range, requests from it
get a 403 until nauth is restarted.
`nauth check` does not read them.
Set `proxy_addresses`, which replaces Cloudflare's ranges, if the connection is not from Cloudflare itself:

- with Cloudflare Tunnel it is from `cloudflared`, on your own machine or network;
- with a load balancer between Cloudflare and nauth it is from the load balancer.
  Let the load balancer accept only Cloudflare's addresses, or a client can send it any `CF-Connecting-IP`.

**The check shows that a request came through Cloudflare, and not that it came through your account.** Anyone can point
their own Cloudflare zone at your server, which goes around your firewall rules, and a Worker of theirs can send any
`CF-Connecting-IP`. nauth's sign-in still applies to those requests.
To close this, use Cloudflare Tunnel, or a proxy in front of nauth that verifies a client certificate of your own
([Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)).
Until then do not use the address to decide who may do what.
