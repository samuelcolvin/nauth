# Phase 0 spikes

Throwaway programs that answer the phase 0 questions in `plan.md` (section 18) before any nauth code is
written. They are workspace members so they share `Cargo.lock` and `cargo deny`, but nothing here is part
of nauth. Run on 2026-12-20 with Rust 1.100, `object_store` 0.14.3, `logfire` 0.15.0, `reqwest` 0.13.5,
`rustls-platform-verifier` 0.7.1.

| Spike                 | Question                                                       | Result                                     |
| --------------------- | -------------------------------------------------------------- | ------------------------------------------ |
| [`store`](store)      | Conditional puts under concurrency                             | Works on GCS, S3 (moto), local, memory. **Silently ignored by GCS's S3 API.** |
| [`oauth`](oauth)      | What MCP clients send to the authorization server              | Claude Code, claude.ai and ChatGPT (web) end to end, Codex through OAuth. ChatGPT desktop works with its newer embedded client. |
| [`telemetry`](telemetry) | `logfire` by token, plain OTLP, `traceparent`             | All work, with three corrections to the plan. |
| [`tls`](tls)          | Every outbound connection uses the system trust store          | Confirmed on macOS and Linux. One panic to guard against. |

## 1. Conditional puts (`spikes/store`)

Each race starts 16 tasks behind a barrier and is repeated 10 times. For update-if-unchanged all 16 read the
same version before any writes, so exactly one may succeed.

| Backend                                | Create-if-absent | Update-if-unchanged | Stale version refused | Notes |
| -------------------------------------- | ---------------- | ------------------- | --------------------- | ----- |
| In memory                              | pass             | pass                | pass                  | |
| Local directory                        | pass             | `NotImplemented`, as expected | -          | Marker objects: pass across 16 tasks, and across 12 OS processes (10 rounds each). |
| GCS (JSON API, service account)        | pass             | pass                | pass                  | Version is the generation plus the ETag. Create race about 100 ms, update race 200-500 ms. |
| S3 API, moto server                    | pass             | pass                | pass                  | A mock, so it shows object_store sends `If-None-Match`/`If-Match` correctly, not that AWS honours them under load. |
| **GCS through its S3-compatible API**  | **fail**         | **fail**            | **fail**              | All 16 writers "win" every round. GCS ignores `If-None-Match: *` and `If-Match` on `PUT`, and object_store reports success. |
| AWS S3                                 | not run          | not run             | not run               | No AWS account was available. |
| Azure                                  | not run          | not run             | not run               | Azurite needs Node, which is not installed. |

**Consequence for the plan.** An `s3://` store that ignores preconditions turns off single use (codes,
refresh tokens) and email uniqueness without any error. The plan should add a startup probe: `nauth serve` and
`nauth check` create a probe object twice with `PutMode::Create`, and update it once with a stale version, and
refuse to start unless the second create fails with `AlreadyExists` and the stale update fails with
`Precondition`. It takes three requests, and it catches GCS-through-S3, misconfigured gateways and older
S3-compatible servers. (It cannot prove atomicity under load, but it catches the case observed here, where
the header is ignored outright.)

## 2. The authorization server against MCP clients (`spikes/oauth`)

A skeleton AS and MCP endpoint at nauth's planned paths, logging every request. Claude Code was driven through
`claude mcp login --no-browser` in a separate `CLAUDE_CONFIG_DIR`, with curl standing in for the browser on the
Allow page. The full log is [`oauth/claude-code-2.1.353.jsonl`](oauth/claude-code-2.1.353.jsonl) (codes,
verifiers and tokens redacted).

**Claude Code 2.1.353** (completed: registered, consented, token issued, `initialize` and `tools/list` worked,
`claude mcp get` shows Connected):

- **Discovery**: fetched `/.well-known/oauth-protected-resource/mcp`, the path-suffixed form (RFC 9728
  section 3.1), never the root one. Then `/.well-known/oauth-authorization-server` at the root (the issuer has
  no path). It fetched each pair four times.
- **Registration**: `client_name: "Claude Code (<server name>)"`, `redirect_uris: ["http://localhost:<random
  port>/callback"]`, `grant_types: [authorization_code, refresh_token]`, `response_types: [code]`,
  `token_endpoint_auth_method: "none"`, `application_type: "native"`. No `scope`, no secret. One
  registration per login.
- **Authorization**: `response_type=code`, PKCE `S256`, `state`, **`resource=http://localhost:4400/`**: the
  site URL with a trailing slash, although the protected resource document said `http://localhost:4400`. No
  `scope`.
- **Token**: public client (`client_id` in the body, no `Authorization` header), `resource` sent again.
- **MCP**: bearer header; a `server/discover` probe with the 2026-07-28 draft protocol before `initialize`
  with `2025-11-25`; a `GET /mcp` for an SSE stream, to which a 405 was fine.

**Codex 0.179.0** (on samuel-mbp, through ngrok at `https://samuelcolvin.eu.ngrok.io`, in a separate
`CODEX_HOME`; log in [`oauth/codex-0.179.0.jsonl`](oauth/codex-0.179.0.jsonl)). OAuth completed: registered,
consented, token issued, "Successfully logged in". `initialize` was not reached, because `codex mcp list` does
not connect and `codex exec` needs an OpenAI login the separate `CODEX_HOME` doesn't have.

- **Discovery** started from the 401 on `GET /mcp` and its `resource_metadata` header. It fetched the **root**
  `/.well-known/oauth-protected-resource` (the URL in the header), then the AS metadata, twice each.
  `mcp-protocol-version: 2024-11-05` on these requests.
- **Registration**: `client_name: "Codex"`, `redirect_uris: ["http://127.0.0.1:<random port>/callback"]`
  (`127.0.0.1`, where Claude Code uses `localhost`), `grant_types: [authorization_code, refresh_token]`,
  `token_endpoint_auth_method: "none"`, `application_type: "native"`. No scope. `codex mcp add` registers and
  starts the login itself, opening the browser.
- **Authorization**: PKCE `S256`, `state`, `resource=https://samuelcolvin.eu.ngrok.io` with **no** trailing slash,
  exactly the protected resource document's value. No scope.
- **Token**: public client, `client_id` and `resource` in the body.
- Codex can also do Client ID Metadata Documents (`--oauth-client-registration auto|cimd|dcr`). Against a
  server that doesn't advertise them it used dynamic registration.

**claude.ai** (custom connector, through ngrok; log in [`oauth/claude-ai.jsonl`](oauth/claude-ai.jsonl)).
Completed twice (connected, then connected again): registered, consented in the browser, token issued, then
`initialize` and `tools/list` with the bearer token.

- **Discovery** started from a 401 on `POST /mcp` carrying `initialize`, then the **root** protected resource
  document from the header, then the AS metadata. Server side, from `python-httpx`.
- **Registration**: `client_name: "Claude"`, `redirect_uris: ["https://claude.ai/api/mcp/auth_callback"]`,
  `application_type: "web"`, and **`token_endpoint_auth_method: "client_secret_post"`**: it asks to be a
  confidential client. The skeleton answered `"none"` with no secret, as the plan says nauth will, and claude.ai
  accepted that, sending only `client_id` at the token endpoint. A new registration per connection.
- **Authorization**: PKCE `S256`, `state`, `resource=https://samuelcolvin.eu.ngrok.io` (no trailing slash). No
  scope.
- **MCP**: requests from `Claude-User`, as two clients (`Anthropic/Toolbox` and `Anthropic/ClaudeAI`, the latter
  offering the skills and MCP-apps extensions), each running `server/discover` (2026-07-28 draft, first
  connection only), `initialize` (`2025-11-25`) and `tools/list`.

**Consequences for the plan:**

- Section 8 holds: a dynamic client asking for `client_secret_post` can be registered as public, and claude.ai
  works with that. The registration response must state `"token_endpoint_auth_method": "none"`, overriding the
  request, and the docs should say why.
- Serve the protected resource document at `/.well-known/oauth-protected-resource` *and* at
  `/.well-known/oauth-protected-resource/<any path>`. Section 6 lists only the root.
- Compare `resource` after normalising the empty path to `/` (RFC 3986 section 6.2.3). Claude Code sends
  the site URL with a trailing slash, Codex, claude.ai and ChatGPT without, and the ChatGPT desktop app sends
  the MCP URL itself. All are the site or under it, which is what the plan's rule accepts.
- Claude Code found the path-suffixed document, every other client the root one, so both forms are needed.
- ChatGPT also asks for `/.well-known/openid-configuration`. A 404 is fine; nauth needn't serve it.
- Redirect URIs seen: `http://localhost:<port>/callback`, `http://127.0.0.1:<port>/callback`,
  `http://127.0.0.1:<port>/callback/<path>`, `https://claude.ai/api/mcp/auth_callback`,
  `https://chatgpt.com/connector_platform_oauth_redirect`. Each client registers again per login, so exact
  matching works.
- No client asked for a scope, and none sent client authentication at the token endpoint.
- Registrations pile up: every login or reconnect creates one. The plan's 24-hour deletion of unused
  registrations, and the cap on their number, matter.
- Nothing seen contradicts the rest of section 8: every client ended up a public client, used S256, sent
  `state`, and asked for no scope.

**ChatGPT, web** (an app added from the plugins/apps settings, through ngrok; log in
[`oauth/chatgpt.jsonl`](oauth/chatgpt.jsonl), from line 22). Completed: registered, consented, token issued,
`initialize` and `tools/list`.

- **Discovery**: a 401 on `POST /mcp`, the root protected resource document, the AS metadata, then
  `/.well-known/openid-configuration` (404 was fine). Three rounds of this before registering, from
  `aiohttp`.
- **Registration**: `client_name: "ChatGPT"`, `redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"]`,
  `token_endpoint_auth_method: "none"`, no `application_type`, no scope.
- **Authorization**: PKCE `S256`, `state`, `resource=https://samuelcolvin.eu.ngrok.io` (no trailing slash),
  and `ui_locales=en-US`.
- **Token**: public client, from `openai-connectors-oauth/1.0`.
- **MCP**: `openai-mcp/1.0.0`, with `server/discover` (2026-07-28 draft), `initialize` (`2025-11-25`) and
  `tools/list`.

**ChatGPT desktop app: one embedded client fails, another works.** The app runs Codex's MCP client, and two
versions of it showed up (logs: [`oauth/chatgpt.jsonl`](oauth/chatgpt.jsonl) lines 1-21, and
[`oauth/chatgpt-app.jsonl`](oauth/chatgpt-app.jsonl)).

- `codex-mcp-client` **0.146.0-alpha.3.1** (no `User-Agent`): **fails, on two separate tries**. It registers
  with `redirect_uri=http://127.0.0.1:<port>/callback/BnsOPMgG10el` (the same path suffix both times) and
  sends **`resource=https://samuelcolvin.eu.ngrok.io/mcp`**, the MCP endpoint's URL rather than the protected
  resource document's `resource`. Each Allow redirects to the loopback callback, but no token request follows,
  so the code is dropped on the app's side. The log cannot say why.
- `codex-mcp-client` **0.179.0-alpha.5.1**: **works**: registered, consented, token, `initialize`
  (`2025-06-18`), `tools/list`. It behaves like Codex CLI 0.179: `http://127.0.0.1:<port>/callback`,
  `resource` equal to the site URL. Its `tools/list` carries a W3C `traceparent` in `params._meta`.

Both versions' `resource` values are the site or under it, so the plan's rule accepts them; nothing on the
server side distinguishes the failing one.

Cursor was out of scope.

## 3. The `logfire` crate (`spikes/telemetry`)

Each scenario runs as its own process (logfire installs a global subscriber), against a local OTLP/HTTP
receiver that decodes the protobuf, and a local upstream that records `traceparent`.

| Scenario | Result |
| --- | --- |
| Logfire, token alone | Works. Region from the token, nothing else configured. `force_flush` returns `Ok`. |
| Logfire, invalid token | `force_flush` returns `Err(... status code: 401)`, so `nauth check` can report a bad token. |
| Plain OTLP endpoint | Works with `logfire::exporters::span_exporter` and an extra span processor. Headers passed. |
| Both at once | Works. The Logfire token is not sent to the other endpoint. |
| `traceparent` to the upstream | The upstream got `00-<trace>-<span>-01` naming nauth's span. |
| Incoming `traceparent`, `respect` | `span.set_parent(TraceContextPropagator.extract(..))`: the exported span carries the caller's trace id and parent. |

**Corrections to the plan (section 14):**

1. **The crate does not read `OTEL_EXPORTER_OTLP_ENDPOINT`.** With only that variable set, nothing was
   exported. It reads the `*_PROTOCOL`, TLS file and timeout variables, nothing else. nauth has to read
   `OTEL_EXPORTER_OTLP_ENDPOINT` / `_HEADERS` (and `[otel]`) itself and add the exporter.
2. **`OTEL_EXPORTER_OTLP_HEADERS` goes to Logfire too.** opentelemetry-otlp adds the variable's headers to
   every OTLP/HTTP exporter, Logfire's included: a header set there arrived on the (redirected) Logfire export.
   With both on, a third-party collector's API key in that variable is sent to Logfire. Either the docs say
   to use `[otel].headers` for keys, or this is fixed in the logfire crate.
3. **Use the async-runtime batch processor for the extra exporter.** The default `BatchSpanProcessor` exports
   from its own thread with no tokio reactor, and reqwest panics there. 
   `span_processor_with_async_runtime::BatchSpanProcessor` with `runtime::Tokio` works (sdk features
   `rt-tokio`, `experimental_trace_batch_span_processor_with_async_runtime`).

**Keeping to "nauth reads no `LOGFIRE_*` variable":** with default features the crate also reads
`.logfire/logfire_credentials.json` from the working directory. `default-features = false` (keeping
`export-http-protobuf` and `tls-aws-lc`) removes that. A value passed to the builder always wins over the
environment, so nauth must pass `send_to_logfire`, the token and the service name explicitly. Without an
explicit `send_to_logfire` the default is `Yes`, and `finish()` fails with no token. `LOGFIRE_BASE_URL` is
still read whenever no base URL is passed, and the token-to-region mapping is not public, so that one
variable gets through unless the crate exposes the mapping.

## 4. The system trust store (`spikes/tls`)

The dependency tree: `object_store`, `logfire` (opentelemetry-otlp) and nauth's own `reqwest` all resolve to
one `reqwest` 0.13.5 with the `rustls` feature, which verifies with `rustls-platform-verifier`, with
`aws-lc-rs` as the provider. No `ring`, `openssl-sys`, `native-tls` or `webpki-roots` on Linux, macOS or
Windows. `object_store`'s default merges any extra roots *with* the system store (`tls_certs_merge`).

| Check | macOS 27 | Linux, no `ca-certificates` | Linux, `ca-certificates` | ... plus a private CA via `update-ca-certificates` |
| --- | --- | --- | --- | --- |
| Startup check | n/a (Security.framework) | **"store is empty"** | 148 certificates | 149 certificates |
| reqwest, google.com | 200 | **panic** (see below) | 200 | 200 |
| reqwest, untrusted-root.badssl.com | refused by Security.framework (-67843) | - | refused, `UnknownIssuer` | refused |
| reqwest, local server signed by the private CA | - | - | refused, `UnknownIssuer` | **200** |
| object_store, S3 API, public GCS bucket | ok | - | ok | ok |
| object_store, GCS with a service account | ok | - | - | - |
| logfire export (401 means TLS succeeded) | 401 | - | 401 | 401 |

The Linux runs used `debian:trixie-slim` on arm64. The private CA case proves that verification reads the
operating system's store at run time and has nothing bundled.

**Consequence:** on a machine with an empty store, `reqwest::Client::new()` **panics** ("No CA certificates
were loaded from the system"). The startup check the plan describes is required, not a nicety, and nauth
should build every client with `Client::builder().build()?`. The check is
`rustls_native_certs::load_native_certs()`, the loader the verifier itself uses on Linux. On macOS and
Windows there is nothing to count.

**`cargo deny`:** `webpki-root-certs` *is* in the graph, through `rustls-platform-verifier`, but only for
wasm32. `deny.toml` lists the targets nauth ships for, and then the ban holds.

## `cargo deny` (`deny.toml`, repository root)

`cargo deny --workspace check` passes: advisories, bans (`webpki-roots`, `webpki-root-certs`, `ring`, `rsa`,
`openssl-sys`, `native-tls`), licences (an allowlist compatible with MIT), sources.

**One advisory is ignored and needs a decision:** RUSTSEC-2026-0543, `chrono` is unmaintained (not a
vulnerability), pulled in by `object_store` 0.14.3, with no fixed version. Under the plan's rule, an advisory
fails the build, so `object_store` cannot be used without this exception.

## Cloud resources created

In the `pydantic-ai` GCP project:

- bucket `gs://nauth-phase0-spike` (europe-west1, uniform access, public access prevented). The spikes
  clean up their objects; the bucket is empty.
- service account `nauth-spike@pydantic-ai.iam.gserviceaccount.com`, with `roles/storage.objectAdmin` on that
  bucket only, one JSON key and one HMAC key. Both keys are in `.spike-secrets/` (gitignored).

To remove them:

```sh
gcloud storage hmac list --project pydantic-ai   # then: gcloud storage hmac update <id> --deactivate && gcloud storage hmac delete <id>
gcloud iam service-accounts delete nauth-spike@pydantic-ai.iam.gserviceaccount.com --project pydantic-ai
gcloud storage buckets delete gs://nauth-phase0-spike
```

## Running them

```sh
cargo build --workspace
source .spike-secrets/env.sh                      # GCS bucket, service account and HMAC key
./target/debug/spike-store memory local gcs s3-gcs
uvx --from 'moto[server]' moto_server -p 9010 &   # then create the bucket and run the s3 backend:
curl -X PUT http://127.0.0.1:9010/nauth-spike
SPIKE_S3_ENDPOINT=http://127.0.0.1:9010 SPIKE_S3_BUCKET=nauth-spike SPIKE_S3_KEY_ID=test SPIKE_S3_SECRET=test \
  ./target/debug/spike-store s3

./target/debug/spike-telemetry otlp
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4399 ./target/debug/spike-telemetry otel-env-only
OTEL_EXPORTER_OTLP_HEADERS=x-third-party=secret ./target/debug/spike-telemetry headers-leak
SPIKE_LOGFIRE_TOKEN=... ./target/debug/spike-telemetry logfire   # also: both, logfire-bad

./target/debug/spike-tls [https://extra-url]

./target/debug/spike-oauth http://localhost:4400 127.0.0.1:4400 oauth.jsonl
claude mcp add --transport http nauth-spike http://localhost:4400/mcp && claude mcp login nauth-spike
```
