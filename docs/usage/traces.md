# Traces

`[otel]` says where nauth's traces go, and they go to one place:

```toml
[otel]
endpoint = "https://collector.example.com:4318"  # an OTLP/HTTP collector, without /v1/traces
headers = { X-Tenant = "example" }               # sent with every export
```

- With `endpoint`, traces go to that collector with `headers`.
- With a Logfire token and no endpoint, traces go to the Logfire region that the token names.
- With both, traces go to `endpoint` with the token as `Authorization: Bearer`, which is how a self-hosted Logfire
  is set. `headers` may then not set `Authorization`.
- With neither, traces go nowhere.

`serve` and `check` list `headers` as the names of the headers and never print a value.

The token is `NAUTH_LOGFIRE_TOKEN`, or `logfire_token` in `[otel]`.
`service_name` in `[otel]` is the service name of the traces, `nauth` by default.
`environment` is their deployment environment, such as `production`, and is unset by default.
`incoming_traceparent = "respect"` in `[otel]` continues the trace that a request's `traceparent` header names; by
default nauth ignores the header and starts a trace.
`nauth serve` and `nauth check` export traces.
nauth opens a span for each request it handles, and for each HTTP request it sends to another service: Google, GitHub,
an `s3://`, `gs://` or `az://` store with the service that gives nauth its credentials, the server of
`pages.favicon`, and Cloudflare for the list of its addresses.
A request to the application has no span of its own.
Its `traceparent` header names the span of the request that nauth received.
The span of a request to another service records the method, server, path and response status.
It does not record the query string or the headers, which can contain credentials.

`record_http_bodies = true` in `[otel]` records the request and response bodies of the requests to other services in the
span attributes `http.request.body.text` and `http.response.body.text`.
The default is `false`.
Bodies sent to and from the application are never recorded.

**Recorded bodies contain personal data: the names, email addresses and GitHub organizations of the people who sign
in, and nauth's own records of them. Enable this only if everyone with access to the traces may read that data.**

- In JSON and form bodies, nauth replaces the value of a field with `***` when its name matches a list of secret names,
  including `client_secret`, `access_token`, `refresh_token` and `code`.
  JSON is parsed and serialized again to do this, so whitespace and field order can differ from the original.
- A body is not recorded when it is neither a JSON object or array nor a form, is compressed, is longer than 256 KiB, or
  was not read to the end, because nauth cannot mask it.
- `http.request.body.note` and `http.response.body.note` give the reason when a body is not recorded.
- With `record_http_bodies`, a span ends when the response body has been read or dropped. Without it, a span ends when
  the response headers arrive.

nauth also reads these OpenTelemetry variables, from the environment only and not from `--env-file`:

| Variable                      | Effect                                                                       |
| ----------------------------- | ---------------------------------------------------------------------------- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | replaces `otel.endpoint`                                                     |
| `OTEL_EXPORTER_OTLP_HEADERS`  | `name=value` pairs separated by commas; each replaces that name in `headers` |
| `OTEL_SERVICE_NAME`           | replaces `otel.service_name`                                                 |

A Logfire token is sent to whichever endpoint is set, including one from `OTEL_EXPORTER_OTLP_ENDPOINT`.
The headers of `OTEL_EXPORTER_OTLP_HEADERS` are used only when there is an endpoint.

nauth exports spans and events of level `info` and above.
`RUST_LOG` overrides that, for example `RUST_LOG=debug`, which includes what nauth's HTTP libraries log.

With an upstream command, each start of a process has a span named `starting the upstream <command>`, which ends when
the process accepts connections, or with an error when it cannot be started or exits first.
The first starts are inside `nauth launch`, and a restart is a trace of its own.
The span has the command's arguments, so do not pass a secret to the application in one.

A shutdown is one trace, `nauth shutdown`, with a span for the wait for requests in flight and one for stopping the
processes of the upstream command.
