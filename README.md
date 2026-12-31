# nauth

[![CI](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml?query=branch%3Amain)
[![PyPI](https://img.shields.io/pypi/v/nauth.svg)](https://pypi.org/project/nauth/)
[![crates.io](https://img.shields.io/crates/v/nauth.svg)](https://crates.io/crates/nauth)
[![license](https://img.shields.io/github/license/samuelcolvin/nauth.svg)](https://github.com/samuelcolvin/nauth/blob/main/LICENSE)

nauth is an identity-aware reverse proxy that supports browser sessions, MCP, API requests and more.

It is designed to guard your app and implement secure authentication, so you don't have to.

Some features:

- supports sign in with Google or GitHub
- state is kept in object store (S3, GCS, Azure) or on disk, so no database is needed
- can be set up to allow anyone to sign in, require specific Google domains or GitHub organizations, or require invitations
- the upstream can be a URL, or a subprocess that nauth runs and connects to over a loopback port
- emits OTel for every proxied request and admin API call to [Pydantic Logfire](https://pydantic.dev/logfire) or any OpenTelemetry collector
- which paths are open or require authentication is configured in the config file
- the admin API can be used by the `nauth` CLI or a custom client to manage users
- user information is passed to the upstream app via an identity JWT
- clients can connect via browser sessions, MCP (using OAuth 2.1), API requests (using plain bearer tokens) or temporary obfuscated URLs

See [docs.md](https://github.com/samuelcolvin/nauth/blob/main/docs.md) for the full documentation.

## Install

### From PyPI

```bash
uv add nauth   # or: "pip install nauth", "uvx nauth" etc.
```

See [`nauth` on PyPI](https://pypi.org/project/nauth/).

### From crates.io

```bash
cargo install nauth
```

See [`nauth` on crates.io](https://crates.io/crates/nauth).

## Usage

Describe your site in `nauth.toml`:

```toml
[site]
url = "http://localhost:8080"

[upstream]
command = ["uv", "run", "server.py"]   # or: url = "http://127.0.0.1:9000"

[login.github]
client_id = "..."                      # an OAuth app that you register with GitHub
```

Put the secrets in `.env.nauth` beside it, which only you should be able to read, and keep that file out of version
control:

```bash
touch .env.nauth && chmod 600 .env.nauth
echo "NAUTH_SECRET=$(nauth secret)" >> .env.nauth
echo "NAUTH_GITHUB_CLIENT_SECRET=..." >> .env.nauth
```

Then create an admin key, which is written to `.nauth_key.json`, and start nauth:

```bash
nauth admins add Samuel
nauth serve
```

In another terminal, create an invitation, which prints a link.
Whoever opens it and signs in becomes a user:

```bash
nauth invitations create
```

With `command`, nauth starts your application and gives it the port to listen on in `PORT`.
With `url`, start the application yourself.
Each request from a signed-in person has a `Nauth-Jwt-Assertion` header, a JWT with their id and email address, which
your application
[must verify](https://github.com/samuelcolvin/nauth/blob/main/docs.md#what-the-application-receives).
[`examples/server.py`](https://github.com/samuelcolvin/nauth/blob/main/examples/server.py) does this in Python, and
[`examples/typescript/app.ts`](https://github.com/samuelcolvin/nauth/blob/main/examples/typescript/app.ts) in
TypeScript.

nauth is alpha software: read the
[known security issues](https://github.com/samuelcolvin/nauth/blob/main/known-security-issues.md) before deploying it.
