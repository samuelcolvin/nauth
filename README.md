# nauth

[![CI](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml?query=branch%3Amain)
[![PyPI](https://img.shields.io/pypi/v/nauth.svg)](https://pypi.org/project/nauth/)
[![crates.io](https://img.shields.io/crates/v/nauth.svg)](https://crates.io/crates/nauth)
[![license](https://img.shields.io/github/license/samuelcolvin/nauth.svg)](https://github.com/samuelcolvin/nauth/blob/main/LICENSE)

nauth is a reverse proxy that signs people in before they reach your application.
Browsers sign in with Google or GitHub, scripts send tokens, and MCP clients connect with OAuth 2.1.
nauth keeps its state in S3, GCS, Azure or a directory, and needs no database.

See [docs.md](https://github.com/samuelcolvin/nauth/blob/main/docs.md) for the full documentation.

## Install

### From PyPI

```bash
uvx nauth   # or: "pip install nauth", "uv tool install nauth" etc.
```

See [nauth on PyPI](https://pypi.org/project/nauth/).

### From crates.io

```bash
cargo install nauth
```

See [nauth on crates.io](https://crates.io/crates/nauth).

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
nauth admins add me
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
