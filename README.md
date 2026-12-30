# nauth

[![CI](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samuelcolvin/nauth/actions/workflows/ci.yml?query=branch%3Amain)
[![PyPI](https://img.shields.io/pypi/v/nauth.svg)](https://pypi.org/project/nauth/)
[![crates.io](https://img.shields.io/crates/v/nauth.svg)](https://crates.io/crates/nauth)
[![license](https://img.shields.io/github/license/samuelcolvin/nauth.svg)](https://github.com/samuelcolvin/nauth/blob/main/LICENSE)

nauth is a reverse proxy that signs people in before they reach your application.
Browsers sign in with Google or GitHub, scripts send tokens, MCP clients connect with OAuth 2.1, and your application
reads who sent each request from one signed header.

**Documentation: [samuelcolvin.github.io/nauth](https://samuelcolvin.github.io/nauth/)**

```text
browser / MCP client / curl  ->  nauth  ->  your application
                                   |
                                   +-> object store (S3, GCS, Azure or a directory)
```

- **Works with any framework.**
  nauth runs your application or forwards to its URL, and sends a JWT that any JWT library can verify.
  There are examples for [FastAPI](https://samuelcolvin.github.io/nauth/examples/fastapi/),
  [Django](https://samuelcolvin.github.io/nauth/examples/django/),
  [Next.js](https://samuelcolvin.github.io/nauth/examples/nextjs/) and
  [static sites and single-page apps](https://samuelcolvin.github.io/nauth/examples/static-and-spa/).
- **MCP servers need no OAuth code.**
  nauth is the authorization server that Claude Code, Codex, claude.ai and ChatGPT
  [connect through](https://samuelcolvin.github.io/nauth/examples/mcp/).
- **One binary and no database.**
  Users, sessions and tokens are kept in an object store, and several instances can share it.
- **People lose access when they leave.**
  nauth asks Google or GitHub about each person again every 5 minutes while they use the site, and revokes everything
  they hold if the provider refuses them.
- **Managed from code.**
  An [admin API](https://samuelcolvin.github.io/nauth/usage/admin-api/) adds users and creates tokens and temporary
  links, from the `nauth` command line, Python or TypeScript.

## Try it

```bash
uv tool install nauth      # or: cargo install nauth
nauth serve -- http://127.0.0.1:9000
```

nauth then listens on <http://localhost:8080>, and the application on port 9000 receives only requests with a valid
credential.
The [quick start](https://samuelcolvin.github.io/nauth/usage/quick-start/) goes on to add a user, a token and GitHub
sign-in.

nauth is alpha software.
It checks who a person is, and leaves what each person may do to your application.
[`known-security-issues.md`](https://github.com/samuelcolvin/nauth/blob/main/known-security-issues.md) lists the
weaknesses that its authors know of.

## License

MIT
