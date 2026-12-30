# nauth

nauth is a reverse proxy that signs people in before they reach your application.
Browsers sign in with Google or GitHub, scripts send tokens, and MCP clients connect with OAuth 2.1.
Your application reads who sent each request from one signed header.

```text
browser / MCP client / curl  ->  nauth  ->  your application
                                   |
                                   +-> object store (S3, GCS, Azure or a directory)
```

One nauth protects one site.
It is a single binary, and it keeps its state in an object store, so there is no database to run.

## What nauth does

- **Signs people in** with Google, GitHub or both, and admits invited users, your organization or anyone.
  See [Sign-in](usage/sign-in.md).
- **Issues tokens and temporary links** that act as one user, on every path or only on those you name.
  See [Tokens and links](usage/tokens-and-links.md).
- **Is an OAuth 2.1 server for MCP clients**, so an MCP server behind it needs no authorization code of its own.
  See [OAuth and MCP](usage/oauth-and-mcp.md).
- **Tells your application who is calling** with a JWT that lasts 60 seconds, which any language with a JWT library can
  verify.
  See [Your application](usage/application.md).
- **Is managed over HTTP**, with the `nauth` command line or from your own Python or TypeScript.
  See [Administration](usage/administration.md) and [Admin API from code](usage/admin-api.md).

## What nauth leaves to you

- **Permissions.** nauth says who a person is, and your application decides what that person may do.
- **Rate limits.** Put them in the load balancer or CDN in front of nauth.
  See [Deployment](usage/deployment.md#rate-limits).
- **TLS.** nauth listens for plain HTTP, so terminate HTTPS in front of it.

## Next

1. [Install nauth](install.md).
2. Follow the [quick start](usage/quick-start.md), which puts a small Python application behind nauth on your machine.
3. Read the example for your framework: [FastAPI](examples/fastapi.md), [Django](examples/django.md),
   [Next.js](examples/nextjs.md), an [MCP server](examples/mcp.md), or a
   [static site or single-page app](examples/static-and-spa.md).

nauth is alpha software.
Read the [known security issues](reference/security.md) before you put it in front of anything that matters.
