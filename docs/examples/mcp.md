# MCP server

An MCP server behind nauth needs no OAuth code.
nauth answers a client that has no credential with the 401 that starts its OAuth flow, shows the person a sign-in page
and an Allow page, and sends the client's requests on with the person's identity.

```toml title="nauth.toml"
[site]
url = "http://localhost:8080"

[upstream]
command = ["uv", "run", "server.py"]
```

## Write the server

This uses version 2 of the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), and each tool reads who
is calling it from nauth's JWT:

```python title="server.py"
# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp>=2,<3", "pyjwt[crypto]", "uvicorn"]
# ///
import asyncio
import os
from urllib.parse import urlsplit

import jwt
import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings

ISSUER = os.environ['NAUTH_ISSUER']
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])
mcp = MCPServer('example')


def verify(assertion: str) -> dict:
    key = jwks.get_signing_key_from_jwt(assertion)
    return jwt.decode(assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)


async def caller(ctx: Context) -> dict:
    """The claims about the person whose client is calling."""
    assertion = ctx.headers.get('nauth-jwt-assertion') if ctx.headers else None
    if assertion is None:
        raise ValueError('no identity')
    # in a thread because fetching the keys blocks
    return await asyncio.to_thread(verify, assertion)


@mcp.tool()
async def whoami(ctx: Context) -> str:
    """The email address of the person using this server."""
    return (await caller(ctx))['email']


app = mcp.streamable_http_app(
    stateless_http=True,
    json_response=True,
    # nauth sends the site's own host
    transport_security=TransportSecuritySettings(allowed_hosts=[urlsplit(ISSUER).netloc], allowed_origins=[ISSUER]),
)

if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ['PORT']))
```

`stateless_http=True` matters when `upstream.processes` is more than 1, because nauth sends each request to the next
process and the processes share no MCP session.

[`examples/server.py`](https://github.com/samuelcolvin/nauth/blob/main/examples/server.py) serves an MCP server, a JSON
API and HTML pages from one application.

## Connect a client

Give the client the URL of the MCP endpoint, `/mcp` on the site.
For Claude Code:

```bash
claude mcp add --transport http example http://localhost:8080/mcp
```

Then run `/mcp` in Claude Code and choose to authenticate, which opens the browser.
claude.ai and ChatGPT connect from their own servers, so they need a site with a public `https` address.

The person who allows the client must be one whom [`signup.mode`](../usage/sign-in.md#who-may-sign-in) admits.
[OAuth and MCP](../usage/oauth-and-mcp.md) describes the flow and what nauth refuses.

## Connect without a browser

A client that runs unattended can send a token, limited here to the MCP server:

```bash
nauth tokens create ada@example.com --name ci --path '/mcp/*' --expires 90d
claude mcp add --transport http example http://localhost:8080/mcp --header "Authorization: Bearer nauth_token_..."
```

## Tell apps from people

An OAuth app acts for a person, and the JWT names both.
To let a tool do less when an app calls it, read `nauth_via`, which is `oauth` for an app, and `client_id`, which is the
app's id.
