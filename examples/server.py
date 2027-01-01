"""A web app behind nauth with HTML pages, a JSON API and an MCP server, all reading the same identity JWT.

Run it with nauth in front:

    [site]
    access = ["open:/public/*"]

    [upstream]
    command = ["uv", "run", "examples/server.py"]

nauth sets PORT, NAUTH_ISSUER, NAUTH_JWKS_URL and NAUTH_ADMIN_URL for the process it runs.
With LOGFIRE_TOKEN set, the app sends a span for each request to Logfire. nauth sends `traceparent`, so the span is
in the trace of nauth's own span for the request when nauth exports traces too.

    GET  /             a page that shows who is signed in
    GET  /public/      a page anyone can load
    GET  /favicon.svg  an icon; with it open in site.access, `[pages] favicon = "/favicon.svg"` puts it on nauth's pages
    GET  /api/whoami   the identity as JSON
    POST /api/echo     the JSON body sent, with the sender's id
    POST /mcp          the MCP server (streamable HTTP), with the tools `whoami` and `add`
"""
# /// script
# requires-python = ">=3.11"
# dependencies = ["logfire[starlette]>=4", "mcp>=2,<3", "pyjwt[crypto]>=2.10", "starlette>=1", "uvicorn>=0.30"]
# ///

import asyncio
import os
from collections.abc import Mapping
from html import escape
from urllib.parse import urlsplit

import jwt
import logfire
import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

# Without LOGFIRE_TOKEN nothing is sent, and the app runs the same. `distributed_tracing` accepts the `traceparent` that
# nauth sets on each request.
logfire.configure(service_name='nauth-example', distributed_tracing=True)

ISSUER = os.environ['NAUTH_ISSUER']
# caches the keys, and fetches them again when a JWT names a key it has not seen (a rotation)
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])

mcp = MCPServer('nauth example')

FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="7" fill="#4f46e5"/>'
    '<path d="M10 23V9l12 14V9" fill="none" stroke="#fff" stroke-width="3.5" stroke-linecap="round"'
    ' stroke-linejoin="round"/></svg>'
)


def verify(assertion: str) -> dict:
    """The claims of the identity JWT, checked as docs.md says an application must."""
    key = jwks.get_signing_key_from_jwt(assertion)
    return jwt.decode(assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)


async def identity(headers: Mapping[str, str] | None, *, required: bool = True) -> dict | None:
    """Who nauth says sent the request, or None for a request with no JWT when `required` is false.

    nauth sends no JWT only on an open path, so a request without one anywhere else did not come through nauth.
    """
    assertion = headers.get('nauth-jwt-assertion') if headers else None
    if assertion is None:
        if required:
            raise HTTPException(401, 'no identity')
        return None
    try:
        # in a thread because fetching the keys blocks
        return await asyncio.to_thread(verify, assertion)
    except jwt.PyJWTError as e:
        raise HTTPException(401, 'invalid identity') from e


def page(title: str, body: str) -> HTMLResponse:
    """An HTML page that may load nothing and run no script. `body` is HTML: escape every value put in it."""
    html = f'<!doctype html><meta charset="utf-8"><title>{escape(title)}</title><h1>{escape(title)}</h1>{body}'
    return HTMLResponse(html, headers={'content-security-policy': "default-src 'none'; form-action 'self'"})


@mcp.custom_route('/', methods=['GET'])
async def home(request: Request) -> HTMLResponse:
    who = await identity(request.headers)
    rows = ''.join(f'<tr><th align="left">{escape(k)}<td>{escape(str(v))}' for k, v in who.items())
    return page(
        f'Hello {who.get("name") or who["sub"]}',
        f'<table>{rows}</table>'
        '<p><a href="/api/whoami">/api/whoami</a> · <a href="/public/">/public/</a>'
        '<form method="post" action="/auth/logout"><button>Sign out</button></form>',
    )


@mcp.custom_route('/public/', methods=['GET'])
async def public(request: Request) -> HTMLResponse:
    who = await identity(request.headers, required=False)
    name = who.get('email') or who['sub'] if who else 'nobody'
    return page('A public page', f'<p>You are signed in as {escape(name)}.<p><a href="/">The private page</a>')


@mcp.custom_route('/favicon.svg', methods=['GET'])
async def favicon(request: Request) -> Response:
    """The site's icon. It holds nothing private, so it needs no identity."""
    return Response(FAVICON, media_type='image/svg+xml', headers={'x-content-type-options': 'nosniff'})


@mcp.custom_route('/api/whoami', methods=['GET'])
async def api_whoami(request: Request) -> JSONResponse:
    return JSONResponse(await identity(request.headers))


@mcp.custom_route('/api/echo', methods=['POST'])
async def api_echo(request: Request) -> JSONResponse:
    who = await identity(request.headers)
    return JSONResponse({'from': who['sub'], 'body': await request.json()})


@mcp.tool()
async def whoami(ctx: Context) -> dict:
    """The identity of the person or client calling this tool."""
    return await identity(ctx.headers)


@mcp.tool()
async def add(a: float, b: float, ctx: Context) -> float:
    """Add two numbers."""
    await identity(ctx.headers)
    return a + b


# Stateless, because nauth sends each request to the next of `processes` copies, which share no MCP session.
# nauth sends the site's host as `Host`, so that is the one the MCP endpoint accepts, and a browser may call it
# only from the site's own pages.
app = mcp.streamable_http_app(
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(allowed_hosts=[urlsplit(ISSUER).netloc], allowed_origins=[ISSUER]),
)
# The app is Starlette's. The headers of each request go on its span, which shows what nauth sends: `X-Forwarded-For`
# with the client's address, and the identity JWT, whose value Logfire scrubs because the name has `auth` in it.
logfire.instrument_starlette(app, capture_headers=True)

if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ['PORT']))
