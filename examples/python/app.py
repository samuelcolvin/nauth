"""A web app behind nauth, checking the identity JWT.

Run it with nauth in front:

    [upstream]
    command = ["uv", "run", "examples/python/app.py"]

nauth sets PORT, NAUTH_ISSUER and NAUTH_JWKS_URL for the process it runs.
"""
# /// script
# dependencies = ["pyjwt[crypto]>=2.10"]
# ///

import json
import os
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt

ISSUER = os.environ['NAUTH_ISSUER']
# caches the keys, and fetches them again when a JWT names a key it has not seen (a rotation)
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])


def identity(assertion: str | None) -> dict | None:
    """The person (or client) nauth says sent the request; None on a public path."""
    if assertion is None:
        return None
    key = jwks.get_signing_key_from_jwt(assertion)
    return jwt.decode(assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            who = identity(self.headers.get('Nauth-Jwt-Assertion'))
        except jwt.PyJWTError:
            self.send_error(401)
            return
        body = json.dumps({'path': self.path, 'user': who}).encode()
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.end_headers()
        self.wfile.write(body)


# HTTPServer.server_bind looks up the host's name (socket.getfqdn), which can block for tens of seconds
class Server(ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


Server(('127.0.0.1', int(os.environ['PORT'])), Handler).serve_forever()
