"""A test upstream for subprocess mode: listens on $PORT, reports its pid and environment, exits on /exit."""

import http.server
import json
import os
import sys

print(f'child {os.getpid()}: {sys.executable} {sys.version.split()[0]}', file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith('/exit'):
            os._exit(3)
        env = {k: v for k, v in os.environ.items() if k.startswith('NAUTH_') or k == 'PORT'}
        body = json.dumps({'pid': os.getpid(), 'env': env, 'jwt': self.headers.get('nauth-jwt-assertion')}).encode()
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', int(os.environ['PORT'])), Handler)
print(f'child {os.getpid()}: listening on {server.server_address}', file=sys.stderr, flush=True)
server.serve_forever()
