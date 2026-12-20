"""A test upstream for subprocess mode: listens on $PORT, reports its pid and environment, exits on /exit."""

import http.server
import json
import os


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


http.server.ThreadingHTTPServer(('127.0.0.1', int(os.environ['PORT'])), Handler).serve_forever()
