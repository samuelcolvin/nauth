"""A test upstream for subprocess mode: listens on $PORT, reports its pid and environment, exits on /exit, and takes
2 seconds to answer /slow."""

import http.server
import json
import os
import socketserver
import time


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith('/exit'):
            os._exit(3)
        if self.path.endswith('/slow'):
            time.sleep(2)
        env = {k: v for k, v in os.environ.items() if k.startswith('NAUTH_') or k == 'PORT'}
        # cargo sets these for a test, so the test process has them without setting anything itself
        cargo = {k: v for k, v in os.environ.items() if k.startswith('CARGO_PKG_')}
        jwt = self.headers.get('nauth-jwt-assertion')
        body = json.dumps({'pid': os.getpid(), 'env': env, 'cargo': cargo, 'jwt': jwt}).encode()
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# HTTPServer.server_bind looks up the host's name (socket.getfqdn), which can block for tens of seconds
class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


Server(('127.0.0.1', int(os.environ['PORT'])), Handler).serve_forever()
