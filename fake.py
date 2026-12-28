"""A loopback server for the tests that answers from a function."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time


class Fake:
    """Call respond(path, headers, form) for each request.

    It returns a status, a JSON value or raw bytes. With drip set, the server
    sends one byte at a time.
    """

    def __init__(self, test, respond, context=None):
        self.respond, self.requests, self.drip = respond, [], 0.0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def handle_one(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                fake.requests.append((self.path, dict(self.headers), body))
                reply = fake.respond(self.path, self.headers, body)
                status, data = (reply, b"private_body") if type(reply) is int else (200, reply)
                data = data if isinstance(data, bytes) else json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    if fake.drip:
                        for byte in data:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(fake.drip)
                    else:
                        self.wfile.write(data)
                except OSError:
                    pass

            do_GET = do_POST = handle_one

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        if context:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.origin = f"http://127.0.0.1:{self.port}"

    def paths(self):
        return [path for path, _, _ in self.requests]
