"""Local verification fixture, not an application backend."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

FORWARDING = ("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host",
              "X-Forwarded-Port", "X-Real-IP", "Forwarded", "Via")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self):
        # Fixture only: report what forwarding metadata reached the API.
        seen = {name: self.headers.get(name) for name in FORWARDING}
        print(f"received {self.command} {json.dumps(seen)}", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        self.reply()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.reply()


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
