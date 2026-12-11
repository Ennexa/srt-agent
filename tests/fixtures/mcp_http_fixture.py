"""A streamable-HTTP MCP server on 127.0.0.1 for make smoke-agents. It logs,
as JSON lines, each request's method and its Authorization header.

Run: python3 -I mcp_http_fixture.py LOG PORT
A fixed port keeps the smoke project's settings, and so its approval, the
same from run to run.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG, PORT = sys.argv[1], int(sys.argv[2])


def log(record):
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, body, status=200):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        log({"event": "get", "Authorization": self.headers.get("Authorization")})
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self):
        self.do_GET()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            request = json.loads(raw)
        except ValueError:
            request = None
        method = request.get("method") if isinstance(request, dict) else None
        log({"event": "request", "method": method, "Authorization": self.headers.get("Authorization")})
        if not isinstance(request, dict) or request.get("id") is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            version = (request.get("params") or {}).get("protocolVersion") or "2025-06-18"
            result = {"protocolVersion": version, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "srt-agent-http-fixture", "version": "1.0.0"}}
        elif method == "tools/list":
            result = {"tools": []}
        else:
            result = {}
        self.send_json({"jsonrpc": "2.0", "id": request["id"], "result": result})


server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
log({"event": "listening", "port": PORT})
server.serve_forever()
