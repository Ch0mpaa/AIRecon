#!/usr/bin/env python3
"""Tiny loopback OpenAPI API with KNOWN ground truth, for Schemathesis.

Ground truth:
  GET /ok    -> 200 JSON, schema-conformant (well-behaved control)
  GET /boom  -> 500 Internal Server Error on a schema-valid request
               (KNOWN DEFECT: Schemathesis must flag a server error here)
Serves its own OpenAPI 3.0 schema at /openapi.json. Loopback only.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8099

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "P4 Fixture API", "version": "1.0.0"},
    "servers": [{"url": f"http://127.0.0.1:{PORT}"}],
    "paths": {
        "/ok": {"get": {"operationId": "getOk", "responses": {
            "200": {"description": "ok", "content": {"application/json": {
                "schema": {"type": "object",
                           "properties": {"status": {"type": "string"}},
                           "required": ["status"]}}}}}}},
        "/boom": {"get": {"operationId": "getBoom", "responses": {
            "200": {"description": "ok", "content": {"application/json": {
                "schema": {"type": "object",
                           "properties": {"value": {"type": "integer"}},
                           "required": ["value"]}}}}}}},
    },
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/openapi.json":
            self._send(200, json.dumps(OPENAPI).encode())
        elif p == "/ok":
            self._send(200, json.dumps({"status": "healthy"}).encode())
        elif p == "/boom":
            # KNOWN DEFECT: 500 on a schema-valid GET (undocumented 5xx).
            self._send(500, b"Internal Server Error: unhandled exception")
        else:
            self._send(404, b"not found")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json"
                         if body[:1] == b"{" else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
sys.stderr.write(f"P4 API on 127.0.0.1:{PORT} (GET /ok=200, /boom=500)\n")
sys.stderr.flush()
print("READY", flush=True)
srv.serve_forever()
