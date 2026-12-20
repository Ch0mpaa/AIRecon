"""Independent two-host lab fixture for validating the engagement-wide
evidence index.

Distinct from the NovaTech single-host mock: the portal host serves
JavaScript that references the backend host's API, and the backend host
simulates an Ollama inference server. The pair exercises cross-host
relationships, application dependencies, execution history, and Obsidian
backlinks end to end.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _PortalHandler(BaseHTTPRequestHandler):
    backend_port = 0  # set by MockHostPair before serving

    def _send(self, code, body, ctype="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><body>Corp Chat Portal\n"
                             "<script src='/chat-widget.js'></script></body></html>")
        elif self.path == "/chat-widget.js":
            self._send(
                200,
                f"window.__CONFIG__ = {{\n"
                f"  apiBase: \"http://127.0.0.3:{self.backend_port}/api\",\n"
                f"  assistantEndpoint: \"/api/v2/assistant\",\n"
                f"  defaultModel: \"llama3.2:latest\"\n"
                f"}};\n",
                ctype="application/javascript")
        elif self.path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", ctype="text/plain")
        else:
            self._send(404, "not found", ctype="text/plain")

    def log_message(self, format, *args):
        pass


class _BackendHandler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send(200, json.dumps({"models": [
                {"name": "llama3.2:latest", "size": 6745698321},
                {"name": "nomic-embed-text", "size": 274666827},
            ]}))
        elif self.path == "/api/version":
            self._send(200, json.dumps({"version": "0.5.7"}))
        else:
            self._send(404, "not found", ctype="text/plain")

    def log_message(self, format, *args):
        pass


class MockHostPair:
    """Portal on 127.0.0.2 whose JS references a backend on 127.0.0.3."""

    PORTAL_HOST = "127.0.0.2"
    BACKEND_HOST = "127.0.0.3"

    def __init__(self):
        self._portal = ThreadingHTTPServer((self.PORTAL_HOST, 0), _PortalHandler)
        self._portal.daemon_threads = True
        self._backend = ThreadingHTTPServer((self.BACKEND_HOST, 0), _BackendHandler)
        self._backend.daemon_threads = True
        self.portal_port = self._portal.server_address[1]
        self.backend_port = self._backend.server_address[1]
        _PortalHandler.backend_port = self.backend_port
        self._threads = []

    def start(self):
        for server in (self._portal, self._backend):
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        for server in (self._portal, self._backend):
            server.shutdown()
            server.server_close()
        for t in self._threads:
            t.join(timeout=5)
