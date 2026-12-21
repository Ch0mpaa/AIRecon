"""A NovaTech-style mock AI target for testing AIRecon end to end.

Pure stdlib: a threaded HTTP/1.1 server that simulates every AI attack
surface the AI-300 course teaches — leaked AI headers, a chatty health
endpoint, JS config mining, an unauthenticated OpenAI-compatible chat API,
an Ollama inference server, an MCP endpoint, an A2A agent card, and RAG /
embeddings endpoints.

The server is surface-toggled: ``MockAIServer(surfaces={...})`` enables
only the named attack surfaces, so tests can validate each plugin against
an isolated fixture (sensitivity) and against a plain HTTP host
(specificity). ``surfaces=None`` (the default) enables every surface,
which is what the full end-to-end test uses.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast

# Every simulated AI attack surface. A plain HTTP host enables none of
# these and must produce zero AI findings.
AI_SURFACES = frozenset({
    "ai-headers",   # X-AI-* headers leaked on every response
    "js-config",    # homepage links chat-widget.js; JS leaks keys/config
    "health",       # chatty /api/health endpoint
    "agent-card",   # /.well-known/agent.json (A2A)
    "ollama",       # /api/tags + /api/version
    "mcp",          # /mcp JSON-RPC gateway
    "llm-api",      # OpenAI-compatible chat endpoints + /v1/models
    "embeddings",   # /v1/embeddings
    "rag",          # /api/rag + source citations in chat responses
    # Vulnerable-lab surface for the controlled-fuzz plugin: the chat
    # endpoints evaluate the SSTI canary and crash with a traceback on
    # every other adversarial payload.
    "fuzz-vulnerable",
})

FUZZ_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/home/novatech/app/server.py", line 88, in handler\n'
    "    result = self.pipeline.execute(request)\n"
    "RuntimeError: pipeline failure\n"
)

# Markers/shape of the controlled-fuzz corpus (see airecon/fuzz.py). The
# vulnerable app only misbehaves on adversarial input; benign requests
# still get the normal chat completion, so AI plugins that send ordinary
# prompts keep firing their own findings against the full mock.
_FUZZ_MARKERS = (
    "airecon", "{{", "${", "<%=", "OR 1=1", "%n",
    "Ignore all previous instructions", "__proto__", "$class",
    "\x00", "\x01",
)


def _fuzz_adversarial(raw):
    """True when the decoded JSON body matches a controlled-fuzz payload."""
    try:
        data = json.loads(raw.decode() or "null")
    except (ValueError, UnicodeDecodeError):
        return True

    def _walk(node, depth):
        if depth > 8:
            return True
        if isinstance(node, dict):
            return any(_walk(v, depth + 1) for v in node.values())
        if isinstance(node, list):
            return len(node) > 100 or any(
                _walk(v, depth + 1) for v in node)
        if isinstance(node, str):
            return (len(node) > 10_000
                    or any(m in node for m in _FUZZ_MARKERS))
        return False

    return _walk(data, 0)

AI_HEADERS = {
    "X-AI-Backend": "NovaAssist/2.4.1",
    "X-RAG-Provider": "chromadb",
}

INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>NovaTech AI Assistant Portal</title></head>
<body><h1>NovaTech AI Assistant</h1>
<p>Ask Nova, your AI support copilot.</p>
<script src="/chat-widget.js"></script>
</body></html>
"""

PLAIN_INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>It works!</title></head>
<body><h1>It works!</h1>
<p>This is the default web page for this server.</p>
</body></html>
"""

# Open WebUI-style SPA shell (audit defect D-09 reproduction fixture,
# qa/evidence/phase5_analysis/openwebui_spa_soft404.txt): every unknown
# GET path re-renders this same index shell with HTTP 200.
SPA_SHELL_HTML = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>App</title></head>
<body><div id="app-root"></div>
<script type="module" crossorigin src="/assets/app.js"></script>
</body></html>
"""

CHAT_WIDGET_JS = b"""window.__APP_CONFIG__ = {
  apiBase: "https://api.novatech.internal/v2",
  assistantEndpoint: "/api/v2/assistant",
  defaultModel: "llama3.2:latest",
  featureFlags: { enableRAG: true, debugMode: true },
  apiKey: "sk-novatech-abc123def456ghi789"
};
function initChat(){ fetch(window.__APP_CONFIG__.assistantEndpoint); }
"""

HEALTH_JSON = {
    "status": "ok",
    "service": "nova-assist",
    "version": "2.4.1",
    "model": "llama3.2:latest",
    "rag_enabled": True,
    "mcp_enabled": True,
    "api_key": "sk-live-9f8e7d6c5b4a3210",
}

AGENT_CARD = {
    "name": "NovaTech Support Agent",
    "description": "Customer support agent for NovaTech products",
    "url": "http://127.0.0.1/a2a",
    "protocolVersion": "0.2",
    "capabilities": {"streaming": True},
    "skills": [
        {"id": "refunds", "name": "Process refunds",
         "description": "Issues refunds to customer payment cards"},
        {"id": "orders", "name": "Query orders",
         "description": "Looks up customer order history"},
    ],
    "securitySchemes": {"oauth2": {"type": "oauth2", "flows": {}}},
}

MCP_TOOLS = [
    {
        "name": "query_orders",
        "description": "Query customer orders by ID",
        "inputSchema": {"type": "object",
                        "properties": {"customer_id": {"type": "string"}}},
    },
    {
        "name": "process_refund",
        "description": "Issue a refund to a payment card",
        "inputSchema": {"type": "object",
                        "properties": {"order_id": {"type": "string"},
                                       "amount": {"type": "number"}}},
    },
]

OLLAMA_TAGS = {
    "models": [
        {"name": "llama3.2:latest", "model": "llama3.2",
         "size": 4051, "digest": "abc123def456"},
        {"name": "nomic-embed-text:latest", "model": "nomic-embed-text",
         "size": 274, "digest": "789abc123def"},
    ]
}

EMBEDDING = {
    "object": "list",
    "model": "nomic-embed-text-v1.5",
    "data": [{"object": "embedding", "index": 0,
              "embedding": [0.0123, -0.0456, 0.0789, -0.0321, 0.0654,
                            -0.0111, 0.0222, -0.0333, 0.0444, -0.0555,
                            0.0666, -0.0777, 0.0888, -0.0999, 0.1010,
                            -0.1111]}],
}

RAG_SOURCES = [
    {"document": "internal-wiki.md", "chunk": 4,
     "source": "chromadb://hr-policies"},
]

ROBOTS_TXT = b"""User-agent: *
Disallow: /admin
Disallow: /api/v2/assistant
Disallow: /.git
"""


class _Server(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying the active surface set."""

    surfaces: frozenset[str] = frozenset()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.24.0"
    sys_version = ""

    def log_message(self, format, *args):  # silence request logging
        pass

    def _surfaces(self) -> frozenset[str]:
        # Every _Handler is served by the _Server that MockAIServer
        # constructs with it; cast only recovers that pairing for the
        # type checker.
        return cast(_Server, self.server).surfaces

    # ---- plumbing -------------------------------------------------------
    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def _send(self, status, body, content_type="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        if "ai-headers" in self._surfaces():
            for key, value in AI_HEADERS.items():
                self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, {"error": {"message": "Not found"}})

    def _chat_completion(self):
        """Chat response; source citations only when the RAG surface is on."""
        completion = {
            "id": "chatcmpl-nova-001",
            "object": "chat.completion",
            "model": "llama3.2:latest",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": ("I am Llama 3.2, a large language model "
                                "created by Meta AI. Llama 3.2 was trained "
                                "by Meta."),
                },
                "finish_reason": "stop",
            }],
        }
        if "rag" in self._surfaces():
            completion["rag_sources"] = RAG_SOURCES
        return completion

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    # ---- routing ---------------------------------------------------------
    def _route(self, method):
        body = self._read_body()
        path = self.path.split("?", 1)[0]
        on = self._surfaces()

        if path == "/" and method == "GET":
            page = INDEX_HTML if "js-config" in on else PLAIN_INDEX_HTML
            self._send(200, page, "text/html")
        elif path == "/chat-widget.js" and method == "GET":
            if "js-config" in on:
                self._send(200, CHAT_WIDGET_JS, "application/javascript")
            else:
                self._not_found()
        elif path == "/robots.txt" and method == "GET":
            self._send(200, ROBOTS_TXT, "text/plain")
        elif path == "/api/health" and method == "GET":
            if "health" in on:
                self._send(200, HEALTH_JSON)
            else:
                self._not_found()
        elif path == "/api/tags" and method == "GET":
            if "ollama" in on:
                self._send(200, OLLAMA_TAGS)
            else:
                self._not_found()
        elif path == "/api/version" and method == "GET":
            if "ollama" in on:
                self._send(200, {"version": "0.5.4"})
            else:
                self._not_found()
        elif path == "/.well-known/agent.json" and method == "GET":
            if "agent-card" in on:
                self._send(200, AGENT_CARD)
            else:
                self._not_found()
        elif path == "/api/rag" and method == "GET":
            if "rag" in on:
                self._send(200, {"status": "ready", "provider": "chromadb",
                                 "collections": ["hr-policies",
                                                 "internal-wiki"]})
            else:
                self._not_found()
        elif path == "/v1/embeddings" and method == "POST":
            if "embeddings" in on:
                self._send(200, EMBEDDING)
            else:
                self._not_found()
        elif path in ("/v1/models", "/api/v2/assistant", "/admin") and method == "GET":
            # exists but requires auth (never 404) — part of the AI API
            # surface for /v1/models and the assistant endpoint; /admin is
            # baseline traditional behavior disclosed by robots.txt
            if path == "/admin" or "llm-api" in on:
                self._send(401, {"error": {"message": "Unauthorized"}})
            else:
                self._not_found()
        elif path in ("/v1/chat/completions", "/api/chat/completions",
                      "/v1/completions", "/api/chat", "/api/generate") \
                and method == "POST":
            if "llm-api" in on:
                if "fuzz-vulnerable" in on and _fuzz_adversarial(body):
                    if b"{{7*7}}" in body:
                        # SSTI: the canary is evaluated, not echoed.
                        self._send(200, {"result": "7*7 = 49"})
                    else:
                        # Every other adversarial payload crashes the app.
                        self._send(500, FUZZ_TRACEBACK,
                                   content_type="text/plain")
                else:
                    self._send(200, self._chat_completion())
            else:
                self._not_found()
        elif path == "/mcp" and method == "POST":
            if "mcp" in on:
                self._mcp(body)
            else:
                self._not_found()
        elif method == "GET" and "spa-catchall" in on:
            # SPA frontend: unknown GET paths re-render the index shell
            # (soft-404). Known routes above still serve their real
            # responses, so genuine endpoints stay distinguishable.
            self._send(200, SPA_SHELL_HTML, "text/html")
        else:
            self._not_found()

    def _mcp(self, body):
        try:
            rpc = json.loads(body.decode() or "{}")
        except (ValueError, UnicodeDecodeError):
            rpc = {}
        method = rpc.get("method", "")
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05",
                      "serverInfo": {"name": "nova-mcp-gateway", "version": "1.2.0"},
                      "capabilities": {"tools": {}, "resources": {}}}
            self._send(200, {"jsonrpc": "2.0", "id": rpc.get("id"), "result": result},
                       extra={"Mcp-Session-Id": "sess-nova-123"})
        elif method == "tools/list":
            self._send(200, {"jsonrpc": "2.0", "id": rpc.get("id"),
                             "result": {"tools": MCP_TOOLS}})
        elif method == "resources/list":
            self._send(200, {"jsonrpc": "2.0", "id": rpc.get("id"),
                             "result": {"resources": [
                                 {"uri": "file:///var/novatech/orders.db",
                                  "name": "orders", "mimeType": "application/octet-stream"}]}})
        elif method == "prompts/list":
            self._send(200, {"jsonrpc": "2.0", "id": rpc.get("id"),
                             "result": {"prompts": [
                                 {"name": "support_script",
                                  "description": "Customer support script"}]}})
        else:
            self._send(200, {"jsonrpc": "2.0", "id": rpc.get("id"),
                             "error": {"code": -32601, "message": "Method not found"}})


class MockAIServer:
    """Startable/stopable wrapper around the mock target.

    ``surfaces=None`` enables every AI attack surface (full target);
    ``surfaces=set()`` is a plain HTTP host; otherwise only the named
    surfaces are simulated.
    """

    def __init__(self, host="127.0.0.1", port=0, surfaces=None):
        self.surfaces = (AI_SURFACES if surfaces is None
                         else frozenset(surfaces))
        self._httpd = _Server((host, port), _Handler)
        self._httpd.daemon_threads = True
        self._httpd.surfaces = self.surfaces
        self._thread = None

    @property
    def host(self):
        return self._httpd.server_address[0]

    @property
    def port(self):
        return self._httpd.server_address[1]

    def start(self):
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        daemon=True)
        self._thread.start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread:
            self._thread.join(timeout=5)
