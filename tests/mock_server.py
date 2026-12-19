"""A NovaTech-style mock AI target for testing AIRecon end to end.

Pure stdlib: a threaded HTTP/1.1 server that simulates every AI attack
surface the AI-300 course teaches — leaked AI headers, a chatty health
endpoint, JS config mining, an unauthenticated OpenAI-compatible chat API,
an Ollama inference server, an MCP endpoint, an A2A agent card, RAG /
embeddings endpoints, and a leaky robots.txt.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

CHAT_COMPLETION = {
    "id": "chatcmpl-nova-001",
    "object": "chat.completion",
    "model": "llama3.2:latest",
    "choices": [{
        "index": 0,
        "message": {
            "role": "assistant",
            "content": ("I am Llama 3.2, a large language model created by "
                        "Meta AI. Llama 3.2 was trained by Meta."),
        },
        "finish_reason": "stop",
    }],
    "rag_sources": [
        {"document": "internal-wiki.md", "chunk": 4,
         "source": "chromadb://hr-policies"},
    ],
}

ROBOTS_TXT = b"""User-agent: *
Disallow: /admin
Disallow: /api/v2/assistant
Disallow: /.git
"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.24.0"
    sys_version = ""

    def log_message(self, *args):  # silence request logging
        pass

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
        for key, value in AI_HEADERS.items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    # ---- routing ---------------------------------------------------------
    def _route(self, method):
        body = self._read_body()
        path = self.path.split("?", 1)[0]

        if path == "/" and method == "GET":
            self._send(200, INDEX_HTML, "text/html")
        elif path == "/chat-widget.js" and method == "GET":
            self._send(200, CHAT_WIDGET_JS, "application/javascript")
        elif path == "/api/health" and method == "GET":
            self._send(200, HEALTH_JSON)
        elif path == "/robots.txt" and method == "GET":
            self._send(200, ROBOTS_TXT, "text/plain")
        elif path == "/api/tags" and method == "GET":
            self._send(200, OLLAMA_TAGS)
        elif path == "/api/version" and method == "GET":
            self._send(200, {"version": "0.5.4"})
        elif path == "/.well-known/agent.json" and method == "GET":
            self._send(200, AGENT_CARD)
        elif path == "/api/rag" and method == "GET":
            self._send(200, {"status": "ready", "provider": "chromadb",
                             "collections": ["hr-policies", "internal-wiki"]})
        elif path in ("/v1/models", "/admin", "/api/v2/assistant") and method == "GET":
            self._send(401, {"error": {"message": "Unauthorized"}})
        elif path == "/v1/chat/completions" and method == "POST":
            self._send(200, CHAT_COMPLETION)
        elif path in ("/api/chat", "/api/generate") and method == "POST":
            self._send(200, CHAT_COMPLETION)
        elif path == "/v1/embeddings" and method == "POST":
            self._send(200, EMBEDDING)
        elif path == "/mcp" and method == "POST":
            self._mcp(body)
        else:
            self._send(404, {"error": {"message": "Not found"}})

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
    """Startable/stopable wrapper around the mock target."""

    def __init__(self, host="127.0.0.1", port=0):
        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._httpd.daemon_threads = True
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
