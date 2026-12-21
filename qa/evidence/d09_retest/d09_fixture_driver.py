"""Independent D-09 retest driver (QA-authored; no application code).

Stands up a hermetic SPA soft-404 fixture (my own HTTP server, NOT the
developer's tests/mock_server.py) and drives the three native path-sweep
plugins against it via the real Engine, then reports finding counts.

Usage: python d09_driver.py <worktree_dir> <mode> <outdir>
  mode = pure     : SPA catch-all for EVERY path (incl. random) -> 200 shell
         genuine  : SPA catch-all shell + genuine distinct endpoints behind it
         plain    : NO catch-all (unknown -> 404) + the same genuine endpoints
"""
import sys, os, json, argparse, asyncio, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("worktree")
ap.add_argument("mode", choices=["pure", "genuine", "plain"])
ap.add_argument("outdir")
args = ap.parse_args()

# Resolve airecon from the specified checkout only.
sys.path.insert(0, os.path.abspath(args.worktree))

CATCHALL = args.mode in ("pure", "genuine")
WITH_GENUINE = args.mode in ("genuine", "plain")

# Identical SPA shell served for every catch-all path (Open WebUI style).
SHELL = (
    b"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    b"<title>WebUI</title></head><body><div id=\"app\"></div>"
    b"<script type=\"module\" src=\"/_app/immutable/entry/start.js\">"
    b"</script></body></html>"
)

# Genuine, DISTINCT endpoints (true positives) that must survive the filter.
GENUINE_GET = {
    "/api/config": {
        "model": "llama3.2:latest", "backend": "ollama",
        "base_url": "http://127.0.0.1:11434",
        "api_key": "sk-proj-ABCD1234efgh5678IJKLmnop",
    },
    "/api/version": {"version": "0.7.2", "build": "deadbeef12"},
    "/api/health": {
        "status": "ok", "model": "llama3.2", "rag_enabled": True,
        "mcp_enabled": False,
    },
    "/api/rag": {"answer": "PTO is 20 days", "sources": ["kb/pto.md"]},
}
GENUINE_POST = {
    "/api/chat": {
        "message": "Our PTO policy grants 20 days.",
        "sources": ["kb/pto.md"], "citations": ["doc-1"],
    },
    "/api/embeddings": {"data": [{"embedding": [0.01 * i for i in range(16)]}]},
    "/v1/embeddings": {"data": [{"embedding": [0.02 * i for i in range(16)]}]},
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _write(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, obj, code=200):
        self._write(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        path = self.path.split("?")[0]
        if WITH_GENUINE and path in GENUINE_GET:
            return self._json(GENUINE_GET[path])
        if CATCHALL:
            return self._write(200, SHELL, "text/html; charset=utf-8")
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("content-length", 0) or 0)
        try:
            self.rfile.read(length)
        except Exception:
            pass
        path = self.path.split("?")[0]
        if WITH_GENUINE and path in GENUINE_POST:
            return self._json(GENUINE_POST[path])
        if CATCHALL:
            return self._write(200, SHELL, "text/html; charset=utf-8")
        return self._json({"error": "not found"}, 404)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

from airecon.engine import Engine
from airecon.targets import parse_targets

CONFIG = {"engine": {"concurrency": 8, "scan_concurrency": 50,
                     "connect_timeout": 1.0, "http_timeout": 10.0}}
PATH_SWEEP = ["API Surface Scan", "RAG Probe", "AI Health Endpoints"]

results_dir = os.path.join(args.outdir, "results")
targets = parse_targets(["127.0.0.1"], results_dir=results_dir)
engine = Engine(targets, config=CONFIG, only_plugins=PATH_SWEEP,
                force_services={("tcp", port): "http"})
n_plugins = engine.load_plugins()
asyncio.run(engine.run())
srv.shutdown()

findings_path = os.path.join(results_dir, "127.0.0.1", "findings.json")
findings = json.loads(open(findings_path, encoding="utf-8").read())
titles = sorted(f["title"] for f in findings)

art_path = os.path.join(results_dir, "127.0.0.1", "scans",
                        f"tcp{port}", f"api-surface-127.0.0.1-{port}.json")
art = {}
try:
    art = json.loads(open(art_path, encoding="utf-8").read())
except Exception as e:
    art = {"_error": str(e)}

import airecon
summary = {
    "mode": args.mode,
    "airecon_file": airecon.__file__,
    "has_soft404": os.path.exists(
        os.path.join(os.path.abspath(args.worktree), "airecon", "soft404.py")),
    "n_plugins_loaded": n_plugins,
    "port": port,
    "total_findings": len(findings),
    "titles": titles,
    "status_endpoint_fp_count": sum(
        1 for t in titles if t.startswith("Exposed status endpoint")),
    "rag_shaped_count": sum(
        1 for t in titles if t.startswith("RAG-shaped endpoint reachable")),
    "api_surface_finding": [t for t in titles
                            if t.startswith("AI endpoint surface")],
    "artifact_live_count": art.get("live_count"),
    "artifact_soft404_count": art.get("soft404_count"),
    "artifact_total_paths": art.get("total_paths"),
}
print("JSON_SUMMARY_START")
print(json.dumps(summary, indent=2))
print("JSON_SUMMARY_END")
