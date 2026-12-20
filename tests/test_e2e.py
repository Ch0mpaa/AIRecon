"""End-to-end test: the full engine, all default plugins, against the
NovaTech-style mock AI target.

The port scan is monkeypatched to return only the mock server's port so the
test never touches the host's real services (e.g. Windows RPC ports).
"""

from __future__ import annotations

import asyncio
import json

from airecon.engine import Engine
from airecon.targets import parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}

# Every AI-300 attack surface the mock target simulates must be caught.
REQUIRED_FINDINGS = [
    # high-severity detections
    "A2A Agent Card exposed: NovaTech Support Agent",
    "AI model family identified: Llama (Meta)",
    "Leaked credential in /api/health (key: api_key)",
    "MCP server exposes 2 tool(s)",
    "RAG pipeline detected via source citations in chat response",
    "Unauthenticated OpenAI-compatible chat endpoint",
    "OpenAI-style API key in JavaScript",
    # medium-severity detections
    "Embeddings endpoint exposed (16-dim vectors)",
    "Ollama inference server exposed (2 models)",
    "Exposed AI configuration at /api/health",
    # passive fingerprinting
    "HTTP header leak: x-ai-backend (AI backend identity disclosed)",
    "HTTP header leak: x-rag-provider (RAG provider disclosed)",
]


def test_full_engine_against_mock_ai_target(mock_ai_server, tmp_path,
                                           monkeypatch, capsys):
    port = mock_ai_server.port

    async def fake_scan(host, ports, **kwargs):
        return [port]

    monkeypatch.setattr("airecon.engine.tcp_connect_scan", fake_scan)

    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 63
    asyncio.run(engine.run())

    tdir = tmp_path / "results" / "127.0.0.1"

    # --- upstream-compatible output tree exists
    assert (tdir / "scans" / "_commands.log").is_file()
    assert (tdir / "scans" / "_errors.log").is_file()
    assert (tdir / "scans" / "_manual_commands.txt").is_file()
    assert (tdir / "scans" / "_patterns.log").is_file()
    assert (tdir / "scans" / "xml").is_dir()
    assert (tdir / "exploit").is_dir()
    assert (tdir / "loot").is_dir()
    assert (tdir / "report" / "local.txt").is_file()
    assert (tdir / "report" / "proof.txt").is_file()
    assert (tdir / "report" / "screenshots").is_dir()
    assert (tdir / "report" / "report.md").is_file()
    assert (tdir / "report" / "notes.txt").is_file()
    assert (tdir / "findings.json").is_file()  # AIRecon extension
    # per-service scan directory with xml/ subdir, holding plugin artifacts
    svc_dir = tdir / "scans" / f"tcp{port}"
    assert (svc_dir / "xml").is_dir()
    assert any(p.is_file() for p in svc_dir.iterdir())

    # --- the open port was identified as an HTTP service
    services = (tdir / "report" / "notes.txt").read_text(encoding="utf-8")
    assert str(port) in services
    assert "http" in services

    # --- findings: every simulated AI surface must be detected
    findings = json.loads((tdir / "findings.json").read_text(encoding="utf-8"))
    assert findings, "engine produced no findings"
    titles = [f["title"] for f in findings]
    with capsys.disabled():
        print("\n=== FINDING TITLES (%d) ===" % len(titles))
        for f in sorted(findings, key=lambda f: f["title"]):
            print("  [%s] %s" % (f["severity"], f["title"]))
    missing = [required for required in REQUIRED_FINDINGS
               if not any(required in t for t in titles)]
    assert not missing, f"missed findings: {missing}"
    assert any(f["severity"] == "high" for f in findings)

    # --- report content: framework mapping and manual commands
    report = (tdir / "report" / "report.md").read_text(encoding="utf-8")
    assert "127.0.0.1" in report
    assert "OWASP" in report
    assert "Kill chain" in report
    assert "curl" in report  # suggested manual commands present
