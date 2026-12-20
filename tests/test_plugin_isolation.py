"""Isolated-fixture validation of the retained AI plugins.

Each AI plugin must fire on the attack surface it targets even when every
other AI surface is absent (sensitivity), and the whole AI plugin set
must stay silent against a plain HTTP host (specificity). Fixtures are
per-surface mock servers (see mock_server.AI_SURFACES); the engine is
driven with --force-services so no port scan runs and exactly the plugin
under test executes.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from airecon.engine import Engine
from airecon.targets import parse_targets

from .mock_server import AI_SURFACES, MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
}

# (plugin name, isolated surface set, expected finding titles)
# Surfaces mirror the AI-300 attack-surface categories: LLM infrastructure,
# inference servers, AI applications, MCP, A2A, RAG, vector DBs,
# embeddings, and the AI supply chain (leaked keys/config).
ISOLATION_CASES = [
    ("AI Header Fingerprint", {"ai-headers"},
     ["HTTP header leak: x-ai-backend (AI backend identity disclosed)",
      "HTTP header leak: x-rag-provider (RAG provider disclosed)"]),
    ("AI Health Endpoints", {"health"},
     ["Exposed AI configuration at /api/health",
      "Leaked credential in /api/health (key: api_key)"]),
    ("AI JS Config Mining", {"js-config"},
     ["OpenAI-style API key in JavaScript"]),
    ("A2A Agent Card Discovery", {"agent-card"},
     ["A2A Agent Card exposed: NovaTech Support Agent"]),
    ("Inference Server Detect", {"ollama"},
     ["Ollama inference server exposed (2 models)"]),
    ("MCP Enumerate", {"mcp"},
     ["MCP server exposes 2 tool(s)"]),
    ("OpenAI API Detect", {"llm-api"},
     ["OpenAI-compatible API surface detected",
      "Unauthenticated OpenAI-compatible chat endpoint"]),
    ("AI Model Fingerprint", {"llm-api"},
     ["AI model family identified: Llama (Meta)"]),
    ("RAG Probe", {"llm-api", "rag", "embeddings"},
     ["RAG pipeline detected via source citations in chat response",
      "Embeddings endpoint exposed (16-dim vectors)",
      "RAG-shaped endpoint reachable: /api/rag (HTTP 200)"]),
]

AI_PLUGIN_NAMES = [name for name, _, _ in ISOLATION_CASES]


def _run_engine(server, tmp_path, only_plugins):
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(
        targets, config=CONFIG,
        only_plugins=only_plugins,
        force_services={("tcp", server.port): "http"},
    )
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    findings_path = tmp_path / "results" / "127.0.0.1" / "findings.json"
    return json.loads(findings_path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "plugin,surfaces,expected",
    ISOLATION_CASES,
    ids=[name for name, _, _ in ISOLATION_CASES])
def test_ai_plugin_fires_on_its_isolated_surface(tmp_path, plugin, surfaces,
                                                 expected):
    """Sensitivity: with only its target surface present, the plugin
    detects it — no other AI surface is needed to trigger the finding."""
    assert surfaces <= AI_SURFACES
    server = MockAIServer(surfaces=surfaces)
    server.start()
    try:
        findings = _run_engine(server, tmp_path, only_plugins=[plugin])
    finally:
        server.stop()
    titles = [f["title"] for f in findings]
    missing = [exp for exp in expected
               if not any(exp in t for t in titles)]
    assert not missing, (
        f"{plugin} missed its isolated surface {sorted(surfaces)}: "
        f"missing {missing}; got {titles}")


def test_ai_plugins_silent_on_plain_http(tmp_path):
    """Specificity: against a plain HTTP host with every AI surface
    absent, none of the retained AI plugins produces a finding."""
    server = MockAIServer(surfaces=set())
    server.start()
    try:
        # sanity: the fixture really is plain HTTP, not a dead port
        base = f"http://127.0.0.1:{server.port}"
        index = httpx.get(base + "/", timeout=5)
        assert index.status_code == 200
        assert "X-AI-Backend" not in index.headers
        for path in ("/api/health", "/api/tags", "/.well-known/agent.json",
                     "/v1/models"):
            assert httpx.get(base + path, timeout=5).status_code == 404
        assert httpx.post(base + "/v1/chat/completions", timeout=5,
                          json={}).status_code == 404

        findings = _run_engine(server, tmp_path,
                              only_plugins=AI_PLUGIN_NAMES)
    finally:
        server.stop()
    # The single by-design exception: AI Header Fingerprint also does
    # passive banner fingerprinting, so the generic Server header is
    # flagged on any HTTP host. Nothing AI-specific may fire.
    allowed = {"HTTP header leak: server (Server banner fingerprint)"}
    unexpected = [f["title"] for f in findings
                  if f["title"] not in allowed]
    assert not unexpected, (
        f"AI plugins fired on a plain HTTP host: {unexpected}")
