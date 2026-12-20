"""P7 acceptance: coverage vs ground truth.

The mock AI target is the ground truth. Two directions must hold:

- recall: with every attack surface enabled, the engine detects every
  ground-truth surface (the full REQUIRED_FINDINGS set from the e2e
  test), and coverage accounting matches the execution history exactly;
- specificity: with only one surface enabled, the engine reports only
  that surface — disabled surfaces are never claimed, while the
  execution/coverage accounting stays honest about what actually ran.
"""

from __future__ import annotations

import asyncio
import json
import shutil
from collections import Counter

from airecon.engine import Engine
from airecon.targets import parse_targets

from .mock_server import MockAIServer
from .test_e2e import REQUIRED_FINDINGS

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}


def _run_engine(server, results, monkeypatch):
    async def fake_scan(host, ports, **kwargs):
        return [server.port]

    monkeypatch.setattr("airecon.engine.tcp_connect_scan", fake_scan)
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    engagement = results / "_engagement"
    findings = [
        json.loads(line) for line in
        (engagement / "entities.jsonl")
        .read_text(encoding="utf-8").splitlines()]
    execution = [
        json.loads(line) for line in
        (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()]
    coverage = json.loads(
        (engagement / "coverage.json").read_text(encoding="utf-8"))
    return findings, execution, coverage


def _finding_keys(entities):
    return {a for e in entities if e["kind"] == "finding"
            for a in ([e["key"]] if isinstance(e["key"], str)
                      else e["key"])}


def test_full_target_recall(mock_ai_server, tmp_path, monkeypatch):
    results = tmp_path / "results"
    entities, execution, coverage = _run_engine(
        mock_ai_server, results, monkeypatch)

    # every ground-truth attack surface is detected
    detected = json.dumps(entities)
    missing = [f for f in REQUIRED_FINDINGS if f not in detected]
    assert not missing, "undetected ground-truth surfaces: " + ", ".join(
        m for m in missing)

    # coverage accounting matches the execution history exactly
    assert coverage["totals"]["executions"] == dict(
        Counter(row["status"] for row in execution))


def test_restricted_target_specificity(tmp_path, monkeypatch):
    # Hermetic ground truth: the exact finding set below is the
    # engine's documented nmap-absent baseline, so nmap is masked
    # inside this test regardless of whether the host has it (audit
    # D-08: the test used to fail on any host with nmap installed).
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "nmap" else real_which(b))
    server = MockAIServer(surfaces={"ai-headers"})
    server.start()
    try:
        results = tmp_path / "results"
        entities, execution, coverage = _run_engine(
            server, results, monkeypatch)

        # exactly the honest ground truth of the restricted target is
        # reported: the two leaked X-AI-* headers plus the generic HTTP
        # exposure every plain-HTTP server has — and nothing else
        titles = sorted(
            e["attributes"]["title"] for e in entities
            if e["kind"] == "finding")
        assert titles == sorted([
            "HTTP header leak: server (Server banner fingerprint)",
            "HTTP header leak: x-ai-backend (AI backend identity disclosed)",
            "HTTP header leak: x-rag-provider (RAG provider disclosed)",
            "Page title: It works!",
            "Server banner: nginx/1.24.0",
            ("Missing security headers (Content-Security-Policy, "
             "X-Frame-Options, Strict-Transport-Security)"),
            "robots.txt reveals 3 sensitive path(s)",
        ]), titles
        # disabled surfaces are never claimed
        detected = json.dumps(entities)
        for absent in ("Llama", "Ollama", "MCP server exposes",
                       "RAG pipeline detected", "Embeddings endpoint",
                       "A2A Agent Card", "api_key", "chat endpoint"):
            assert absent not in detected, absent

        # execution/coverage accounting stays honest about what ran:
        # the plugin set is identical to a full run, only detection
        # differs, and the accounting still matches the history
        assert coverage["totals"]["executions"] == dict(
            Counter(row["status"] for row in execution))
        assert any(row["status"] == "completed" for row in execution)
    finally:
        server.stop()
