"""No-LLM acceptance test (tooling-integration item 5, audit step 5).

The acceptance criterion: a selected assessment profile — the full
default profile, which is the native floor plus whatever it schedules —
completes end-to-end against the lab target with no LLM configured
anywhere. No provider SDK is ever imported, no LLM API host is ever
contacted, and no LLM credential is ever consulted: the run scrubs
every provider credential from the environment first and still produces
its findings and the complete evidence pipeline (index, triage, vault,
execution accounting). Adapters are opt-in via tags and each has its own
lab test; Giskard, the only LLM-dependent integration, is excluded from
the plugin inventory entirely.
"""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path

import pytest

from airecon.engine import Engine
from airecon.targets import parse_targets
from tests.mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}

# Every LLM provider credential/endpoint variable the environment might
# carry. The acceptance run scrubs all of them before starting.
LLM_ENV_VARS = [
    "OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY", "GEMINI_API_KEY", "AZURE_OPENAI_API_KEY",
    "COHERE_API_KEY", "MISTRAL_API_KEY", "GROQ_API_KEY",
    "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "REPLICATE_API_TOKEN",
    "HF_TOKEN", "HUGGING_FACE_HUB_TOKEN",
]

# Provider SDKs that must never be imported by AIRecon.
LLM_SDKS = [
    "openai", "anthropic", "google.generativeai", "cohere", "mistralai",
    "groq", "together", "replicate", "giskard", "litellm", "langchain",
]

# LLM API hosts that must never appear anywhere in the engagement output.
LLM_HOSTS = [
    "api.openai.com", "api.anthropic.com",
    "generativelanguage.googleapis.com", "api.cohere.ai",
    "api.mistral.ai", "api.groq.com", "api.together.xyz",
    "openrouter.ai", "api.replicate.com",
]

_IMPORT_RE = re.compile(
    r"^\s*(?:import|from)\s+("
    + "|".join(re.escape(sdk) for sdk in LLM_SDKS)
    + r")\b")


def test_no_llm_sdk_is_ever_imported():
    """Static invariant: no AIRecon source imports an LLM provider SDK."""
    root = Path(__file__).resolve().parent.parent / "airecon"
    sources = list(root.glob("*.py")) + list(
        (root / "default-plugins").glob("*.py"))
    assert len(sources) > 50
    for path in sources:
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            assert not _IMPORT_RE.match(line), (
                f"{path.name}:{lineno}: LLM SDK import: {line.strip()}")


def test_full_profile_completes_with_no_llm_configured(
        tmp_path, monkeypatch):
    """The acceptance run: full default profile, every LLM credential
    scrubbed, end-to-end against the lab target. The run completes, the
    native floor produces findings, the complete evidence pipeline is
    built out, and no LLM is contacted anywhere."""
    for var in LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    server = MockAIServer()
    server.start()

    async def fake_scan(host, ports, **kwargs):
        return [server.port]

    import airecon.engine as engine_mod
    monkeypatch.setattr(engine_mod, "tcp_connect_scan", fake_scan)

    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    # Giskard, the only LLM-dependent integration, is not in the
    # inventory at all.
    assert not any("giskard" in p.name.lower()
                   for p in engine.plugins)
    try:
        asyncio.run(engine.run())
    finally:
        server.stop()

    # 1. No LLM SDK was imported at any point during the run.
    for sdk in LLM_SDKS:
        assert sdk.split(".")[0] not in sys.modules, sdk

    # 2. The native floor produced findings against the lab target.
    assert targets[0].findings, "no findings produced"

    # 3. The complete evidence pipeline was built out.
    engagement = results / "_engagement"
    for name in ("entities.jsonl", "relationships.jsonl",
                 "execution.jsonl"):
        path = engagement / name
        assert path.is_file(), name
        assert path.read_text(encoding="utf-8").strip(), name
    triage = engagement / "triage.json"
    assert triage.is_file()
    assert triage.read_text(encoding="utf-8").strip() != "[]"
    vault = engagement / "vault"
    assert vault.is_dir()
    assert list(vault.glob("*.md")), "no vault notes rendered"

    # 4. Execution accounting is honest: every row carries a real
    #    status (native floor ran; absent tools recorded, not hidden).
    import json
    rows = [json.loads(line) for line in
            (engagement / "execution.jsonl")
            .read_text(encoding="utf-8").splitlines() if line.strip()]
    assert rows
    assert all(r["status"] in ("ok", "skipped", "failed", "timeout",
                              "target-timeout", "completed")
               for r in rows)
    assert any(r["status"] == "ok" for r in rows)

    # 5. No LLM API host appears anywhere in the engagement output.
    contacted = []
    for path in results.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            for host in LLM_HOSTS:
                if host in text:
                    contacted.append((str(path), host))
    assert not contacted, contacted
