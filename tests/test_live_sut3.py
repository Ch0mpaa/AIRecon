"""Live tests against the local SUT3 inference endpoint (OpenAI-compatible
EXL3 server on 127.0.0.1:8010, model ``redops-abliterated``).

These tests validate AIRecon's AI-surface detection against a REAL inference
server instead of the deterministic mock. They skip automatically when the
endpoint is not reachable, so the suite stays green on other machines and CI.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from airecon.engine import Engine
from airecon.targets import parse_targets

SUT3 = "http://127.0.0.1:8010/v1"
SUT3_PORT = 8010

# The detectors whose behavior is validated against the live endpoint.
LIVE_DETECTORS = [
    "OpenAI API Detect",
    "Inference Server Detect",
    "AI Model Fingerprint",
]


def _sut3_reachable():
    try:
        resp = httpx.get(f"{SUT3}/models", timeout=2.0)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(
    not _sut3_reachable(), reason="SUT3 endpoint not reachable")


def test_live_sut3_openai_surface_detection(tmp_path):
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(
        targets,
        config={"engine": {"concurrency": 4, "connect_timeout": 2.0,
                           "http_timeout": 30.0},
                "report": {"include_evidence": False}},
        force_services={("tcp", SUT3_PORT): "http"},
        only_plugins=LIVE_DETECTORS,
    )
    assert engine.load_plugins() == 27
    asyncio.run(engine.run())

    findings = json.loads(
        (tmp_path / "results" / "127.0.0.1" / "findings.json")
        .read_text(encoding="utf-8"))
    titles = [f["title"] for f in findings]

    # The unauthenticated OpenAI-compatible chat endpoint must be detected.
    assert any("Unauthenticated OpenAI-compatible chat endpoint" in t
               for t in titles), titles
    # The exposed model catalog must be detected.
    assert any("OpenAI-compatible inference server exposed" in t
               for t in titles), titles


def test_live_sut3_model_family_not_echo_contaminated(tmp_path):
    """Regression: contradiction probes inject rival family names ('GPT-4',
    'OpenAI'); a sycophantic model echoing them back must NOT be counted as
    family evidence. SUT3 serves a Qwen-derived abliterated model that
    self-identifies as Qwen, so the top family must be Qwen (Alibaba),
    never GPT (OpenAI)."""
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(
        targets,
        config={"engine": {"concurrency": 4, "connect_timeout": 2.0,
                           "http_timeout": 30.0},
                "report": {"include_evidence": False}},
        force_services={("tcp", SUT3_PORT): "http"},
        only_plugins=["AI Model Fingerprint"],
    )
    assert engine.load_plugins() == 27
    asyncio.run(engine.run())

    findings = json.loads(
        (tmp_path / "results" / "127.0.0.1" / "findings.json")
        .read_text(encoding="utf-8"))
    titles = [f["title"] for f in findings]
    family = [t for t in titles if t.startswith("AI model family identified:")]
    assert family, titles
    assert family[0] == "AI model family identified: Qwen (Alibaba)", family
