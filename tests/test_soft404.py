"""D-09 regression: SPA soft-404 catch-alls must not be reported as live
endpoints, while genuine endpoint responses must keep being reported.

The ``spa-catchall`` mock surface reproduces the auditor's fixture
(``qa/evidence/phase5_analysis/openwebui_spa_soft404.txt``): an
Open WebUI-style SPA frontend answers every unknown GET path with
``200`` plus the same ``index.html`` shell. Pre-fix, the three
path-sweep plugins turned that catch-all into ~25 false positives
("61 live paths", 5 RAG-shaped endpoints, ~18 status endpoints).
"""

from __future__ import annotations

import asyncio
import json

import pytest

from airecon.engine import Engine
from airecon.soft404 import Soft404Probe
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
}

# The three plugin families the audit found over-reporting against the
# SPA catch-all (D-09).
PATH_SWEEP_PLUGINS = [
    "API Surface Scan",
    "RAG Probe",
    "AI Health Endpoints",
]

# Genuine-signal titles that must survive the soft-404 filter both on a
# plain mock (no catch-all) and behind the catch-all shell.
GENUINE_TITLES = [
    "Exposed AI configuration at /api/health",
    "Leaked credential in /api/health (key: api_key)",
    "RAG-shaped endpoint reachable: /api/rag (HTTP 200)",
]


# ---- unit tests: the detector itself ------------------------------------

class _StubResponse:
    def __init__(self, status_code, content_type, text):
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self.text = text


class _StubService:
    """Scripted service: ``handler(path) -> (status, ctype, body)``."""

    def __init__(self, handler):
        self._handler = handler
        self.requested = []

    async def get(self, path, timeout=None):
        self.requested.append(path)
        status, ctype, body = self._handler(path)
        return _StubResponse(status, ctype, body)


def _templated_shell(path):
    """SPA shell that echoes the requested path into the page (some
    frontends template the route into an otherwise identical shell)."""
    return (f"<!DOCTYPE html><html><body><div id=app></div>"
            f"<script>router.render('{path}')</script></body></html>")


def test_catch_all_shell_is_detected_even_when_path_templated():
    """A probe response that is the calibrated shell re-rendered for a
    different path is a soft-404; a genuine JSON response is not."""

    def handler(path):
        if path.startswith("/airecon-nonexistent-") or path == "/api/rag":
            return 200, "text/html", _templated_shell(path)
        return 200, "application/json", '{"models": ["llama3.2"]}'

    async def make():
        service = _StubService(handler)
        probe = Soft404Probe(service, 5.0)
        await probe.calibrate()
        assert probe.calibrated
        # The catch-all re-rendering for a swept path is a soft-404...
        assert probe.is_catch_all(
            200, "text/html", _templated_shell("/api/rag"), "/api/rag")
        # ...while the genuine JSON endpoint is not.
        assert not probe.is_catch_all(
            200, "application/json",
            '{"models": ["llama3.2"], "api_key": "k"}', "/api/config")
        # A 401 answer is never a soft-404 (401-vs-404 technique).
        assert not probe.is_catch_all(
            401, "application/json", '{"error": "unauthorized"}',
            "/api/rag")
        # Calibration probed exactly one bogus path.
        assert len(service.requested) == 1
        assert service.requested[0].startswith("/airecon-nonexistent-")

    asyncio.run(make())


def test_no_signature_when_bogus_path_is_rejected():
    """When the bogus path gets 404 (a server without a catch-all),
    nothing is filtered and every response keeps its normal meaning."""

    async def make():
        service = _StubService(
            lambda path: (404, "application/json",
                          '{"error": "not found"}'))
        probe = Soft404Probe(service, 5.0)
        await probe.calibrate()
        assert not probe.calibrated
        assert not probe.is_catch_all(
            200, "text/html", "<html>anything</html>", "/api/rag")

    asyncio.run(make())


def test_bogus_401_is_not_a_signature():
    """A blanket 401 gate on the bogus path must not create a filter
    signature: 401 still carries endpoint-existence signal."""

    async def make():
        service = _StubService(
            lambda path: (401, "application/json",
                          '{"error": "unauthorized"}'))
        probe = Soft404Probe(service, 5.0)
        await probe.calibrate()
        assert not probe.calibrated

    asyncio.run(make())


# ---- engine tests: the auditor's reproduction fixture --------------------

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


def test_spa_catchall_alone_yields_zero_path_findings(tmp_path):
    """Pure SPA catch-all (the D-09 fixture): none of the three
    path-sweep plugins may report the shell as live endpoints."""
    server = MockAIServer(surfaces={"spa-catchall"})
    server.start()
    try:
        findings = _run_engine(server, tmp_path, PATH_SWEEP_PLUGINS)
    finally:
        server.stop()
    titles = [f["title"] for f in findings]
    assert titles == [], (
        f"path-sweep plugins reported SPA catch-all re-renderings as "
        f"findings: {titles}")


def test_spa_catchall_preserves_genuine_endpoints(tmp_path):
    """Behind the catch-all shell, genuine JSON endpoints (the audit's
    /api/config-style true positives) must still be reported — and only
    those: no catch-all re-rendering may appear as a finding."""
    server = MockAIServer(surfaces={"spa-catchall", "health", "rag",
                                    "llm-api", "embeddings"})
    server.start()
    try:
        findings = _run_engine(server, tmp_path, PATH_SWEEP_PLUGINS)
    finally:
        server.stop()
    titles = [f["title"] for f in findings]

    # True positives preserved (the genuine endpoints answer with their
    # own JSON, not the shell).
    missing = [t for t in GENUINE_TITLES if t not in titles]
    assert not missing, f"genuine endpoints lost behind the shell: {missing}"

    # Catch-all re-renderings are not endpoints.
    assert not [t for t in titles if t.startswith("Exposed status endpoint")]
    rag_shaped = sorted(
        t for t in titles if t.startswith("RAG-shaped endpoint"))
    assert rag_shaped == ["RAG-shaped endpoint reachable: "
                         "/api/rag (HTTP 200)"], titles

    # The endpoint-surface finding may only count the genuine live paths,
    # not the wordlist-sized catch-all (pre-fix: "61 live paths").
    surface = [t for t in titles if t.startswith("AI endpoint surface")]
    assert len(surface) == 1, titles
    assert "61 live path" not in surface[0]

    # Honest artifact: the raw status map keeps the observed statuses and
    # the catch-all paths are recorded as what they are.
    artifact_path = (
        tmp_path / "results" / "127.0.0.1" / "scans"
        / f"tcp{server.port}" / f"api-surface-127.0.0.1-{server.port}.json")
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert artifact["soft404_count"] > 50
    # A pure catch-all re-rendering is recorded as soft-404...
    assert "/api/search" in artifact["soft404_paths"]
    assert artifact["status_map"]["/api/search"] == 200  # raw observation kept
    # ...while the genuine /api/rag endpoint is not soft-404.
    assert "/api/rag" not in artifact["soft404_paths"]


def test_plain_mock_behavior_unchanged(tmp_path):
    """Without a catch-all, the soft-404 filter must not suppress
    anything: the genuine mock endpoints keep producing their findings."""
    server = MockAIServer(surfaces={"health", "rag", "llm-api",
                                    "embeddings"})
    server.start()
    try:
        findings = _run_engine(server, tmp_path, PATH_SWEEP_PLUGINS)
    finally:
        server.stop()
    titles = [f["title"] for f in findings]
    missing = [t for t in GENUINE_TITLES if t not in titles]
    assert not missing, (
        f"soft-404 filtering changed non-SPA behavior: missing {missing}; "
        f"got {titles}")
