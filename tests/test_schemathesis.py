"""Tests for the Schemathesis external-tool adapter (API schema fuzzing).

Covers the ToolAdapter contract and the Schemathesis plugin: the
discovery gate (a real JSON OpenAPI/Swagger schema or an honest no-op),
command construction, normalization of the tool's machine-readable JSON
report into findings, honest no-ops (clean run, nothing tested,
unparsable report), the engine's missing-binary skip, and the full
pipeline path: a scheduled adapter run lands in the evidence index,
triage, and the Obsidian vault exactly like a native finding.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from airecon import evidence
from airecon.adapters import ToolAdapter
from airecon.engine import Engine
from airecon.targets import Service, parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

PLUGIN_NAME = "API Schema Fuzz (Schemathesis)"

# A minimal but real OpenAPI 3.0 schema (2 paths).
OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "vuln-api", "version": "1.0"},
    "paths": {
        "/items/{itemId}": {"get": {}},
        "/orders": {"post": {}},
    },
}

# The documented Schemathesis ``--report json`` shape (docs/guides/cicd.md).
FAILURE_REPORT = {
    "exit_code": 1,
    "stop_reason": "completed",
    "operations": {"total": 2, "selected": 2, "tested": 2,
                   "errored": 0, "skipped": 0, "skip_reasons": []},
    "test_cases": {"generated": 439, "with_failures": 3,
                   "unique_failures": 2, "without_checks": 0, "errored": 0},
    "phases": {
        "examples": {"status": "skip", "skip_reason": None},
        "coverage": {"status": "failure", "skip_reason": None},
        "fuzzing": {"status": "failure", "skip_reason": None},
        "stateful": {"status": "failure", "skip_reason": None},
    },
    "failures": [
        {"type": "ServerError", "title": "Server error",
         "severity": "critical", "count": 2,
         "operations": ["GET /items/{itemId}", "POST /orders"]},
        {"type": "UndefinedStatusCode", "title": "Undocumented status code",
         "severity": "medium", "count": 3, "operations": ["POST /items"]},
    ],
    "errors": [],
}

CLEAN_REPORT = dict(FAILURE_REPORT, exit_code=0, failures=[])

NOTHING_TESTED_REPORT = dict(
    FAILURE_REPORT,
    exit_code=2,
    operations={"total": 2, "selected": 2, "tested": 0,
                "errored": 0, "skipped": 2, "skip_reasons": ["filtered"]},
    failures=[],
)


def _serve(routes):
    """Start a threaded HTTP server; ``routes`` maps path to
    (status, body bytes, content type). Unlisted paths 404."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body, ctype = routes.get(
                self.path, (404, b"not found", "text/plain"))
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _client():
    # Mirror the engine's client configuration.
    return httpx.AsyncClient(
        verify=False, follow_redirects=True, trust_env=False,
        timeout=httpx.Timeout(5.0))


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("schemathesis-plugins")
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(root / "results"))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    return engine


def _plugin(loaded):
    return {p.name: p for p in loaded.plugins}[PLUGIN_NAME]


def _service(tmp_path, port):
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    service = Service(target, "tcp", port, "http")
    service.client = _client()
    return service


async def _aclose(service):
    await service.client.aclose()


# ------------------------------------------------------------- inventory

def test_adapter_inventory(loaded):
    plugin = _plugin(loaded)
    assert plugin.requires == ("schemathesis",)
    assert plugin.tags == ("fuzz", "http")
    assert plugin.matches("http") and plugin.matches("https")
    assert not plugin.matches("ftp")
    assert issubclass(type(plugin), ToolAdapter)


# --------------------------------------------------------- discovery gate

def test_gate_is_honest_noop_without_spec(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _serve({})  # everything 404s
    svc = _service(tmp_path, server.server_address[1])
    try:
        argv = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
    finally:
        asyncio.run(_aclose(svc))
        server.shutdown()
    assert argv is None
    assert svc.target.findings == []
    assert any("gate closed" in line
               for line in svc.target.log_lines)


def test_gate_rejects_json_without_schema_keys(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _serve({
        "/openapi.json": (200, json.dumps({"status": "ok"}).encode(),
                          "application/json"),
    })
    svc = _service(tmp_path, server.server_address[1])
    try:
        argv = asyncio.run(plugin.build_command(svc))
    finally:
        asyncio.run(_aclose(svc))
        server.shutdown()
    assert argv is None
    assert svc.target.findings == []


def test_gate_rejects_non_json_body(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _serve({
        "/openapi.json": (200, b"<html>swagger UI</html>", "text/html"),
    })
    svc = _service(tmp_path, server.server_address[1])
    try:
        argv = asyncio.run(plugin.build_command(svc))
    finally:
        asyncio.run(_aclose(svc))
        server.shutdown()
    assert argv is None


def test_command_shape_and_exposure_finding(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _serve({
        "/openapi.json": (200, json.dumps(OPENAPI_SPEC).encode(),
                          "application/json"),
    })
    port = server.server_address[1]
    svc = _service(tmp_path, port)
    try:
        argv = asyncio.run(plugin.build_command(svc))
    finally:
        asyncio.run(_aclose(svc))
        server.shutdown()
    spec_url = f"http://127.0.0.1:{port}/openapi.json"
    assert argv == [
        "schemathesis", "run", spec_url,
        "--report", "json",
        "--report-json-path",
        str(svc.scan_dir / "schemathesis-report.json"),
    ]
    # The schema exposure itself is reported as a recon finding.
    exposure = [f for f in svc.target.findings
                if f.title.startswith("OpenAPI specification exposed")]
    assert len(exposure) == 1
    assert exposure[0].severity == "low"
    assert exposure[0].plugin == PLUGIN_NAME
    assert exposure[0].mapping["kill_chain"] == "recon"


# ---------------------------------------------------------- normalization

def _write_report(svc, doc):
    path = svc.scan_dir / "schemathesis-report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_parse_results_normalizes_failures(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    asyncio.run(_aclose(svc))
    _write_report(svc, FAILURE_REPORT)
    findings = plugin.parse_results(svc, 1, "progress noise")
    assert [f["severity"] for f in findings] == ["critical", "medium"]
    assert findings[0]["title"] == (
        "API fuzz: Server error (2 case(s) over "
        "GET /items/{itemId}, POST /orders)")
    assert findings[1]["title"] == (
        "API fuzz: Undocumented status code (3 case(s) over POST /items)")
    for finding in findings:
        assert finding["mapping"]["owasp"] == \
            "A05:2021 - Security Misconfiguration"
        assert finding["mapping"]["kill_chain"] == "exploitation"
        assert "schemathesis-report.json" in finding["evidence"]


def test_parse_results_honest_noops(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    asyncio.run(_aclose(svc))

    # Clean run: no failures, no findings.
    _write_report(svc, CLEAN_REPORT)
    assert plugin.parse_results(svc, 0, "") == []

    # Nothing tested: logged, not reported.
    _write_report(svc, NOTHING_TESTED_REPORT)
    assert plugin.parse_results(svc, 2, "") == []
    assert any("tested 0 operation(s)" in line
               for line in svc.target.log_lines)

    # No report file at all: error logged, nothing reported.
    (svc.scan_dir / "schemathesis-report.json").unlink()
    assert plugin.parse_results(svc, 1, "") == []
    assert any("no parsable JSON report" in line
               for line in svc.target.error_lines)


# ------------------------------------------------------- engine behaviour

def test_engine_skips_when_binary_missing(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "schemathesis" else real_which(b))
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", 8080): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    records = [
        json.loads(line)
        for line in (results / "_engagement" / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows, records
    assert all(r["status"] == "skipped" for r in rows)
    assert rows[0]["summary"] == "missing binary: schemathesis"
    assert rows[0]["service"] == "127.0.0.1:8080"
    assert not [r for r in rows if r["status"] != "skipped"]


def test_engine_e2e_adapter_finding_reaches_the_pipeline(
        tmp_path, monkeypatch, fake_containment):
    server = _serve({
        "/openapi.json": (200, json.dumps(OPENAPI_SPEC).encode(),
                          "application/json"),
    })
    port = server.server_address[1]

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/schemathesis.exe"
        if b == "schemathesis" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        # The real tool writes its JSON report to --report-json-path.
        path = Path(argv[argv.index("--report-json-path") + 1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(FAILURE_REPORT), encoding="utf-8")
        return 1, b"schemathesis progress noise"

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", port): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    try:
        asyncio.run(engine.run())
    finally:
        server.shutdown()

    engagement = results / "_engagement"

    # 1. The adapter ran (not skipped) and its raw output was archived.
    records = [
        json.loads(line)
        for line in (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows and rows[0]["status"] == "ok"
    scan_dir = results / "127.0.0.1" / "scans" / f"tcp{port}"
    assert (scan_dir / "schemathesis-report.json").is_file()
    assert (scan_dir / f"schemathesis-127.0.0.1-{port}.log").is_file()

    # 2. All three findings were normalized with the tool's severities.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    exposure_title = ("OpenAPI specification exposed at openapi.json "
                      "(2 path(s))")
    server_error_title = ("API fuzz: Server error (2 case(s) over "
                          "GET /items/{itemId}, POST /orders)")
    assert exposure_title in titles
    assert server_error_title in titles
    assert titles[server_error_title].severity == "critical"
    assert ("API fuzz: Undocumented status code (3 case(s) over "
            "POST /items)") in titles
    assert all(f.plugin == PLUGIN_NAME for f in findings)

    # 3. They reached the evidence index as finding entities.
    expected_ids = {
        evidence.EvidenceIndex.entity_id(
            "finding",
            evidence.finding_key(
                "127.0.0.1", f.plugin, f.title, f.service))
        for f in findings
    }
    entities = [
        json.loads(line)
        for line in (engagement / "entities.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    finding_entities = {e["id"]: e for e in entities
                        if e.get("kind") == "finding"}
    assert expected_ids <= set(finding_entities)

    # 4. They reached triage.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    triaged = {t["issue"] for t in triage}
    assert any("API fuzz: Server error" in issue for issue in triaged)
    assert any("OpenAPI specification exposed" in issue
               for issue in triaged)

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
