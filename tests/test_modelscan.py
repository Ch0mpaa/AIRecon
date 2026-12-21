"""Tests for the ModelScan external-tool adapter (looted model files).

Covers the ToolAdapter contract and the ModelScan plugin: the loot gate
(no supported model files means an honest no-op), command construction,
normalization of the tool's v0.8.8 JSON report into findings with full
file provenance, honest no-ops (clean scan, no supported files,
unparsable report), the engine's missing-binary skip, and the full
pipeline path: a scheduled adapter run lands in the evidence index,
triage, and the Obsidian vault exactly like a native finding.
"""

from __future__ import annotations

import asyncio
import json
import shutil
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

PLUGIN_NAME = "Model File Serialization Scan (ModelScan)"

# The real ModelScan v0.8.8 ``-r json -o`` report shape
# (modelscan/modelscan.py::_generate_results + issues.py::output_json).
FAILURE_REPORT = {
    "summary": {
        "total_issues_by_severity": {"CRITICAL": 1, "HIGH": 0,
                                     "MEDIUM": 1, "LOW": 0},
        "total_issues": 2,
        "input_path": "loot",
        "absolute_path": "D:/exam/loot",
        "modelscan_version": "0.8.8",
        "timestamp": "2026-12-20T00:00:00",
        "scanned": {"total_scanned": 2,
                    "scanned_files": ["evil.pkl", "model.pt"]},
    },
    "issues": [
        {"description": "Use of unsafe operator 'system' from module 'posix'",
         "operator": "system", "module": "posix", "source": "evil.pkl",
         "scanner": "modelscan.scanners.PickleUnsafeOpScan",
         "severity": "CRITICAL"},
        {"description": "Use of unsafe operator 'eval' from module 'builtins'",
         "operator": "eval", "module": "builtins", "source": "model.pt",
         "scanner": "modelscan.scanners.PyTorchUnsafeOpScan",
         "severity": "MEDIUM"},
    ],
    "errors": [],
}

CLEAN_REPORT = {
    "summary": {
        "total_issues_by_severity": {"CRITICAL": 0, "HIGH": 0,
                                     "MEDIUM": 0, "LOW": 0},
        "total_issues": 0,
        "input_path": "loot",
        "absolute_path": "D:/exam/loot",
        "modelscan_version": "0.8.8",
        "timestamp": "2026-12-20T00:00:00",
        "scanned": {"total_scanned": 1, "scanned_files": ["clean.pkl"]},
    },
    "issues": [],
    "errors": [],
}


def _client():
    # Mirror the engine's client configuration.
    return httpx.AsyncClient(
        verify=False, follow_redirects=True, trust_env=False,
        timeout=httpx.Timeout(5.0))


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("modelscan-plugins")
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


def _loot_dir(service):
    loot = service.target.results_dir / "loot"
    loot.mkdir(parents=True, exist_ok=True)
    return loot


# ------------------------------------------------------------- inventory

def test_adapter_inventory(loaded):
    plugin = _plugin(loaded)
    assert plugin.requires == ("modelscan",)
    assert plugin.tags == ("model-scan",)
    assert "default" not in plugin.tags  # opt-in only
    # Target-scoped: HTTP-only matcher (the looting plugins are HTTP),
    # runs at most once per target, and never fires on unrelated names.
    assert plugin.matches("http") and plugin.matches("https")
    assert not plugin.matches("ftp")
    assert not plugin.matches("unknown-service-xyz")
    assert plugin.once_per_target
    assert issubclass(type(plugin), ToolAdapter)


# ------------------------------------------------------------- loot gate

def test_gate_is_honest_noop_without_model_files(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    _loot_dir(svc)  # loot exists but is empty
    try:
        argv = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
    finally:
        asyncio.run(_aclose(svc))
    assert argv is None
    assert svc.target.findings == []
    assert any("gate closed" in line
               for line in svc.target.log_lines)


def test_gate_ignores_non_model_files(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    loot = _loot_dir(svc)
    (loot / "notes.txt").write_text("loot notes", encoding="utf-8")
    (loot / "exploit.exe").write_bytes(b"MZ...")
    try:
        argv = asyncio.run(plugin.build_command(svc))
    finally:
        asyncio.run(_aclose(svc))
    assert argv is None


def test_command_shape_with_looted_model(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    loot = _loot_dir(svc)
    (loot / "evil.pkl").write_bytes(b"\x80\x04payload")
    nested = loot / "ollama" / "blobs"
    nested.mkdir(parents=True)
    (nested / "model.pt").write_bytes(b"pytorch")
    try:
        argv = asyncio.run(plugin.build_command(svc))
    finally:
        asyncio.run(_aclose(svc))
    assert argv == [
        "modelscan",
        "-p", str(loot),
        "-r", "json",
        "-o", str(svc.scan_dir / "modelscan-report.json"),
    ]


# ---------------------------------------------------------- normalization

def _write_report(svc, doc):
    path = svc.scan_dir / "modelscan-report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_parse_results_normalizes_issues(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    asyncio.run(_aclose(svc))
    _write_report(svc, FAILURE_REPORT)
    findings = plugin.parse_results(svc, 1, "INFO logging noise")
    assert [f["severity"] for f in findings] == ["critical", "medium"]
    assert findings[0]["title"] == (
        "Unsafe serialization operator 'system' in looted model file "
        "evil.pkl")
    assert findings[1]["title"] == (
        "Unsafe serialization operator 'eval' in looted model file "
        "model.pt")
    for finding in findings:
        assert finding["mapping"]["owasp"] == "LLM03"
        assert finding["mapping"]["atlas"] == "ML Supply Chain Compromise"
        assert "modelscan-report.json" in finding["evidence"]
    assert "evil.pkl" in findings[0]["evidence"]
    assert "model.pt" in findings[1]["evidence"]


def test_parse_results_honest_noops(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8080)
    asyncio.run(_aclose(svc))

    # Clean scan: zero issues, no findings.
    _write_report(svc, CLEAN_REPORT)
    assert plugin.parse_results(svc, 0, "") == []
    assert any("0 issues" in line for line in svc.target.log_lines)

    # Exit code 3: no supported files; logged, not reported.
    assert plugin.parse_results(svc, 3, "") == []
    assert any("no supported model files" in line
               for line in svc.target.log_lines)

    # No report file at all: error logged, nothing reported.
    (svc.scan_dir / "modelscan-report.json").unlink()
    assert plugin.parse_results(svc, 1, "") == []
    assert any("no parsable JSON report" in line
               for line in svc.target.error_lines)


# ------------------------------------------------------- engine behaviour

def test_engine_skips_when_binary_missing(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "modelscan" else real_which(b))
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
    assert rows[0]["summary"] == "missing binary: modelscan"
    assert rows[0]["service"] == "127.0.0.1:8080"
    assert not [r for r in rows if r["status"] != "skipped"]


def test_engine_e2e_adapter_finding_reaches_the_pipeline(
        tmp_path, monkeypatch, fake_containment):
    results = tmp_path / "results"
    # Loot a malicious pickle before the scan: the gate needs a real
    # model file to open.
    loot = results / "127.0.0.1" / "loot"
    loot.mkdir(parents=True)
    (loot / "evil.pkl").write_bytes(b"\x80\x04payload")

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/modelscan.exe"
        if b == "modelscan" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        # The real tool writes its JSON report to the -o path.
        path = Path(argv[argv.index("-o") + 1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(FAILURE_REPORT), encoding="utf-8")
        return 1, b"modelscan INFO logging noise"

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", 8080): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())

    engagement = results / "_engagement"

    # 1. The adapter ran (not skipped) and its raw output was archived.
    records = [
        json.loads(line)
        for line in (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows and rows[0]["status"] == "ok"
    scan_dir = results / "127.0.0.1" / "scans" / "tcp8080"
    assert (scan_dir / "modelscan-report.json").is_file()
    assert (scan_dir / "modelscan-127.0.0.1-8080.log").is_file()

    # 2. Both issues were normalized with the tool's severities.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    system_title = ("Unsafe serialization operator 'system' in looted "
                    "model file evil.pkl")
    eval_title = ("Unsafe serialization operator 'eval' in looted "
                  "model file model.pt")
    assert system_title in titles and eval_title in titles
    assert titles[system_title].severity == "critical"
    assert titles[eval_title].severity == "medium"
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

    # 4. They reached triage: both variants collapse into ONE record
    # for the template (the critical title is the representative) and
    # that record carries both findings' blast radius.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    merged = [t for t in triage
              if "Unsafe serialization operator" in t["issue"]]
    assert len(merged) == 1
    assert "evil.pkl" in merged[0]["issue"]
    assert "model.pt" not in merged[0]["issue"]
    assert merged[0]["severity"] == "critical"
    assert merged[0]["variants"] == 2
    assert expected_ids <= set(merged[0]["affected_entities"])

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
