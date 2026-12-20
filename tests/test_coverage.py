"""Coverage validation, duplicate detection, and incremental resume.

Unit tests drive ``coverage.build_coverage`` and the triage duplicate
detector directly against a hand-built index. The engine end-to-end test
runs the same lab target twice: the second run (resume mode) reuses the
completed plugin execution instead of re-running it, reloads the prior
findings so engagement triage still sees the issue, and every run
persists an honest coverage record.
"""

from __future__ import annotations

import asyncio
import json

from airecon.coverage import build_coverage, summarize, write_coverage
from airecon.engine import Engine
from airecon.evidence import EvidenceIndex
from airecon.targets import parse_targets
from airecon.triage import CONFIRMED, PROBABLE, build_triage
from airecon.vault import export_vault

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}

H1 = "10.99.0.1"


def _finding(plugin, title, severity, evidence, service):
    from airecon.plugins import Finding
    return Finding(plugin, title, severity=severity, evidence=evidence,
                   service=service)


# ---------------------------------------------------------------- unit

def test_coverage_gaps_and_vault_note(tmp_path):
    idx = EvidenceIndex(tmp_path / "idx")
    idx.observe_entity("host", H1, source="test")
    idx.observe_entity(
        "service", f"{H1}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    # port open, service never identified (no service_name attribute)
    idx.observe_entity("service", f"{H1}:tcp/7777", source="test")
    for status in ("ok", "reused", "failed", "timeout", "skipped"):
        idx.record_execution(H1, "plugin-a", f"{H1}:80", status, 1.0, "s")
    idx.record_execution(H1, "target-recon", None, "target-timeout", 5.0)

    targets = parse_targets([H1], results_dir=str(tmp_path / "results"))
    records = build_coverage(targets, idx)

    t = records["targets"][0]
    assert t["address"] == H1
    assert t["services"] == {
        "total": 2, "identified": 1, "unidentified": ["tcp/7777"]}
    assert t["executions"]["ok"] == 1
    assert t["executions"]["reused"] == 1
    kinds = [g["kind"] for g in t["gaps"]]
    assert kinds == ["unidentified-service", "failed", "timeout",
                     "skipped", "target-timeout"] or set(kinds) == {
        "unidentified-service", "failed", "timeout", "skipped",
        "target-timeout"}
    assert any(g["kind"] == "unidentified-service"
               and g["detail"] == "tcp/7777" for g in t["gaps"])
    assert records["totals"]["services"] == {
        "total": 2, "identified": 1, "unidentified": 1}
    assert len(records["gaps"]) == 5
    # reused work is not a gap
    assert not any(g["kind"] == "reused" for g in records["gaps"])

    assert summarize(records) == (
        "coverage: 1/2 services identified; 1 ok; 1 reused; 1 failed; "
        "1 timeout; 1 target-timeout; 1 skipped; 5 gap(s)")

    path = write_coverage(records, idx.dir)
    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8")) == records

    # the vault coverage note wikilinks the host and names every gap
    export_vault(idx, tmp_path / "vault", coverage=records)
    note = (tmp_path / "vault" / "_engagement-coverage.md")\
        .read_text(encoding="utf-8")
    assert "[[airecon-host-10-99-0-1]]" in note
    assert "[unidentified-service] tcp/7777" in note
    assert "[failed] plugin-a against 10.99.0.1:80" in note


def test_coverage_clean_engagement(tmp_path):
    idx = EvidenceIndex(tmp_path / "idx")
    idx.observe_entity("host", H1, source="test")
    idx.observe_entity(
        "service", f"{H1}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    idx.record_execution(H1, "plugin-a", f"{H1}:80", "ok", 1.0, "s")
    idx.record_execution(H1, "target-recon", None, "completed", 2.0)

    targets = parse_targets([H1], results_dir=str(tmp_path / "results"))
    records = build_coverage(targets, idx)
    assert records["gaps"] == []
    assert records["totals"]["services"]["identified"] == 1
    assert summarize(records) == (
        "coverage: 1/1 services identified; 1 ok; 1 completed; no gaps")

    export_vault(idx, tmp_path / "vault", coverage=records)
    note = (tmp_path / "vault" / "_engagement-coverage.md")\
        .read_text(encoding="utf-8")
    assert "No coverage gaps." in note


def test_triage_duplicate_detection(tmp_path):
    """Same issue re-reported by a second plugin on the same host/service
    is one issue with both reporters and a duplicate count; the same
    issue on a second host is corroboration, not a duplicate."""
    idx = EvidenceIndex(tmp_path / "idx")
    for host in (H1, "10.99.0.2"):
        idx.observe_entity("host", host, source="test")
        idx.observe_entity(
            "service", f"{host}:tcp/80",
            attributes={"service_name": "http"}, source="test")
    targets = parse_targets(
        [H1, "10.99.0.2"], results_dir=str(tmp_path / "results"))
    title = "Exposed inference endpoint"
    f1 = _finding("Plugin A", title, "high", "proof", f"{H1}:80")
    f2 = _finding("Plugin B", title, "high", "proof", f"{H1}:80")
    f3 = _finding("Plugin A", title, "high", "proof", "10.99.0.2:80")
    targets[0].findings.extend([f1, f2])
    targets[1].findings.append(f3)

    records = build_triage(targets, idx)
    assert len(records) == 1
    r = records[0]
    assert r["issue"] == title
    assert r["confidence"] == CONFIRMED
    assert r["corroborating_sources"] == 2
    assert r["plugins"] == ["Plugin A", "Plugin B"]
    assert r["duplicate_reports"] == 1
    assert r["targets"] == [H1, "10.99.0.2"]

    # the vault triage note names both reporters and the duplicate count
    export_vault(idx, tmp_path / "vault", triage=records)
    note = (tmp_path / "vault" / "_engagement-triage.md")\
        .read_text(encoding="utf-8")
    assert "reported by: Plugin A, Plugin B" in note
    assert "(duplicate reports: 1)" in note


# ------------------------------------------------------------------ e2e

def test_resume_reuses_completed_work(tmp_path):
    server = MockAIServer(surfaces={"ai-headers"})
    server.start()
    results = tmp_path / "results"
    try:
        for resume in (False, True):
            targets = parse_targets(["127.0.0.1"],
                                   results_dir=str(results))
            engine = Engine(
                targets, config=CONFIG,
                only_plugins=["AI Header Fingerprint"],
                force_services={("tcp", server.port): "http"},
                resume=resume,
            )
            assert engine.load_plugins() == 64
            asyncio.run(engine.run())
    finally:
        server.stop()

    # execution history: run 1 completed the plugin, run 2 reused it
    rows = [
        json.loads(line) for line in
        (results / "_engagement" / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines() if line.strip()]
    plugin_rows = [r for r in rows
                   if r["plugin"] == "AI Header Fingerprint"]
    assert len(plugin_rows) == 2
    assert [r["status"] for r in plugin_rows] == ["ok", "reused"]

    # prior findings were reloaded, so engagement triage still sees the
    # issue and the per-target findings.json is intact
    findings = json.loads(
        (results / "127.0.0.1" / "findings.json")
        .read_text(encoding="utf-8"))
    assert any("x-ai-backend" in f["title"] for f in findings)
    triage = json.loads(
        (results / "_engagement" / "triage.json")
        .read_text(encoding="utf-8"))
    assert any("x-ai-backend" in r["issue"] for r in triage)

    # coverage is honest about the reuse
    coverage = json.loads(
        (results / "_engagement" / "coverage.json")
        .read_text(encoding="utf-8"))
    assert coverage["targets"][0]["executions"]["reused"] == 1
    assert not any(g["kind"] == "reused" for g in coverage["gaps"])
