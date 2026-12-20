"""Report plugin type: loader acceptance, the upstream single-target
no-op, aggregated engagement-report content, and the engine's end-of-run
invocation with honest execution records."""

from __future__ import annotations

import asyncio
import json

from airecon.engine import Engine
from airecon.evidence import OBSERVED, EvidenceIndex
from airecon.plugins import PortScan, Report, ServiceScan
from airecon.targets import parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 100,
               "connect_timeout": 0.5, "http_timeout": 5.0},
    "report": {"include_evidence": False},
}


def _load():
    engine = Engine([], config={})
    assert engine.load_plugins() == 67
    plugin = next(
        p for p in engine.plugins if isinstance(p, Report))
    return engine, plugin


def _execution_records(results):
    return [
        json.loads(line)
        for line in (results / "_engagement" / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]


# ------------------------------------------------------------ load + type

def test_report_plugin_type_loads():
    engine, plugin = _load()
    assert plugin.name == "Reporting (Markdown)"
    # exactly one report plugin, and it is not a scan plugin
    reports = [p for p in engine.plugins if isinstance(p, Report)]
    assert len(reports) == 1
    assert not isinstance(plugin, PortScan)
    assert not isinstance(plugin, ServiceScan)
    # upstream parity: default tags mean it runs in default engagements
    assert "default" in plugin.tags


# ------------------------------------------------- upstream no-op contract

def test_single_target_run_writes_no_combined_report(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    targets = parse_targets(["10.1.1.1"], results_dir=str(results))
    _, plugin = _load()
    asyncio.run(plugin.run(targets))
    # upstream parity: no combined report for single-target engagements
    assert not (results / "report.md").exists()


# ---------------------------------------------------- aggregated content

def test_aggregated_report_content(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    targets = parse_targets(["10.1.1.1", "10.1.1.2"],
                            results_dir=str(results))
    idx = EvidenceIndex(results)
    a = idx.observe_entity("host", "10.1.1.1", source="test")
    b = idx.observe_entity("host", "10.1.1.2", source="test")
    idx.relate(a, b, "references", OBSERVED,
               evidence="http://10.1.1.2/api referenced in captured traffic")
    idx.record_execution("10.1.1.1", "Nmap HTTP", "10.1.1.1:80",
                         "skipped", None, "missing binary: nmap")
    idx.record_execution("10.1.1.1", "target-recon", None,
                         "completed", 1.0, "summary")
    for t in targets:
        t.index = idx

    http = targets[0].add_service("tcp", 80, "http")
    http.report("Unauthenticated OpenAI-compatible chat endpoint",
                severity="high", plugin="probe")
    ssh = targets[1].add_service("tcp", 22, "ssh")
    ssh.report("Server banner: nginx/1.24.0", severity="low",
               plugin="probe")

    _, plugin = _load()
    asyncio.run(plugin.run(targets))

    report = (results / "report.md").read_text(encoding="utf-8")
    # every target appears in the summary
    assert "10.1.1.1" in report and "10.1.1.2" in report
    # cross-target service inventory
    assert "80/tcp" in report and "http" in report
    assert "22/tcp" in report and "ssh" in report
    # findings, most severe first
    i_high = report.index("Unauthenticated OpenAI-compatible chat endpoint")
    i_low = report.index("Server banner: nginx/1.24.0")
    assert 0 < i_high < i_low
    # recon-graph relationship with its basis and count
    assert "references" in report and "observed" in report
    # honest coverage statistics
    assert "| skipped | 1 |" in report
    # artifact pointers
    assert "_engagement" in report and "vault" in report
    assert str(targets[0].results_dir) in report


# ------------------------------------------------------- engine invocation

def test_engine_runs_report_plugin_for_multiple_targets(tmp_path):
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1", "127.0.0.2"],
                            results_dir=str(results))
    engine = Engine(
        targets, config=CONFIG,
        force_services={("tcp", 80): "http"},
        only_plugins=["Reporting (Markdown)"])
    assert engine.load_plugins() == 67
    asyncio.run(engine.run())

    # the aggregated report covers every target and its services
    report = (results / "report.md").read_text(encoding="utf-8")
    assert "127.0.0.1" in report and "127.0.0.2" in report
    assert "80/tcp" in report and "http" in report
    # per-target reporting is unaffected
    for t in targets:
        assert (t.results_dir / "report" / "report.md").exists()
    # the invocation is recorded honestly in the execution log
    records = _execution_records(results)
    rep = [r for r in records
           if r["plugin"] == "Reporting (Markdown)"]
    assert len(rep) == 1
    assert rep[0]["target"] == "engagement"
    assert rep[0]["status"] == "ok"
    assert rep[0]["summary"] == "2 targets"


def test_engine_single_target_gets_no_combined_report(tmp_path):
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(
        targets, config=CONFIG,
        force_services={("tcp", 80): "http"},
        only_plugins=["Reporting (Markdown)"])
    assert engine.load_plugins() == 67
    asyncio.run(engine.run())

    # upstream parity: no combined report for a single-target engagement
    assert not (results / "report.md").exists()
    # the per-target report still exists
    assert (targets[0].results_dir / "report" / "report.md").exists()
    # the no-op invocation is still recorded honestly
    records = _execution_records(results)
    rep = [r for r in records
           if r["plugin"] == "Reporting (Markdown)"]
    assert len(rep) == 1 and rep[0]["status"] == "ok"
    assert rep[0]["summary"] == "1 targets"


def test_unselected_report_plugin_never_runs(tmp_path):
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1", "127.0.0.2"],
                            results_dir=str(results))
    engine = Engine(
        targets, config=CONFIG,
        force_services={("tcp", 80): "http"},
        only_plugins=["Port Scan (Top TCP Ports)"])
    assert engine.load_plugins() == 67
    asyncio.run(engine.run())

    assert not (results / "report.md").exists()
    records = _execution_records(results)
    assert not [r for r in records
                if r["plugin"] == "Reporting (Markdown)"]
