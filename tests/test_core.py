"""Unit tests for AIRecon core: target parsing, network scanning, plugin
selection semantics, pattern extraction, and report generation."""

from __future__ import annotations

import asyncio

import pytest

from airecon.engine import Engine
from airecon.net import tcp_connect_scan
from airecon.plugins import Finding, ServiceScan
from airecon.reports import generate_report
from airecon.targets import Target, parse_targets


# ---------------------------------------------------------------- targets

def test_parse_targets_deduplicates(tmp_path):
    targets = parse_targets(["192.0.2.1", "192.0.2.1"],
                            results_dir=str(tmp_path))
    assert len(targets) == 1
    assert targets[0].address == "192.0.2.1"


def test_parse_targets_cidr_and_range(tmp_path):
    # /32 collapses to the single address
    assert len(parse_targets(["192.0.2.10/32"], results_dir=str(tmp_path))) == 1
    # range syntax expands per-octet
    targets = parse_targets(["192.0.2.5-7"], results_dir=str(tmp_path))
    assert [t.address for t in targets] == [
        "192.0.2.5", "192.0.2.6", "192.0.2.7"]
    # hostnames pass through untouched
    targets = parse_targets(["novatech.example"], results_dir=str(tmp_path))
    assert len(targets) == 1
    assert targets[0].address == "novatech.example"


# ------------------------------------------------------------------- net

def test_tcp_connect_scan_finds_only_open_port(mock_ai_server):
    open_ports = asyncio.run(
        tcp_connect_scan(mock_ai_server.host,
                         [mock_ai_server.port, 1],
                         concurrency=10, timeout=1.0))
    assert open_ports == [mock_ai_server.port]


# ------------------------------------------------------- matcher semantics

def test_matchers_require_all_and_respect_negatives():
    class Probe(ServiceScan):
        name = "Probe"
        tags = ("default",)

    probe = Probe()
    probe.match_service_name("^http")
    probe.match_service_name("legacy", negative_match=True)
    assert probe.matches("http") is True      # positive matches, negative clear
    assert probe.matches("https") is True     # ^http prefix-matches https
    assert probe.matches("ssh") is False      # positive matcher fails

    blocker = Probe()
    blocker.match_service_name("http", negative_match=True)
    assert blocker.matches("http") is False   # negative matcher excludes


# --------------------------------------------------------- plugin selection

def test_plugin_selection_tags_and_only_plugins():
    engine = Engine([], config={})
    assert engine.load_plugins() == 13

    engine.include_tags = {"default"}
    engine.exclude_tags = {"active"}
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "AI Header Fingerprint" in selected
    assert "RAG Probe" not in selected
    assert "MCP Enumerate" not in selected
    assert "AI Model Fingerprint" not in selected
    assert "A2A Agent Card Discovery" not in selected

    engine.exclude_tags = set()
    engine.only_plugins = {"mcp enumerate"}
    assert {p.name for p in engine.plugins if engine._selected(p)} == {
        "MCP Enumerate"}


# ------------------------------------------------------ pattern extraction

def test_extract_patterns_flags_captured_api_key(tmp_path):
    engine = Engine([], config={})
    engine.load_plugins()
    target = Target("192.0.2.99", str(tmp_path))
    target.captured_text.append("token = sk-ABCDEFGHIJKLMNOP123456")
    engine._extract_patterns(target)
    pattern_findings = [f for f in target.findings
                        if f.title.startswith("Pattern match:")]
    assert pattern_findings, "expected a pattern finding for the sk- key"
    assert any("sk-ABCDEFGHIJKLMNOP123456" in f.evidence
               for f in pattern_findings)


# ---------------------------------------------------------------- reports

def test_report_maps_frameworks_and_sorts_by_severity(tmp_path):
    target = Target("192.0.2.99", str(tmp_path))
    target.findings.append(Finding(
        "test", "Low-priority note", severity="low"))
    target.findings.append(Finding(
        "test", "Agent has unrestricted tool access", severity="critical",
        mapping={"owasp": "LLM06", "kill_chain": "recon",
                 "atlas": "Excessive Agency"}))

    report = generate_report(target, include_evidence=True)
    assert "192.0.2.99" in report
    assert "LLM06: Excessive Agency" in report
    assert "Kill chain: Recon" in report
    # critical findings must be listed before low ones
    assert report.index("Agent has unrestricted tool access") < \
        report.index("Low-priority note")
