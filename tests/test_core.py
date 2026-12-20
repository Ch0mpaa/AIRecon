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

def test_matchers_or_semantics_with_negatives():
    class Probe(ServiceScan):
        name = "Probe"
        tags = ("default",)

    probe = Probe()
    probe.match_service_name("^http")
    probe.match_service_name("legacy", negative_match=True)
    # upstream semantics: ANY satisfied entry selects the service
    assert probe.matches("http") is True       # positive entry satisfied
    assert probe.matches("https") is True      # ^http prefix-matches https
    assert probe.matches("ssh") is True        # negative entry satisfied
    assert probe.matches("legacy-http") is False  # no entry satisfied

    blocker = Probe()
    blocker.match_service_name("http", negative_match=True)
    assert blocker.matches("http") is False    # negative entry not satisfied
    assert blocker.matches("ssh") is True      # negative entry satisfied

    bare = Probe()
    assert bare.matches("http") is False       # no matchers -> never runs


# --------------------------------------------------------- plugin selection

def test_parse_tag_groups():
    from airecon.plugins import parse_tag_groups
    assert parse_tag_groups("a+b,c") == [
        frozenset({"a", "b"}), frozenset({"c"})]
    assert parse_tag_groups(" A + B ") == [frozenset({"a", "b"})]
    assert parse_tag_groups(None) == []
    assert parse_tag_groups("") == []
    assert parse_tag_groups(",,+") == []


def test_plugin_selection_tag_groups_and_only_plugins():
    engine = Engine([], config={})
    assert engine.load_plugins() == 13

    # default include group {'default'}: active-tagged plugins are included
    # until excluded; the aggressive port scan is not.
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "AI Header Fingerprint" in selected
    assert "RAG Probe" in selected
    assert "Port Scan (All TCP Ports)" not in selected

    # grouped exclude "active+http": only plugins with BOTH tags are dropped
    engine.exclude_groups = [frozenset({"active", "http"})]
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "RAG Probe" not in selected
    assert "AI Header Fingerprint" in selected  # safe+http, not active

    # include group "default+portscan" admits the aggressive port scan
    engine.exclude_groups = []
    engine.include_groups = [frozenset({"default", "portscan"})]
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "Port Scan (Top TCP Ports)" in selected
    assert "Port Scan (All TCP Ports)" not in selected  # no 'default' tag

    engine.include_groups = [frozenset({"default"})]
    engine.only_plugins = {"mcp enumerate"}
    assert {p.name for p in engine.plugins if engine._selected(p)} == {
        "MCP Enumerate"}


# ------------------------------------------------------------- scan gating

def test_service_scan_gating_ports_ssl_run_once():
    class Gated(ServiceScan):
        name = "Gated"
        tags = ("default",)

    class FakeService:
        def __init__(self, service_name, port):
            self.service_name = service_name
            self.port = port

    gated = Gated()
    gated.match_service_name("^http")
    gated.match_port(8080)
    gated.ignore_ports(8081)
    gated.require_ssl()
    gated.run_once()

    assert gated.applies_to(FakeService("https", 8080)) is True
    assert gated.applies_to(FakeService("http", 8080)) is False    # require_ssl
    assert gated.applies_to(FakeService("https", 8443)) is False   # match_port
    assert gated.applies_to(FakeService("https", 8081)) is False   # ignore_ports
    assert gated.applies_to(FakeService("ssh", 8080)) is False     # matcher
    assert gated.once_per_target is True


def test_list_plugins_and_missing_targets():
    from airecon.cli import main
    # listing works without targets and names every plugin
    assert main(["--list-plugins"]) == 0
    # no targets and no listing flag is a usage error
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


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
