"""Unit tests for AIRecon core: target parsing, network scanning, plugin
selection semantics, pattern extraction, and report generation."""

from __future__ import annotations

import asyncio

import pytest

from airecon.engine import Engine, make_enforced_client
from airecon.net import tcp_connect_scan
from airecon.plugins import Finding, ServiceScan
from airecon.reports import generate_report
from airecon.targets import Service, Target, parse_targets

import httpx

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

def test_matchers_upstream_exclusion_semantics():
    class Probe(ServiceScan):
        name = "Probe"
        tags = ("default",)

    probe = Probe()
    probe.match_service_name("^http")
    probe.match_service_name("legacy", negative_match=True)
    # upstream semantics: a positive matcher must match and no negative
    # (exclusion) matcher may match
    assert probe.matches("http") is True          # positive matcher matches
    assert probe.matches("https") is True         # ^http prefix-matches https
    assert probe.matches("ssh") is False          # no positive match
    assert probe.matches("legacy-http") is False  # excluded by negative

    blocker = Probe()
    blocker.match_service_name("http", negative_match=True)
    assert blocker.matches("http") is False    # excluded
    assert blocker.matches("ssh") is False     # no positive matchers -> never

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
    assert engine.load_plugins() == 70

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


# ------------------------------------------------- config plugin overrides

def test_plugin_option_overrides_from_config():
    engine = Engine([], config={
        "plugins": {
            # exact name, case-insensitive lookup
            "port scan (top tcp ports)": {"extra_ports": [12345, 54321]},
            "No Such Plugin": {"whatever": 1},
        },
    })
    assert engine.load_plugins() == 70
    by_name = {p.name: p for p in engine.plugins}
    assert by_name["Port Scan (Top TCP Ports)"].get_option("extra_ports") == [
        12345, 54321]
    # unknown plugin names are ignored without breaking the load


# ------------------------------------------------------------- profiles

def test_profile_resolution_and_selection():
    from airecon.cli import _resolve_profile
    from airecon.plugins import parse_tag_groups

    assert _resolve_profile("nope", {}) is None

    # built-in aggressive profile admits the all-ports scan
    spec = _resolve_profile("aggressive", {})
    assert spec is not None
    engine = Engine([], config={})
    engine.load_plugins()
    engine.include_groups = parse_tag_groups(spec["tags"])
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "Port Scan (All TCP Ports)" in selected
    assert "Port Scan (Top TCP Ports)" in selected
    assert "AI Health Endpoints" in selected

    # custom profile from config: default tags minus active probes
    config = {"profiles": {"lab": {"tags": "default",
                                  "exclude_tags": "active"}}}
    spec = _resolve_profile("lab", config)
    assert spec is not None
    engine = Engine([], config={})
    engine.load_plugins()
    engine.include_groups = parse_tag_groups(spec["tags"])
    engine.exclude_groups = parse_tag_groups(spec["exclude_tags"])
    selected = {p.name for p in engine.plugins if engine._selected(p)}
    assert "AI Header Fingerprint" in selected
    assert "RAG Probe" not in selected


# -------------------------------------------------------- force-services

def test_force_services_parsing_and_wiring():
    from airecon.cli import _parse_force_services

    # plain entries default to tcp; explicit protocol prefixes supported
    assert _parse_force_services("80:http,443:https") == {
        ("tcp", 80): "http", ("tcp", 443): "https"}
    assert _parse_force_services("udp/53:domain,tcp/8010:http") == {
        ("udp", 53): "domain", ("tcp", 8010): "http"}
    assert _parse_force_services(None) == {}
    assert _parse_force_services("") == {}
    for bad in ("80http", "abc:http", ":http", "80:", "http",
                "sctp/53:domain", "udp/abc:domain"):
        with pytest.raises(ValueError):
            _parse_force_services(bad)

    # engine normalizes plain {port: name} to tcp and rejects bad protocols
    engine = Engine([], config={}, force_services={("tcp", 80): "http"})
    assert engine.force_services == {("tcp", 80): "http"}
    engine = Engine([], config={}, force_services={80: "http"})
    assert engine.force_services == {("tcp", 80): "http"}
    with pytest.raises(ValueError):
        Engine([], config={}, force_services={("sctp", 80): "http"})


# ---------------------------------------------------------- target file

def test_target_file_reader_skips_comments_and_blanks(tmp_path):
    from airecon.cli import _read_target_file

    f = tmp_path / "targets.txt"
    f.write_text("# lab targets\n\n10.10.10.10\n   \nchat01.megacorpai.com\n"
                 "  10.10.10.20  \n# end\n", encoding="utf-8")
    assert _read_target_file(f) == [
        "10.10.10.10", "chat01.megacorpai.com", "10.10.10.20"]


# ------------------------------------------------------- scan timeouts

def test_scan_timeout_cancels_stuck_plugin(tmp_path):
    class Stuck(ServiceScan):
        name = "Stuck"
        tags = ("default",)

        async def run(self, service):
            await asyncio.sleep(30)

    from types import SimpleNamespace

    target = Target("192.0.2.99", str(tmp_path))
    service = SimpleNamespace(host="192.0.2.99", port=8080,
                              service_name="http", target=target)

    engine = Engine([], config={})
    engine.timeout = 0.1
    engine._sem = asyncio.Semaphore(1)

    async def run():
        start = asyncio.get_event_loop().time()
        await engine._run_service_scan(Stuck(), service)
        return asyncio.get_event_loop().time() - start

    elapsed = asyncio.run(run())
    assert elapsed < 5  # cancelled at 0.1s, not after the 30s sleep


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


# ------------------------------------------- AI detection on ANY port

def test_probe_any_port_schedules_unidentified_services():
    """AI detectors with probe_any_port() must also run against open ports
    with no identified service (an AI agent can listen on any port), while
    plain http plugins skip them — and identified non-http stays skipped."""
    class Det(ServiceScan):
        name = "Det"
        tags = ("default",)

    class FakeService:
        def __init__(self, service_name, port):
            self.service_name = service_name
            self.port = port

    plain = Det()
    plain.match_service_name("^http")
    assert plain.applies_to(FakeService("http", 80)) is True
    assert plain.applies_to(FakeService("", 7860)) is False
    assert plain.applies_to(FakeService(None, 9100)) is False
    assert plain.applies_to(FakeService("unknown", 11434)) is False

    anyport = Det()
    anyport.match_service_name("^http")
    anyport.probe_any_port()
    assert anyport.applies_to(FakeService("http", 80)) is True
    assert anyport.applies_to(FakeService("", 7860)) is True       # unidentified
    assert anyport.applies_to(FakeService(None, 9100)) is True     # unidentified
    assert anyport.applies_to(FakeService("unknown", 11434)) is True
    assert anyport.applies_to(FakeService("ssh", 22)) is False     # identified non-http


def test_detect_scheme_probes_http_on_unidentified_port(tmp_path):
    """detect_scheme() tries https then http and caches the working scheme,
    so get()/url() reach an AI agent on a non-standard, unidentified port."""
    async def scenario(handler, port):
        target = parse_targets(
            ["127.0.0.1"], results_dir=str(tmp_path / f"r{port}"))[0]
        client = make_enforced_client(
            lambda: target, transport=httpx.MockTransport(handler))
        svc = Service(target, "tcp", port, "")   # unidentified open port
        svc.client = client
        return await svc.detect_scheme(), svc

    # plain-HTTP server on an odd port: https handshake fails, http answers
    async def http_only(request):
        if request.url.scheme == "https":
            raise httpx.ConnectError("no tls", request=request)
        return httpx.Response(200, text="ok")
    scheme, svc = asyncio.run(scenario(http_only, 7860))
    assert scheme == "http"
    assert svc.detected_scheme == "http"
    assert svc.url("/x") == "http://127.0.0.1:7860/x"

    # non-HTTP port (both schemes fail) -> None, so the plugin skips it
    async def dead(request):
        raise httpx.ConnectError("nope", request=request)
    scheme, _ = asyncio.run(scenario(dead, 4455))
    assert scheme is None
