"""nmap -sV/-sU service-identification refinement: argv/XML units, the
missing-binary and failure fallbacks, and engine integration proving nmap
names win while unresolved ports fall back to the built-in classifiers."""

from __future__ import annotations

import asyncio
import shutil

from airecon.engine import Engine
from airecon.nmap_refine import (
    build_version_argv,
    parse_version_xml,
    refine_services,
)
from airecon.targets import parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 100,
               "connect_timeout": 0.5, "http_timeout": 5.0},
    "report": {"include_evidence": False},
}


# ------------------------------------------------------------- unit level

def test_build_version_argv():
    # mixed protocols: -sU added, single -p spec with protocol prefixes
    assert build_version_argv([443, 80], [53]) == [
        "nmap", "-Pn", "-sV", "-sU", "-p", "T:80,443,U:53", "-oX", "-"]
    # TCP only: no -sU
    assert build_version_argv([80], ()) == [
        "nmap", "-Pn", "-sV", "-p", "T:80", "-oX", "-"]
    # UDP only
    assert build_version_argv((), [161]) == [
        "nmap", "-Pn", "-sV", "-sU", "-p", "U:161", "-oX", "-"]
    # nothing to scan
    assert build_version_argv((), ()) is None


def test_parse_version_xml():
    xml = (
        '<nmaprun><host><ports>'
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="vnc"/></port>'
        '<port protocol="tcp" portid="22"><state state="open"/></port>'
        '<port protocol="tcp" portid="443"><state state="closed"/>'
        '<service name="https"/></port>'
        '<port protocol="udp" portid="9999"><state state="open"/>'
        '<service name="snmp"/></port>'
        '<port protocol="tcp" portid="8081"><state state="open"/>'
        '<service name="tcpwrapped"/></port>'
        '</ports></host></nmaprun>')
    assert parse_version_xml(xml) == {
        ("tcp", 8080): "vnc", ("udp", 9999): "snmp"}
    # malformed output is not a partial result
    assert parse_version_xml("<nmaprun>not xml") == {}
    assert parse_version_xml("") == {}


def test_parse_version_xml_refuses_entity_expansion():
    """XXE and entity-expansion bombs are refused, not expanded (audit
    S-2): the parser rejects DTD entity declarations before any
    expansion or file/network access, yielding {} like any other
    unusable output."""
    # External entity injection: would read a local file into a
    # service name if entities were expanded.
    xxe = (
        '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<nmaprun><host><ports>'
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="&xxe;"/></port>'
        '</ports></host></nmaprun>')
    assert parse_version_xml(xxe) == {}

    # Entity-expansion bomb: nested expansion would exhaust memory if
    # entities were expanded.
    bomb = (
        '<!DOCTYPE nmaprun ['
        '<!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
        '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">'
        '<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">'
        '<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">'
        ']>'
        '<nmaprun><host><ports>'
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="&e;"/></port>'
        '</ports></host></nmaprun>')
    assert parse_version_xml(bomb) == {}

    # The hardened parser does not change the legitimate path.
    assert parse_version_xml(
        '<nmaprun><host><ports>'
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="vnc"/></port>'
        '</ports></host></nmaprun>') == {("tcp", 8080): "vnc"}


def test_refine_services_requires_binary(monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "nmap" else real_which(b))

    async def must_not_exec(*args, **kwargs):
        raise AssertionError("subprocess must not run without nmap")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", must_not_exec)
    assert asyncio.run(
        refine_services("127.0.0.1", tcp_ports=[80])) == {}


# --------------------------------------------------------- engine level

def _fake_nmap_present(monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/tools/nmap/nmap.exe" if b == "nmap"
        else real_which(b))


class _FakeNmapProc:
    returncode = 0

    def __init__(self, stdout):
        self._stdout = stdout

    async def communicate(self):
        return self._stdout, None


def _nmap_xml(*entries):
    """entries: (protocol, port, name-or-None) -> nmap-style XML."""
    parts = ["<nmaprun><host><ports>"]
    for proto, port, name in entries:
        parts.append(f'<port protocol="{proto}" portid="{port}">'
                     f'<state state="open"/>')
        if name:
            parts.append(f'<service name="{name}"/>')
        parts.append("</port>")
    parts.append("</ports></host></nmaprun>")
    return "".join(parts).encode("utf-8")


def test_engine_tcp_refinement_wins_over_fallback(
        tmp_path, monkeypatch, fake_containment):
    """nmap names the port it can (8080 -> vnc); the port it cannot
    (8081) is the only one that reaches the built-in identifier."""

    async def scenario():
        _fake_nmap_present(monkeypatch)

        async def fake_tcp_scan(*args, **kwargs):
            return [8080, 8081]

        monkeypatch.setattr("airecon.engine.tcp_connect_scan",
                           fake_tcp_scan)

        identify_calls = []

        async def fake_identify(self, target, port):
            identify_calls.append(port)
            return port, None

        monkeypatch.setattr(Engine, "_identify_service", fake_identify)

        async def fake_exec(*args, **kwargs):
            return _FakeNmapProc(_nmap_xml(("tcp", 8080, "vnc"),
                                          ("tcp", 8081, None)))

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

        results = tmp_path / "results"
        targets = parse_targets(["127.0.0.1"],
                                results_dir=str(results))
        engine = Engine(targets, config=CONFIG,
                        only_plugins=["Port Scan (Top TCP Ports)"])
        assert engine.load_plugins() == 70
        await engine.run()
        return targets[0], identify_calls

    t, identify_calls = asyncio.run(scenario())
    services = [(s.protocol, s.port, s.service_name) for s in t.services]
    assert services == [("tcp", 8080, "vnc")]
    # the built-in identifier saw only the port nmap could not name
    assert identify_calls == [8081]
    assert any("nmap -sV refinement identified 1 service(s)" in line
               for line in t.log_lines)


def test_engine_udp_refinement_wins_over_fallback(
        tmp_path, monkeypatch, fake_containment):
    """Same contract on UDP: nmap-named port becomes a service, the
    unnamed one falls back to the response classifier and stays
    unidentified when that also fails."""

    async def scenario():
        _fake_nmap_present(monkeypatch)

        async def fake_tcp_scan(*args, **kwargs):
            return []

        monkeypatch.setattr("airecon.engine.tcp_connect_scan",
                           fake_tcp_scan)

        async def fake_udp_scan(*args, **kwargs):
            return {9998: b"junk", 9999: b"junk"}

        monkeypatch.setattr("airecon.engine.udp_scan", fake_udp_scan)

        classify_calls = []

        def fake_classify(port, data):
            classify_calls.append(port)

        monkeypatch.setattr(Engine, "_classify_udp_response",
                            staticmethod(fake_classify))

        async def fake_exec(*args, **kwargs):
            return _FakeNmapProc(_nmap_xml(("udp", 9999, "snmp")))

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

        results = tmp_path / "results"
        targets = parse_targets(["127.0.0.1"],
                                results_dir=str(results))
        engine = Engine(
            targets,
            config={**CONFIG, "plugins": {
                "Port Scan (Top UDP Ports)": {"extra_ports": "9998,9999"}}},
            only_plugins=["Port Scan (Top UDP Ports)"])
        assert engine.load_plugins() == 70
        await engine.run()
        return targets[0], classify_calls

    t, classify_calls = asyncio.run(scenario())
    services = [(s.protocol, s.port, s.service_name) for s in t.services]
    assert services == [("udp", 9999, "snmp")]
    # the built-in classifier saw only the port nmap could not name
    assert classify_calls == [9998]


def test_engine_falls_back_when_nmap_run_fails(
        tmp_path, monkeypatch, fake_containment):
    """Nonzero exit / garbage output: every port falls back to the
    built-in identifier and the outcome is logged honestly."""

    async def scenario():
        _fake_nmap_present(monkeypatch)

        async def fake_tcp_scan(*args, **kwargs):
            return [8080, 8081]

        monkeypatch.setattr("airecon.engine.tcp_connect_scan",
                           fake_tcp_scan)

        identify_calls = []

        async def fake_identify(self, target, port):
            identify_calls.append(port)
            return port, None

        monkeypatch.setattr(Engine, "_identify_service", fake_identify)

        class GarbageProc:
            returncode = 1

            async def communicate(self):
                return b"nmap: some error", None

        async def fake_exec(*args, **kwargs):
            return GarbageProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

        results = tmp_path / "results"
        targets = parse_targets(["127.0.0.1"],
                                results_dir=str(results))
        engine = Engine(targets, config=CONFIG,
                        only_plugins=["Port Scan (Top TCP Ports)"])
        assert engine.load_plugins() == 70
        await engine.run()
        return targets[0], identify_calls

    t, identify_calls = asyncio.run(scenario())
    assert t.services == []  # fallback classifier identified nothing
    assert identify_calls == [8080, 8081]
    assert any("refinement unavailable or identified nothing" in line
               for line in t.log_lines)


def test_engine_refinement_disabled_by_config(
        tmp_path, monkeypatch, fake_containment):
    """engine.nmap_refine = false: nmap is never invoked even when
    installed, and every port uses the built-in classifier."""

    async def scenario():
        _fake_nmap_present(monkeypatch)

        async def fake_tcp_scan(*args, **kwargs):
            return [8080]

        monkeypatch.setattr("airecon.engine.tcp_connect_scan",
                           fake_tcp_scan)

        identify_calls = []

        async def fake_identify(self, target, port):
            identify_calls.append(port)
            return port, None

        monkeypatch.setattr(Engine, "_identify_service", fake_identify)

        async def must_not_exec(*args, **kwargs):
            raise AssertionError("nmap must not run when disabled")

        monkeypatch.setattr(asyncio, "create_subprocess_exec",
                            must_not_exec)

        results = tmp_path / "results"
        targets = parse_targets(["127.0.0.1"],
                                results_dir=str(results))
        engine = Engine(
            targets,
            config={**CONFIG, "engine": {
                **CONFIG["engine"], "nmap_refine": False}},
            only_plugins=["Port Scan (Top TCP Ports)"])
        assert engine.load_plugins() == 70
        await engine.run()
        return targets[0], identify_calls

    t, identify_calls = asyncio.run(scenario())
    assert t.services == []
    assert identify_calls == [8080]
