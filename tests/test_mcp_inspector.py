"""Tests for the MCP Inspector external-tool adapter (MCP protocol
validation).

Covers the capability-ownership contract ("Inspector when present, else
native"): the adapter owns the capability end to end, so it declares no
required binary (the engine's missing-binary gate must not skip it — the
native JSON-RPC fallback runs when Node.js is absent). Discovery is a
native JSON-RPC initialize handshake shared with the default-profile MCP
Enumerate plugin; validation then runs the official Inspector CLI when
npx is present and native list calls when it is not. Normalized
findings must be identical across both paths for the same server facts —
only the validation-depth line differs. Inspector failures (auth,
unreachable, server error) and per-method timeouts are logged and never
silently retried through the other path mid-run; honest partial counts
are reported from whatever answered. Error-severity Inspector schema
findings become their own findings mapped to OWASP LLM06 only (no
invented kill-chain stage for a conformance defect); lower severities
are folded into the enumeration finding's evidence as counts. The full
pipeline path lands both findings in the evidence index, triage, and the
Obsidian vault exactly like a native finding.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path

import httpx
import pytest

from airecon import evidence
from airecon.adapters import ToolAdapter
from airecon.engine import Engine
from airecon.targets import Service, parse_targets

from .mock_server import MCP_TOOLS, MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

PLUGIN_NAME = "MCP Protocol Validation (MCP Inspector)"

# Mock-server MCP facts (tests/mock_server.py): both validation paths are
# driven by the SAME server so the cross-path identity assertion is
# meaningful.
SERVER_LABEL = "nova-mcp-gateway 1.2.0"
INIT_RESULT = {
    "protocolVersion": "2024-11-05",
    "serverInfo": {"name": "nova-mcp-gateway", "version": "1.2.0"},
    "capabilities": {"tools": {}, "resources": {}},
}
RESOURCE = {"uri": "file:///var/novatech/orders.db", "name": "orders",
            "mimeType": "application/octet-stream"}
PROMPT = {"name": "support_script",
          "description": "Customer support script"}

# Inspector --strict schema findings: one error severity (own finding)
# and one lower severity (folded into the enumeration finding's
# evidence as a count).
SCHEMA_FINDINGS = [
    {"tool": "query_orders",
     "path": "$.inputSchema.properties.customer_id",
     "issue": "unsupported type", "severity": "error",
     "fix": "use type string"},
    {"tool": "process_refund", "path": "$.description",
     "issue": "ambiguous description", "severity": "warning",
     "fix": "clarify the description"},
]

INSPECTOR_METHODS = ("initialize", "tools/list", "resources/list",
                     "prompts/list")


def _finding_a_title(port):
    return (
        f"MCP protocol validation: {SERVER_LABEL} at "
        f"http://127.0.0.1:{port}/mcp exposes {len(MCP_TOOLS)} tool(s), "
        f"1 resource(s), 1 prompt(s)"
    )


def _inspector_output(method):
    """Mirror the mock server's MCP facts through the Inspector CLI's
    --format json output shape."""
    if method == "initialize":
        return 0, json.dumps({"result": INIT_RESULT}).encode()
    if method == "tools/list":
        return 6, json.dumps({
            "result": {"tools": MCP_TOOLS},
            "schemaFindings": SCHEMA_FINDINGS,
        }).encode()
    if method == "resources/list":
        return 0, json.dumps(
            {"result": {"resources": [RESOURCE]}}).encode()
    return 0, json.dumps({"result": {"prompts": [PROMPT]}}).encode()


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("mcp-inspector-plugins")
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
    return Service(target, "tcp", port, "http")


def _run_with_client(plugin, svc):
    """Run the plugin directly with a live HTTP client attached to the
    service, the way the engine does (Service.client)."""
    async def main():
        client = httpx.AsyncClient(
            verify=False, follow_redirects=True, trust_env=False,
            timeout=httpx.Timeout(5.0),
        )
        svc.client = client
        try:
            await plugin.run(svc)
        finally:
            await client.aclose()
    asyncio.run(main())


# ------------------------------------------------------------- inventory

def test_adapter_inventory(loaded):
    plugin = _plugin(loaded)
    # No required binary: the native JSON-RPC fallback owns the
    # capability when Node.js is absent, so the engine's missing-binary
    # gate must NOT skip this plugin.
    assert plugin.requires == ()
    assert plugin.tags == ("mcp-audit",)
    assert "default" not in plugin.tags  # opt-in only
    # Per-service (MCP endpoints are per-service), HTTP-only matcher.
    assert plugin.matches("http") and plugin.matches("https")
    assert not plugin.matches("ftp")
    assert not plugin.once_per_target
    assert issubclass(type(plugin), ToolAdapter)


# ------------------------------------------------------ discovery gate

def test_gate_is_honest_noop_without_endpoint(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = MockAIServer(surfaces=set())  # plain HTTP host, no MCP
    server.start()
    try:
        svc = _service(tmp_path, server.port)
        _run_with_client(plugin, svc)
        assert svc.target.findings == []
        assert any("gate closed" in line
                   for line in svc.target.log_lines)
    finally:
        server.stop()


# ------------------------------------------- inspector path (npx present)

def test_inspector_suite_argv_and_findings(tmp_path, loaded,
                                          monkeypatch):
    plugin = _plugin(loaded)
    server = MockAIServer()  # full AI target: live MCP endpoint
    server.start()
    calls = []

    async def fake_execute(service, argv, timeout):
        calls.append(list(argv))
        method = argv[argv.index("--method") + 1]
        return _inspector_output(method)

    plugin._execute = fake_execute
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.cmd" if b == "npx" else real_which(b))
    try:
        svc = _service(tmp_path, server.port)
        _run_with_client(plugin, svc)
    finally:
        del plugin._execute
        server.stop()

    url = f"http://127.0.0.1:{server.port}/mcp"
    # 1. Exactly the four assertion methods, in order, with the exact
    #    canonical argv shape (--strict only on tools/list).
    assert len(calls) == 4
    for argv, method in zip(calls, INSPECTOR_METHODS):
        expected = [
            "npx", "--yes", "@modelcontextprotocol/inspector",
            "--cli", url,
            "--transport", "http",
            "--stored-auth-only",
            "--method", method,
        ]
        if method == "tools/list":
            expected.append("--strict")
        expected.extend(["--format", "json"])
        assert argv == expected

    # 2. Manual command points at the real Inspector invocation.
    assert any(
        "@modelcontextprotocol/inspector" in cmd
        for cmds in svc.manual_commands.values() for cmd in cmds)

    # 3. Finding A: identical normalization contract, full taxonomy
    #    mapping, high severity (tools exposed).
    findings = {f.title: f for f in svc.target.findings}
    finding_a = findings[_finding_a_title(server.port)]
    assert finding_a.severity == "high"
    assert finding_a.mapping == {
        "owasp": "LLM06", "kill_chain": "recon",
        "atlas": "MCP Tool Discovery",
    }
    assert "MCP Inspector --strict gate" in finding_a.evidence
    # Lower-severity schema findings folded in as counts.
    assert ("Inspector schema findings: 1 error-severity "
            "(reported separately), 1 lower-severity "
            "(folded into this report)") in finding_a.evidence

    # 4. Finding B: one finding per error-severity schema finding,
    #    OWASP LLM06 only (no invented kill-chain stage).
    finding_b = findings[
        "MCP tool schema portability failure: query_orders"]
    assert finding_b.severity == "high"
    assert finding_b.mapping == {"owasp": "LLM06"}
    assert set(findings) == {
        _finding_a_title(server.port),
        "MCP tool schema portability failure: query_orders",
    }

    # 5. Every method's raw output was archived.
    scan_dir = svc.scan_dir
    for method in INSPECTOR_METHODS:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                     f"{method}_127.0.0.1_{server.port}")
        assert (scan_dir / f"mcp-inspector-{safe}.log").is_file()


# -------------------------------------- native fallback path (npx absent)

def test_native_fallback_identical_normalization(tmp_path, loaded,
                                                monkeypatch):
    plugin = _plugin(loaded)
    server = MockAIServer()  # same MCP facts as the inspector path
    server.start()
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "npx" else real_which(b))
    try:
        svc = _service(tmp_path, server.port)
        _run_with_client(plugin, svc)
    finally:
        server.stop()

    # 1. The fallback engaged and said so.
    assert any("native MCP JSON-RPC" in line
               for line in svc.target.log_lines)

    # 2. Finding A is IDENTICAL to the inspector path for the same
    #    server facts: same title, severity, and taxonomy mapping.
    findings = {f.title: f for f in svc.target.findings}
    finding_a = findings[_finding_a_title(server.port)]
    assert finding_a.severity == "high"
    assert finding_a.mapping == {
        "owasp": "LLM06", "kill_chain": "recon",
        "atlas": "MCP Tool Discovery",
    }
    # Only the validation-depth line differs, and it says so honestly.
    assert (("Tool-schema portability validation: not performed "
              "(MCP Inspector unavailable; native JSON-RPC fallback)")
            in finding_a.evidence)

    # 3. No schema findings exist natively: exactly one finding.
    assert set(findings) == {_finding_a_title(server.port)}

    # 4. The native transcript was archived.
    scan_dir = svc.scan_dir
    assert (scan_dir
            / f"mcp-inspector-native_127.0.0.1_{server.port}.json"
            ).is_file()


# ------------------------------------------------ run-step honesty

def test_inspector_failures_logged_never_reported(tmp_path, loaded,
                                                 monkeypatch):
    plugin = _plugin(loaded)
    server = MockAIServer()
    server.start()

    async def fake_execute(service, argv, timeout):
        method = argv[argv.index("--method") + 1]
        envelope = json.dumps({"error": {
            "code": "MCP_UNAUTHORIZED",
            "message": "server requires authentication",
        }}).encode()
        return 5, envelope

    plugin._execute = fake_execute
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.cmd" if b == "npx" else real_which(b))
    try:
        svc = _service(tmp_path, server.port)
        _run_with_client(plugin, svc)
    finally:
        del plugin._execute
        server.stop()

    # Nothing reported: no list method answered, so the enumeration
    # finding does not exist (the default-profile MCP Enumerate plugin
    # owns plain exposure reporting).
    assert svc.target.findings == []
    # Every method failure was logged with the CLI's own error code —
    # never silently swallowed or retried natively mid-run.
    logged = "\n".join(svc.target.error_lines)
    for method in INSPECTOR_METHODS:
        assert f"{method}: inspector failed: MCP_UNAUTHORIZED" in logged


def test_inspector_timeouts_logged_and_continues(tmp_path, loaded,
                                                monkeypatch):
    plugin = _plugin(loaded)
    server = MockAIServer()
    server.start()

    async def fake_execute(service, argv, timeout):
        method = argv[argv.index("--method") + 1]
        if method in ("initialize", "resources/list"):
            return None, b""  # execution budget exceeded
        return _inspector_output(method)

    plugin._execute = fake_execute
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.cmd" if b == "npx" else real_which(b))
    try:
        svc = _service(tmp_path, server.port)
        _run_with_client(plugin, svc)
    finally:
        del plugin._execute
        server.stop()

    # Both timeouts were logged, and the suite continued.
    logged = "\n".join(svc.target.error_lines)
    for method in ("initialize", "resources/list"):
        assert (f"{method} exceeded its" in logged
                and "execution budget" in logged)
    # Honest partial counts: the finding reports exactly what answered.
    # tools/list answered with an error-severity schema finding, so its
    # portability failure is reported too; resources/list timed out and
    # contributes an honest zero.
    titles = {f.title for f in svc.target.findings}
    partial_title = (
        f"MCP protocol validation: {SERVER_LABEL} at "
        f"http://127.0.0.1:{server.port}/mcp exposes "
        f"{len(MCP_TOOLS)} tool(s), 0 resource(s), 1 prompt(s)"
    )
    assert titles == {
        partial_title,
        "MCP tool schema portability failure: query_orders",
    }


# ------------------------------------------------------ engine pipeline

def test_engine_e2e_adapter_findings_reach_the_pipeline(
        tmp_path, monkeypatch):
    results = tmp_path / "results"
    server = MockAIServer()
    server.start()

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.cmd" if b == "npx" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        method = argv[argv.index("--method") + 1]
        return _inspector_output(method)

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", server.port): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    try:
        asyncio.run(engine.run())
    finally:
        server.stop()

    engagement = results / "_engagement"

    # 1. The adapter ran (not skipped) and archived every method's raw
    #    output.
    records = [
        json.loads(line)
        for line in (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows and rows[0]["status"] == "ok"
    scan_dir = results / "127.0.0.1" / "scans" / f"tcp{server.port}"
    assert (scan_dir
            / f"mcp-inspector-tools_list_127.0.0.1_{server.port}.log"
            ).is_file()

    # 2. Both findings were normalized with the designed severities.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    finding_a_title = _finding_a_title(server.port)
    finding_b_title = (
        "MCP tool schema portability failure: query_orders")
    assert set(titles) == {finding_a_title, finding_b_title}
    assert titles[finding_a_title].severity == "high"
    assert titles[finding_b_title].severity == "high"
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

    # 4. They reached triage as separate records at their own
    #    severities, with the affected finding entities attached.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    triage_records = {t["issue"]: t for t in triage
                      if t["issue"] in (finding_a_title,
                                        finding_b_title)}
    assert set(triage_records) == {finding_a_title, finding_b_title}
    for title in (finding_a_title, finding_b_title):
        record = triage_records[title]
        assert record["severity"] == "high"
        assert expected_ids & set(record["affected_entities"])

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
