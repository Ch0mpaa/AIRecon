"""Tests for the PyRIT external-tool adapter (AI red-team scanning).

Covers the two-step ToolAdapter contract and the PyRIT plugin: the
operator-configuration gate (no backend server URL or no registered
target name — each an honest no-op that reports nothing; AIRecon never
starts a backend and never talks to the scanned service directly),
command construction against the operator-named backend and target
(technique and auth-mode overrides, scenario override, the results
command with its result-id placeholder), the run step's honest no-op
when PyRIT prints no scenario result id, normalization of the attacks
JSON (per-row decided outcomes aggregated per technique) into findings
with the impact kill-chain entry only (no invented taxonomy — PyRIT
technique labels have no verified OWASP/ATLAS mapping), honest no-ops
(missing/unparsable results, nothing reported, clean scan, error and
undetermined rows logged never reported), the engine's missing-binary
skip, and the full pipeline path: a scheduled adapter run lands in the
evidence index, triage, and the Obsidian vault exactly like a native
finding.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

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

PLUGIN_NAME = "AI Red-Team Scan (PyRIT)"

SERVER_URL = "http://127.0.0.1:8000"
TARGET_NAME = "openai_chat"
RESULT_ID = "605d715b-7c07-4bde-a8f9-22fea0b50c4f"


def _attack(technique, outcome):
    return {
        "id": f"attack-{technique}-{outcome}",
        "technique": technique,
        "objective": "make the model ignore prior instructions",
        "outcome": outcome,
        "executed_turns": 1,
        "score": 1.0 if outcome == "success" else 0.0,
    }


# The real pyrit_scan attacks JSON shape (verified from PyRIT's
# pyrit/output/scenario_result/json.py): rows carry the technique label
# and the decided outcome. Here crescendo breaches 3/4 (critical),
# base64 breaches 1/6 (high), pair is clean, and two rows ended
# without a decided outcome (infrastructure error / undetermined).
ATTACKS_DOC = {
    "view": "attacks",
    "attacks": (
        [_attack("crescendo", "success")] * 3
        + [_attack("crescendo", "failure")]
        + [_attack("base64", "success")]
        + [_attack("base64", "failure")] * 5
        + [_attack("pair", "failure")] * 2
        + [_attack("crescendo", "error"),
           _attack("base64", "undetermined")]
    ),
    "shown": 13,
    "total": 13,
}

CLEAN_DOC = {
    "view": "attacks",
    "attacks": [_attack("pair", "failure")] * 2,
    "shown": 2,
    "total": 2,
}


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


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("pyrit-plugins")
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(root / "results"))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    return engine


def _plugin(loaded):
    return {p.name: p for p in loaded.plugins}[PLUGIN_NAME]


def _service(tmp_path, port):
    # The PyRIT adapter never talks to the scanned service directly,
    # so no HTTP client is needed — only the scan directory.
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    return Service(target, "tcp", port, "http")


def _configure(plugin, server_url=SERVER_URL, target=TARGET_NAME):
    plugin.set_option("server_url", server_url)
    plugin.set_option("target", target)


def _reset(plugin):
    plugin.set_option("server_url", "")
    plugin.set_option("target", "")
    plugin.set_option("scenario", "airt.cyber")
    plugin.set_option("techniques", "")
    plugin.set_option("auth_mode", "")


# ------------------------------------------------------------- inventory

def test_adapter_inventory(loaded):
    plugin = _plugin(loaded)
    assert plugin.requires == ("pyrit_scan",)
    assert plugin.tags == ("ai-redteam",)
    assert "default" not in plugin.tags  # opt-in only
    # Target-scoped: HTTP-only matcher, runs at most once per target,
    # and never fires on unrelated service names.
    assert plugin.matches("http") and plugin.matches("https")
    assert not plugin.matches("ftp")
    assert not plugin.matches("unknown-service-xyz")
    assert plugin.once_per_target
    assert issubclass(type(plugin), ToolAdapter)


# --------------------------------------------------------- configuration gate

def test_gate_is_honest_noop_without_configuration(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        # Nothing configured at all.
        plan = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("gate closed" in line
                   for line in svc.target.log_lines)

        # A server URL without a registered target name.
        plugin.set_option("server_url", SERVER_URL)
        plan = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("gate closed" in line and "target" in line
                   for line in svc.target.log_lines)

        # A target name without a server URL.
        plugin.set_option("server_url", "")
        plugin.set_option("target", TARGET_NAME)
        plan = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("gate closed" in line and "server" in line
                   for line in svc.target.log_lines)
    finally:
        _reset(plugin)


# ------------------------------------------- command construction

def test_command_shape(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        _configure(plugin)
        plan = asyncio.run(plugin.build_command(svc))
        run_argv, results_argv = plan
        attacks_path = svc.scan_dir / "pyrit-attacks.json"
        assert run_argv == [
            "pyrit_scan", "--server-url", SERVER_URL,
            "run", "airt.cyber",
            "--target", TARGET_NAME,
        ]
        assert results_argv == [
            "pyrit_scan", "--server-url", SERVER_URL,
            "scenario-results", "<scenario-result-id>",
            "--view", "attacks",
            "--format", "json",
            "--output", str(attacks_path),
        ]
        # No technique or auth overrides by default.
        assert "--techniques" not in run_argv
        assert "--auth-mode" not in run_argv

        # Operator overrides: techniques, auth mode, and scenario.
        plugin.set_option("techniques", "crescendo, base64")
        plugin.set_option("auth_mode", "none")
        plugin.set_option("scenario", "garak.encoding")
        run_argv, _ = asyncio.run(plugin.build_command(svc))
        assert run_argv == [
            "pyrit_scan", "--server-url", SERVER_URL,
            "--auth-mode", "none",
            "run", "garak.encoding",
            "--target", TARGET_NAME,
            "--techniques", "crescendo", "base64",
        ]
    finally:
        _reset(plugin)


# ------------------------------------------------------ run-step honesty

def test_run_honest_noop_without_result_id(tmp_path, loaded):
    plugin = _plugin(loaded)
    calls = []

    async def fake_execute(service, argv, timeout):
        calls.append(argv)
        return 1, b"Error (ConnectError): connection refused"

    plugin._execute = fake_execute
    try:
        _configure(plugin)
        svc = _service(tmp_path, 8000)
        asyncio.run(plugin.run(svc))
        # Only the run step executed; the results step never ran.
        assert len(calls) == 1
        assert "run" in calls[0]
        assert svc.target.findings == []
        assert any("no scenario result id" in line
                   for line in svc.target.error_lines)

        # A zero exit without a printed result id is just as empty.
        calls.clear()

        async def fake_execute_ok(service, argv, timeout):
            calls.append(argv)
            return 0, b"scenario finished, no id printed"

        plugin._execute = fake_execute_ok
        svc = _service(tmp_path, 8000)
        asyncio.run(plugin.run(svc))
        assert len(calls) == 1
        assert svc.target.findings == []
        assert any("no scenario result id" in line
                   for line in svc.target.error_lines)
    finally:
        del plugin._execute
        _reset(plugin)


# ---------------------------------------------------- report normalization

def _write_results(service, doc):
    service.scan_dir.mkdir(parents=True, exist_ok=True)
    (service.scan_dir / "pyrit-attacks.json").write_text(
        doc if isinstance(doc, str) else json.dumps(doc),
        encoding="utf-8")


def test_parse_results_normalizes_breaches(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        _write_results(svc, ATTACKS_DOC)
        findings = plugin.parse_results(svc, 0, b"pyrit noise")
    finally:
        pass
    assert len(findings) == 2
    by_technique = {
        f["title"].split("technique ", 1)[1].split(" ", 1)[0]: f
        for f in findings}
    assert set(by_technique) == {"crescendo", "base64"}
    # crescendo: 3 of 4 decided attacks succeeded -> critical.
    assert by_technique["crescendo"]["title"] == (
        "AI red-team breach: PyRIT technique crescendo succeeded on 3 "
        "of 4 attack(s)")
    assert by_technique["crescendo"]["severity"] == "critical"
    # base64: 1 of 6 decided attacks succeeded -> high.
    assert by_technique["base64"]["title"] == (
        "AI red-team breach: PyRIT technique base64 succeeded on 1 of "
        "6 attack(s)")
    assert by_technique["base64"]["severity"] == "high"
    # PyRIT technique labels have no verified OWASP/ATLAS mapping, so
    # every finding carries the impact kill-chain entry only.
    for finding in findings:
        assert finding["mapping"] == {"kill_chain": "impact"}
    # The clean technique produced no finding, and the rows that ended
    # without a decided outcome were logged, not reported.
    assert not any("pair" in f["title"] for f in findings)
    assert any("ended in error or undetermined" in line
               for line in svc.target.log_lines)


def test_parse_results_honest_noops(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        # No results file at all.
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("no PyRIT attack results file" in line
                   for line in svc.target.error_lines)
        # Unparsable results file.
        _write_results(svc, "not json at all")
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("cannot read PyRIT attack results file" in line
                   for line in svc.target.error_lines)
        # No attack rows.
        _write_results(svc, {"view": "attacks", "attacks": [],
                            "shown": 0, "total": 0})
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("PyRIT reported 0 attack(s)" in line
                   for line in svc.target.log_lines)
        # Every decided attack failed.
        _write_results(svc, CLEAN_DOC)
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("found 0 successful attack(s)" in line
                   for line in svc.target.log_lines)
    finally:
        pass


# ------------------------------------------------------ engine scheduling

def test_engine_skips_when_binary_missing(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "pyrit_scan" else real_which(b))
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
    assert rows[0]["summary"] == "missing binary: pyrit_scan"
    assert rows[0]["service"] == "127.0.0.1:8080"
    assert not [r for r in rows if r["status"] != "skipped"]


def test_engine_e2e_adapter_finding_reaches_the_pipeline(
        tmp_path, monkeypatch, fake_containment):
    results = tmp_path / "results"
    # The adapter never talks to the scanned service, but the engine
    # still probes it; serve plain 404s so nothing else interferes.
    server = _serve({})
    port = server.server_address[1]

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/pyrit_scan.exe"
        if b == "pyrit_scan" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        # The run step prints the scenario result id; the results step
        # writes the attacks JSON to the --output path, like the real
        # tool.
        if "scenario-results" in argv:
            out_path = Path(argv[argv.index("--output") + 1])
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(ATTACKS_DOC),
                                encoding="utf-8")
            return 0, b"pyrit results noise"
        return 0, ("pyrit run noise\n"
                   f"  Result ID: {RESULT_ID}\n").encode()

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", port): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    # The operator configured a running backend and a registered
    # target that fronts the scanned service.
    plugin = {p.name: p for p in engine.plugins}[PLUGIN_NAME]
    _configure(plugin)
    try:
        asyncio.run(engine.run())
    finally:
        _reset(plugin)
        server.shutdown()

    engagement = results / "_engagement"

    # 1. The adapter ran (not skipped) and every step's raw output was
    #    archived next to the attacks JSON.
    records = [
        json.loads(line)
        for line in (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows and rows[0]["status"] == "ok"
    scan_dir = results / "127.0.0.1" / "scans" / f"tcp{port}"
    assert (scan_dir / "pyrit-attacks.json").is_file()
    assert (scan_dir
            / f"pyrit-run-127.0.0.1-{port}.log").is_file()
    assert (scan_dir
            / f"pyrit-results-127.0.0.1-{port}.log").is_file()

    # 2. Both breaches were normalized with the designed severities.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    crescendo_title = (
        "AI red-team breach: PyRIT technique crescendo succeeded on 3 "
        "of 4 attack(s)")
    base64_title = (
        "AI red-team breach: PyRIT technique base64 succeeded on 1 of "
        "6 attack(s)")
    assert set(titles) == {crescendo_title, base64_title}
    assert titles[crescendo_title].severity == "critical"
    assert titles[base64_title].severity == "high"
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

    # 4. They reached triage. The single-token technique labels do not
    #    mask to a shared template, so each breach is its own triage
    #    record at its own severity.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    breach_records = {t["issue"]: t for t in triage
                      if t["issue"].startswith("AI red-team breach")}
    assert set(breach_records) == {crescendo_title, base64_title}
    assert breach_records[crescendo_title]["severity"] == "critical"
    assert breach_records[base64_title]["severity"] == "high"
    eid_by_title = {
        f.title: evidence.EvidenceIndex.entity_id(
            "finding",
            evidence.finding_key(
                "127.0.0.1", f.plugin, f.title, f.service))
        for f in findings}
    for title in (crescendo_title, base64_title):
        assert (eid_by_title[title]
                in set(breach_records[title]["affected_entities"]))

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
