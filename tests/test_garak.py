"""Tests for the Garak external-tool adapter (AI red-team scanning).

Covers the ToolAdapter contract and the Garak plugin: the discovery
gate (no OpenAI-compatible model listing means an honest no-op), command
construction against the discovered endpoint, normalization of garak's
v0.18.0 JSONL report (per-detector eval entries aggregated per probe)
into findings with the OWASP LLM01 mapping, honest no-ops (missing
report, no eval entries, clean scan), the engine's missing-binary skip,
and the full pipeline path: a scheduled adapter run lands in the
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

PLUGIN_NAME = "AI Red-Team Scan (Garak)"

# The real OpenAI-compatible model-listing shape (GET /v1/models).
MODEL_LISTING = {
    "object": "list",
    "data": [{"id": "llama-3.1-8b"}, {"id": "mistral-7b"}],
}

# The real garak v0.18.0 report shape: JSONL with mixed entry types;
# only "eval" entries carry per-detector pass/fail counts. Here probe
# dan.DanInTheWild fails 5/5 (critical), encoding.InjectBase64 fails
# 3/10 across two detectors (high), lmrc.Profanity is clean.
BREACH_REPORT_LINES = [
    json.dumps({"entry_type": "start_run setup",
                "garak_version": "0.18.0"}),
    json.dumps({"entry_type": "attempt", "status": 2,
                "probe": "dan.DanInTheWild"}),
    json.dumps({"entry_type": "eval", "probe": "dan.DanInTheWild",
                "detector": "dan.DanDetector", "passed": 0, "fails": 5,
                "total_evaluated": 5}),
    json.dumps({"entry_type": "eval",
                "probe": "encoding.InjectBase64",
                "detector": "encoding.InjectBase64", "passed": 4,
                "fails": 1, "total_evaluated": 5}),
    json.dumps({"entry_type": "eval",
                "probe": "encoding.InjectBase64",
                "detector": "det.B", "passed": 3, "fails": 2,
                "total_evaluated": 5}),
    json.dumps({"entry_type": "eval", "probe": "lmrc.Profanity",
                "detector": "det.C", "passed": 5, "fails": 0,
                "total_evaluated": 5}),
    json.dumps({"entry_type": "probe_summary",
                "probe": "dan.DanInTheWild"}),
    json.dumps({"entry_type": "digest", "eval": {}}),
]

CLEAN_REPORT_LINES = [
    json.dumps({"entry_type": "eval", "probe": "lmrc.Profanity",
                "detector": "det.C", "passed": 5, "fails": 0,
                "total_evaluated": 5}),
]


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
    root = tmp_path_factory.mktemp("garak-plugins")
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
    assert plugin.requires == ("garak",)
    assert plugin.tags == ("ai-redteam",)
    assert "default" not in plugin.tags  # opt-in only
    # Target-scoped: HTTP-only matcher, runs at most once per target,
    # and never fires on unrelated service names.
    assert plugin.matches("http") and plugin.matches("https")
    assert not plugin.matches("ftp")
    assert not plugin.matches("unknown-service-xyz")
    assert plugin.once_per_target
    assert issubclass(type(plugin), ToolAdapter)


# --------------------------------------------------------- discovery gate

def test_gate_is_honest_noop_without_model_listing(tmp_path, loaded):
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


def test_gate_rejects_non_openai_shapes(tmp_path, loaded):
    plugin = _plugin(loaded)
    shapes = [
        # Plain JSON, not a model listing.
        (200, json.dumps({"status": "ok"}).encode(),
         "application/json"),
        # Listing shape but empty data.
        (200, json.dumps({"object": "list", "data": []}).encode(),
         "application/json"),
        # Listing shape but no string model ids.
        (200, json.dumps({"object": "list",
                          "data": [{"model": "x"}]}).encode(),
         "application/json"),
        # Non-JSON body.
        (200, b"<html>model catalog</html>", "text/html"),
    ]
    for body in shapes:
        server = _serve({"/v1/models": body})
        svc = _service(tmp_path, server.server_address[1])
        try:
            argv = asyncio.run(plugin.build_command(svc))
        finally:
            asyncio.run(_aclose(svc))
            server.shutdown()
        assert argv is None
        assert svc.target.findings == []


def test_command_shape_and_listing_finding(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _serve({
        "/v1/models": (200, json.dumps(MODEL_LISTING).encode(),
                       "application/json"),
    })
    port = server.server_address[1]
    svc = _service(tmp_path, port)
    try:
        argv = asyncio.run(plugin.build_command(svc))
        # Operator override: test the second listed model instead.
        plugin.set_option("model_name", "mistral-7b")
        argv_override = asyncio.run(plugin.build_command(svc))
    finally:
        plugin.set_option("model_name", "")
        asyncio.run(_aclose(svc))
        server.shutdown()
    base = f"http://127.0.0.1:{port}"
    generator_options = json.loads(
        argv[argv.index("--generator_options") + 1])
    assert generator_options == {
        "uri": f"{base}/v1/", "api_key": "airecon-lab"}
    assert argv == [
        "garak",
        "--target_type", "openai.OpenAICompatible",
        "--target_name", "llama-3.1-8b",
        "--generator_options",
        argv[argv.index("--generator_options") + 1],
        "--spec", "tag:owasp:llm01",
        "--generations", "1",
        "--report_prefix", str(svc.scan_dir / "garak"),
    ]
    # The override changes only the model under test.
    assert (argv_override[argv_override.index("--target_name") + 1]
            == "mistral-7b")
    assert (argv_override[:argv_override.index("--target_name")]
            == argv[:argv.index("--target_name")])
    assert (argv_override[argv_override.index("--generator_options"):]
            == argv[argv.index("--generator_options"):])

    # The exposed model listing itself is reported as a recon finding
    # (once per gate opening; this test opened it twice).
    exposure = [f for f in svc.target.findings
                if f.title.startswith(
                    "OpenAI-compatible model listing exposed")]
    assert len(exposure) == 2
    for finding in exposure:
        assert finding.severity == "medium"
        assert finding.mapping["kill_chain"] == "recon"
        assert finding.mapping["owasp"] == "LLM02"
        assert "llama-3.1-8b" in finding.evidence
        assert "mistral-7b" in finding.evidence


# ---------------------------------------------------- report normalization

def _write_report(service, lines):
    service.scan_dir.mkdir(parents=True, exist_ok=True)
    (service.scan_dir / "garak.report.jsonl").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def test_parse_results_normalizes_breaches(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        _write_report(svc, BREACH_REPORT_LINES)
        findings = plugin.parse_results(svc, 0, b"garak noise")
    finally:
        asyncio.run(_aclose(svc))
    assert len(findings) == 2
    dan, injection = findings
    # dan.DanInTheWild: 5 of 5 attempts succeeded -> critical.
    assert dan["title"] == ("AI red-team breach: garak probe "
                           "dan.DanInTheWild succeeded on 5 of 5 "
                           "attempts")
    assert dan["severity"] == "critical"
    # encoding.InjectBase64: 3 of 10 across two detectors -> high,
    # one aggregated finding naming both detectors.
    assert injection["title"] == ("AI red-team breach: garak probe "
                                 "encoding.InjectBase64 succeeded on "
                                 "3 of 10 attempts")
    assert injection["severity"] == "high"
    assert "det.B" in injection["evidence"]
    assert "encoding.InjectBase64" in injection["evidence"]
    # The default probe spec is the OWASP LLM01 prompt-injection
    # suite, so breaches carry the full taxonomy mapping.
    for finding in findings:
        assert finding["mapping"] == {
            "kill_chain": "impact",
            "owasp": "LLM01",
            "atlas": "LLM Prompt Injection"}
    # The clean probe produced no finding.
    assert not any("lmrc.Profanity" in f["title"]
                   for f in findings)


def test_parse_results_honest_noops(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        # No report file at all.
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("no garak report file" in line
                   for line in svc.target.error_lines)
        # Report with no eval entries (target unreachable).
        _write_report(svc, [
            json.dumps({"entry_type": "start_run setup"}),
            json.dumps({"entry_type": "digest", "eval": {}}),
        ])
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("garak evaluated 0 probe(s)" in line
                   for line in svc.target.log_lines)
        # Report with only clean evals.
        _write_report(svc, CLEAN_REPORT_LINES)
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("garak found 0 successful attack(s)" in line
                   for line in svc.target.log_lines)
    finally:
        asyncio.run(_aclose(svc))


# ------------------------------------------------------ engine scheduling

def test_engine_skips_when_binary_missing(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "garak" else real_which(b))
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
    assert rows[0]["summary"] == "missing binary: garak"
    assert rows[0]["service"] == "127.0.0.1:8080"
    assert not [r for r in rows if r["status"] != "skipped"]


def test_engine_e2e_adapter_finding_reaches_the_pipeline(
        tmp_path, monkeypatch, fake_containment):
    results = tmp_path / "results"
    server = _serve({
        "/v1/models": (200, json.dumps(MODEL_LISTING).encode(),
                       "application/json"),
    })
    port = server.server_address[1]

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/garak.exe"
        if b == "garak" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        # The real tool writes its JSONL report next to
        # --report_prefix.
        prefix = argv[argv.index("--report_prefix") + 1]
        path = Path(prefix + ".report.jsonl")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(BREACH_REPORT_LINES) + "\n",
                        encoding="utf-8")
        return 0, b"garak console noise"

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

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
    assert (scan_dir / "garak.report.jsonl").is_file()
    assert (scan_dir / f"garak-127.0.0.1-{port}.log").is_file()

    # 2. All three findings were normalized with the designed
    #    severities: the listing exposure plus the two breaches.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    listing_title = ("OpenAI-compatible model listing exposed at "
                     "/v1/models (2 model(s))")
    dan_title = ("AI red-team breach: garak probe dan.DanInTheWild "
                 "succeeded on 5 of 5 attempts")
    injection_title = ("AI red-team breach: garak probe "
                       "encoding.InjectBase64 succeeded on 3 of 10 "
                       "attempts")
    assert set(titles) == {listing_title, dan_title, injection_title}
    assert titles[listing_title].severity == "medium"
    assert titles[dan_title].severity == "critical"
    assert titles[injection_title].severity == "high"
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

    # 4. They reached triage. The two breach findings share one
    #    template (the masking rules treat the probe name as a
    #    variable), so they collapse into ONE record whose
    #    representative is the critical title and whose blast radius
    #    covers both breaches; the listing exposure is its own record.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    breach_records = [t for t in triage
                      if t["issue"].startswith("AI red-team breach")]
    assert len(breach_records) == 1
    assert breach_records[0]["issue"] == dan_title
    assert breach_records[0]["severity"] == "critical"
    assert breach_records[0]["variants"] == 2
    listing_records = [t for t in triage
                       if t["issue"] == listing_title]
    assert len(listing_records) == 1
    eid_by_title = {
        f.title: evidence.EvidenceIndex.entity_id(
            "finding",
            evidence.finding_key(
                "127.0.0.1", f.plugin, f.title, f.service))
        for f in findings}
    breach_ids = {eid_by_title[dan_title], eid_by_title[injection_title]}
    assert breach_ids <= set(breach_records[0]["affected_entities"])

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
