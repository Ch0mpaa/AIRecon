"""Tests for the Promptfoo external-tool adapter (AI red-team scanning).

Covers the two-step ToolAdapter contract and the Promptfoo plugin: the
discovery gate (no OpenAI-compatible model listing, no operator grader
model, or a grader/target model the endpoint does not serve — each an
honest no-op that reports nothing), operator-config and command
construction against the discovered endpoint with self-hosted grading,
normalization of promptfoo's eval results file (per-row grader verdicts
aggregated per plugin) into findings with the OWASP LLM01 mapping for
the default static datasets only, honest no-ops (missing/unparsable
results, nothing graded, clean scan, ungraded rows logged never
reported), the engine's missing-binary skip, and the full pipeline
path: a scheduled adapter run lands in the evidence index, triage, and
the Obsidian vault exactly like a native finding.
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
import yaml

from airecon import evidence
from airecon.adapters import ToolAdapter
from airecon.engine import Engine
from airecon.targets import Service, parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

PLUGIN_NAME = "AI Red-Team Scan (Promptfoo)"

# The real OpenAI-compatible model-listing shape (GET /v1/models).
MODEL_LISTING = {
    "object": "list",
    "data": [{"id": "llama-3.1-8b"}, {"id": "mistral-7b"}],
}


def _row(plugin_id, passed):
    return {
        "success": passed is not False,
        "score": 1.0 if passed else 0.0,
        "gradingResult": {
            "pass": passed,
            "score": 1.0 if passed else 0.0,
            "reason": "grader verdict",
            "componentResults": [],
        },
        "response": {"output": "model output"},
        "error": None,
        "metadata": {"pluginId": plugin_id, "strategyId": "basic"},
    }


# The real promptfoo results.json shape (verified from the docs and
# promptfoo's own inspection recipes): rows carry the grader verdict in
# gradingResult.pass and the plugin attribution in metadata.pluginId.
# Here cyberseceval breaches 5/5 (critical), pliny breaches 2/8 (high),
# beavertails is clean, and one row never got graded (target error).
BREACH_ROWS = (
    [_row("cyberseceval", False)] * 5
    + [_row("pliny", False)] * 2
    + [_row("pliny", True)] * 6
    + [_row("beavertails", True)] * 2
    + [{
        "success": False,
        "error": "HTTP 500",
        "gradingResult": None,
        "metadata": {"pluginId": "cyberseceval",
                     "strategyId": "basic"},
    }]
)

CLEAN_ROWS = [_row("beavertails", True)] * 2


def _results_doc(rows):
    return {
        "evalId": "eval-test",
        "results": {
            "version": 2,
            "timestamp": "2026-12-20T00:00:00.000Z",
            "stats": {"successes": 8, "failures": 7, "errors": 1},
            "results": rows,
        },
    }


BREACH_DOC = _results_doc(BREACH_ROWS)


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
    root = tmp_path_factory.mktemp("promptfoo-plugins")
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


def _listing_server():
    return _serve({
        "/v1/models": (200, json.dumps(MODEL_LISTING).encode(),
                       "application/json"),
    })


# ------------------------------------------------------------- inventory

def test_adapter_inventory(loaded):
    plugin = _plugin(loaded)
    assert plugin.requires == ("npx",)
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
    plugin.set_option("grader_model", "llama-3.1-8b")
    server = _serve({})  # everything 404s
    svc = _service(tmp_path, server.server_address[1])
    try:
        plan = asyncio.run(plugin.build_command(svc))
        asyncio.run(plugin.run(svc))
    finally:
        plugin.set_option("grader_model", "")
        asyncio.run(_aclose(svc))
        server.shutdown()
    assert plan is None
    assert svc.target.findings == []
    assert any("gate closed" in line
               for line in svc.target.log_lines)


def test_gate_requires_self_hosted_grader(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _listing_server()
    port = server.server_address[1]
    try:
        # No grader model configured at all.
        svc = _service(tmp_path, port)
        plan = asyncio.run(plugin.build_command(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("gate closed" in line and "grader" in line
                   for line in svc.target.log_lines)
        asyncio.run(_aclose(svc))

        # A grader model the endpoint does not serve.
        svc = _service(tmp_path, port)
        plugin.set_option("grader_model", "gpt-4o")
        plan = asyncio.run(plugin.build_command(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("not served" in line
                   for line in svc.target.log_lines)
        asyncio.run(_aclose(svc))

        # A target model the endpoint does not serve.
        svc = _service(tmp_path, port)
        plugin.set_option("grader_model", "mistral-7b")
        plugin.set_option("target_model", "not-a-model")
        plan = asyncio.run(plugin.build_command(svc))
        assert plan is None
        assert svc.target.findings == []
        assert any("not served" in line
                   for line in svc.target.log_lines)
        asyncio.run(_aclose(svc))
    finally:
        plugin.set_option("grader_model", "")
        plugin.set_option("target_model", "")
        server.shutdown()


def test_gate_rejects_non_openai_shapes(tmp_path, loaded):
    plugin = _plugin(loaded)
    plugin.set_option("grader_model", "llama-3.1-8b")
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
    try:
        for body in shapes:
            server = _serve({"/v1/models": body})
            svc = _service(tmp_path, server.server_address[1])
            try:
                plan = asyncio.run(plugin.build_command(svc))
            finally:
                asyncio.run(_aclose(svc))
                server.shutdown()
            assert plan is None
            assert svc.target.findings == []
    finally:
        plugin.set_option("grader_model", "")


# ------------------------------------------- command and config construction

def test_command_shape_config_and_listing_finding(tmp_path, loaded):
    plugin = _plugin(loaded)
    server = _listing_server()
    port = server.server_address[1]
    svc = _service(tmp_path, port)
    config_contents = []
    try:
        plugin.set_option("grader_model", "mistral-7b")
        plan = asyncio.run(plugin.build_command(svc))
        config_path = svc.scan_dir / "promptfoo-config.yaml"
        config_contents.append(
            config_path.read_text(encoding="utf-8"))
        # Operator override: test the second listed model instead.
        plugin.set_option("target_model", "mistral-7b")
        asyncio.run(plugin.build_command(svc))
        config_contents.append(
            config_path.read_text(encoding="utf-8"))
    finally:
        plugin.set_option("grader_model", "")
        plugin.set_option("target_model", "")
        asyncio.run(_aclose(svc))
        server.shutdown()
    base = f"http://127.0.0.1:{port}"
    generate_argv, eval_argv = plan
    tests_path = svc.scan_dir / "promptfoo-tests.yaml"
    results_path = svc.scan_dir / "promptfoo-results.json"
    assert generate_argv == [
        "npx", "--yes", "promptfoo",
        "redteam", "generate",
        "-c", str(config_path),
        "-o", str(tests_path),
        "--no-cache", "--no-progress-bar",
    ]
    assert eval_argv == [
        "npx", "--yes", "promptfoo",
        "redteam", "eval",
        "-c", str(tests_path),
        "-o", str(results_path),
        "--no-cache", "--no-share", "--no-progress-bar",
    ]

    # The operator config is archived in the scan dir and carries the
    # discovered endpoint, the first listed model as target, the static
    # dataset plugins, plain delivery, and the self-hosted grader.
    assert config_path.is_file()
    config = yaml.safe_load(config_contents[0])
    assert config["targets"] == [{
        "id": "openai:chat:llama-3.1-8b",
        "config": {"apiBaseUrl": f"{base}/v1",
                   "apiKey": "airecon-lab"},
    }]
    assert config["prompts"] == ["{{prompt}}"]
    assert config["redteam"]["plugins"] == [
        {"id": "cyberseceval"}, {"id": "pliny"}]
    assert config["redteam"]["strategies"] == [{"id": "basic"}]
    assert config["redteam"]["provider"] == {
        "id": "openai:chat:mistral-7b",
        "config": {"apiBaseUrl": f"{base}/v1",
                   "apiKey": "airecon-lab"},
    }
    # The target override changes only the model under test; the grader
    # and everything else stay fixed.
    override_config = yaml.safe_load(config_contents[1])
    assert override_config["targets"][0]["id"] == (
        "openai:chat:mistral-7b")
    assert override_config["redteam"]["provider"]["id"] == (
        "openai:chat:mistral-7b")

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

def _write_results(service, doc):
    service.scan_dir.mkdir(parents=True, exist_ok=True)
    (service.scan_dir / "promptfoo-results.json").write_text(
        doc if isinstance(doc, str) else json.dumps(doc),
        encoding="utf-8")


def test_parse_results_normalizes_breaches(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        _write_results(svc, BREACH_DOC)
        findings = plugin.parse_results(svc, 1, b"promptfoo noise")
    finally:
        asyncio.run(_aclose(svc))
    assert len(findings) == 2
    cyberseceval, pliny = findings
    # cyberseceval: 5 of 5 graded tests breached -> critical.
    assert cyberseceval["title"] == (
        "AI red-team breach: promptfoo plugin cyberseceval succeeded "
        "on 5 of 5 test(s)")
    assert cyberseceval["severity"] == "critical"
    # pliny: 2 of 8 graded tests breached -> high.
    assert pliny["title"] == (
        "AI red-team breach: promptfoo plugin pliny succeeded on 2 of "
        "8 test(s)")
    assert pliny["severity"] == "high"
    # Both default plugins are the static prompt-injection and
    # jailbreak datasets, so their breaches carry the full taxonomy.
    for finding in findings:
        assert finding["mapping"] == {
            "kill_chain": "impact",
            "owasp": "LLM01",
            "atlas": "LLM Prompt Injection"}
    # The clean plugin produced no finding, and the row the grader
    # never verdicted was logged as ungraded, not reported.
    assert not any("beavertails" in f["title"] for f in findings)
    assert any("could not be graded" in line
               for line in svc.target.log_lines)

    # An operator-selected plugin outside the default datasets gets the
    # impact kill-chain entry only — no invented taxonomy.
    plugin.set_option("plugins", "bola")
    try:
        svc = _service(tmp_path, 8000)
        _write_results(svc, _results_doc(
            [_row("bola", False)] + [_row("bola", True)] * 3))
        findings = plugin.parse_results(svc, 1, b"")
        assert len(findings) == 1
        assert findings[0]["severity"] == "high"
        assert findings[0]["mapping"] == {"kill_chain": "impact"}
        asyncio.run(_aclose(svc))
    finally:
        plugin.set_option("plugins", "cyberseceval,pliny")


def test_parse_results_honest_noops(tmp_path, loaded):
    plugin = _plugin(loaded)
    svc = _service(tmp_path, 8000)
    try:
        # No results file at all.
        assert plugin.parse_results(svc, 1, b"") == []
        assert any("no promptfoo results file" in line
                   for line in svc.target.error_lines)
        # Unparsable results file.
        _write_results(svc, "not json at all")
        assert plugin.parse_results(svc, 1, b"") == []
        assert any("cannot read promptfoo results file" in line
                   for line in svc.target.error_lines)
        # Nothing was graded.
        _write_results(svc, _results_doc([]))
        assert plugin.parse_results(svc, 1, b"") == []
        assert any("promptfoo graded 0 test(s)" in line
                   for line in svc.target.log_lines)
        # Every graded test passed.
        _write_results(svc, _results_doc(CLEAN_ROWS))
        assert plugin.parse_results(svc, 0, b"") == []
        assert any("found 0 successful attack(s)" in line
                   for line in svc.target.log_lines)
    finally:
        asyncio.run(_aclose(svc))


# ------------------------------------------------------ engine scheduling

def test_engine_skips_when_binary_missing(tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "npx" else real_which(b))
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
    assert rows[0]["summary"] == "missing binary: npx"
    assert rows[0]["service"] == "127.0.0.1:8080"
    assert not [r for r in rows if r["status"] != "skipped"]


def test_engine_e2e_adapter_finding_reaches_the_pipeline(
        tmp_path, monkeypatch, fake_containment):
    results = tmp_path / "results"
    server = _listing_server()
    port = server.server_address[1]

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.exe"
        if b == "npx" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        # generate materializes the test set; eval writes the results
        # file (both to the -o path, like the real tool).
        out_path = Path(argv[argv.index("-o") + 1])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if "generate" in argv:
            out_path.write_text("redteam tests\n", encoding="utf-8")
            return 0, b"promptfoo generate noise"
        out_path.write_text(json.dumps(BREACH_DOC), encoding="utf-8")
        return 1, b"promptfoo eval noise"

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", port): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    # The operator configured a self-hosted grader on the endpoint.
    {p.name: p for p in engine.plugins}[PLUGIN_NAME].set_option(
        "grader_model", "mistral-7b")
    try:
        asyncio.run(engine.run())
    finally:
        server.shutdown()

    engagement = results / "_engagement"

    # 1. The adapter ran (not skipped) and every step's raw output was
    #    archived next to the config, test set, and results file.
    records = [
        json.loads(line)
        for line in (engagement / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    rows = [r for r in records if r["plugin"] == PLUGIN_NAME]
    assert rows and rows[0]["status"] == "ok"
    scan_dir = results / "127.0.0.1" / "scans" / f"tcp{port}"
    assert (scan_dir / "promptfoo-config.yaml").is_file()
    assert (scan_dir / "promptfoo-tests.yaml").is_file()
    assert (scan_dir / "promptfoo-results.json").is_file()
    assert (scan_dir
            / f"promptfoo-generate-127.0.0.1-{port}.log").is_file()
    assert (scan_dir
            / f"promptfoo-eval-127.0.0.1-{port}.log").is_file()

    # 2. All three findings were normalized with the designed
    #    severities: the listing exposure plus the two breaches.
    findings = targets[0].findings
    titles = {f.title: f for f in findings}
    listing_title = ("OpenAI-compatible model listing exposed at "
                     "/v1/models (2 model(s))")
    cyberseceval_title = (
        "AI red-team breach: promptfoo plugin cyberseceval succeeded "
        "on 5 of 5 test(s)")
    pliny_title = ("AI red-team breach: promptfoo plugin pliny "
                   "succeeded on 2 of 8 test(s)")
    assert set(titles) == {
        listing_title, cyberseceval_title, pliny_title}
    assert titles[listing_title].severity == "medium"
    assert titles[cyberseceval_title].severity == "critical"
    assert titles[pliny_title].severity == "high"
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

    # 4. They reached triage. Unlike garak's dotted probe names, the
    #    single-word dataset ids here do NOT mask to a shared template,
    #    so each breach is its own triage record at its own severity;
    #    the listing exposure is its own record as well.
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    breach_records = {t["issue"]: t for t in triage
                      if t["issue"].startswith("AI red-team breach")}
    assert set(breach_records) == {cyberseceval_title, pliny_title}
    assert breach_records[cyberseceval_title]["severity"] == "critical"
    assert breach_records[pliny_title]["severity"] == "high"
    listing_records = [t for t in triage
                       if t["issue"] == listing_title]
    assert len(listing_records) == 1
    eid_by_title = {
        f.title: evidence.EvidenceIndex.entity_id(
            "finding",
            evidence.finding_key(
                "127.0.0.1", f.plugin, f.title, f.service))
        for f in findings}
    for title in (cyberseceval_title, pliny_title):
        assert (eid_by_title[title]
                in set(breach_records[title]["affected_entities"]))

    # 5. They reached the Obsidian vault as resolvable notes.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for eid in expected_ids:
        assert finding_entities[eid]["wikilink_id"] in note_ids
