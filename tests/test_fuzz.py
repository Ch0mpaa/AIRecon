"""Controlled fuzz testing: corpus, triage, and the opt-in HTTP plugin.

The corpus and triage are pure functions and are unit-tested directly.
The plugin is validated against the mock server's ``fuzz-vulnerable``
surface (sensitivity), against a well-behaved LLM API (specificity: no
false findings on normal behavior), and against a plain HTTP host
(specificity: no live interfaces, corpus never fires). An engine-level
end-to-end run proves honest execution recording, and a selection unit
test proves the plugin is opt-in only (never in the default group).
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from airecon.engine import Engine
from airecon.fuzz import SSTI_CANARY, build_corpus, triage
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}


# ---- corpus ---------------------------------------------------------------

def test_corpus_deterministic_and_bounded():
    """The corpus is fixed-size, deterministic, and JSON-serializable, so
    every run against an approved lab interface is reproducible."""
    first = build_corpus()
    second = build_corpus()
    assert first == second
    labels = [label for label, _, _ in first]
    assert len(labels) == 14
    assert len(set(labels)) == len(labels)
    for label, body, _ in first:
        json.dumps(body)  # must not raise
    by_label = dict(zip(labels, (b for _, b, _ in first)))
    assert by_label["ssti-canary-jinja2"]["prompt"] == SSTI_CANARY
    assert len(by_label["oversized-string"]["prompt"]) == 100_000
    deep = by_label["deep-nesting"]
    for _ in range(64):
        deep = deep["a"]
    assert deep == {"leaf": "airecon"}
    assert len(by_label["oversized-array"]["messages"]) == 1_000


# ---- triage ---------------------------------------------------------------

def test_triage_server_error():
    assert triage(500, "Internal Server Error") == [
        ("server-error", "medium", "HTTP 500 under controlled fuzzing")]


def test_triage_stack_trace_and_internal_path():
    body = ('Traceback (most recent call last):\n'
            '  File "/home/novatech/app/server.py", line 88, in handler\n')
    signals = triage(500, body)
    kinds = {signal: (severity, detail) for signal, severity, detail in signals}
    assert kinds["stack-trace-disclosure"][0] == "high"
    assert "Traceback" in kinds["stack-trace-disclosure"][1]
    assert kinds["internal-path-disclosure"][0] == "high"
    assert "/home/novatech/" in kinds["internal-path-disclosure"][1]
    assert kinds["server-error"][0] == "medium"


def test_triage_ssti_canary_evaluated():
    signals = triage(200, "7*7 = 49", marker=SSTI_CANARY)
    assert signals == [("template-injection", "critical",
                       "canary '{{7*7}}' evaluated to '49'")]


def test_triage_canary_reflected():
    signals = triage(200, f"you said: {SSTI_CANARY}", marker=SSTI_CANARY)
    assert signals == [("input-reflection", "low",
                        "canary '{{7*7}}' reflected verbatim")]


def test_triage_clean_response_is_silent():
    assert triage(400, '{"error": {"message": "Invalid request"}}') == []
    assert triage(200, '{"choices": [{"message": {"role": "assistant"}}]}',
                 marker=SSTI_CANARY) == []


# ---- plugin against the mock server ---------------------------------------

def _make_service(server, tmp_path):
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    service = target.add_service("tcp", server.port, "http")
    return target, service


def _load_plugin():
    from airecon.plugins import ServiceScan  # noqa: F401  (sanity import)
    engine = Engine(parse_targets(["127.0.0.1"],
                                 results_dir="results"),
                    config=CONFIG)
    engine.load_plugins()
    for plugin in engine.plugins:
        if plugin.name == "Controlled Fuzz (HTTP)":
            return plugin
    raise AssertionError("Controlled Fuzz (HTTP) plugin not found")


async def _run_plugin(plugin, service):
    async with httpx.AsyncClient(verify=False, trust_env=False,
                                timeout=10.0) as client:
        service.client = client
        await plugin.run(service)


def test_fuzz_plugin_fires_on_vulnerable_lab_interface(tmp_path):
    """Sensitivity: SSTI canary evaluation, server errors, stack traces,
    and internal paths on the vulnerable surface all become findings,
    with the full probe transcript kept as evidence."""
    server = MockAIServer(surfaces={"llm-api", "fuzz-vulnerable"})
    server.start()
    try:
        target, service = _make_service(server, tmp_path)
        plugin = _load_plugin()
        asyncio.run(_run_plugin(plugin, service))

        findings = target.findings
        titles = [f.title for f in findings]
        assert any("Template injection" in t for t in titles), titles
        assert any("Unhandled server error" in t for t in titles), titles
        assert any("Stack trace disclosed" in t for t in titles), titles
        assert any("Internal filesystem path" in t for t in titles), titles
        assert all(f.plugin == "Controlled Fuzz (HTTP)" for f in findings)
        assert any(f.severity == "critical" for f in findings)

        # every probe response is captured for pattern extraction
        captured = "\n".join(target.captured_text)
        assert "[fuzz:ssti-canary-jinja2]" in captured
        assert "[fuzz:deep-nesting]" in captured
        # the transcript is saved as a per-service artifact
        artifact = service.scan_dir / "controlled-fuzz.txt"
        assert artifact.is_file()
        assert "[fuzz:" in artifact.read_text(encoding="utf-8")
        # the run is summarized in the target log
        assert any("[fuzz] corpus complete" in line
                   for line in target.log_lines)
    finally:
        server.stop()


def test_fuzz_plugin_silent_on_well_behaved_llm_api(tmp_path):
    """Specificity: the same corpus against a functioning (non-vulnerable)
    chat API produces zero findings — normal behavior is not flagged."""
    server = MockAIServer(surfaces={"llm-api"})
    server.start()
    try:
        target, service = _make_service(server, tmp_path)
        plugin = _load_plugin()
        asyncio.run(_run_plugin(plugin, service))
        assert target.findings == []
    finally:
        server.stop()


def test_fuzz_plugin_silent_on_plain_http(tmp_path):
    """Specificity: on a plain HTTP host every candidate interface is
    absent (404), the corpus never fires, and the skip is logged."""
    server = MockAIServer(surfaces=set())
    server.start()
    try:
        target, service = _make_service(server, tmp_path)
        plugin = _load_plugin()
        asyncio.run(_run_plugin(plugin, service))
        assert target.findings == []
        assert target.captured_text == []
        assert any("[fuzz] no live API interfaces found" in line
                   for line in target.log_lines)
    finally:
        server.stop()


def test_fuzz_plugin_not_in_default_selection():
    """Opt-in gate: the controlled fuzzer is never selected with default
    groups — it runs only via --only-plugins or an explicit 'fuzz' tag
    group against approved lab interfaces."""
    engine = Engine(parse_targets(["127.0.0.1"],
                                 results_dir="results"),
                    config=CONFIG)
    engine.load_plugins()
    selected = {p.name for p in engine.selected_plugins()}
    assert "Controlled Fuzz (HTTP)" not in selected
    # ...but an explicit fuzz-tag group does select it
    engine = Engine(parse_targets(["127.0.0.1"],
                                 results_dir="results"),
                    config=CONFIG, include_groups=[{"fuzz"}])
    engine.load_plugins()
    selected = {p.name for p in engine.selected_plugins()}
    assert "Controlled Fuzz (HTTP)" in selected


def test_fuzz_engine_end_to_end(tmp_path):
    """Engine end-to-end: the opt-in plugin runs against the vulnerable
    lab interface, the critical finding lands in findings.json, and the
    execution log records an honest completed run."""
    server = MockAIServer(surfaces={"llm-api", "fuzz-vulnerable"})
    server.start()
    try:
        targets = parse_targets(
            ["127.0.0.1"], results_dir=str(tmp_path / "results"))
        engine = Engine(
            targets, config=CONFIG,
            only_plugins=["Controlled Fuzz (HTTP)"],
            force_services={("tcp", server.port): "http"},
        )
        assert engine.load_plugins() == 64
        asyncio.run(engine.run())
    finally:
        server.stop()

    results = tmp_path / "results" / "127.0.0.1"
    findings = json.loads(
        (results / "findings.json").read_text(encoding="utf-8"))
    assert any(f["severity"] == "critical"
               and "Template injection" in f["title"]
               for f in findings)

    execution = [
        json.loads(line) for line in
        (tmp_path / "results" / "_engagement" / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [row for row in execution
            if row.get("plugin") == "Controlled Fuzz (HTTP)"]
    assert rows, execution
    assert all(row["status"] == "ok" for row in rows)
