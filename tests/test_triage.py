"""Evidence triage: confidence tracking and context mapping.

Unit tests drive ``build_triage`` directly with a hand-built index and
targets: grouping, confidence labels, ranking, affected-entity mapping,
and dependency-chain blast radius. The engine end-to-end test runs two
lab hosts through the full engine — one issue corroborated across both
hosts (confirmed), one issue seen on a single host (probable) — and
checks the persisted triage.json plus the vault triage note.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from airecon.engine import Engine
from airecon.evidence import INFERRED, OBSERVED, EvidenceIndex, finding_key
from airecon.targets import parse_targets
from airecon.triage import (
    CONFIRMED,
    PROBABLE,
    SPECULATIVE,
    build_triage,
    summarize,
    write_triage,
)
from airecon.vault import export_vault

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}

H1, H2 = "10.77.0.1", "10.77.0.2"


def _finding(plugin, title, severity, evidence, service):
    from airecon.plugins import Finding
    return Finding(plugin, title, severity=severity, evidence=evidence,
                   service=service)


def _unit_fixture(tmp_path):
    """Two targets, an index with host/service/finding entities, and an
    inferred dependency chain h1 -> h2."""
    pytest.importorskip("networkx")
    idx = EvidenceIndex(tmp_path / "idx")
    host1 = idx.observe_entity("host", H1, source="test")
    host2 = idx.observe_entity("host", H2, source="test")
    svc1 = idx.observe_entity(
        "service", f"{H1}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    svc2 = idx.observe_entity(
        "service", f"{H2}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    idx.relate(host1, host2, "references", OBSERVED, evidence="cfg")
    idx.relate(host1, host2, "depends-on", INFERRED, evidence="rule")
    targets = parse_targets([H1, H2],
                            results_dir=str(tmp_path / "results"))

    # issue observed on BOTH hosts -> corroborated
    t1 = "Exposed AI gateway endpoint"
    f1a = _finding("P1", t1, "high", "proof", f"{H1}:80")
    f1b = _finding("P1", t1, "high", "proof", f"{H2}:80")
    fid1a = idx.observe_entity(
        "finding", finding_key(H1, "P1", t1, f"{H1}:80"),
        attributes={"title": t1}, source="P1", ref="findings.json")
    fid1b = idx.observe_entity(
        "finding", finding_key(H2, "P1", t1, f"{H2}:80"),
        attributes={"title": t1}, source="P1", ref="findings.json")

    # single-host issues
    t2 = "Internal path disclosure"
    f2 = _finding("P2", t2, "medium", "proof", f"{H1}:80")
    fid2 = idx.observe_entity(
        "finding", finding_key(H1, "P2", t2, f"{H1}:80"),
        attributes={"title": t2}, source="P2", ref="findings.json")
    t3 = "Pattern match: Pattern registered by X"
    f3 = _finding("X", t3, "low", "match", f"{H1}:80")
    t4 = "Unsupported claim"
    f4 = _finding("P4", t4, "low", "", f"{H1}:80")

    targets[0].findings.extend([f1a, f2, f3, f4])
    targets[1].findings.append(f1b)
    return idx, targets, (host1, host2, svc1, svc2, fid1a, fid1b, fid2)


# ---------------------------------------------------------------- unit

def test_triage_confidence_context_and_ranking(tmp_path):
    idx, targets, ids = _unit_fixture(tmp_path)
    host1, host2, svc1, svc2, fid1a, fid1b, fid2 = ids

    records = build_triage(targets, idx)
    assert [r["issue"] for r in records] == [
        "Exposed AI gateway endpoint",
        "Internal path disclosure",
        "Pattern match: Pattern registered by X",
        "Unsupported claim",
    ]
    assert [r["rank"] for r in records] == [1, 2, 3, 4]

    # corroborated issue: confirmed, both hosts, full entity context,
    # and the inferred dependency chain as blast radius
    r1 = records[0]
    assert r1["confidence"] == CONFIRMED
    assert r1["corroborating_sources"] == 2
    assert r1["targets"] == [H1, H2]
    for eid in (host1, host2, svc1, svc2, fid1a, fid1b):
        assert eid in r1["affected_entities"]
    assert r1["dependency_chains"] == [[host1, host2]]
    assert "airecon-host-10-77-0-1" in r1["affected_wikilinks"]
    assert "airecon-host-10-77-0-2" in r1["affected_wikilinks"]

    # single direct observation with evidence: probable, but still
    # mapped onto its host/service/finding entities and blast radius
    r2 = records[1]
    assert r2["confidence"] == PROBABLE
    assert r2["corroborating_sources"] == 1
    assert r2["targets"] == [H1]
    for eid in (host1, svc1, fid2):
        assert eid in r2["affected_entities"]
    assert r2["dependency_chains"] == [[host1, host2]]

    # pattern match and evidence-free claims: speculative
    assert records[2]["confidence"] == SPECULATIVE
    assert records[2]["rationale"] == \
        "pattern match without direct evidence"
    assert records[3]["confidence"] == SPECULATIVE
    assert records[3]["rationale"] == \
        "no captured evidence for the claim"

    # summary names the counts and the top issue
    assert summarize(records) == (
        "4 issue(s) triaged: 1 confirmed, 1 probable, 2 speculative; "
        "top: [high/confirmed] Exposed AI gateway endpoint")

    # persistence: atomic write, JSON roundtrip
    path = write_triage(records, idx.dir)
    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8")) == records


def test_triage_empty_and_vault_note(tmp_path):
    idx = EvidenceIndex(tmp_path / "idx")
    idx.observe_entity("host", H1, source="test")
    targets = parse_targets([H1], results_dir=str(tmp_path / "results"))

    assert build_triage(targets, idx) == []
    assert summarize([]) == "0 issues triaged"

    # the vault still gets an explicit empty triage note
    written = export_vault(idx, tmp_path / "vault", triage=[])
    note = (tmp_path / "vault" / "_engagement-triage.md")
    assert note in written
    assert "No issues triaged." in note.read_text(encoding="utf-8")


# ------------------------------------------------------------------ e2e

def test_triage_engine_end_to_end(tmp_path):
    """Two lab hosts sharing one port: the same header leak fires on
    both (confirmed), the JS credential leak fires on one (probable).
    triage.json ranks the issues; the vault triage note wikilinks both
    affected hosts."""
    server_a = MockAIServer(
        "127.0.0.2", surfaces={"ai-headers", "js-config"})
    server_a.start()
    server_b = MockAIServer("127.0.0.3", server_a.port,
                            surfaces={"ai-headers"})
    server_b.start()
    try:
        targets = parse_targets(
            ["127.0.0.2", "127.0.0.3"],
            results_dir=str(tmp_path / "results"))
        engine = Engine(
            targets, config=CONFIG,
            only_plugins=["AI Header Fingerprint",
                          "AI JS Config Mining"],
            force_services={("tcp", server_a.port): "http"},
        )
        assert engine.load_plugins() == 67
        asyncio.run(engine.run())
    finally:
        server_a.stop()
        server_b.stop()

    results = tmp_path / "results"
    records = json.loads(
        (results / "_engagement" / "triage.json")
        .read_text(encoding="utf-8"))
    assert records

    by_issue = {r["issue"]: r for r in records}

    # corroborated across both hosts -> confirmed
    header = by_issue[
        "HTTP header leak: x-ai-backend "
        "(AI backend identity disclosed)"]
    assert header["confidence"] == CONFIRMED
    assert header["corroborating_sources"] == 2
    assert header["targets"] == ["127.0.0.2", "127.0.0.3"]
    rag = by_issue[
        "HTTP header leak: x-rag-provider (RAG provider disclosed)"]
    assert rag["confidence"] == CONFIRMED
    assert rag["targets"] == ["127.0.0.2", "127.0.0.3"]

    # single-host credential leak -> probable, ranked at the top with
    # the other high-severity JS findings
    js = by_issue["OpenAI-style API key in JavaScript"]
    assert js["confidence"] == PROBABLE
    assert js["corroborating_sources"] == 1
    assert js["targets"] == ["127.0.0.2"]
    assert js["rank"] <= 2
    assert records[0]["severity"] == "high"
    assert records[0]["confidence"] == PROBABLE

    # every record is severity/confidence labeled
    for r in records:
        assert r["severity"] in ("critical", "high", "medium", "low",
                                "info")
        assert r["confidence"] in (CONFIRMED, PROBABLE, SPECULATIVE)

    # the vault triage note wikilinks every affected host
    note = (results / "_engagement" / "vault" /
            "_engagement-triage.md").read_text(encoding="utf-8")
    assert "[[airecon-host-127-0-0-2]]" in note
    assert "[[airecon-host-127-0-0-3]]" in note
    assert "OpenAI-style API key in JavaScript" in note
    assert "confirmed" in note
