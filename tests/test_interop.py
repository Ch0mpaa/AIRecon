"""Harness interop snapshot.

Unit tests prove the snapshot consolidates the graph and every
engagement record verbatim behind a versioned schema. The engine
end-to-end test proves the snapshot persists on a real run and matches
the engine's own per-file outputs.
"""

from __future__ import annotations

import asyncio
import json

from airecon.engine import Engine
from airecon.evidence import EvidenceIndex
from airecon.interop import (
    SCHEMA,
    VERSION,
    build_snapshot,
    summarize,
    write_snapshot,
)
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}

EMPTY_COVERAGE = {
    "totals": {"services": {"identified": 0, "total": 0},
               "executions": {}},
    "gaps": [],
}
EMPTY_WORKFLOW = {"nodes": [], "counts": {}}


def _index(tmp_path):
    """Two hosts, one service, one finding, one cross-host link."""
    idx = EvidenceIndex(tmp_path / "idx")
    idx.observe_entity("host", "10.99.0.1", source="test")
    idx.observe_entity("host", "10.99.0.2", source="test")
    idx.observe_entity(
        "service", "10.99.0.1:tcp/80",
        attributes={"service_name": "http"}, source="test")
    idx.observe_entity(
        "finding", "10.99.0.1|plugin|title|10.99.0.1:80",
        source="test")
    idx.relate("host:10.99.0.1", "host:10.99.0.2",
               "references", "observed", evidence="captured")
    return idx


# ---------------------------------------------------------------- unit

def test_snapshot_consolidates_engagement_state(tmp_path):
    idx = _index(tmp_path)
    snapshot = build_snapshot(
        idx, triage=[], coverage=EMPTY_COVERAGE,
        workflow=EMPTY_WORKFLOW, followups=[])

    assert snapshot["schema"] == SCHEMA == "airecon-interop"
    assert snapshot["version"] == VERSION == 1
    assert snapshot["summary"]["index"] == idx.summary()
    assert snapshot["summary"]["coverage"].endswith("no gaps")
    assert snapshot["summary"]["workflow"].endswith("no incomplete tasks")
    assert snapshot["summary"]["followups"].endswith("queue clear")

    # full graph, with computed backlinks, embedded verbatim
    entities = snapshot["graph"]["entities"]
    relationships = snapshot["graph"]["relationships"]
    assert len(entities) == 4
    assert len(relationships) == 1
    host1 = next(e for e in entities if e["key"] == "10.99.0.1")
    assert host1["backlinks"] == [{
        "wikilink_id": "airecon-host-10-99-0-2",
        "type": "references", "basis": "observed", "direction": "out"}]

    # section records embedded verbatim (one parser for harnesses)
    assert snapshot["triage"] == []
    assert snapshot["coverage"] == EMPTY_COVERAGE
    assert snapshot["workflow"] == EMPTY_WORKFLOW
    assert snapshot["followups"] == []

    # write roundtrip
    path = write_snapshot(snapshot, idx.dir)
    assert path == idx.dir / "interop.json"
    assert json.loads(path.read_text(encoding="utf-8")) == snapshot

    assert summarize(snapshot) == (
        "airecon-interop v1 snapshot: 4 entities, 1 relationships, "
        "0 triage issue(s), 0 open follow-up(s)")


def test_snapshot_without_sections(tmp_path):
    idx = _index(tmp_path)
    snapshot = build_snapshot(idx)
    assert snapshot["summary"]["triage"] is None
    assert snapshot["summary"]["coverage"] is None
    assert snapshot["summary"]["workflow"] is None
    assert snapshot["summary"]["followups"] is None
    for section in ("triage", "coverage", "workflow", "followups"):
        assert section not in snapshot
    assert summarize(snapshot).endswith("0 open follow-up(s)")


# ------------------------------------------------------------------ e2e

def test_engine_persists_interop_snapshot(tmp_path):
    server = MockAIServer(surfaces={"ai-headers"})
    server.start()
    results = tmp_path / "results"
    try:
        targets = parse_targets(["127.0.0.1"], results_dir=str(results))
        engine = Engine(
            targets, config=CONFIG,
            only_plugins=["AI Header Fingerprint"],
            force_services={("tcp", server.port): "http"},
        )
        assert engine.load_plugins() == 68
        asyncio.run(engine.run())
    finally:
        server.stop()

    engagement = results / "_engagement"
    snapshot = json.loads(
        (engagement / "interop.json").read_text(encoding="utf-8"))
    assert snapshot["schema"] == "airecon-interop"
    assert snapshot["version"] == 1

    # the graph carries the scanned service
    keys = {e["key"] for e in snapshot["graph"]["entities"]}
    assert f"127.0.0.1:tcp/{server.port}" in keys

    # sections are byte-identical to the engine's own outputs
    assert snapshot["coverage"] == json.loads(
        (engagement / "coverage.json").read_text(encoding="utf-8"))
    assert snapshot["workflow"] == json.loads(
        (engagement / "workflow.json").read_text(encoding="utf-8"))
    assert snapshot["followups"] == json.loads(
        (engagement / "followups.json").read_text(encoding="utf-8"))
    assert snapshot["triage"] == json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))

    # the unconfirmed finding is visible as an open verify-finding item
    assert any("x-ai-backend" in r["issue"]
               for r in snapshot["triage"])
    assert any(i["kind"] == "verify-finding"
               and "x-ai-backend" in i["detail"]
               and i["state"] == "open"
               for i in snapshot["followups"])
