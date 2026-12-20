"""External observation ingestion (harness/operator write path).

Unit tests prove record/load roundtrip with stable ids and defensive
skipping, and that merges apply relationships at most once. The engine
end-to-end test proves a CLI-recorded observation reaches the persisted
graph, vault, and interop snapshot on the next run — without ever
becoming an engine task.
"""

from __future__ import annotations

import asyncio
import json
import re

from airecon.engine import Engine
from airecon.evidence import EvidenceIndex
from airecon.observations import (
    load_observations,
    merge_observations,
    observation_id,
    record_observation,
)
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}

ENTITY = {"kind": "external-host", "key": "cdn.example.com"}
RELATIONS = [{
    "target": {"kind": "host", "key": "127.0.0.1"},
    "type": "references",
    "basis": "observed",
    "evidence": "operator confirmed during manual testing",
}]
NOTE = "operator traced the upload endpoint here"


def _payload():
    return {
        "source": "operator",
        "entity": dict(ENTITY),
        "relations": [dict(r, target=dict(r["target"])) for r in RELATIONS],
        "note": NOTE,
    }


# ---------------------------------------------------------------- unit

def test_record_and_load_roundtrip(tmp_path):
    engagement = tmp_path / "engagement"

    rec = record_observation(str(engagement), "operator", ENTITY,
                             relations=RELATIONS, note=NOTE)
    # stable content-hash id
    assert re.fullmatch(r"obs-[0-9a-f]{12}", rec["id"])
    assert rec["id"] == observation_id("operator", ENTITY, RELATIONS, NOTE)
    again = record_observation(str(engagement), "operator", ENTITY,
                               relations=RELATIONS, note=NOTE)
    assert again["id"] == rec["id"]

    loaded = load_observations(str(engagement))
    assert len(loaded) == 2
    assert loaded[0]["entity"]["key"] == "cdn.example.com"

    # invalid shapes are rejected at record time
    for bad in (
        {"source": "", "entity": ENTITY},
        {"source": "operator", "entity": {"kind": "robot", "key": "x"}},
        {"source": "operator", "entity": {"kind": "host"}},
        {"source": "operator", "entity": ENTITY,
         "relations": [{"target": {"kind": "host", "key": "10.0.0.9"},
                        "type": "references", "basis": "guessed"}]},
        {"source": "operator", "entity": ENTITY, "note": 42},
    ):
        try:
            record_observation(str(engagement), bad.get("source"),
                               bad.get("entity"),
                               relations=bad.get("relations"),
                               note=bad.get("note"))
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid payload accepted: {bad}")

    # load skips malformed, invalid, and tampered lines
    path = engagement / "observations.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["note"] = "rewritten after the fact"
    path.write_text(
        "\n".join(["not json at all", json.dumps([1, 2]),
                   json.dumps(tampered)] + lines) + "\n",
        encoding="utf-8")
    loaded = load_observations(str(engagement))
    assert len(loaded) == 2  # only the two genuine records survive
    assert all(r["id"] == rec["id"] for r in loaded)


def test_merge_applies_once(tmp_path):
    records = [record_observation(str(tmp_path / "engagement"),
                                  "operator", ENTITY,
                                  relations=RELATIONS, note=NOTE)]
    index = EvidenceIndex(str(tmp_path / "results"))

    counts = merge_observations(index, records)
    assert counts == {"records": 1, "entities": 2,
                      "relations": 1, "relations_skipped": 0}
    rec = index.entities["external-host:cdn.example.com"]
    assert "manual:operator" in rec["sources"]
    assert NOTE in rec["attributes"]["notes"]
    assert "host:127.0.0.1" in index.entities
    rel = index.relationships[
        ("external-host:cdn.example.com", "host:127.0.0.1",
         "references", "observed")]
    assert rel["count"] == 1

    # re-merging the same records must not inflate anything
    counts = merge_observations(index, records)
    assert counts == {"records": 1, "entities": 2,
                      "relations": 0, "relations_skipped": 1}
    assert len(index.relationships) == 1
    assert index.relationships[
        ("external-host:cdn.example.com", "host:127.0.0.1",
         "references", "observed")]["count"] == 1

    # nothing pending -> nothing applied
    assert merge_observations(index, []) == {
        "records": 0, "entities": 0,
        "relations": 0, "relations_skipped": 0}


# ------------------------------------------------------------------ e2e

def test_engine_merges_observations_e2e(tmp_path, capsys):
    from airecon.cli import main as cli_main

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
        assert engine.load_plugins() == 66
        asyncio.run(engine.run())

        # the operator records an observation between runs, via the CLI
        payload_file = tmp_path / "observation.json"
        payload_file.write_text(json.dumps(_payload()), encoding="utf-8")
        rc = cli_main(
            ["--observe-file", str(payload_file), "-o", str(results)])
        assert rc == 0
        obs_id = re.search(r"observation (obs-[0-9a-f]{12}) recorded",
                           capsys.readouterr().out).group(1)

        # garbage input is refused
        garbage = tmp_path / "garbage.json"
        garbage.write_text("this is not json", encoding="utf-8")
        assert cli_main(
            ["--observe-file", str(garbage), "-o", str(results)]) == 1
        capsys.readouterr()

        targets = parse_targets(["127.0.0.1"], results_dir=str(results))
        engine = Engine(
            targets, config=CONFIG,
            only_plugins=["AI Header Fingerprint"],
            force_services={("tcp", server.port): "http"},
            resume=True,
        )
        asyncio.run(engine.run())
    finally:
        server.stop()

    engagement = results / "_engagement"

    # the observation reached the persisted graph, labeled manual:
    entities = [json.loads(line) for line in
                (engagement / "entities.jsonl")
                .read_text(encoding="utf-8").splitlines()]
    ext = next(e for e in entities if e["id"] == "external-host:cdn.example.com")
    assert "manual:operator" in ext["sources"]
    assert NOTE in ext["attributes"]["notes"]

    # the relationship was applied exactly once, never inflated
    relationships = [json.loads(line) for line in
                     (engagement / "relationships.jsonl")
                     .read_text(encoding="utf-8").splitlines()]
    rel = next(r for r in relationships
               if r["source"] == "external-host:cdn.example.com"
               and r["target"] == "host:127.0.0.1")
    assert rel["type"] == "references"
    assert rel["basis"] == "observed"
    assert rel["count"] == 1

    # the vault and interop snapshot carry it too
    assert (engagement / "vault" / "airecon-external-host-cdn-example-com.md"
            ).is_file()
    snapshot = json.loads(
        (engagement / "interop.json").read_text(encoding="utf-8"))
    assert "external-host:cdn.example.com" in {
        e["id"] for e in snapshot["graph"]["entities"]}

    # but it never became an engine task
    execution = (engagement / "execution.jsonl").read_text(encoding="utf-8")
    assert "cdn.example.com" not in execution
