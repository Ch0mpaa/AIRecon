"""P7 acceptance: concurrent ingestion.

The observation sidecar is the one harness-written, engine-read file.
Two concurrency properties must hold:

- many writers appending at the same time never corrupt or lose records
  (every genuine record loads back, every id distinct);
- a record appended WHILE an engine run is in flight is merged at that
  run's persist, and the next run must not apply it a second time.
"""

from __future__ import annotations

import asyncio
import json
import threading

from airecon.engine import Engine
from airecon.observations import load_observations, record_observation
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}


def test_concurrent_sidecar_appends_are_not_lost(tmp_path):
    engagement = tmp_path / "engagement"
    writers = 8
    per_writer = 25
    errors = []

    def writer(n):
        try:
            for i in range(per_writer):
                record_observation(
                    str(engagement), f"harness-{n}",
                    {"kind": "host", "key": f"10.{n}.{i}.7"},
                    note=f"background tool {n}:{i}")
        except Exception as e:  # pragma: no cover - failure detail
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(n,))
               for n in range(writers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors

    loaded = load_observations(str(engagement))
    assert len(loaded) == writers * per_writer
    ids = {r["id"] for r in loaded}
    assert len(ids) == writers * per_writer  # no id collisions
    keys = {r["entity"]["key"] for r in loaded}
    assert len(keys) == writers * per_writer  # no lost or merged records


def test_mid_run_observation_merged_once(tmp_path, monkeypatch):
    server = MockAIServer(surfaces={"ai-headers"})
    server.start()
    results = tmp_path / "results"

    # a harness appends its observation while the run is in flight
    async def fake_reports(self):
        record_observation(
            self.index.dir, "slab-harness",
            {"kind": "external-host", "key": "cdn.example.com"},
            relations=[{
                "target": {"kind": "host", "key": "127.0.0.1"},
                "type": "references",
                "basis": "observed",
                "evidence": "harness verified during the run",
            }],
            note="appended mid-run by the background harness")

    monkeypatch.setattr(Engine, "_run_report_plugins", fake_reports)

    def run_engine():
        targets = parse_targets(["127.0.0.1"],
                                results_dir=str(results))
        engine = Engine(
            targets, config=CONFIG,
            only_plugins=["AI Header Fingerprint"],
            force_services={("tcp", server.port): "http"},
        )
        assert engine.load_plugins() == 67
        asyncio.run(engine.run())

    try:
        run_engine()

        # merged at the in-flight run's own persist
        engagement = results / "_engagement"
        entities = [json.loads(line) for line in
                    (engagement / "entities.jsonl")
                    .read_text(encoding="utf-8").splitlines()]
        ext = next(e for e in entities
                   if e["id"] == "external-host:cdn.example.com")
        assert "manual:slab-harness" in ext["sources"]
        relationships = [json.loads(line) for line in
                         (engagement / "relationships.jsonl")
                         .read_text(encoding="utf-8").splitlines()]
        obs_rel = [r for r in relationships
                   if r["source"] == "external-host:cdn.example.com"
                   and r["target"] == "host:127.0.0.1"
                   and r["type"] == "references"
                   and r["basis"] == "observed"]
        assert len(obs_rel) == 1 and obs_rel[0]["count"] == 1

        # the next run must not apply it a second time. (The engine's
        # own cross-reference pass may legitimately record its own
        # distinct edge for the same endpoint pair — the observation's
        # (type, basis) key must still be applied exactly once.)
        run_engine()
        relationships = [json.loads(line) for line in
                         (engagement / "relationships.jsonl")
                         .read_text(encoding="utf-8").splitlines()]
        obs_rel = [r for r in relationships
                   if r["source"] == "external-host:cdn.example.com"
                   and r["target"] == "host:127.0.0.1"
                   and r["type"] == "references"
                   and r["basis"] == "observed"]
        assert len(obs_rel) == 1 and obs_rel[0]["count"] == 1
    finally:
        server.stop()
