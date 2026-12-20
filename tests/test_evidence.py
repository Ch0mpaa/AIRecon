"""Validation of the engagement-wide evidence index.

Two layers:
- unit: index semantics (observed vs inferred separation, backlink
  labeling, persistence roundtrip, append-only execution history)
- e2e: an independent two-host lab fixture (portal host serving JS that
  references a backend inference host) run through the full engine,
  asserting cross-host relationships, inferred dependencies, execution
  history, backlinks, and an intact per-target output tree.
"""

from __future__ import annotations

import asyncio
import json
import shutil

import pytest

from airecon.engine import Engine
from airecon.evidence import INFERRED, OBSERVED, EvidenceIndex
from airecon.targets import parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}

VALID_STATUSES = {"ok", "timeout", "failed", "completed", "target-timeout",
                  "skipped"}


# ---------------------------------------------------------------- unit

def test_index_semantics_and_roundtrip(tmp_path):
    idx = EvidenceIndex(tmp_path)
    a = idx.observe_entity("host", "10.9.8.7", source="test")
    b = idx.observe_entity("host", "10.9.8.8", source="test")
    assert a == "host:10.9.8.7"
    assert idx.wikilink_id("host", "10.9.8.7") == "airecon-host-10-9-8-7"

    # observed and inferred relationships are separate records
    r_obs = idx.relate(a, b, "references", OBSERVED, evidence="http://10.9.8.8/x")
    r_inf = idx.relate(a, b, "depends-on", INFERRED, evidence="rule output")
    assert r_obs is not None and r_inf is not None
    assert r_obs is not r_inf
    assert r_obs["basis"] == OBSERVED and r_inf["basis"] == INFERRED

    # same-basis upsert: count grows, evidence deduplicated
    idx.relate(a, b, "references", OBSERVED, evidence="http://10.9.8.8/x")
    idx.relate(a, b, "references", OBSERVED, evidence="http://10.9.8.8/y")
    assert r_obs["count"] == 3
    assert r_obs["evidence"] == ["http://10.9.8.8/x", "http://10.9.8.8/y"]

    # self-relationships are rejected
    assert idx.relate(a, a, "references", OBSERVED) is None

    idx.record_execution("10.9.8.7", "portscan", None, "ok", 1.0, "s")
    idx.record_execution("10.9.8.7", "svc", "10.9.8.7:80", "failed", 2.0, "s")

    assert idx.summary() == {
        "entities": 2,
        "relationships": 2,
        "inferred_relationships": 1,
        "execution_records": 2,
    }

    # in-memory backlinks: labeled with type/basis/direction, both ways
    bl_b = idx.backlinks(b)
    assert {"entity": a, "type": "references", "basis": OBSERVED,
            "direction": "in"} in bl_b
    assert {"entity": a, "type": "depends-on", "basis": INFERRED,
            "direction": "in"} in bl_b
    bl_a = idx.backlinks(a)
    assert {"entity": b, "type": "references", "basis": OBSERVED,
            "direction": "out"} in bl_a

    # persist: atomic files exist and carry resolved wikilink backlinks
    paths = idx.persist()
    assert all(p.is_file() for p in paths)
    recs = {}
    ent_lines = (tmp_path / "_engagement" / "entities.jsonl")\
        .read_text(encoding="utf-8").splitlines()
    for line in ent_lines:
        rec = json.loads(line)
        recs[rec["id"]] = rec
    back = {(l["wikilink_id"], l["type"], l["basis"], l["direction"])
            for l in recs[b]["backlinks"]}
    assert ("airecon-host-10-9-8-7", "references", OBSERVED, "in") in back
    assert ("airecon-host-10-9-8-7", "depends-on", INFERRED, "in") in back

    # reload merges prior content; backlinks are recomputed, never trusted
    # from disk
    idx2 = EvidenceIndex(tmp_path)
    assert set(idx2.entities) == {a, b}
    assert "backlinks" not in idx2.entities[b]
    assert len(idx2.relationships) == 2
    assert len(idx2.execution) == 2  # append-only across runs
    assert {"entity": a, "type": "depends-on", "basis": INFERRED,
            "direction": "in"} in idx2.backlinks(b)


# ------------------------------------------------------------------ e2e

def test_cross_host_index_from_independent_fixture(
        mock_host_pair, tmp_path, monkeypatch):
    # Hermetic ground truth: the execution accounting below is the
    # engine's documented nmap-absent baseline (the Nmap HTTP plugin
    # records as skipped), so nmap is masked inside this test
    # regardless of whether the host has it (audit D-08: the test used
    # to fail on any host with nmap installed).
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "nmap" else real_which(b))
    results = tmp_path / "results"
    portal_port = mock_host_pair.portal_port
    backend_port = mock_host_pair.backend_port

    async def fake_scan(host, ports, **kwargs):
        if host == "127.0.0.2":
            return [portal_port]
        if host == "127.0.0.3":
            return [backend_port]
        return []

    monkeypatch.setattr("airecon.engine.tcp_connect_scan", fake_scan)

    targets = parse_targets(["127.0.0.2", "127.0.0.3"],
                            results_dir=str(results))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())

    # reload the persisted index exactly as a later session would
    idx = EvidenceIndex(results)
    portal = idx.entity_id("host", "127.0.0.2")
    backend = idx.entity_id("host", "127.0.0.3")
    assert portal in idx.entities and backend in idx.entities

    # services on both hosts are indexed and linked to their host
    services = [r for r in idx.entities.values() if r["kind"] == "service"]
    assert any(r["key"].startswith("127.0.0.2:") for r in services)
    assert any(r["key"].startswith("127.0.0.3:") for r in services)
    exposes = [r for r in idx.relationships.values()
               if r["type"] == "exposes" and r["basis"] == OBSERVED]
    assert {r["source"] for r in exposes} == {portal, backend}

    # observed cross-host reference (portal JS points at the backend)
    obs = [r for r in idx.relationships.values()
           if r["source"] == portal and r["target"] == backend
           and r["type"] == "references"]
    assert obs, "no observed cross-host reference was indexed"
    assert obs[0]["basis"] == OBSERVED
    assert any("127.0.0.3" in e for e in obs[0]["evidence"])

    # inferred dependency: separately labeled, never merged into the
    # observed record
    inf = [r for r in idx.relationships.values()
           if r["source"] == portal and r["target"] == backend
           and r["type"] == "depends-on"]
    assert inf, "no inferred dependency was derived"
    assert inf[0]["basis"] == INFERRED
    assert "inference" in inf[0]["evidence"][0]
    assert idx.summary()["inferred_relationships"] >= 1

    # execution history: every plugin execution on both hosts, with
    # status and duration. Default selection runs both portscan plugins
    # (TCP + UDP), all 11 service plugins, the Nmap HTTP plugin (recorded
    # as skipped: nmap is not required for the pure-Python core), and the
    # target-recon summary per host. The end-of-run Reporting (Markdown)
    # plugin adds exactly one engagement-level record for the whole run.
    assert len(idx.execution) == 31  # (2 portscan + 12 service + 1 target) x 2 + 1 report
    assert all(r["status"] in VALID_STATUSES for r in idx.execution)
    by_target = {}
    for r in idx.execution:
        by_target.setdefault(r["target"], []).append(r)
    assert set(by_target) == {"127.0.0.2", "127.0.0.3", "engagement"}
    assert len(by_target["engagement"]) == 1
    assert by_target["engagement"][0]["plugin"] == "Reporting (Markdown)"
    for addr, recs in by_target.items():
        if addr == "engagement":
            continue
        assert len(recs) == 15
        service_recs = [r for r in recs if r["service"]]
        assert len(service_recs) == 12  # 11 executed + 1 nmap skip
        assert any(r["plugin"] == "Nmap HTTP"
                   and r["status"] == "skipped" for r in service_recs)
        assert any(r["plugin"] == "target-recon"
                   and r["status"] == "completed" for r in recs)
        portscans = [r for r in recs if r["service"] is None
                     and r["plugin"] != "target-recon"]
        assert len(portscans) == 2  # TCP + UDP portscan plugins recorded

    # backlinks: the backend's persisted record points back at the portal
    # under both bases, so a vault export can emit wikilinks both ways
    ent_recs = {}
    ent_file = results / "_engagement" / "entities.jsonl"
    for line in ent_file.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        ent_recs[rec["id"]] = rec
    portal_wikilink = ent_recs[portal]["wikilink_id"]
    back = {(l["wikilink_id"], l["type"], l["basis"], l["direction"])
            for l in ent_recs[backend]["backlinks"]}
    assert (portal_wikilink, "references", OBSERVED, "in") in back
    assert (portal_wikilink, "depends-on", INFERRED, "in") in back

    # the vault export renders the same edges as wikilinks, both directions
    vault = results / "_engagement" / "vault"
    portal_note = (vault / f"{portal_wikilink}.md").read_text(encoding="utf-8")
    backend_wikilink = ent_recs[backend]["wikilink_id"]
    backend_note = (vault / f"{backend_wikilink}.md").read_text(encoding="utf-8")
    assert f"[[{backend_wikilink}]] — references (observed)" in portal_note
    assert f"[[{backend_wikilink}]] — depends-on (inferred)" in portal_note
    assert f"[[{portal_wikilink}]] — references (observed)" in backend_note
    assert f"[[{portal_wikilink}]] — depends-on (inferred)" in backend_note

    # the recon graph exposes the same dependency as a queryable edge
    pytest.importorskip("networkx")
    from airecon.graph import dependency_chains, load_graph
    graph = load_graph(results)
    chains = dependency_chains(graph)
    assert [portal, backend] in chains

    # per-target output tree preserved for both hosts
    for addr in ("127.0.0.2", "127.0.0.3"):
        tdir = results / addr
        assert (tdir / "scans" / "_commands.log").is_file()
        assert (tdir / "report" / "notes.txt").is_file()
        assert (tdir / "findings.json").is_file()
