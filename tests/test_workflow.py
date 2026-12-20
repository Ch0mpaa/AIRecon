"""Workflow DAG, incomplete-coverage tasks, and operator follow-ups.

Unit tests drive ``workflow.build_workflow`` / ``build_followups``
directly against a hand-built index. The engine end-to-end test proves
the artifacts persist on a real run, that the CLI review path records
an operator decision, and that a resumed run keeps that decision.
"""

from __future__ import annotations

import asyncio
import json

from airecon.cli import main as cli_main
from airecon.engine import Engine
from airecon.evidence import EvidenceIndex
from airecon.targets import parse_targets
from airecon.vault import export_vault
from airecon.workflow import (
    build_followups,
    build_workflow,
    load_followups,
    review_followup,
    summarize,
    summarize_followups,
    write_followups,
)

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": False},
}

H1 = "10.99.0.1"
H2 = "10.99.0.2"


def _index(tmp_path):
    """Host H1: http on 80 (mixed plugin results), unidentified 7777;
    host H2: abandoned mid-recon (target-timeout)."""
    idx = EvidenceIndex(tmp_path / "idx")
    for host in (H1, H2):
        idx.observe_entity("host", host, source="test")
    idx.observe_entity(
        "service", f"{H1}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    idx.observe_entity("service", f"{H1}:tcp/7777", source="test")
    idx.record_execution(H1, "portscan-plugin", None, "ok", 1.0, "ports")
    idx.record_execution(H1, "plugin-a", f"{H1}:80", "ok", 1.0, "ok")
    idx.record_execution(H1, "plugin-b", f"{H1}:80", "failed", 1.0, "err")
    idx.record_execution(H1, "target-recon", None, "completed", 2.0)
    idx.record_execution(H2, "target-recon", None, "target-timeout", 9.0)
    return idx


def _targets(tmp_path):
    return parse_targets([H1, H2], results_dir=str(tmp_path / "results"))


# ---------------------------------------------------------------- unit

def test_workflow_dag_statuses_and_dependencies(tmp_path):
    idx = _index(tmp_path)
    records = build_workflow(_targets(tmp_path), idx)

    by_kind = {}
    for node in records["nodes"]:
        by_kind.setdefault(node["kind"], []).append(node)

    # 4 nodes for H1 (portscan, 2 services, target-recon), 2 for H2,
    # 1 engagement report
    assert len(records["nodes"]) == 7
    assert records["counts"] == {
        "completed": 2, "incomplete": 1, "failed": 0, "skipped": 0,
        "pending": 2, "blocked": 1, "abandoned": 1}

    # dependency edges mirror the engine's phase order
    portscan = by_kind["portscan"][0]
    svc80 = next(n for n in by_kind["service-recon"]
                 if n["target"] == H1 and ":80 " in n["detail"])
    svc7777 = next(n for n in by_kind["service-recon"]
                   if n["target"] == H1 and "7777" in n["detail"])
    tr1 = by_kind["target-recon"][0]
    tr2 = by_kind["target-recon"][1]
    report = by_kind["engagement-report"][0]
    assert portscan["depends_on"] == []
    assert svc80["depends_on"] == [portscan["id"]]
    assert svc7777["depends_on"] == [portscan["id"]]
    assert tr1["depends_on"] == [portscan["id"], svc80["id"],
                                svc7777["id"]]
    assert report["depends_on"] == [tr1["id"], tr2["id"]]

    # statuses are derived from execution history only
    assert portscan["status"] == "completed"
    assert svc80["status"] == "incomplete"
    assert [a["status"] for a in svc80["attempts"]] == ["ok", "failed"]
    assert svc7777["status"] == "pending"  # never attempted
    assert tr1["status"] == "completed"
    assert tr2["status"] == "abandoned"   # target-timeout
    # report never ran and sits behind an abandoned target
    assert report["status"] == "blocked"

    assert summarize(records) == (
        "workflow: 7 task node(s); 2 completed; 1 incomplete; "
        "2 pending; 1 blocked; 1 abandoned")

    # node ids are stable across rebuilds (review state depends on it)
    rebuilt = build_workflow(_targets(tmp_path), idx)
    assert [n["id"] for n in rebuilt["nodes"]] == \
        [n["id"] for n in records["nodes"]]


def test_followups_queue_and_persistent_review_state(tmp_path):
    idx = _index(tmp_path)
    workflow_records = build_workflow(_targets(tmp_path), idx)
    triage_records = [
        {"confidence": "confirmed", "targets": [H1],
         "issue": "confirmed issue", "severity": "high",
         "rationale": "two sources"},
        {"confidence": "probable", "targets": [H1],
         "issue": "probable issue", "severity": "high",
         "rationale": "single observation"},
        {"confidence": "speculative", "targets": [H2],
         "issue": "speculative issue", "severity": "medium",
         "rationale": "pattern match"},
    ]

    items = build_followups(workflow_records, triage_records)
    # 5 incomplete workflow nodes + 2 unconfirmed triage issues
    assert len(items) == 7
    assert all(item["state"] == "open" for item in items)
    assert summarize_followups(items) == (
        "follow-ups: 7 open; 5 complete-coverage; 2 verify-finding")
    verify = [i for i in items if i["kind"] == "verify-finding"]
    assert {i["detail"] for i in verify} == {
        "probable issue", "speculative issue"}

    # operator decision recorded against one queue entry
    path = write_followups(items, idx.dir)
    assert path.is_file()
    target_item = items[0]
    reviewed = review_followup(
        idx.dir, target_item["id"], "accepted risk", "operator note")
    assert reviewed is not None
    assert reviewed["state"] == "reviewed"
    assert reviewed["decision"] == "accepted risk"
    assert review_followup(idx.dir, "fu-doesnotexist", "x") is None

    # a rebuild merges prior review state instead of reopening the item
    rebuilt = build_followups(
        workflow_records, triage_records,
        prior=load_followups(idx.dir))
    by_id = {i["id"]: i for i in rebuilt}
    assert by_id[target_item["id"]]["state"] == "reviewed"
    assert by_id[target_item["id"]]["decision"] == "accepted risk"
    assert summarize_followups(rebuilt) == (
        "follow-ups: 6 open; 4 complete-coverage; 2 verify-finding; "
        "1 reviewed")


def test_workflow_and_followup_vault_notes(tmp_path):
    idx = _index(tmp_path)
    workflow_records = build_workflow(_targets(tmp_path), idx)
    items = build_followups(workflow_records, [])
    export_vault(idx, tmp_path / "vault",
                 workflow=workflow_records, followups=items)

    workflow_note = (tmp_path / "vault" / "_engagement-workflow.md")\
        .read_text(encoding="utf-8")
    assert "[[airecon-host-10-99-0-1]]" in workflow_note
    assert "[failed] plugin-b" in workflow_note
    assert "depends on:" in workflow_note
    # completed nodes are not listed as incomplete
    assert "target-recon — completed" not in workflow_note

    followup_note = (tmp_path / "vault" / "_engagement-followups.md")\
        .read_text(encoding="utf-8")
    assert "complete-coverage" in followup_note
    assert "verify-finding" not in followup_note  # no triage passed

    # clean engagement: no incomplete tasks, empty queue
    clean_idx = EvidenceIndex(tmp_path / "clean")
    clean_idx.observe_entity("host", H1, source="test")
    clean_idx.observe_entity(
        "service", f"{H1}:tcp/80",
        attributes={"service_name": "http"}, source="test")
    clean_idx.record_execution(H1, "portscan-plugin", None, "ok", 1.0)
    clean_idx.record_execution(H1, "plugin-a", f"{H1}:80", "ok", 1.0)
    clean_idx.record_execution(H1, "target-recon", None, "completed", 1.0)
    clean_idx.record_execution(
        "engagement", "report-plugin", None, "ok", 1.0)
    clean_targets = parse_targets(
        [H1], results_dir=str(tmp_path / "results"))
    clean = build_workflow(clean_targets, clean_idx)
    assert clean["counts"]["completed"] == 4
    assert summarize(clean) == (
        "workflow: 4 task node(s); 4 completed; no incomplete tasks")
    export_vault(clean_idx, tmp_path / "clean-vault",
                 workflow=clean, followups=[])
    assert "No incomplete tasks." in (
        tmp_path / "clean-vault" / "_engagement-workflow.md"
    ).read_text(encoding="utf-8")
    assert "Follow-up queue is empty." in (
        tmp_path / "clean-vault" / "_engagement-followups.md"
    ).read_text(encoding="utf-8")


# ------------------------------------------------------------------ e2e

def test_engine_persists_workflow_and_review_survives_resume(tmp_path):
    server = MockAIServer(surfaces={"ai-headers"})
    server.start()
    results = tmp_path / "results"
    try:
        fu_id = None
        for resume in (False, True):
            targets = parse_targets(["127.0.0.1"],
                                   results_dir=str(results))
            engine = Engine(
                targets, config=CONFIG,
                only_plugins=["AI Header Fingerprint"],
                force_services={("tcp", server.port): "http"},
                resume=resume,
            )
            assert engine.load_plugins() == 70
            asyncio.run(engine.run())

            if not resume:
                # operator reviews the queue between runs
                items = json.loads(
                    (results / "_engagement" / "followups.json")
                    .read_text(encoding="utf-8"))
                verify = [i for i in items
                          if i["kind"] == "verify-finding"]
                fu_id = verify[0]["id"]
                rc = cli_main([
                    "--review-followup", fu_id,
                    "--decision", "manual verification scheduled",
                    "--note", "queued for on-site testing",
                    "-o", str(results)])
                assert rc == 0
    finally:
        server.stop()

    # fu_id was captured from the first run's follow-up queue above.
    assert fu_id is not None
    engagement = results / "_engagement"

    # workflow DAG persisted with honest statuses: the forced service
    # scan and target recon completed, but no portscan ran and no
    # engagement report was produced
    workflow_records = json.loads(
        (engagement / "workflow.json").read_text(encoding="utf-8"))
    assert workflow_records["counts"] == {
        "completed": 2, "incomplete": 0, "failed": 0, "skipped": 0,
        "pending": 2, "blocked": 0, "abandoned": 0}
    kinds = {(n["kind"], n["status"]) for n in workflow_records["nodes"]}
    assert ("portscan", "pending") in kinds
    assert ("engagement-report", "pending") in kinds
    assert ("target-recon", "completed") in kinds

    # follow-up queue persisted: incomplete tasks plus the unconfirmed
    # header-leak finding
    items = json.loads(
        (engagement / "followups.json").read_text(encoding="utf-8"))
    complete = [i for i in items if i["kind"] == "complete-coverage"]
    verify = [i for i in items if i["kind"] == "verify-finding"]
    assert {i["detail"] for i in complete} >= {
        "portscan", "engagement-report"}
    assert any("x-ai-backend" in i["detail"] for i in verify)
    assert all(i["state"] == "open" for i in items
               if i["id"] != fu_id)

    # the CLI review decision survived the resumed run
    items = json.loads(
        (engagement / "followups.json").read_text(encoding="utf-8"))
    by_id = {i["id"]: i for i in items}
    assert by_id[fu_id]["state"] == "reviewed"
    assert by_id[fu_id]["decision"] == "manual verification scheduled"
    assert summarize_followups(items).endswith("1 reviewed")
