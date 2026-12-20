"""Harness interoperability snapshot.

S.L.A.B., OMP, Claude Code, DSH, and any other operator harness consume
engagement state through one consolidated, versioned, machine-readable
snapshot instead of parsing the individual ``_engagement/`` files:

- ``schema``/``version`` identify the snapshot format; harnesses must
  refuse snapshots whose schema they do not know
- ``summary`` carries the one-line operator summaries verbatim
- ``graph`` is the full engagement entity/relationship graph, including
  computed backlinks
- ``triage``/``coverage``/``workflow``/``followups`` are the exact
  records the engine persists (``triage.json`` etc.), so a harness never
  needs a second parser

The snapshot is a read-only view: harnesses record operator decisions
through the CLI review path (``--review-followup``), never by editing
engine-owned files. See docs/harness-interop.md for the full contract.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import coverage as coverage_mod
from . import triage as triage_mod
from . import workflow as workflow_mod

SNAPSHOT_FILE = "interop.json"
SCHEMA = "airecon-interop"
VERSION = 1


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def build_snapshot(index, triage=None, coverage=None, workflow=None,
                   followups=None):
    """Consolidated engagement snapshot for harness consumption."""
    snapshot = {
        "schema": SCHEMA,
        "version": VERSION,
        "generated": _now(),
        "summary": {
            "index": index.summary(),
            "triage": (triage_mod.summarize(triage)
                       if triage is not None else None),
            "coverage": (coverage_mod.summarize(coverage)
                         if coverage is not None else None),
            "workflow": (workflow_mod.summarize(workflow)
                         if workflow is not None else None),
            "followups": (workflow_mod.summarize_followups(followups)
                          if followups is not None else None),
        },
        "graph": {
            "entities": [index._finalize_entity(r)
                         for r in index.entities.values()],
            "relationships": [dict(r) for r in index.relationships.values()],
        },
    }
    for name, records in (("triage", triage), ("coverage", coverage),
                          ("workflow", workflow),
                          ("followups", followups)):
        if records is not None:
            snapshot[name] = records
    return snapshot


def write_snapshot(snapshot, index_dir):
    """Atomically write the snapshot; returns the written path."""
    out_dir = Path(index_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = out_dir / (SNAPSHOT_FILE + ".tmp")
    tmp.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    path = out_dir / SNAPSHOT_FILE
    tmp.replace(path)
    return path


def summarize(snapshot):
    """One-line snapshot summary for the operator log."""
    open_followups = sum(
        1 for item in snapshot.get("followups", [])
        if item.get("state") == "open")
    return (
        f"{SCHEMA} v{VERSION} snapshot: "
        f"{len(snapshot['graph']['entities'])} entities, "
        f"{len(snapshot['graph']['relationships'])} relationships, "
        f"{len(snapshot.get('triage', []))} triage issue(s), "
        f"{open_followups} open follow-up(s)")
