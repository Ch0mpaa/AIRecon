"""Engagement workflow DAG and operator follow-up queue.

Models the engagement as a directed acyclic graph of task stages —
port scanning, per-service recon, target recon, engagement reporting —
with explicit dependencies between them. Node status is derived from
the append-only execution history in the evidence index, never from
plugin self-reports, so the DAG states what actually happened and what
never ran.

Incomplete nodes (anything not completed) plus unconfirmed triage
issues become the operator follow-up queue. Follow-up review state is
persistent: decisions recorded against a follow-up id survive rebuilds,
so an operator can work the queue across resumed runs.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path

from .coverage import _services_for

WORKFLOW_FILE = "workflow.json"
FOLLOWUP_FILE = "followups.json"

# Execution statuses that count as work done / not done.
_GOOD = ("ok", "reused", "completed")
_BAD = ("failed", "timeout")

# Presentation order for the workflow summary line.
_STATUS_ORDER = ("completed", "incomplete", "failed", "skipped",
                 "pending", "blocked", "abandoned")

# Node kinds and their dependency parents.
_PORTSCAN = "portscan"
_SERVICE_RECON = "service-recon"
_TARGET_RECON = "target-recon"
_ENGAGEMENT_REPORT = "engagement-report"


def _stable_id(prefix, *parts):
    """Stable content-addressing id for workflow nodes.

    Not a security primitive (audit S-1): SHA-1 here is only a short
    stable digest, so it is constructed with usedforsecurity=False.
    """
    digest = hashlib.sha1(
        "|".join(str(p) for p in parts).encode("utf-8"),
        usedforsecurity=False).hexdigest()
    return f"{prefix}-{digest[:12]}"


# ------------------------------------------------------------- aggregation
def _attempts(rows):
    return [
        {"plugin": row["plugin"], "status": row["status"],
         "summary": row.get("summary") or ""}
        for row in rows]


def _aggregate(rows):
    """Derive one node status from the execution rows behind it."""
    if not rows:
        return "pending"
    statuses = {row["status"] for row in rows}
    good = bool(statuses & set(_GOOD))
    bad = bool(statuses & set(_BAD))
    skipped = "skipped" in statuses
    if good and not (bad or skipped):
        return "completed"
    if good:
        return "incomplete"
    if bad:
        return "failed"
    if skipped:
        return "skipped"
    return "incomplete"


# ------------------------------------------------------------------ build
def build_workflow(targets, index):
    """Build the engagement workflow DAG from the evidence index.

    One portscan node per target, one service-recon node per indexed
    service, one target-recon node per target, and one engagement
    report node. Dependencies mirror the engine's actual phase order.
    """
    rows = list(index.execution)
    nodes = []

    def add(kind, target, detail, depends_on, status, attempts):
        node = {
            "id": _stable_id("wf", kind, target, detail),
            "kind": kind,
            "target": target,
            "detail": detail,
            "depends_on": depends_on,
            "status": status,
            "attempts": attempts,
        }
        nodes.append(node)
        return node["id"]

    target_ids = []
    for target in targets:
        address = target.address
        # ---- portscan stage (all target-level plugin executions) --------
        ps_rows = [
            row for row in rows
            if row["target"] == address and row["service"] is None
            and row["plugin"] != "target-recon"]
        portscan_id = add(
            _PORTSCAN, address, "", [],
            _aggregate(ps_rows), _attempts(ps_rows))

        # ---- per-service recon stage ------------------------------------
        service_ids = []
        for port_key, name in _services_for(index, address):
            proto, port = port_key.split("/", 1)
            service_address = f"{address}:{port}"
            label = (f"{service_address} ({name})"
                     if name not in (None, "", "unknown")
                     else f"{service_address} (unidentified)")
            svc_rows = [
                row for row in rows
                if row["target"] == address
                and row["service"] == service_address]
            service_ids.append(add(
                _SERVICE_RECON, address, label, [portscan_id],
                _aggregate(svc_rows), _attempts(svc_rows)))

        # ---- target recon stage -----------------------------------------
        tr_rows = [row for row in rows
                   if row["target"] == address
                   and row["plugin"] == "target-recon"]
        if not tr_rows:
            tr_status = "pending"
            tr_attempts = []
        else:
            row = tr_rows[-1]
            tr_status = ("completed"
                         if row["status"] == "completed" else "abandoned")
            tr_attempts = _attempts(tr_rows)
        target_ids.append(add(
            _TARGET_RECON, address, "", [portscan_id] + service_ids,
            tr_status, tr_attempts))

    # ---- engagement-wide reporting stage ---------------------------------
    eng_rows = [row for row in rows if row["target"] == "engagement"]
    add(_ENGAGEMENT_REPORT, "engagement", "", list(target_ids),
        _aggregate(eng_rows), _attempts(eng_rows))

    # ---- blocked refinement: pending work behind unfinished parents ------
    by_id = {node["id"]: node for node in nodes}
    for node in nodes:
        if node["status"] != "pending":
            continue
        if any(by_id[dep]["status"] != "completed"
               for dep in node["depends_on"] if dep in by_id):
            node["status"] = "blocked"

    counts = Counter(node["status"] for node in nodes)
    return {
        "nodes": nodes,
        "counts": {status: counts.get(status, 0)
                   for status in _STATUS_ORDER},
    }


def write_workflow(records, index_dir):
    """Atomically write the workflow DAG; returns the path."""
    index_dir = Path(index_dir)
    index_dir.mkdir(parents=True, exist_ok=True)
    tmp = index_dir / (WORKFLOW_FILE + ".tmp")
    tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
    path = index_dir / WORKFLOW_FILE
    tmp.replace(path)
    return path


def summarize(records):
    """One-line workflow summary for the operator log."""
    counts = records["counts"]
    total = sum(counts.values())
    parts = [f"workflow: {total} task node(s)"]
    for status in _STATUS_ORDER:
        if counts.get(status):
            parts.append(f"{counts[status]} {status}")
    if total == counts.get("completed", 0):
        parts.append("no incomplete tasks")
    return "; ".join(parts)


# -------------------------------------------------------------- follow-ups
def load_followups(index_dir):
    """Previously persisted follow-up records (review state), or []."""
    path = Path(index_dir) / FOLLOWUP_FILE
    if not path.is_file():
        return []
    try:
        prior = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return prior if isinstance(prior, list) else []


def build_followups(workflow_records, triage_records, prior=None):
    """Operator review queue: incomplete workflow nodes plus every
    triage issue below confirmed confidence.

    ``prior`` (from :func:`load_followups`) carries review state
    forward: a follow-up an operator already reviewed keeps its
    decision instead of reopening.
    """
    prior = prior or []
    reviewed = {
        rec["id"]: rec for rec in prior
        if isinstance(rec, dict) and rec.get("id")}

    items = []
    for node in workflow_records["nodes"]:
        if node["status"] == "completed":
            continue
        detail = node["detail"] or node["kind"]
        items.append({
            "kind": "complete-coverage",
            "target": node["target"],
            "detail": detail,
            "rationale": f"{node['kind']} task is {node['status']}",
            "references": [node["id"]],
        })
    for record in triage_records:
        if record["confidence"] == "confirmed":
            continue
        items.append({
            "kind": "verify-finding",
            "target": ", ".join(record["targets"]) or "engagement",
            "detail": record["issue"],
            "rationale": (
                f"{record['severity']}/{record['confidence']}: "
                f"{record['rationale']}"),
            "references": [],
        })

    for item in items:
        item["id"] = _stable_id(
            "fu", item["kind"], item["target"], item["detail"])
        old = reviewed.get(item["id"])
        if old is not None:
            item["state"] = old.get("state", "open")
            item["decision"] = old.get("decision", "")
            item["note"] = old.get("note", "")
        else:
            item["state"] = "open"
            item["decision"] = ""
            item["note"] = ""

    items.sort(key=lambda r: (r["state"] != "open", r["kind"],
                             r["target"], r["detail"]))
    return items


def write_followups(records, index_dir):
    """Atomically write the follow-up queue; returns the path."""
    index_dir = Path(index_dir)
    index_dir.mkdir(parents=True, exist_ok=True)
    tmp = index_dir / (FOLLOWUP_FILE + ".tmp")
    tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
    path = index_dir / FOLLOWUP_FILE
    tmp.replace(path)
    return path


def review_followup(index_dir, followup_id, decision, note=""):
    """Record an operator decision against one follow-up.

    Returns the updated record, or None when the id is unknown.
    """
    records = load_followups(index_dir)
    for record in records:
        if record.get("id") != followup_id:
            continue
        record["state"] = "reviewed"
        record["decision"] = decision
        record["note"] = note
        write_followups(records, index_dir)
        return record
    return None


def summarize_followups(records):
    """One-line follow-up summary for the operator log."""
    counts = Counter(rec.get("state") for rec in records)
    open_items = counts.get("open", 0)
    kinds = Counter(
        rec["kind"] for rec in records if rec.get("state") == "open")
    parts = [f"follow-ups: {open_items} open"]
    for kind in sorted(kinds):
        parts.append(f"{kinds[kind]} {kind}")
    if counts.get("reviewed"):
        parts.append(f"{counts['reviewed']} reviewed")
    if not open_items:
        parts.append("queue clear")
    return "; ".join(parts)
