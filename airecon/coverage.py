"""Engagement coverage validation.

Measures what the engagement actually covered against what it attempted:
services identified vs unidentified, plugin executions by outcome, and an
explicit gap list (unidentified services, failed/timed-out/skipped
plugins). Coverage is computed from the append-only execution history and
the service entities in the evidence index — never from plugin
self-reports.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

COVERAGE_FILE = "coverage.json"

# service_name values that mean "port open, service unknown"
_UNIDENTIFIED = (None, "", "unknown")

# Canonical display order for execution-status counts.
_STATUS_ORDER = ("ok", "reused", "completed", "failed", "timeout",
                 "target-timeout", "skipped")

# Execution statuses that are not coverage gaps: "ok" did the work,
# "reused" did it in a prior run, "completed" is the target-recon
# rollup row.
_NOT_GAPS = ("ok", "reused", "completed")


def _services_for(index, address):
    """(proto/port, service_name) for every service entity of one host."""
    prefix = f"{address}:"
    out = []
    for rec in index.entities.values():
        if rec["kind"] != "service" or not rec["key"].startswith(prefix):
            continue
        attrs = rec.get("attributes") or {}
        out.append((rec["key"][len(prefix):], attrs.get("service_name")))
    return out


def build_coverage(targets, index):
    """Coverage record for the whole engagement, gaps included."""
    rows = list(index.execution)
    per_target = []
    gaps = []
    totals_services = {"total": 0, "identified": 0, "unidentified": 0}
    for target in targets:
        address = target.address
        services = _services_for(index, address)
        unidentified = sorted(
            port for port, name in services if name in _UNIDENTIFIED)
        identified = len(services) - len(unidentified)
        totals_services["total"] += len(services)
        totals_services["identified"] += identified
        totals_services["unidentified"] += len(unidentified)
        statuses = Counter(
            row["status"] for row in rows if row["target"] == address)
        t_gaps = [{"kind": "unidentified-service", "detail": port}
                  for port in unidentified]
        for row in rows:
            if row["target"] != address or row["status"] in _NOT_GAPS:
                continue
            detail = row["plugin"]
            if row.get("service"):
                detail += f" against {row['service']}"
            t_gaps.append({
                "kind": row["status"],
                "detail": detail,
                "summary": row.get("summary") or "",
            })
        per_target.append({
            "address": address,
            "services": {
                "total": len(services),
                "identified": identified,
                "unidentified": unidentified,
            },
            "executions": dict(statuses),
            "gaps": t_gaps,
        })
        gaps.extend({"target": address, **gap} for gap in t_gaps)
    return {
        "targets": per_target,
        "totals": {
            "services": totals_services,
            "executions": dict(
                Counter(row["status"] for row in rows)),
        },
        "gaps": gaps,
    }


def write_coverage(records, index_dir):
    """Atomically write the coverage record; returns the path."""
    index_dir = Path(index_dir)
    index_dir.mkdir(parents=True, exist_ok=True)
    tmp = index_dir / (COVERAGE_FILE + ".tmp")
    tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
    path = index_dir / COVERAGE_FILE
    tmp.replace(path)
    return path


def summarize(records):
    """One-line engagement coverage summary for the operator log."""
    services = records["totals"]["services"]
    parts = [
        (f"coverage: {services['identified']}/{services['total']} "
         f"services identified")]
    counts = records["totals"]["executions"]
    for status in _STATUS_ORDER:
        if counts.get(status):
            parts.append(f"{counts[status]} {status}")
    parts.append("no gaps" if not records["gaps"]
                 else f"{len(records['gaps'])} gap(s)")
    return "; ".join(parts)
