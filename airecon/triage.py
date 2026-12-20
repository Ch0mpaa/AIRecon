"""Engagement-level evidence triage, confidence tracking, context mapping.

Every finding recorded during the engagement is grouped into issues,
scored for confidence, mapped onto the evidence-index entities it
affects, and ranked. Grouping is by template identity (see
:mod:`airecon.templating`): findings that differ only in variable
parts — hosts, file names, operator names, counts — collapse into
one issue record whose blast radius covers every variant. Confidence is derived only from what the
environment actually shows — never from the reporting plugin's own
opinion:

- ``confirmed``: the same issue was observed on two or more distinct
  host/service sources (systemic, corroborated).
- ``probable``: one direct observation with captured evidence.
- ``speculative``: pattern match without direct evidence, or a finding
  with no captured proof at all.

Context mapping attaches each issue to the host, service, and finding
entities in the evidence index, to the other hosts sharing the issue,
and to any inferred dependency chains that touch the affected hosts
(blast radius). Output is a ranked ``triage.json`` under the engagement
index directory plus a vault triage note; the per-target output tree is
untouched.
"""

from __future__ import annotations

import json
from pathlib import Path

from .evidence import finding_key
from .reports import SEVERITY_ORDER
from .templating import template_key

CONFIRMED = "confirmed"
PROBABLE = "probable"
SPECULATIVE = "speculative"
CONFIDENCE_ORDER = (CONFIRMED, PROBABLE, SPECULATIVE)

TRIAGE_FILE = "triage.json"

_PATTERN_PREFIX = "pattern match:"


def _service_map(index):
    """host:port -> service entity id, from indexed service entities."""
    mapping = {}
    for rec in index.entities.values():
        if rec["kind"] != "service":
            continue
        key = rec["key"]  # host:proto/port
        prefix, port = key.rsplit("/", 1)
        host = prefix.rsplit(":", 1)[0]
        mapping[f"{host}:{port}"] = rec["id"]
    return mapping


def _dependency_chains(index):
    """Inferred depends-on chains, as node-id lists (empty without nx)."""
    try:
        from .graph import build_graph, dependency_chains
    except ImportError:  # networkx optional
        return []
    try:
        return dependency_chains(build_graph(index))
    except Exception:
        return []


def _confidence(group):
    """Confidence label + rationale for one issue group.

    ``group`` is a list of ``(finding, address)`` pairs.
    """
    sources = {(address, f.service) for f, address in group}
    if len(sources) >= 2:
        return CONFIRMED, (
            f"corroborated by {len(sources)} distinct host/service "
            f"sources")
    if all(f.title.lower().startswith(_PATTERN_PREFIX)
           for f, _ in group):
        return SPECULATIVE, "pattern match without direct evidence"
    if not any(f.evidence for f, _ in group):
        return SPECULATIVE, "no captured evidence for the claim"
    return PROBABLE, "single direct observation with captured evidence"


def build_triage(targets, index):
    """Group all engagement findings into ranked, context-mapped issues."""
    services = _service_map(index)
    chains = _dependency_chains(index)

    groups = {}  # masked template -> [(finding, address), ...]
    for target in targets:
        for f in target.findings:
            groups.setdefault(template_key(f.title), []).append(
                (f, target.address))
    if not groups:
        return []

    records = []
    for template, group in groups.items():
        severity = min(
            (SEVERITY_ORDER.index(f.severity)
             for f, _ in group),
            default=SEVERITY_ORDER.index("info"))
        # One record per template: the representative issue text is the
        # most severe concrete title (deterministic tie-break), every
        # other variant stays reachable through the affected finding
        # entities below.
        title_severity = {}
        for f, _ in group:
            rank = SEVERITY_ORDER.index(f.severity)
            best = title_severity.get(f.title)
            if best is None or rank < best:
                title_severity[f.title] = rank
        representative = min(
            title_severity,
            key=lambda t: (title_severity[t], t.casefold()))
        confidence, rationale = _confidence(group)
        addresses = sorted({address for _, address in group})
        host_ids = [index.entity_id("host", a) for a in addresses]
        finding_ids = [
            index.entity_id(
                "finding",
                finding_key(address, f.plugin, f.title, f.service))
            for f, address in group]
        service_ids = sorted({
            services[f.service] for f, _ in group if f.service in services})
        affected = sorted(set(host_ids) | set(service_ids) | set(finding_ids))
        touching = [chain for chain in chains
                    if any(node in affected for node in chain)]
        per_source = {}
        for f, address in group:
            per_source[(address, f.service)] = (
                per_source.get((address, f.service), 0) + 1)
        records.append({
            "issue": representative,
            "severity": SEVERITY_ORDER[severity],
            "variants": len({f.title for f, _ in group}),
            "confidence": confidence,
            "corroborating_sources": len(
                {(address, f.service) for f, address in group}),
            "plugins": sorted({f.plugin for f, _ in group}),
            "duplicate_reports": sum(n - 1 for n in per_source.values()),
            "targets": addresses,
            "affected_entities": affected,
            "affected_wikilinks": sorted({
                index.entities[eid]["wikilink_id"]
                for eid in affected if eid in index.entities}),
            "dependency_chains": touching,
            "rationale": rationale,
        })

    records.sort(key=lambda r: (
        SEVERITY_ORDER.index(r["severity"]),
        CONFIDENCE_ORDER.index(r["confidence"]),
        -r["corroborating_sources"],
        r["issue"].casefold()))
    for rank, record in enumerate(records, 1):
        record["rank"] = rank
    return records


def write_triage(records, index_dir):
    """Atomically write the ranked triage list; returns the path."""
    index_dir = Path(index_dir)
    index_dir.mkdir(parents=True, exist_ok=True)
    tmp = index_dir / (TRIAGE_FILE + ".tmp")
    tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
    path = index_dir / TRIAGE_FILE
    tmp.replace(path)
    return path


def summarize(records):
    """One-line engagement triage summary for the operator log."""
    if not records:
        return "0 issues triaged"
    counts = {level: sum(1 for r in records if r["confidence"] == level)
              for level in CONFIDENCE_ORDER}
    top = records[0]
    return (
        f"{len(records)} issue(s) triaged: "
        f"{counts[CONFIRMED]} confirmed, {counts[PROBABLE]} probable, "
        f"{counts[SPECULATIVE]} speculative; top: "
        f"[{top['severity']}/{top['confidence']}] {top['issue']}")
