"""Obsidian vault export for the engagement evidence index.

Replaces the upstream CherryTree export: every index entity becomes a
Markdown note named by its stable ``wikilink_id``, and every relationship
becomes ``[[wikilinks]]`` in both directions, labeled with the
relationship type and basis (observed vs inferred). Backlinks are
recomputed from the live index, never trusted from disk.
"""

from __future__ import annotations

from pathlib import Path

INDEX_NOTE = "_engagement-index.md"
TRIAGE_NOTE = "_engagement-triage.md"
COVERAGE_NOTE = "_engagement-coverage.md"
WORKFLOW_NOTE = "_engagement-workflow.md"
FOLLOWUP_NOTE = "_engagement-followups.md"


def _links(index, rec):
    """Resolved wikilink lines for one entity, split by direction."""
    out, inc = [], []
    for link in index.backlinks(rec["id"]):
        other = index.entities.get(link["entity"])
        if other is None:
            continue
        line = (f"- [[{other['wikilink_id']}]] — "
                f"{link['type']} ({link['basis']})")
        (out if link["direction"] == "out" else inc).append(line)
    return out, inc


def _host_link(index, address):
    """Wikilink id for a host entity, or the raw address."""
    rec = index.entities.get(index.entity_id("host", address))
    return rec["wikilink_id"] if rec else address


def _pitax_section(attrs):
    """PITAX classification section for a finding note.

    Renders the matched taxonomy nodes with their upstream attribution,
    or the flagged-for-review block when no node matched. Returns []
    when the finding carries no PITAX classification at all.
    """
    from . import pitax
    codes = attrs.get("pitax") or []
    unmapped = attrs.get("pitax_unmapped")
    if not codes and not unmapped:
        return []
    lines = [
        "",
        "## PITAX classification",
        "",
        pitax.ATTRIBUTION,
        "",
    ]
    for entry in codes:
        code = entry.split(" —", 1)[0].strip()
        node = pitax.node_lookup(code)
        if node is None:
            lines.append(f"- **{code}** — (vendored node record missing)")
            continue
        lines.append(
            f"- **{node['code']}** — {node['title']} "
            f"({node['dimension']} dimension)")
        desc = (node.get("description") or "").strip()
        if desc:
            lines.append(f"  - {desc[:300]}")
    if codes:
        lines.append(
            f"  - Upstream taxonomy: {pitax.UPSTREAM_URL} "
            "(Arcanum Prompt Injection Taxonomy v1.6.1)")
    if unmapped:
        lines.append(
            "- **No PITAX node matched** — flagged for operator review. "
            f"Unresolved labels: {unmapped}")
    return lines


def _entity_note(index, rec):
    lines = [
        f"# {rec['wikilink_id']}",
        "",
        f"- kind: **{rec['kind']}**",
        f"- key: `{rec['key']}`",
        f"- first seen: {rec['first_seen']}",
        f"- last seen: {rec['last_seen']}",
    ]
    for source in rec["sources"]:
        lines.append(f"- source: {source}")
    for ref in rec["refs"]:
        lines.append(f"- ref: `{ref}`")
    attrs = rec.get("attributes") or {}
    if attrs:
        lines += ["", "## Attributes"]
        for k, v in attrs.items():
            if k in ("pitax", "pitax_unmapped"):
                continue
            lines.append(f"- **{k}**: `{v}`")
    if rec["kind"] == "finding":
        lines += _pitax_section(attrs)
    out, inc = _links(index, rec)
    if out or inc:
        lines += ["", "## Relationships"]
        if out:
            lines += ["", "### Outgoing", *out]
        if inc:
            lines += ["", "### Incoming", *inc]
    lines.append("")
    return "\n".join(lines)


def _index_note(index):
    s = index.summary()
    lines = [
        "# AIRecon engagement index",
        "",
        f"- entities: {s['entities']}",
        (f"- relationships: {s['relationships']} "
         f"({s['inferred_relationships']} inferred)"),
        f"- execution records: {s['execution_records']}",
        "",
        "## Entities",
        "",
    ]
    by_kind = {}
    for rec in index.entities.values():
        by_kind.setdefault(rec["kind"], []).append(rec)
    for kind in sorted(by_kind):
        lines.append(f"### {kind}")
        lines.append("")
        for rec in by_kind[kind]:
            lines.append(f"- [[{rec['wikilink_id']}]] — `{rec['key']}`")
        lines.append("")
    return "\n".join(lines)


def _triage_note(index, records):
    """Ranked triage note: one section per issue, affected entities as
    wikilinks so the note backlinks into every host/service/finding."""
    lines = [
        "# AIRecon engagement triage",
        "",
        "Issues ranked by severity, confidence, and corroboration.",
        "Confidence is derived from engagement evidence only:",
        "confirmed = observed on 2+ distinct host/service sources,",
        "probable = single direct observation with captured evidence,",
        "speculative = pattern match or claim without captured evidence.",
        "",
    ]
    if not records:
        lines.append("No issues triaged.")
        lines.append("")
        return "\n".join(lines)
    for r in records:
        lines += [
            (f"## {r['rank']}. [{r['severity']}/{r['confidence']}] "
             f"{r['issue']}"),
            "",
            f"- rationale: {r['rationale']}",
            f"- corroborating sources: {r['corroborating_sources']}",
            f"- reported by: {', '.join(r['plugins'])}"
            + (f" (duplicate reports: {r['duplicate_reports']})"
               if r.get("duplicate_reports") else ""),
        ]
        if r.get("variants", 1) > 1:
            lines.append(
                f"- distinct variant titles merged into this issue: "
                f"{r['variants']} (each variant is an affected finding "
                "below)")
        lines += [
            "- affected:",
        ]
        lines += [f"  - [[{w}]]" for w in r["affected_wikilinks"]]
        if r["dependency_chains"]:
            lines.append("- dependency chains (blast radius):")
            for chain in r["dependency_chains"]:
                names = [
                    index.entities[c]["wikilink_id"]
                    if c in index.entities else c
                    for c in chain]
                lines.append("  - " + " -> ".join(f"[[{n}]]"
                                                 for n in names))
        lines.append("")
    return "\n".join(lines)


def _coverage_note(index, records):
    """Coverage note: per-target stats plus the explicit gap list, with
    wikilinks back into the affected host entities."""
    lines = [
        "# AIRecon engagement coverage",
        "",
        "Coverage is measured from the append-only execution history and",
        "indexed services — never from plugin self-reports. Gaps are",
        "unidentified services and failed, timed-out, or skipped plugin",
        "executions. Reused rows completed in a prior run (resume mode).",
        "",
    ]
    if not records["gaps"]:
        lines.append("No coverage gaps.")
        lines.append("")
        return "\n".join(lines)
    for rec in records["targets"]:
        if not rec["gaps"]:
            continue
        host_wikilink = index.entities.get(
            index.entity_id("host", rec["address"]), {}
        ).get("wikilink_id", rec["address"])
        svc = rec["services"]
        lines += [
            f"## [[{host_wikilink}]]",
            "",
            (f"- services: {svc['identified']}/{svc['total']} identified"
             + (f"; unidentified: {', '.join(svc['unidentified'])}"
                if svc["unidentified"] else "")),
            "- gaps:",
        ]
        for gap in rec["gaps"]:
            entry = f"  - [{gap['kind']}] {gap['detail']}"
            if gap.get("summary"):
                entry += f" — {gap['summary']}"
            lines.append(entry)
        lines.append("")
    return "\n".join(lines)


def _workflow_note(index, records):
    """Workflow DAG note: every task node with its derived status and
    the attempts behind it, wikilinking affected hosts."""
    lines = [
        "# AIRecon engagement workflow",
        "",
        "Task stages and dependencies of the engagement, with status",
        "derived from the append-only execution history — never from",
        "plugin self-reports. Anything not completed is incomplete",
        "coverage and feeds the follow-up queue.",
        "",
    ]
    incomplete = [n for n in records["nodes"]
                  if n["status"] != "completed"]
    if not incomplete:
        lines.append("No incomplete tasks.")
        lines.append("")
        return "\n".join(lines)
    for node in incomplete:
        if node["target"] == "engagement":
            header = "## engagement"
        else:
            header = f"## [[{_host_link(index, node['target'])}]]"
        lines += [header, ""]
        detail = f" ({node['detail']})" if node["detail"] else ""
        lines.append(f"- {node['kind']}{detail} — {node['status']}")
        if node["depends_on"]:
            lines.append(f"- depends on: {', '.join(node['depends_on'])}")
        for attempt in node["attempts"]:
            entry = f"  - [{attempt['status']}] {attempt['plugin']}"
            if attempt["summary"]:
                entry += f" — {attempt['summary']}"
            lines.append(entry)
        lines.append("")
    return "\n".join(lines)


def _followup_note(index, records):
    """Operator follow-up queue with persistent review state."""
    lines = [
        "# AIRecon engagement follow-ups",
        "",
        "Operator review queue: incomplete workflow tasks and triage",
        "issues below confirmed confidence. Review decisions persist",
        "across runs; an operator works this queue, not a report.",
        "",
    ]
    if not records:
        lines.append("Follow-up queue is empty.")
        lines.append("")
        return "\n".join(lines)
    for rec in records:
        lines += [
            f"## {rec['id']} — {rec['state']}",
            "",
            f"- kind: {rec['kind']}",
            f"- target: [[{_host_link(index, rec['target'])}]]",
            f"- detail: {rec['detail']}",
            f"- rationale: {rec['rationale']}",
        ]
        if rec["references"]:
            lines.append(
                f"- references: {', '.join(rec['references'])}")
        if rec["state"] == "reviewed":
            lines += [
                f"- decision: {rec['decision']}",
                f"- note: {rec['note']}",
            ]
        lines.append("")
    return "\n".join(lines)


def export_vault(index, out_dir, triage=None, coverage=None,
                 workflow=None, followups=None):
    """Write one note per entity plus an engagement index note.

    ``triage`` (ranked issue records from ``airecon.triage``) adds the
    engagement triage note with wikilinks to every affected entity.
    ``coverage`` (from ``airecon.coverage``) adds the engagement
    coverage note with the explicit gap list. ``workflow`` (from
    ``airecon.workflow``) adds the workflow DAG note and ``followups``
    the operator review queue note.

    Returns the list of written paths.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for rec in index.entities.values():
        path = out / (rec["wikilink_id"] + ".md")
        path.write_text(_entity_note(index, rec), encoding="utf-8")
        written.append(path)
    index_path = out / INDEX_NOTE
    index_path.write_text(_index_note(index), encoding="utf-8")
    written.append(index_path)
    if triage is not None:
        triage_path = out / TRIAGE_NOTE
        triage_path.write_text(
            _triage_note(index, triage), encoding="utf-8")
        written.append(triage_path)
    if coverage is not None:
        coverage_path = out / COVERAGE_NOTE
        coverage_path.write_text(
            _coverage_note(index, coverage), encoding="utf-8")
        written.append(coverage_path)
    if workflow is not None:
        workflow_path = out / WORKFLOW_NOTE
        workflow_path.write_text(
            _workflow_note(index, workflow), encoding="utf-8")
        written.append(workflow_path)
    if followups is not None:
        followup_path = out / FOLLOWUP_NOTE
        followup_path.write_text(
            _followup_note(index, followups), encoding="utf-8")
        written.append(followup_path)
    return written
