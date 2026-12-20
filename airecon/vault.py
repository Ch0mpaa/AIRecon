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
            lines.append(f"- **{k}**: `{v}`")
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
        f"- relationships: {s['relationships']} "
        f"({s['inferred_relationships']} inferred)",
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
            f"## {r['rank']}. [{r['severity']}/{r['confidence']}] "
            f"{r['issue']}",
            "",
            f"- rationale: {r['rationale']}",
            f"- corroborating sources: {r['corroborating_sources']}",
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


def export_vault(index, out_dir, triage=None):
    """Write one note per entity plus an engagement index note.

    ``triage`` (ranked issue records from ``airecon.triage``) adds the
    engagement triage note with wikilinks to every affected entity.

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
    return written
