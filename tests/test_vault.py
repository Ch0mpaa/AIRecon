"""Obsidian vault export tests.

The vault is the P4 replacement for upstream's CherryTree export: index
entities become Markdown notes named by wikilink_id and relationships
become [[wikilinks]] in both directions, labeled observed vs inferred.
"""

from __future__ import annotations

from pathlib import Path

from airecon.evidence import INFERRED, OBSERVED, EvidenceIndex
from airecon.vault import INDEX_NOTE, export_vault


def _read(path):
    return Path(path).read_text(encoding="utf-8")


def test_vault_export_links_both_directions(tmp_path):
    idx = EvidenceIndex(tmp_path)
    a = idx.observe_entity("host", "10.4.4.4", source="test")
    b = idx.observe_entity("host", "10.4.4.5", source="test")
    idx.relate(a, b, "references", OBSERVED, evidence="http://10.4.4.5/x")
    idx.relate(a, b, "depends-on", INFERRED, evidence="rule")
    c = idx.observe_entity("service", "10.4.4.4:80", source="test")
    idx.relate(a, c, "exposes", OBSERVED, evidence="80/tcp")

    vault = tmp_path / "vault"
    written = export_vault(idx, vault)
    # one note per entity plus the engagement index note
    assert len(written) == 4
    assert all(p.is_file() for p in written)

    wa = "airecon-host-10-4-4-4"
    wb = "airecon-host-10-4-4-5"
    note_a = _read(vault / f"{wa}.md")
    note_b = _read(vault / f"{wb}.md")

    # source note: outgoing links, labeled with type and basis
    assert f"[[{wb}]] — references (observed)" in note_a
    assert f"[[{wb}]] — depends-on (inferred)" in note_a
    assert f"[[airecon-service-10-4-4-4-80]] — exposes (observed)" in note_a

    # target note: the same edges appear as incoming links
    assert f"[[{wa}]] — references (observed)" in note_b
    assert f"[[{wa}]] — depends-on (inferred)" in note_b

    # engagement index note: summary counts plus every entity listed
    index_note = _read(vault / INDEX_NOTE)
    assert f"entities: {idx.summary()['entities']}" in index_note
    assert f"({idx.summary()['inferred_relationships']} inferred)" in index_note
    for wikilink in (wa, wb, "airecon-service-10-4-4-4-80"):
        assert f"[[{wikilink}]]" in index_note


def test_vault_export_isolated_entity(tmp_path):
    """An entity with no relationships still gets a note, with no link
    section."""
    idx = EvidenceIndex(tmp_path)
    idx.observe_entity("external-host", "cdn.example.com", source="test")
    vault = tmp_path / "vault"
    written = export_vault(idx, vault)
    assert len(written) == 2
    note = _read(vault / "airecon-external-host-cdn-example-com.md")
    assert "kind: **external-host**" in note
    assert "Relationships" not in note
