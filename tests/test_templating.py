"""Template mining for triage grouping.

Covers the native masking contract (variables collapse, distinct
issues stay distinct), the drain3 wiring (routed through when
importable, native fallback when absent or failing), and the triage
merge semantics: one record per template with the full blast radius.
"""

from __future__ import annotations

import sys
import types
from typing import Any

from airecon import templating
from airecon.evidence import EvidenceIndex, finding_key
from airecon.targets import parse_targets
from airecon.templating import native_template, template_key
from airecon.triage import CONFIRMED, PROBABLE, build_triage
from airecon.vault import export_vault

H1, H2 = "10.77.0.1", "10.77.0.2"


# ------------------------------------------------- native masking contract

def test_native_template_masks_variable_parts():
    """Titles differing only in variable parts share one template."""
    pairs = [
        # host and port vary
        ("Leak on 10.0.0.1 port 8080", "Leak on 192.168.7.7 port 22"),
        # hex secret varies
        ("key abcdef0123456789 exposed", "key 0123456789abcdef exposed"),
        # count varies
        ("17 path(s) exposed", "2 path(s) exposed"),
        # quoted operator and file name vary (modelscan shape)
        (("Unsafe serialization operator 'system' in looted model file "
          "evil.pkl"),
         ("Unsafe serialization operator 'eval' in looted model file "
          "model.pt")),
        # full URL varies
        ("Credential leak at http://10.0.0.1/backup",
         "Credential leak at https://example.com/secret"),
    ]
    for a, b in pairs:
        assert native_template(a) == native_template(b)
    masked = native_template(pairs[0][0])
    assert "<IP>" in masked and "<NUM>" in masked
    assert "<HASH>" in native_template(pairs[1][0])
    assert "<STR>" in native_template(pairs[3][0])
    assert "<FILE>" in native_template(pairs[3][0])
    assert "<URL>" in native_template(pairs[4][0])


def test_native_template_keeps_distinct_issues_distinct():
    """Different issue classes never share a template."""
    pairs = [
        ("SQL injection in /app", "XSS in /app"),
        ("AI model family identified: Llama",
         "AI model family identified: GPT-4"),
        (("HTTP header leak: x-ai-backend (AI backend identity "
          "disclosed)"),
         "HTTP header leak: x-rag-provider (RAG provider disclosed)"),
        ("Unsafe deserialization of model files",
         ("Unsafe serialization operator 'system' in looted model file "
          "evil.pkl")),
    ]
    for a, b in pairs:
        assert native_template(a) != native_template(b)
    # the shared path in the first pair is masked on both sides
    assert "<PATH>" in native_template("SQL injection in /app")


# ------------------------------------------------------- backend routing

def test_template_key_native_when_drain3_absent(monkeypatch):
    """No drain3 -> template_key is the deterministic native mask."""
    monkeypatch.setattr(templating, "_miner", False)
    title = "Leak on 10.0.0.1 port 8080"
    assert template_key(title) == native_template(title)


def _drain3_stub(template_m=None, record=None, raises=None):
    """Fake drain3 module; TemplateMiner instances share a log."""
    # The stub is a fake module carrying arbitrary test attributes;
    # it is dynamic by nature, so it is deliberately typed Any.
    stub: Any = types.ModuleType("drain3")
    seen = []

    class TemplateMiner:
        def add_message(self, message):
            seen.append(message)
            if raises is not None:
                raise raises
            return types.SimpleNamespace(template_m=template_m)

    stub.TemplateMiner = TemplateMiner
    stub.seen = seen
    return stub


def test_template_key_routes_through_drain3(monkeypatch):
    """Importable drain3 -> grouping key is the miner's template."""
    stub = _drain3_stub(template_m="leak on <*>")
    monkeypatch.setitem(sys.modules, "drain3", stub)
    monkeypatch.setattr(templating, "_miner", None)  # force lazy init
    title = "Leak on 10.0.0.1 port 8080"
    assert template_key(title) == "leak on <*>"
    assert stub.seen == [title]  # miner saw the raw title


def test_template_key_falls_back_when_miner_fails(monkeypatch):
    """Miner raising -> native mask, never an exception."""
    stub = _drain3_stub(raises=RuntimeError("boom"))
    monkeypatch.setitem(sys.modules, "drain3", stub)
    monkeypatch.setattr(templating, "_miner", None)
    title = "Leak on 10.0.0.1 port 8080"
    assert template_key(title) == native_template(title)


def test_template_key_falls_back_when_template_missing(monkeypatch):
    """Miner returning no template -> native mask."""
    stub = _drain3_stub(template_m=None)
    monkeypatch.setitem(sys.modules, "drain3", stub)
    monkeypatch.setattr(templating, "_miner", None)
    title = "Leak on 10.0.0.1 port 8080"
    assert template_key(title) == native_template(title)


# ------------------------------------------------------- triage merging

def _merge_fixture(tmp_path):
    """Two hosts; template-variant findings on one host and across
    hosts, plus one unrelated control issue."""
    idx = EvidenceIndex(tmp_path / "idx")
    for host in (H1, H2):
        idx.observe_entity("host", host, source="test")
        idx.observe_entity(
            "service", f"{host}:tcp/80",
            attributes={"service_name": "http"}, source="test")
    targets = parse_targets([H1, H2],
                            results_dir=str(tmp_path / "results"))

    variants = [
        # (plugin, title, severity, host, service port)
        ("ModelScan",
         ("Unsafe serialization operator 'system' in looted model file "
          "evil.pkl"), "critical", H1),
        ("ModelScan",
         ("Unsafe serialization operator 'eval' in looted model file "
          "model.pt"), "medium", H1),
        ("SecretsScan", f"Credential leak at http://{H1}/backup",
         "high", H1),
        ("SecretsScan", f"Credential leak at http://{H2}/backup",
         "high", H2),
        ("P2", "Internal path disclosure", "medium", H1),
    ]
    finding_ids = []
    for plugin, title, severity, host in variants:
        service = f"{host}:80"
        target = targets[0] if host == H1 else targets[1]
        target.findings.append(_finding(plugin, title, severity, service))
        fid = idx.observe_entity(
            "finding", finding_key(host, plugin, title, service),
            attributes={"title": title}, source=plugin,
            ref="findings.json")
        finding_ids.append(fid)
    return idx, targets, finding_ids


def _finding(plugin, title, severity, service):
    from airecon.plugins import Finding
    return Finding(plugin, title, severity=severity,
                   evidence="proof", service=service)


def test_triage_merges_template_variants(tmp_path):
    """Variants of one template collapse into one record that carries
    the most severe concrete title and every variant's blast radius."""
    idx, targets, finding_ids = _merge_fixture(tmp_path)
    sys_title = ("Unsafe serialization operator 'system' in looted "
                 "model file evil.pkl")
    leak_title = f"Credential leak at http://{H1}/backup"

    records = build_triage(targets, idx)
    assert [r["issue"] for r in records] == [
        sys_title,        # critical representative of the merged pair
        leak_title,       # high, cross-host
        "Internal path disclosure",  # control: its own record
    ]

    # same-host variants: one critical record, both finding entities
    r1 = records[0]
    assert r1["severity"] == "critical"
    assert r1["variants"] == 2
    assert r1["confidence"] == PROBABLE  # single source, with evidence
    assert r1["targets"] == [H1]
    assert r1["duplicate_reports"] == 1
    assert finding_ids[0] in r1["affected_entities"]
    assert finding_ids[1] in r1["affected_entities"]

    # cross-host variants: one record, both hosts, corroborated
    r2 = records[1]
    assert r2["severity"] == "high"
    assert r2["variants"] == 2
    assert r2["confidence"] == CONFIRMED
    assert r2["corroborating_sources"] == 2
    assert r2["targets"] == [H1, H2]
    assert finding_ids[2] in r2["affected_entities"]
    assert finding_ids[3] in r2["affected_entities"]

    # control issue untouched by the merge
    r3 = records[2]
    assert r3["variants"] == 1
    assert r3["issue"] == "Internal path disclosure"
    assert finding_ids[4] in r3["affected_entities"]


def test_vault_note_reports_merged_variants(tmp_path):
    """The triage note states the variant count for merged issues."""
    idx, targets, _ = _merge_fixture(tmp_path)
    records = build_triage(targets, idx)
    written = export_vault(idx, tmp_path / "vault", triage=records)
    note = (tmp_path / "vault" / "_engagement-triage.md")
    assert note in written
    text = note.read_text(encoding="utf-8")
    assert text.count(
        "distinct variant titles merged into this issue: 2") == 2
    # the control record is not labeled as merged
    assert "Internal path disclosure" in text
