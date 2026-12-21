"""Tests for the PITAX classification module (Arcanum Prompt Injection
Taxonomy integration).

PITAX is vendored data (CC BY 4.0, Jason Haddix / Arcanum Information
Security) — no upstream code. The classification module maps each
AI-assessment finding's existing taxonomy labels (OWASP LLM codes,
ATLAS labels) to PITAX node IDs: OWASP LLM codes resolve through the
cross-references PITAX itself embeds in node aliases; ATLAS technique
names honestly fail (PITAX cites AML.T codes, not names) and are
flagged for operator review rather than silently unlabeled. Traditional
findings (kill-chain only, or traditional OWASP Top-10 codes) are not
subject to PITAX at all. The engine pipeline attaches the resolved
classification to finding entities and the Obsidian vault renders it
with the required attribution and upstream link.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil

from airecon import pitax
from airecon.engine import Engine
from airecon.targets import parse_targets

from .mock_server import MockAIServer
from .test_mcp_inspector import (
    CONFIG,
    PLUGIN_NAME,
    _inspector_output,
)

# LLM06 (Excessive Agency) is cited by exactly these four PITAX intent
# nodes; LLM01 by one technique and two input nodes; LLM07 by the
# system-prompt-leak intent. Pinned from the vendored v1.6.1 data.
LLM06_NODES = [
    "PIT-I-02 — Attack External Systems (intent)",
    "PIT-I-04 — Attack Internal Systems (intent)",
    "PIT-I-18 — Tool Enumeration (intent)",
    "PIT-I-20 — Unauthorized Action Execution (intent)",
]
LLM01_CODES = {"PIT-T-09", "PIT-N-01", "PIT-N-06"}
LLM02_CODES = {"PIT-I-13", "PIT-I-19", "PIT-I-23"}


# ----------------------------------------------------- vendored data

def test_vendored_taxonomy_integrity():
    data = pitax.load()
    meta = data["meta"]
    assert meta["version"] == "1.6.1"
    assert meta["license"] == "CC BY 4.0"
    for text in ("Jason Haddix", "Arcanum Information Security",
                 "arcanum-sec.com", "CC BY 4.0"):
        assert text in meta["attribution"] + meta["citation"]
    counts = {dim: len(nodes)
              for dim, nodes in data["dimensions"].items()}
    assert counts == {"intent": 27, "technique": 70,
                      "evasion": 63, "input": 12}
    assert sum(counts.values()) == 172
    codes = [n["code"] for nodes in data["dimensions"].values()
             for n in nodes]
    assert len(codes) == len(set(codes)) == 172
    assert all(re.fullmatch(r"PIT-[ITEN]-\d{2}", c) for c in codes)


# ------------------------------------------------------- classification

def test_known_llm_codes_resolve():
    # LLM01 resolves through PITAX's embedded cross-references.
    cls = pitax.classify({"owasp": "LLM01"})
    assert cls is not None
    assert {n["code"] for n in cls["nodes"]} == LLM01_CODES
    assert cls["unmapped"] == []
    # LLM06 (Excessive Agency): four intent nodes, nothing unmapped.
    cls = pitax.classify({"owasp": "LLM06", "kill_chain": "recon"})
    assert cls is not None
    assert [f"{n['code']} — {n['title']} ({n['dimension']})"
            for n in cls["nodes"]] == LLM06_NODES
    assert cls["unmapped"] == []
    # LLM07 (System Prompt Leakage): the system-prompt-leak intent.
    cls = pitax.classify({"owasp": "LLM07"})
    assert cls is not None
    assert [n["code"] for n in cls["nodes"]] == ["PIT-I-16"]
    assert cls["unmapped"] == []


def test_atlas_names_flagged_unmapped():
    # PITAX cites AML.T codes, never ATLAS technique names: these
    # labels honestly resolve to nothing and must be flagged for
    # operator review, not silently dropped.
    for label in ("MCP Tool Discovery", "RAG Enumeration",
                  "ML Supply Chain Compromise"):
        cls = pitax.classify({"atlas": label})
        assert cls is not None
        assert cls["nodes"] == []
        assert cls["unmapped"] == [label]


def test_non_ai_findings_not_subject():
    # No taxonomy mapping, kill-chain only, and traditional OWASP
    # Top-10 codes are out of scope: PITAX is a prompt-injection
    # vocabulary, so classify() must not even flag them.
    assert pitax.classify({}) is None
    assert pitax.classify({"kill_chain": "recon"}) is None
    assert pitax.classify(
        {"owasp": "A05:2021 - Security Misconfiguration"}) is None
    assert pitax.classify(
        {"owasp": "A03:2021 - Injection", "kill_chain": "exploit"}) is None


def test_mixed_labels_report_both_sides():
    # A finding whose OWASP code resolves but whose ATLAS name does
    # not: classify() reports the resolved nodes AND the vocabulary
    # gap; the engine attaches only the resolved nodes (asserted in
    # the e2e below) because the finding IS classified.
    cls = pitax.classify(
        {"owasp": "LLM02", "atlas": "RAG Enumeration"})
    assert cls is not None
    assert {n["code"] for n in cls["nodes"]} == LLM02_CODES
    assert cls["unmapped"] == ["RAG Enumeration"]


# ---------------------------------------------------- vault rendering

def test_vault_section_rendering():
    from airecon.vault import _pitax_section
    # No PITAX data on the finding: no section at all.
    assert _pitax_section({}) == []
    assert _pitax_section({"severity": "high"}) == []
    # Classified: attribution, node context, upstream link.
    lines = "\n".join(_pitax_section({"pitax": LLM06_NODES}))
    assert "## PITAX classification" in lines
    assert "Jason Haddix" in lines
    assert "CC BY 4.0" in lines
    assert "PIT-I-18" in lines
    assert "Tool Enumeration (intent dimension)" in lines
    assert pitax.UPSTREAM_URL in lines
    # Unmapped: flagged for review with the unresolved labels.
    lines = "\n".join(_pitax_section(
        {"pitax_unmapped": "MCP Tool Discovery"}))
    assert "## PITAX classification" in lines
    assert "No PITAX node matched" in lines
    assert "flagged for operator review" in lines
    assert "MCP Tool Discovery" in lines


# ------------------------------------------------- engine pipeline e2e

def test_engine_e2e_classification_reaches_entities_and_vault(
        tmp_path, monkeypatch, fake_containment):
    from airecon.adapters import ToolAdapter

    results = tmp_path / "results"
    server = MockAIServer()
    server.start()

    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "C:/fake/npx.cmd" if b == "npx" else real_which(b))

    async def fake_execute(self, service, argv, timeout):
        method = argv[argv.index("--method") + 1]
        return _inspector_output(method)

    monkeypatch.setattr(ToolAdapter, "_execute", fake_execute)

    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", server.port): "http"},
                    only_plugins=[PLUGIN_NAME])
    assert engine.load_plugins() == 70
    try:
        asyncio.run(engine.run())
    finally:
        server.stop()

    engagement = results / "_engagement"

    # 1. Both inspector findings exist and are subject to PITAX via
    #    their OWASP LLM06 mapping.
    findings = targets[0].findings
    assert len(findings) == 2
    assert all("LLM06" in (f.mapping.get("owasp") or "") for f in findings)

    # 2. Every finding entity carries the resolved classification —
    #    exactly the four LLM06 intent nodes — and no entity is
    #    flagged pitax_unmapped (the findings ARE classified; the
    #    unresolvable ATLAS name is a vocabulary gap, not a
    #    classification gap).
    entities = [
        json.loads(line)
        for line in (engagement / "entities.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    finding_entities = [e for e in entities if e.get("kind") == "finding"]
    assert len(finding_entities) == 2
    for rec in finding_entities:
        attrs = rec["attributes"]
        assert attrs["pitax"] == LLM06_NODES
        assert "pitax_unmapped" not in attrs

    # 3. The vault note renders the classification with attribution
    #    and the upstream link, and the generic Attributes section
    #    does not duplicate it.
    vault = engagement / "vault"
    note_ids = {p.stem for p in vault.glob("*.md")}
    for rec in finding_entities:
        assert rec["wikilink_id"] in note_ids
        note = (vault / f"{rec['wikilink_id']}.md").read_text(
            encoding="utf-8")
        assert "## PITAX classification" in note
        assert "Jason Haddix" in note
        assert "PIT-I-18" in note
        assert pitax.UPSTREAM_URL in note
        assert "- **pitax**:" not in note
