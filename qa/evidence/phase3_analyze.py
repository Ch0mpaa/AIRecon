#!/usr/bin/env python3
"""Phase-3 restricted validation analyzer: score both engagement graphs
against the mock's known ground truth. Read-only over results dirs."""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, ".")
from tests.test_e2e import REQUIRED_FINDINGS  # 13 ground-truth AI surfaces

ADAPTER_PLUGINS = {
    "AI Red-Team Scan (Garak)", "AI Red-Team Scan (Promptfoo)",
    "AI Red-Team Scan (PyRIT)", "API Schema Fuzz (Schemathesis)",
    "Model File Serialization Scan (ModelScan)",
    "MCP Protocol Validation (MCP Inspector)",
}
AI_MARKERS = ("Llama", "Ollama", "MCP server exposes", "RAG pipeline",
              "Embeddings endpoint", "A2A Agent Card", "api_key",
              "chat endpoint", "OpenAI", "x-ai-backend", "x-rag-provider",
              "model", "inference", "JavaScript")


def load_jsonl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def analyze(tag, root):
    eng = Path(root) / "_engagement"
    entities = load_jsonl(eng / "entities.jsonl")
    rels = load_jsonl(eng / "relationships.jsonl")
    execution = load_jsonl(eng / "execution.jsonl")
    coverage = json.loads((eng / "coverage.json").read_text())
    triage = json.loads((eng / "triage.json").read_text())
    workflow = json.loads((eng / "workflow.json").read_text())
    findings = [e for e in entities if e["kind"] == "finding"]
    titles = sorted(f["attributes"]["title"] for f in findings)

    print(f"\n{'='*72}\n{tag}  ({root})\n{'='*72}")

    # --- COVERAGE
    plugins_ran = Counter(r["plugin"] for r in execution)
    adapters_ran = [p for p in plugins_ran if p in ADAPTER_PLUGINS]
    print("[COVERAGE]")
    print(f"  plugins loaded            : {coverage.get('totals',{})}")
    print(f"  execution rows            : {len(execution)}")
    print(f"  distinct plugins executed : {len(plugins_ran)}")
    print(f"  execution status counts   : {dict(Counter(r['status'] for r in execution))}")
    print(f"  ADAPTER plugins executed  : {adapters_ran or 'NONE (adapters disabled OK)'}")
    print(f"  coverage.totals.executions: {coverage.get('totals',{}).get('executions')}")
    exec_status = dict(Counter(r["status"] for r in execution))
    print(f"  coverage==history match   : {coverage.get('totals',{}).get('executions')==exec_status}")
    gaps = coverage.get("gaps") or coverage.get("uncovered") or []
    print(f"  coverage gap list present : {bool(gaps)} ({len(gaps) if isinstance(gaps,list) else gaps} entries)")

    # --- ACCURACY
    blob = json.dumps(entities)
    present = [f for f in REQUIRED_FINDINGS if any(f in t for t in titles)]
    missing = [f for f in REQUIRED_FINDINGS if not any(f in t for t in titles)]
    ai_titles = [t for t in titles if any(m.lower() in t.lower() for m in AI_MARKERS)]
    print("[ACCURACY]")
    print(f"  total findings            : {len(findings)}")
    print(f"  ground-truth matched      : {len(present)}/{len(REQUIRED_FINDINGS)}")
    if missing:
        print(f"  FALSE NEGATIVES (missing) : {missing}")
    print(f"  AI-surface findings count : {len(ai_titles)}")
    for t in titles:
        mark = "AI" if t in ai_titles else "  "
        print(f"      [{mark}] {t}")

    # --- EVIDENCE COMPLETENESS
    obs = [r for r in rels if r.get("basis") == "observed"]
    inf = [r for r in rels if r.get("basis") == "inferred"]
    kinds = Counter(e["kind"] for e in entities)
    vault = list((eng / "vault").glob("*.md"))
    # backlink/ID resolution spot-check: every relationship endpoint id
    # must be an existing entity key
    ent_keys = set()
    for e in entities:
        k = e["key"]
        ent_keys.update(k if isinstance(k, list) else [k])
    dangling = []
    for r in rels:
        for side in ("source", "target", "from", "to", "src", "dst"):
            if side in r and r[side] not in ent_keys:
                dangling.append((side, r[side]))
    print("[EVIDENCE COMPLETENESS]")
    print(f"  entity kinds              : {dict(kinds)}")
    print(f"  relationships observed/inf: {len(obs)} / {len(inf)}")
    print(f"  triage issues             : {len(triage.get('issues', triage) if isinstance(triage,dict) else triage)}")
    print(f"  workflow nodes            : {len(workflow.get('nodes', []))} edges {len(workflow.get('edges', []))}")
    print(f"  vault notes               : {len(vault)}")
    print(f"  dangling relationship refs: {len(dangling)} {dangling[:3]}")
    # artifacts referenced by findings exist on disk
    return dict(tag=tag, findings=len(findings), matched=len(present),
                missing=missing, ai=len(ai_titles), adapters=adapters_ran,
                wall=None)


full = analyze("SENSITIVITY (full AI mock)", "/tmp/p3_full")
plain = analyze("SPECIFICITY (plain HTTP control)", "/tmp/p3_plain")

print(f"\n{'='*72}\nSUMMARY\n{'='*72}")
print(f"  SENSITIVITY: {full['matched']}/13 ground-truth matched, "
      f"FN={len(full['missing'])}, adapters_ran={full['adapters'] or 0}")
print(f"  SPECIFICITY: {plain['ai']} AI findings on plain host "
      f"(expect 0 => FP={plain['ai']}), adapters_ran={plain['adapters'] or 0}")
