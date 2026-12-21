#!/usr/bin/env python3
"""Phase-3 internal-consistency / backlink resolution check (read-only)."""
import json
from collections import Counter
from pathlib import Path


def check(root):
    eng = Path(root) / "_engagement"
    entities = [json.loads(l) for l in (eng / "entities.jsonl").read_text().splitlines() if l.strip()]
    rels = [json.loads(l) for l in (eng / "relationships.jsonl").read_text().splitlines() if l.strip()]
    workflow = json.loads((eng / "workflow.json").read_text())
    ids = {e["id"] for e in entities}
    wikilinks = {e["wikilink_id"] for e in entities}
    vault_stems = {p.stem for p in (eng / "vault").glob("*.md")}

    # 1) relationship endpoints resolve to an entity id
    dangling_rel = [(r.get("source"), r.get("target")) for r in rels
                    if r.get("source") not in ids or r.get("target") not in ids]
    # 2) every entity backlink wikilink_id resolves to an entity wikilink + vault file
    bad_backlink = []
    missing_vault = []
    for e in entities:
        for bl in e.get("backlinks", []):
            w = bl.get("wikilink_id")
            if w not in wikilinks:
                bad_backlink.append(w)
            if w not in vault_stems:
                missing_vault.append(w)
        if e["wikilink_id"] not in vault_stems:
            missing_vault.append(e["wikilink_id"])
    # 3) workflow depends_on resolve to node ids
    node_ids = {n["id"] for n in workflow["nodes"]}
    bad_dep = [d for n in workflow["nodes"] for d in n.get("depends_on", []) if d not in node_ids]
    rel_basis = Counter(r.get("basis") for r in rels)

    print(f"\n### {root}")
    print(f"  entities={len(entities)} relationships={len(rels)} vault_files={len(vault_stems)}")
    print(f"  rel basis counts            : {dict(rel_basis)}")
    print(f"  dangling relationship refs  : {len(dangling_rel)} {'OK' if not dangling_rel else dangling_rel[:3]}")
    print(f"  unresolved backlink targets : {len(set(bad_backlink))} {'OK' if not bad_backlink else list(set(bad_backlink))[:3]}")
    print(f"  entities/backlinks w/o vault: {len(set(missing_vault))} {'OK' if not missing_vault else list(set(missing_vault))[:3]}")
    print(f"  workflow depends_on resolve : {'OK' if not bad_dep else bad_dep}  (nodes={len(node_ids)}, deps encode the DAG edges)")
    print(f"  workflow node statuses      : {dict(Counter(n['status'] for n in workflow['nodes']))}")


check("/tmp/p3_full")
check("/tmp/p3_plain")
