"""Engagement-wide evidence index.

The per-target output tree (scans/, report/, loot/, ...) is untouched. This
module maintains a separate, engagement-scoped index at ``<results>/_engagement/``
recording entities, relationships, and execution history across every host in
the engagement:

- entities: hosts, services, artifacts, findings, external hosts referenced
  from captured traffic
- relationships: cross-host references and application dependencies, each
  strictly labeled ``observed`` (directly present in captured output) or
  ``inferred`` (derived by an explicit inference rule from observations)
- execution history: an append-only record of every plugin execution with
  status and duration
- Obsidian backlinks: every entity carries a stable ``wikilink_id`` and a
  computed backlink list (relationship type + basis + direction), so a vault
  export can emit ``[[wikilinks]]`` in both directions

The index persists across runs: it is loaded at startup and rewritten
atomically at shutdown, merged with prior content.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

OBSERVED = "observed"
INFERRED = "inferred"

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _slug(text):
    return _SLUG_RE.sub("-", str(text).lower()).strip("-") or "x"


def finding_key(address, plugin, title, service):
    """Stable entity key for one finding (same hash the engine indexes).

    Not a security primitive (audit S-1): SHA-1 here is only a short
    stable content-addressing digest for de-duplicating entities, so it
    is constructed with usedforsecurity=False.
    """
    import hashlib
    return hashlib.sha1(
        f"{address}|{plugin}|{title}|{service}".encode("utf-8"),
        usedforsecurity=False,
    ).hexdigest()[:12]


class EvidenceIndex:
    """Cross-host entity/relationship/execution store for one engagement."""

    ENTITIES_FILE = "entities.jsonl"
    RELATIONSHIPS_FILE = "relationships.jsonl"
    EXECUTION_FILE = "execution.jsonl"

    def __init__(self, results_dir):
        self.root = Path(results_dir)
        self.dir = self.root / "_engagement"
        self.entities = {}       # id -> record
        self.relationships = {}   # (source, target, type, basis) -> record
        self.execution = []      # append-only records
        self.load()

    # ------------------------------------------------------------ identity
    @staticmethod
    def entity_id(kind, key):
        return f"{kind}:{key}"

    @staticmethod
    def wikilink_id(kind, key):
        return f"airecon-{kind}-{_slug(key)}"

    def key_of(self, entity_id):
        rec = self.entities.get(entity_id)
        return rec["key"] if rec else None

    # ------------------------------------------------------------ entities
    def observe_entity(self, kind, key, attributes=None, source=None, ref=None):
        """Record that an entity was observed; upserts by (kind, key)."""
        eid = self.entity_id(kind, key)
        now = _now()
        rec = self.entities.get(eid)
        if rec is None:
            rec = {
                "id": eid,
                "wikilink_id": self.wikilink_id(kind, key),
                "kind": kind,
                "key": str(key),
                "attributes": {},
                "sources": [],
                "refs": [],
                "first_seen": now,
                "last_seen": now,
            }
            self.entities[eid] = rec
        rec["last_seen"] = now
        for k, v in (attributes or {}).items():
            if v is None:
                continue
            if isinstance(v, list):
                merged = rec["attributes"].setdefault(k, [])
                for item in v:
                    if item not in merged:
                        merged.append(item)
            elif k not in rec["attributes"]:
                # first observation wins for scalars; later sightings only
                # refresh last_seen
                rec["attributes"][k] = v
        if source and source not in rec["sources"]:
            rec["sources"].append(source)
        if ref and ref not in rec["refs"]:
            rec["refs"].append(ref)
        return eid

    # ------------------------------------------------------- relationships
    def relate(self, source_id, target_id, rtype, basis, evidence=None):
        """Record a relationship; observed and inferred never merge."""
        if source_id == target_id:
            return None
        key = (source_id, target_id, rtype, basis)
        now = _now()
        rec = self.relationships.get(key)
        if rec is None:
            rec = {
                "source": source_id,
                "target": target_id,
                "type": rtype,
                "basis": basis,
                "evidence": [],
                "first_seen": now,
                "last_seen": now,
                "count": 0,
            }
            self.relationships[key] = rec
        rec["count"] += 1
        rec["last_seen"] = now
        if evidence and evidence not in rec["evidence"]:
            rec["evidence"].append(evidence)
        return rec

    # ---------------------------------------------------- execution history
    def record_execution(self, target, plugin, service, status, elapsed,
                         summary=None):
        """Append one plugin-execution record (never deduplicated)."""
        self.execution.append({
            "time": _now(),
            "target": target,
            "plugin": plugin,
            "service": service,
            "status": status,
            "elapsed_s": round(float(elapsed), 2) if elapsed is not None else None,
            "summary": summary,
        })

    def completed_executions(self):
        """(target, plugin, service) triples already completed OK.

        Includes rows merged from prior runs by :meth:`load`, so resume
        mode can skip work whose artifacts already exist.
        """
        return {
            (row["target"], row["plugin"], row["service"])
            for row in self.execution if row["status"] == "ok"}

    # ------------------------------------------------------------ backlinks
    def backlinks(self, entity_id):
        """Relationships touching an entity, in both directions."""
        links = []
        for (src, dst, rtype, basis) in self.relationships:
            if src == entity_id:
                links.append({"entity": dst, "type": rtype, "basis": basis,
                              "direction": "out"})
            elif dst == entity_id:
                links.append({"entity": src, "type": rtype, "basis": basis,
                              "direction": "in"})
        return links

    # ---------------------------------------------------------- persistence
    def load(self):
        """Merge a previously persisted index (incremental engagements)."""
        if not self.dir.is_dir():
            return
        ent = self.dir / self.ENTITIES_FILE
        if ent.is_file():
            for line in ent.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and "id" in rec:
                    rec.pop("backlinks", None)
                    self.entities.setdefault(rec["id"], rec)
        rel = self.dir / self.RELATIONSHIPS_FILE
        if rel.is_file():
            for line in rel.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and "source" in rec:
                    key = (rec.get("source"), rec.get("target"),
                           rec.get("type"), rec.get("basis"))
                    self.relationships.setdefault(key, rec)
        exe = self.dir / self.EXECUTION_FILE
        if exe.is_file():
            for line in exe.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and "plugin" in rec:
                    self.execution.append(rec)

    def _finalize_entity(self, rec):
        out = dict(rec)
        out["backlinks"] = [
            {
                "wikilink_id": self.entities[link["entity"]]["wikilink_id"],
                "type": link["type"],
                "basis": link["basis"],
                "direction": link["direction"],
            }
            for link in self.backlinks(rec["id"])
            if link["entity"] in self.entities
        ]
        return out

    def persist(self):
        """Atomically rewrite the index files; returns the written paths."""
        self.dir.mkdir(parents=True, exist_ok=True)

        def write(name, records):
            tmp = self.dir / (name + ".tmp")
            tmp.write_text(
                "".join(json.dumps(r, sort_keys=True) + "\n" for r in records),
                encoding="utf-8")
            path = self.dir / name
            tmp.replace(path)
            return path

        paths = [
            write(self.ENTITIES_FILE,
                  (self._finalize_entity(r) for r in self.entities.values())),
            write(self.RELATIONSHIPS_FILE, self.relationships.values()),
            write(self.EXECUTION_FILE, self.execution),
        ]
        return paths

    def summary(self):
        inferred = sum(1 for r in self.relationships.values()
                       if r["basis"] == INFERRED)
        return {
            "entities": len(self.entities),
            "relationships": len(self.relationships),
            "inferred_relationships": inferred,
            "execution_records": len(self.execution),
        }
