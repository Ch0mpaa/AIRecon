"""External observation ingestion (the harness/operator write path).

Harnesses and operators observe things the engine never could: manual
testing results, background-tool output, on-site verification. They
record those observations into an append-only sidecar file the engine
NEVER writes:

    <results>/_engagement/observations.jsonl

One JSON object per line. Records may be appended any time — while an
engine run is in progress or between runs — without write races, because
the engine only ever reads this file. At its next persist the engine
folds every pending record into the evidence index, so the graph, vault
export, and interop snapshot pick them up:

- entities upsert idempotently (first-wins scalars, list-merge) with the
  source label ``manual:<source>``; observation notes accumulate in the
  entity's ``notes`` attribute list
- relationships are applied AT MOST ONCE: presence of the
  ``(source, target, type, basis)`` key in the index is the applied
  marker, so re-merging a record never inflates corroboration counts

Coverage and workflow measure engine tasks only, so sidecar-only hosts
correctly never appear as engine tasks; they do appear in the graph,
vault, and interop snapshot. See docs/harness-interop.md.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from pathlib import Path

from .evidence import INFERRED, OBSERVED

OBSERVATIONS_FILE = "observations.jsonl"
ENTITY_KINDS = ("host", "external-host", "service", "finding", "artifact")
_BASES = (OBSERVED, INFERRED)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


_LOCK_TIMEOUT = 10.0  # seconds before a crashed writer's lock is broken


@contextlib.contextmanager
def _append_lock(index_dir):
    """Cross-process append lock for the sidecar.

    Windows O_APPEND is not atomic across independent handles (a racing
    writer can overwrite another's line), and POSIX append atomicity is
    only guaranteed per write() with no portable guarantee across
    buffered IO. A lock file created with O_CREAT|O_EXCL serializes
    writers on both platforms; a lock older than _LOCK_TIMEOUT belongs
    to a crashed writer and is broken.
    """
    lock_path = Path(index_dir) / (OBSERVATIONS_FILE + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + _LOCK_TIMEOUT
    while True:
        try:
            fd = os.open(str(lock_path),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            break
        except FileExistsError:
            if time.monotonic() > deadline:
                try:
                    lock_path.unlink()
                except OSError:
                    pass
                deadline = time.monotonic() + _LOCK_TIMEOUT
            else:
                time.sleep(0.01)
    try:
        yield
    finally:
        try:
            lock_path.unlink()
        except OSError:
            pass


def _entity_spec(spec):
    """Validate one {kind, key, ...} entity spec; returns (kind, key)."""
    if not isinstance(spec, dict):
        raise ValueError("entity must be an object")
    kind = spec.get("kind")
    key = spec.get("key")
    if kind not in ENTITY_KINDS:
        raise ValueError(
            f"entity kind {kind!r} not in {ENTITY_KINDS}")
    if not isinstance(key, str) or not key.strip():
        raise ValueError("entity key must be a non-empty string")
    return kind, key


def _relation_spec(spec):
    """Validate one relation spec; returns the normalized dict."""
    if not isinstance(spec, dict):
        raise ValueError("relation must be an object")
    target = spec.get("target")
    _entity_spec(target)
    rtype = spec.get("type")
    if not isinstance(rtype, str) or not rtype.strip():
        raise ValueError("relation type must be a non-empty string")
    basis = spec.get("basis")
    if basis not in _BASES:
        raise ValueError(f"relation basis {basis!r} not in {_BASES}")
    return {
        "target": target,
        "type": rtype,
        "basis": basis,
        "evidence": spec.get("evidence"),
    }


def observation_id(source, entity, relations, note):
    """Stable id for one observation (same content, same id).

    Not a security primitive (audit S-1): SHA-1 here is only a short
    stable content-addressing digest for de-duplicating observations,
    so it is constructed with usedforsecurity=False.
    """
    canonical = json.dumps(
        {"source": source, "entity": entity,
         "relations": relations, "note": note},
        sort_keys=True, separators=(",", ":"))
    return "obs-" + hashlib.sha1(
        canonical.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]


def _validated(source, entity, relations, note):
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    _entity_spec(entity)
    if relations is None:
        relations = []
    if not isinstance(relations, list):
        raise ValueError("relations must be a list")
    relations = [_relation_spec(r) for r in relations]
    if note is not None and not isinstance(note, str):
        raise ValueError("note must be a string or null")
    return source, entity, relations, note


def record_observation(index_dir, source, entity, relations=None, note=None):
    """Validate and append one observation record; returns the record."""
    source, entity, relations, note = _validated(
        source, entity, relations, note)
    record = {
        "id": observation_id(source, entity, relations, note),
        "time": _now(),
        "source": source,
        "entity": entity,
        "relations": relations,
        "note": note,
    }
    out_dir = Path(index_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    obs_path = out_dir / OBSERVATIONS_FILE
    with _append_lock(out_dir), open(obs_path, "a",
                              encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def load_observations(index_dir):
    """Valid observation records from the sidecar; malformed lines skip."""
    path = Path(index_dir) / OBSERVATIONS_FILE
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        try:
            source, entity, relations, note = _validated(
                rec.get("source"), rec.get("entity"),
                rec.get("relations"), rec.get("note"))
        except ValueError:
            continue
        if rec.get("id") != observation_id(source, entity, relations, note):
            continue  # tampered or truncated record
        records.append(rec)
    return records


def merge_observations(index, records):
    """Fold observation records into the evidence index.

    Entities upsert idempotently; relationships are applied at most
    once (an existing (source, target, type, basis) key means the
    record was already applied). Returns applied counts for the log.
    """
    counts = {"records": 0, "entities": 0, "relations": 0,
              "relations_skipped": 0}
    for rec in records:
        source = f"manual:{rec['source']}"
        kind, key = _entity_spec(rec["entity"])
        attributes = dict(rec["entity"].get("attributes") or {})
        if rec.get("note"):
            attributes["notes"] = [rec["note"]]
        index.observe_entity(
            kind, key, attributes=attributes, source=source,
            ref=rec["entity"].get("ref"))
        counts["entities"] += 1
        src_id = index.entity_id(kind, key)
        for rel in rec.get("relations") or []:
            tkind, tkey = _entity_spec(rel["target"])
            index.observe_entity(
                tkind, tkey, source=source,
                ref=(rel["target"].get("ref")))
            counts["entities"] += 1
            tgt_id = index.entity_id(tkind, tkey)
            if (src_id, tgt_id, rel["type"], rel["basis"]) \
                    in index.relationships:
                counts["relations_skipped"] += 1
                continue
            index.relate(src_id, tgt_id, rel["type"], rel["basis"],
                         evidence=rel.get("evidence"))
            counts["relations"] += 1
        counts["records"] += 1
    return counts
