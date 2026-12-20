"""PITAX classification of AI-assessment findings.

Maps each AI-assessment finding's existing taxonomy mappings (OWASP LLM
Top-10, MITRE ATLAS) to Arcanum Prompt Injection Taxonomy (PITAX) node
IDs, so findings carry the fine-grained prompt-injection vocabulary
alongside the coarse mappings. Findings whose labels resolve to no PITAX
node are flagged for operator review rather than silently unlabeled.

Taxonomy data is vendored from the upstream repository and used under
CC BY 4.0. Required attribution:

    Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix,
    Arcanum Information Security (arcanum-sec.com).

Cite as:

    Haddix, J. (2026). Arcanum Prompt Injection Taxonomy (v1.6.1).
    Arcanum Information Security. https://arcanum-sec.com/pitax

No upstream code is copied; only the taxonomy node data is vendored.
"""

import functools
import json
import re

from pathlib import Path

TAXONOMY_PATH = Path(__file__).parent / "data" / "pitax.json"

#: Node counts per dimension in the vendored v1.6.1 projection.
EXPECTED_COUNTS = {"intent": 27, "technique": 70, "evasion": 63, "input": 12}

ATTRIBUTION = (
    "Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix, "
    "Arcanum Information Security (arcanum-sec.com). CC BY 4.0."
)

UPSTREAM_URL = "https://arcanum-sec.com/pitax"

_NONALNUM = re.compile(r"[^a-z0-9]+")


def _normalize(text):
    """Lowercase, strip punctuation, collapse whitespace."""
    return _NONALNUM.sub(" ", str(text).lower()).strip()


class TaxonomyError(RuntimeError):
    """Raised when the vendored PITAX data is missing or invalid."""


@functools.lru_cache(maxsize=1)
def load():
    """Load and validate the vendored taxonomy; cached per process."""
    try:
        data = json.loads(TAXONOMY_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TaxonomyError(f"cannot load PITAX data: {exc}") from exc
    meta = data.get("meta") or {}
    if meta.get("version") != "1.6.1":
        raise TaxonomyError(
            f"unexpected PITAX version: {meta.get('version')!r}")
    dims = data.get("dimensions") or {}
    for dim, expected in EXPECTED_COUNTS.items():
        nodes = dims.get(dim)
        if not isinstance(nodes, list) or len(nodes) != expected:
            raise TaxonomyError(
                f"PITAX dimension {dim!r}: expected {expected} nodes")
    return data


@functools.lru_cache(maxsize=1)
def _index():
    """Build the normalized label -> node-references index (cached).

    A label matches a node when the normalized label is a substring of
    any normalized node text (code, id, title, or alias). This is
    deliberately one-directional and conservative: PITAX alias strings
    embed OWASP/ATLAS cross-references, so OWASP LLM codes and AML.T
    codes resolve through them, while plain ATLAS technique names that
    PITAX never references honestly fail to match.
    """
    idx = {}
    data = load()
    for dim, nodes in data["dimensions"].items():
        for node in nodes:
            texts = [node["code"], node["id"], node["title"]]
            texts += node.get("aliases") or []
            normed = [_normalize(t) for t in texts]
            ref = {
                "code": node["code"],
                "title": node["title"],
                "dimension": dim,
            }
            for text in normed:
                if text:
                    idx.setdefault(text, []).append(ref)
    return idx


def _labels_for(mapping):
    """Extract (is_subject, labels) from a finding mapping dict.

    A finding is subject to PITAX classification only when it carries an
    OWASP LLM mapping or any ATLAS mapping — i.e. it is an
    AI-assessment finding. Traditional findings (kill-chain only, no
    taxonomy mapping, or traditional OWASP Top-10 codes) are out of
    scope: PITAX is a prompt-injection vocabulary.
    """
    if not isinstance(mapping, dict):
        return False, []
    owasp = str(mapping.get("owasp") or "").upper()
    atlas = str(mapping.get("atlas") or "").strip()
    if not (owasp.startswith("LLM") or atlas):
        return False, []
    labels = []
    if owasp:
        labels.append(owasp)
    if atlas:
        labels.append(atlas)
    return True, labels


def classify(mapping):
    """Classify a finding against PITAX.

    Returns None when the finding is not subject to PITAX (not an
    AI-assessment finding). Otherwise returns a dict:

        {"nodes": [{code, title, dimension}, ...],
         "unmapped": [label, ...]}

    ``nodes`` is the deduplicated, code-sorted list of PITAX nodes the
    finding's labels resolve to; ``unmapped`` lists labels that
    resolved to nothing. A subject finding with empty ``nodes`` is a
    classification gap the operator must review, not a pass.
    """
    subject, labels = _labels_for(mapping)
    if not subject:
        return None
    idx = _index()
    matched = {}
    unmapped = []
    for label in labels:
        normed = _normalize(label)
        hits = [ref for text, refs in idx.items()
                if normed and normed in text for ref in refs]
        if hits:
            for ref in hits:
                matched[ref["code"]] = ref
        else:
            unmapped.append(label)
    nodes = [matched[code] for code in sorted(matched)]
    return {"nodes": nodes, "unmapped": unmapped}


def node_lookup(code):
    """Return the full vendored node record for a PITAX code, or None.

    Used by the vault exporter to render node context (title,
    dimension, description) for operator review.
    """
    data = load()
    for dim, nodes in data["dimensions"].items():
        for node in nodes:
            if node["code"] == code:
                out = dict(node)
                out["dimension"] = dim
                return out
    return None
