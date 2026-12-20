"""Finding-title template mining for engagement triage.

Near-duplicate findings often differ only in variable parts — hosts,
ports, file names, operator names, counts. Triage groups issues by
*template identity* (the title with every variable masked) so one
systemic issue yields one triage record carrying the full blast
radius, instead of one record per parameter value.

Two backends behind one contract — :func:`template_key` returns the
masked template used as the grouping key:

- ``drain3`` (optional, Apache-2.0): log template mining; masks
  variables and clusters structurally similar titles beyond what
  static masking unifies.
- native fallback: deterministic ordered regex masking, always
  available, no third-party dependency.

Masking is used for grouping only. The triage record itself stays
concrete: representative issue text, affected entities, and evidence
all name the actual parameter values, so nothing is lost by the
merge — the merged record simply carries every variant's blast
radius instead of hiding duplicates as separate low-confidence
issues.
"""

from __future__ import annotations

import re
from typing import Any

# Ordered: each mask sees the output of the previous ones. URLs and
# addresses first (their internal structure must not be partially
# masked by later rules), quoted strings and file references before
# bare numbers, numbers last.
_MASKS = (
    # scheme://anything — full URLs collapse to one token
    (re.compile(r"[a-z][a-z0-9+.-]*://\S+"), "<URL>"),
    # IPv4 and IPv6 literals
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){2,7}\b"), "<IP>"),
    # hex and base64 blobs
    (re.compile(r"\b[0-9a-f]{16,}\b"), "<HASH>"),
    (re.compile(r"\b[a-z0-9+/]{24,}={0,2}\b"), "<HASH>"),
    # e-mail addresses (before the dotted-token rule eats them)
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "<EMAIL>"),
    # quoted strings: operator names, injected payloads, keys
    (re.compile(r"'[^']*'|\"[^\"]*\"|`[^`]*`"), "<STR>"),
    # absolute and drive-letter paths, URL path segments
    (re.compile(r"(?:[a-z]:)?[\\/][^\s'\"`<>|]*"), "<PATH>"),
    # dotted tokens: file names, hostnames, package.member references
    (re.compile(r"\b[\w-]+(?:\.[\w-]+)+\b"), "<FILE>"),
    # numbers last: versions, ports, counts, offsets
    (re.compile(r"\b0x[0-9a-f]+\b"), "<NUM>"),
    (re.compile(r"\b\d+\b"), "<NUM>"),
)


def native_template(text: str) -> str:
    """Deterministic masked template: every variable part -> token."""
    masked = text.casefold()
    for pattern, token in _MASKS:
        masked = pattern.sub(token, masked)
    return masked


# Lazy drain3 TemplateMiner; False once the import is known to fail, so
# repeated calls never retry it. Any: drain3 ships no type stubs and is
# an optional runtime dependency, not a project dependency.
_miner: Any = None


def _get_miner():
    """The process-wide drain3 miner, or None when unavailable."""
    global _miner
    if _miner is None:
        try:
            # Optional runtime dependency, deliberately not in
            # pyproject.toml; the except below handles its absence.
            from drain3 import TemplateMiner  # type: ignore
            _miner = TemplateMiner()
        except Exception:  # optional dependency, any import failure
            _miner = False
    if not _miner:
        return None
    return _miner


def template_key(text: str) -> str:
    """Masked template identity of one finding title.

    Routes through the drain3 miner when it is importable (its
    masked+clustered template), falling back to the deterministic
    native mask when drain3 is absent or the miner fails. Never
    raises: triage must not break on the mining backend.
    """
    miner = _get_miner()
    if miner is not None:
        try:
            result = miner.add_message(text)
            template = getattr(result, "template_m", None)
            if template:
                return template.strip().casefold()
        except Exception:  # never let mining break triage
            pass
    return native_template(text)
