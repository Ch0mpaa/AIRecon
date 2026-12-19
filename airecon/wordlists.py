"""Access to packaged wordlists."""

from __future__ import annotations

from pathlib import Path

WORDLIST_DIR = Path(__file__).parent / "wordlists"


def load_wordlist(name):
    """Return the non-comment lines of a packaged wordlist as a list."""
    path = WORDLIST_DIR / name
    if not path.is_file():
        raise FileNotFoundError(f"Wordlist not found: {path}")
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.append(line)
    return entries
