"""Configuration loading: built-in defaults overridden by a user TOML file."""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

DEFAULTS = {
    "engine": {
        "concurrency": 40,          # concurrent plugin runs
        "scan_concurrency": 500,    # concurrent port probes
        "connect_timeout": 2.5,     # TCP connect timeout (seconds)
        "http_timeout": 15.0,       # plugin HTTP timeout (seconds)
        "timeout": 600.0,           # per-plugin-scan timeout (seconds)
        "target_timeout": 0.0,      # per-target cap; 0 disables the cap
        "request_budget": 1000,     # per-target cap on core-issued HTTP
                                    # requests; 0 disables the cap
    },
    "portscan": {
        "top_tcp_extra": [],        # extra ports appended to the top-ports list
    },
    "report": {
        "include_evidence": True,
    },
    "net": {
        # SOCKS/HTTP proxy URL routing ALL recon traffic (TCP connect
        # scan + HTTP plugins) through a pivot so AIRecon can reach an
        # internal segment unprivileged (ligolo/chisel/ssh -D, or the
        # osai_agent reverse-bridge LocalSocksRelay on 127.0.0.1:1085).
        # Empty = direct. Accepts socks5h://, socks5://, socks4://, http://.
        "proxy": "",
        # A pivot tunnel/bridge has only a few workers; the full 500-way
        # connect scan would saturate it and drop ports. While proxying,
        # scan concurrency is capped to this.
        "proxy_concurrency": 24,
    },
}


def _deep_merge(base, override):
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _toml_load(path):
    if sys.version_info >= (3, 11):
        import tomllib
        with open(path, "rb") as f:
            return tomllib.load(f)
    else:
        import tomli
        with open(path, "rb") as f:
            return tomli.load(f)


def user_config_path():
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "airecon" / "config.toml"


def load_config(path=None):
    """Return the effective config: defaults merged with user overrides."""
    cfg = copy.deepcopy(DEFAULTS)
    for p in (user_config_path(), path):
        if p is None:
            continue
        p = Path(p)
        if p.is_file():
            try:
                cfg = _deep_merge(cfg, _toml_load(p))
            except Exception as e:
                import logging
                logging.getLogger("airecon").warning("Failed to load config %s: %s", p, e)
    return cfg
