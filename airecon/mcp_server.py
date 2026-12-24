"""AIRecon MCP server — exposes AIRecon as a structured tool for agent harnesses.

An agent shouldn't hand-craft `airecon --socks ...` shell lines and parse the
output tree. This server gives it one typed tool, `airecon_scan`, that runs
AIRecon unprivileged (optionally through a pivot proxy) and returns a compact
JSON digest: the AI/MCP/A2A/RAG/LLM attack surface, services, and findings —
plus the full artifact path. Mount it alongside the skill-router in .mcp.json.

Run:  python -m airecon.mcp_server   (stdio transport)
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("airecon")
AIRECON = str(Path(sys.executable).parent / "airecon")   # same venv's entrypoint


def _digest(outdir: str) -> dict:
    """Condense an AIRecon output tree into a small, agent-friendly summary."""
    out = Path(outdir)
    summary, hosts = {}, {}
    interop = out / "_engagement" / "interop.json"
    if interop.exists():
        try:
            summary = json.loads(interop.read_text()).get("summary", {}) or {}
        except Exception:
            pass
    findings = []
    for fj in out.glob("*/findings.json"):
        addr = fj.parent.name
        try:
            data = json.loads(fj.read_text())
        except Exception:
            continue
        items = data if isinstance(data, list) else (data.get("findings", []) or [])
        hosts.setdefault(addr, 0)
        for f in items:
            if not isinstance(f, dict):
                continue
            hosts[addr] += 1
            findings.append({
                "host": addr,
                "title": f.get("title") or f.get("name") or "",
                "severity": f.get("severity") or f.get("sev") or "",
                "endpoint": f.get("endpoint") or f.get("url") or f.get("path") or "",
            })
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
    findings.sort(key=lambda x: sev_order.get(str(x["severity"]).lower(), 5))
    return {"summary": summary, "hosts": hosts, "findings": findings[:120]}


@mcp.tool()
def airecon_scan(targets: str, proxy: str = "", tags: str = "",
                 only_plugins: str = "", timeout: int = 900) -> str:
    """Run AIRecon AI-attack-surface recon against one or more targets.

    Args:
        targets: space/comma-separated IPs/CIDRs/hostnames (authorized scope only).
        proxy: SOCKS/HTTP proxy URL for internal pivots, e.g.
            "socks5h://127.0.0.1:1080" (chisel/ssh -D/reverse-bridge). OMIT for a
            ligolo tun (transparent routing). Runs unprivileged either way.
        tags: optional AIRecon tag selector (e.g. "ai", or "" for default set).
        only_plugins: optional comma-separated plugin names to run only those.
        timeout: per-run wall-clock seconds.

    Returns JSON: {summary, hosts:{ip:nfindings}, findings:[{host,title,severity,
    endpoint}], output_dir, exit_code, proxy_warning?}. Finds LLM chat/RAG APIs,
    MCP tool servers, A2A agent cards, inference servers and model-config leaks
    that curl/nmap miss. Full artifacts (report.md, findings.json, evidence
    graph) are under output_dir.
    """
    tlist = [t for t in re.split(r"[\s,]+", targets.strip()) if t]
    if not tlist:
        return json.dumps({"error": "no targets given"})
    out = tempfile.mkdtemp(prefix="airecon_mcp_")
    argv = [AIRECON, *tlist, "-o", out, "--timeout", str(int(timeout))]
    if proxy:
        argv += ["--proxy", proxy]
    if tags:
        argv += ["--tags", tags]
    if only_plugins:
        argv += ["--only-plugins", only_plugins]
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 90)
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "airecon timed out", "output_dir": out})
    res = _digest(out)
    res["output_dir"] = out
    res["exit_code"] = p.returncode
    tail = (p.stderr or "") + (p.stdout or "")
    if "UNRELIABLE" in tail or "preflight FAILED" in tail:
        res["proxy_warning"] = ("proxy appears down/unstable — results unreliable; "
                                "check the pivot and re-run")
    return json.dumps(res, indent=1)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
