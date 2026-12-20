"""P7 acceptance: parity vs matrix, plugin inventory invariants, and
engagement-graph consistency after a real run.

- Parity: every one of upstream AutoRecon's 83 default plugins is
  accounted for — implemented here (directly or renamed), or explicitly
  dispositioned in docs/autorecon-parity-matrix.md. The frozen upstream
  inventory below comes from the P1 audit of upstream commit's
  default-plugins/ (names extracted from each plugin's self.name).
- Invariants: the loaded plugin inventory is well-formed and its matchers
  never fire on unrelated or empty service names.
- Consistency: after a full engine run, every persisted engagement
  artifact is internally consistent — entity ids match their records,
  relationship endpoints exist, the interop snapshot mirrors the
  persisted graph byte-for-byte, vault wikilinks resolve, triage/workflow/
  coverage/followups reference only real graph objects.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from pathlib import Path

import pytest

from airecon.engine import Engine
from airecon.plugins import PortScan, Report, ServiceScan
from airecon.targets import parse_targets

from .mock_server import MockAIServer

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}

MATRIX = Path(__file__).resolve().parent.parent / "docs" \
    / "autorecon-parity-matrix.md"

# Frozen upstream AutoRecon default-plugin inventory from the P1 audit:
# (plugin display name, plugin file slug).
UPSTREAM_PLUGINS = (
    ("Bruteforce FTP", "bruteforce-ftp"),
    ("Bruteforce HTTP", "bruteforce-http"),
    ("Bruteforce RDP", "bruteforce-rdp"),
    ("Bruteforce SMB", "bruteforce-smb"),
    ("Bruteforce SSH", "bruteforce-ssh"),
    ("Known Security", "curl-known-security"),
    ("Curl Robots", "curl-robots"),
    ("Curl", "curl"),
    ("Directory Buster", "dirbuster"),
    ("DNS Reverse Lookup", "dns-reverse-lookup"),
    ("DNS Zone Transfer", "dns-zone-transfer"),
    ("DnsRecon Bruteforce Subdomains", "dnsrecon-subdomain-bruteforce"),
    ("DnsRecon Default Scan", "dnsrecon"),
    ("Enum4Linux", "enum4linux"),
    ("get-arch", "get-arch"),
    ("LDAP Search", "ldap-search"),
    ("lookupsid", "lookup-sid"),
    ("nbtscan", "nbtscan"),
    ("nikto", "nikto"),
    ("Nmap AJP", "nmap-ajp"),
    ("Nmap Cassandra", "nmap-cassandra"),
    ("Nmap CUPS", "nmap-cups"),
    ("Nmap distccd", "nmap-distccd"),
    ("Nmap DNS", "nmap-dns"),
    ("Nmap finger", "nmap-finger"),
    ("Nmap FTP", "nmap-ftp"),
    ("Nmap HTTP", "nmap-http"),
    ("Nmap IMAP", "nmap-imap"),
    ("Nmap IRC", "nmap-irc"),
    ("Nmap Kerberos", "nmap-kerberos"),
    ("Nmap LDAP", "nmap-ldap"),
    ("Nmap MongoDB", "nmap-mongodb"),
    ("Nmap Mountd", "nmap-mountd"),
    ("Nmap MSRPC", "nmap-msrpc"),
    ("Nmap MSSQL", "nmap-mssql"),
    ("Nmap Multicast DNS", "nmap-multicast-dns"),
    ("Nmap MYSQL", "nmap-mysql"),
    ("Nmap NFS", "nmap-nfs"),
    ("Nmap NNTP", "nmap-nntp"),
    ("Nmap NTP", "nmap-ntp"),
    ("Nmap Oracle", "nmap-oracle"),
    ("Nmap POP3", "nmap-pop3"),
    ("Nmap RDP", "nmap-rdp"),
    ("Nmap Redis", "nmap-redis"),
    ("Nmap RMI", "nmap-rmi"),
    ("Nmap Rsync", "nmap-rsync"),
    ("Nmap SIP", "nmap-sip"),
    ("Nmap SMB", "nmap-smb"),
    ("Nmap SMTP", "nmap-smtp"),
    ("Nmap SNMP", "nmap-snmp"),
    ("Nmap SSH", "nmap-ssh"),
    ("Nmap Telnet", "nmap-telnet"),
    ("Nmap TFTP", "nmap-tftp"),
    ("Nmap VNC", "nmap-vnc"),
    ("OneSixtyOne", "onesixtyone"),
    ("Oracle ODAT", "oracle-odat"),
    ("Oracle Patator", "oracle-patator"),
    ("Oracle Scanner", "oracle-scanner"),
    ("Oracle TNScmd", "oracle-tnscmd"),
    ("All TCP Ports", "portscan-all-tcp-ports"),
    ("Guess TCP Ports", "portscan-guess-tcp-ports"),
    ("Top 100 UDP Ports", "portscan-top-100-udp-ports"),
    ("Top TCP Ports", "portscan-top-tcp-ports"),
    ("Redirect Hostname Discovery", "redirect-host-discovery"),
    ("Redis Cli", "redis-cli"),
    ("CherryTree", "reporting-cherrytree"),
    ("Markdown", "reporting-markdown"),
    ("rpcclient", "rpcclient"),
    ("rpcdump", "rpcdump"),
    ("Rsync List Files", "rsync-list-files"),
    ("showmount", "showmount"),
    ("SIPVicious", "sipvicious"),
    ("SMB Vulnerabilities", "smb-vuln"),
    ("SMBClient", "smbclient"),
    ("SMBMap", "smbmap"),
    ("SMTP-User-Enum", "smtp-user-enum"),
    ("SNMPWalk", "snmpwalk"),
    ("SSL Scan", "sslscan"),
    ("Subdomain Enumeration", "subdomain-enumeration"),
    ("Virtual Host Enumeration", "virtual-host-enumeration"),
    ("whatweb", "whatweb"),
    ("WinRM Detection", "winrm-detection"),
    ("WPScan", "wpscan"),
)

# Upstream plugins implemented here under a different (documented) name.
RENAMED = {
    "All TCP Ports": "Port Scan (All TCP Ports)",
    "Top TCP Ports": "Port Scan (Top TCP Ports)",
    "Top 100 UDP Ports": "Port Scan (Top UDP Ports)",
    "Markdown": "Reporting (Markdown)",
}

_WIKILINK = re.compile(r"\[\[([^\[\]|]+)\]\]")


def _loaded_plugins(tmp_path):
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 69
    return engine.plugins


# ------------------------------------------------- parity vs the matrix

def test_upstream_plugin_inventory_fully_dispositioned(tmp_path):
    plugins = _loaded_plugins(tmp_path)
    names = {p.name for p in plugins}
    assert len(names) == 69  # no name collisions
    matrix = MATRIX.read_text(encoding="utf-8").lower()

    unaccounted = []
    for name, slug in UPSTREAM_PLUGINS:
        implemented = (name in names) or (RENAMED.get(name, "") in names)
        dispositioned = (slug in matrix) or (name.lower() in matrix)
        if not (implemented or dispositioned):
            unaccounted.append(f"{name} ({slug})")
    assert not unaccounted, (
        "upstream plugins with neither an implementation nor a matrix "
        "disposition: " + ", ".join(unaccounted))

    # renamed parity plugins really exist; the dropped one really does not
    for ours in RENAMED.values():
        assert ours in names
    assert "CherryTree" not in names


# -------------------------------------------------- inventory invariants

def test_plugin_inventory_invariants(tmp_path):
    plugins = _loaded_plugins(tmp_path)
    assert all(isinstance(p, (PortScan, ServiceScan, Report))
               for p in plugins)
    for p in plugins:
        assert p.name and p.name != "Plugin"
        assert isinstance(p.tags, tuple) and p.tags
        assert all(t for t in p.tags)
        assert isinstance(p.requires, tuple)
        assert all(isinstance(b, str) and b for b in p.requires)
        # registered highlight patterns must be real, anchored-content
        # regexes: none may match the empty string
        for pattern in p.patterns:
            assert pattern.search("") is None, (p.name, pattern.pattern)
        if isinstance(p, ServiceScan):
            # matchers never fire on unrelated or empty service names
            assert p.matches("") is False
            assert p.matches("unknown-service-xyz") is False, p.name
            for regex, _negative in p._matchers:
                assert regex.search("") is None, (p.name, regex.pattern)


# ------------------------------------------- post-run graph consistency

def _load_jsonl(path):
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines()]


def test_engagement_graph_consistency(mock_ai_server, tmp_path, monkeypatch):
    port = mock_ai_server.port

    async def fake_scan(host, ports, **kwargs):
        return [port]

    monkeypatch.setattr("airecon.engine.tcp_connect_scan", fake_scan)
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 69
    asyncio.run(engine.run())

    engagement = results / "_engagement"
    entities = _load_jsonl(engagement / "entities.jsonl")
    relationships = _load_jsonl(engagement / "relationships.jsonl")
    execution = _load_jsonl(engagement / "execution.jsonl")
    snapshot = json.loads(
        (engagement / "interop.json").read_text(encoding="utf-8"))
    triage = json.loads(
        (engagement / "triage.json").read_text(encoding="utf-8"))
    coverage = json.loads(
        (engagement / "coverage.json").read_text(encoding="utf-8"))
    workflow = json.loads(
        (engagement / "workflow.json").read_text(encoding="utf-8"))
    followups = json.loads(
        (engagement / "followups.json").read_text(encoding="utf-8"))

    # ---- entities: ids and wikilinks match their own records
    entity_ids = set()
    wikilinks = set()
    for e in entities:
        assert e["id"] == f"{e['kind']}:{e['key']}"
        assert e["wikilink_id"].startswith(f"airecon-{e['kind']}-")
        entity_ids.add(e["id"])
        wikilinks.add(e["wikilink_id"])

    # ---- relationships: endpoints exist, counts honest
    for r in relationships:
        assert r["source"] in entity_ids, r
        assert r["target"] in entity_ids, r
        assert r["basis"] in ("observed", "inferred")
        assert r["count"] >= 1

    # ---- interop snapshot mirrors the persisted graph exactly
    snap_entities = sorted(
        snapshot["graph"]["entities"], key=lambda r: r["id"])
    assert snap_entities == sorted(entities, key=lambda r: r["id"])
    snap_rels = sorted(
        snapshot["graph"]["relationships"],
        key=lambda r: (r["source"], r["target"], r["type"], r["basis"]))
    assert snap_rels == sorted(
        relationships,
        key=lambda r: (r["source"], r["target"], r["type"], r["basis"]))
    assert snapshot["summary"]["index"]["entities"] == len(entities)
    assert snapshot["summary"]["index"]["relationships"] \
        == len(relationships)
    assert snapshot["triage"] == triage
    assert snapshot["coverage"] == coverage
    assert snapshot["workflow"] == workflow
    assert snapshot["followups"] == followups

    # ---- vault: a note per entity, and every wikilink resolves
    vault = engagement / "vault"
    notes = {p.stem for p in vault.glob("*.md")}
    for wl in wikilinks:
        assert (vault / f"{wl}.md").is_file(), wl
    for note in vault.glob("*.md"):
        for link in _WIKILINK.findall(
                note.read_text(encoding="utf-8")):
            assert link in notes, (note.name, link)

    # ---- triage: affected entities are real graph entities
    for t in triage:
        for eid in t["affected_entities"]:
            assert eid in entity_ids, (t["issue"], eid)
        for wl in t["affected_wikilinks"]:
            assert wl in wikilinks, (t["issue"], wl)

    # ---- workflow: DAG references only real nodes and targets
    node_ids = {n["id"] for n in workflow["nodes"]}
    addresses = {t.address for t in targets} | {"engagement"}
    for n in workflow["nodes"]:
        assert n["id"].startswith("wf-")
        assert n["target"] in addresses
        for dep in n["depends_on"]:
            assert dep in node_ids, (n["id"], dep)

    # ---- follow-ups: reference real workflow nodes / triage issues
    issues = {t["issue"] for t in triage}
    for fu in followups:
        assert fu["id"].startswith("fu-")
        if fu["kind"] == "complete-coverage":
            for ref in fu["references"]:
                assert ref in node_ids, (fu["id"], ref)
        else:
            assert fu["kind"] == "verify-finding"
            assert fu["detail"] in issues, fu["id"]

    # ---- coverage: accounting matches the execution history
    assert coverage["totals"]["executions"] == dict(
        Counter(row["status"] for row in execution))
    per_target = {r["address"]: r for r in coverage["targets"]}
    assert set(per_target) <= addresses
    for address, rec in per_target.items():
        assert rec["executions"] == dict(
            Counter(row["status"] for row in execution
                    if row["target"] == address))

    # ---- execution history: only real targets and identified services
    for row in execution:
        assert row["target"] in addresses
        if row["service"] is not None:
            host, _, svc_port = row["service"].rpartition(":")
            assert any(
                e["kind"] == "service"
                and e["key"].startswith(f"{row['target']}:")
                and e["key"].endswith(f"/{svc_port}")
                for e in entities), row
