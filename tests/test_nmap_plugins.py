"""Tests for the 35 ported upstream nmap-* script plugins.

Covers the declarative port layer in airecon/nmap_plugins.py: plugin
inventory, upstream matcher semantics, command construction (unit-tested
without nmap installed), manual-command suggestions including the IPv4
gate, the engine's missing-binary skip, and the execution path that
captures nmap output for pattern extraction.
"""

from __future__ import annotations

import asyncio
import json
import shutil

import pytest

from airecon.adapters import ToolAdapter
from airecon.engine import Engine
from airecon.plugins import ServiceScan
from airecon.scope import Scope
from airecon.targets import Service, parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

# The 35 upstream nmap-* plugin names, verbatim.
NMAP_NAMES = [
    "Nmap AJP", "Nmap CUPS", "Nmap Cassandra", "Nmap DNS", "Nmap FTP",
    "Nmap HTTP", "Nmap IMAP", "Nmap IRC", "Nmap Kerberos", "Nmap LDAP",
    "Nmap MSRPC", "Nmap MSSQL", "Nmap MYSQL", "Nmap MongoDB",
    "Nmap Mountd", "Nmap Multicast DNS", "Nmap NFS", "Nmap NNTP",
    "Nmap NTP", "Nmap Oracle", "Nmap POP3", "Nmap RDP", "Nmap RMI",
    "Nmap Redis", "Nmap Rsync", "Nmap SIP", "Nmap SMB", "Nmap SMTP",
    "Nmap SNMP", "Nmap SSH", "Nmap TFTP", "Nmap Telnet", "Nmap VNC",
    "Nmap distccd", "Nmap finger",
]


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("nmap-plugins")
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(root / "results"))
    engine = Engine(targets, config=CONFIG)
    assert engine.load_plugins() == 70
    return engine


def _nmap(loaded):
    return {p.name: p for p in loaded.plugins
            if p.name.startswith("Nmap")}


def _service(tmp_path, service_name, port, protocol="tcp",
             address="127.0.0.1"):
    target = parse_targets([address],
                           results_dir=str(tmp_path / "results"))[0]
    # Mirror the engine's invocation-authorizes-targets rule so the
    # spawn choke point's scope layer is satisfiable in tests.
    target.authorized_scope = Scope([address])
    return Service(target, protocol, port, service_name)


# ------------------------------------------------------------- inventory

def test_inventory_and_binary_requirements(loaded):
    nmap = _nmap(loaded)
    assert len(nmap) == 35
    assert sorted(nmap) == sorted(NMAP_NAMES)
    # every nmap plugin declares the binary it needs; the engine's
    # missing-binary gate is what keeps them from running without nmap
    assert all(p.requires == ("nmap",) for p in nmap.values())
    assert all(isinstance(p, ServiceScan) for p in nmap.values())
    others = [p for p in loaded.plugins if not p.name.startswith("Nmap")]
    # Non-nmap plugins are either native (no binary) or ToolAdapter
    # subclasses whose requires is exactly their declared tool.
    for p in others:
        if p.requires:
            assert isinstance(p, ToolAdapter)
            assert p.requires == (p.tool,)


# -------------------------------------------------------------- matchers

def test_upstream_matcher_semantics(loaded):
    nmap = _nmap(loaded)
    assert nmap["Nmap HTTP"].matches("http")
    assert not nmap["Nmap HTTP"].matches("nacn_http")  # upstream negative
    assert not nmap["Nmap FTP"].matches("http")
    assert nmap["Nmap SMB"].matches("microsoft-ds")
    assert nmap["Nmap MSRPC"].matches("rpcbind")
    assert nmap["Nmap Kerberos"].matches("kpasswd")
    assert nmap["Nmap RDP"].matches("ms-wbt-server")
    assert nmap["Nmap Redis"].matches("redis")
    assert not nmap["Nmap Redis"].matches("redis-proxy")  # ^redis$


# ----------------------------------------------------- command building

def test_standard_command_shape(tmp_path, loaded):
    p = _nmap(loaded)["Nmap FTP"]
    svc = _service(tmp_path, "ftp", 21)
    argv = p.build_command(svc)
    assert argv[:4] == ["nmap", "-sV", "-p", "21"]
    assert argv[4:6] == [
        "--script",
        ("banner,(ftp* or ssl*) and not (brute or broadcast or dos or "
         "external or fuzzer)"),
    ]
    assert argv[argv.index("-oN") + 1] == \
        str(svc.scan_dir / "tcp_21_ftp_nmap.txt")
    assert argv[argv.index("-oX") + 1] == \
        str(svc.scan_dir / "xml" / "tcp_21_ftp_nmap.xml")
    assert argv[-1] == "127.0.0.1"


def test_nmap_extra_global_is_shlex_split(tmp_path, loaded):
    p = _nmap(loaded)["Nmap FTP"]
    p._globals = {"nmap_extra": "--min-rate 500 --reason"}
    try:
        argv = p.build_command(_service(tmp_path, "ftp", 21))
        assert argv[1:5] == ["--min-rate", "500", "--reason", "-sV"]
    finally:
        p._globals = {}


def test_http_scheme_resolution_and_patterns(tmp_path, loaded):
    p = _nmap(loaded)["Nmap HTTP"]
    svc = _service(tmp_path, "https", 443)
    argv = p.build_command(svc)
    # upstream outfile token resolves {http_scheme} per service
    assert str(svc.scan_dir / "tcp_443_https_nmap.txt") in argv
    assert str(svc.scan_dir / "xml" / "tcp_443_https_nmap.xml") in argv
    # upstream adds http-slowloris* to the script exclusion list
    assert any("http-slowloris*" in a for a in argv)
    # the two upstream extraction patterns are registered
    assert len(p.patterns) == 2


def test_kerberos_conditional_script_args(tmp_path, loaded):
    p = _nmap(loaded)["Nmap Kerberos"]
    svc = _service(tmp_path, "kerberos", 88)
    argv = p.build_command(svc)
    assert "--script-args" not in argv  # no realm/userdb without globals
    p._globals = {"domain": "corp.local",
                  "username-wordlist": "wordlists/users.txt"}
    try:
        argv = p.build_command(svc)
        i = argv.index("--script-args")
        assert argv[i + 1] == ("krb5-enum-users.realm=corp.local,"
                               "userdb=wordlists/users.txt")
    finally:
        p._globals = {}


def test_script_args_resolve_port_and_values(tmp_path, loaded):
    nmap = _nmap(loaded)
    mssql = nmap["Nmap MSSQL"].build_command(
        _service(tmp_path, "mssql", 1433))
    i = mssql.index("--script-args")
    assert mssql[i + 1] == ("mssql.instance-port=1433,"
                           "mssql.username=sa,mssql.password=sa")
    assert str(_service(tmp_path, "mssql", 1433).scan_dir
               / "tcp_1433_mssql_nmap.txt") in mssql
    vnc = nmap["Nmap VNC"].build_command(_service(tmp_path, "vnc", 5900))
    assert vnc[vnc.index("--script-args") + 1] == "unsafe=1"
    distccd = nmap["Nmap distccd"].build_command(
        _service(tmp_path, "distccd", 3632))
    assert (distccd[distccd.index("--script-args") + 1]
            == "distcc-cve2004-2687.cmd=id")


def test_irc_upstream_argument_order(tmp_path, loaded):
    p = _nmap(loaded)["Nmap IRC"]
    svc = _service(tmp_path, "irc", 6667)
    argv = p.build_command(svc)
    assert argv[:2] == ["nmap", "-sV"]
    assert argv[2:4] == [
        "--script",
        "irc-botnet-channels,irc-info,irc-unrealircd-backdoor",
    ]
    # upstream passes -p AFTER the output file arguments
    assert argv.index("-p") > argv.index("-oX")
    assert argv[argv.index("-p") + 1] == "6667"
    assert str(svc.scan_dir / "tcp_6667_irc_nmap.txt") in argv
    assert argv[-1] == "127.0.0.1"


def test_upstream_inconsistent_outfile_tokens(tmp_path, loaded):
    nmap = _nmap(loaded)
    telnet = nmap["Nmap Telnet"].build_command(
        _service(tmp_path, "telnet", 23))
    assert str(_service(tmp_path, "telnet", 23).scan_dir
               / "tcp_23_telnet-nmap.txt") in telnet
    assert str(_service(tmp_path, "telnet", 23).scan_dir / "xml"
               / "tcp_23_telnet_nmap.xml") in telnet
    tftp = nmap["Nmap TFTP"].build_command(
        _service(tmp_path, "tftp", 69, protocol="udp"))
    assert str(_service(tmp_path, "tftp", 69, protocol="udp").scan_dir
               / "udp_69_tftp-nmap.txt") in tftp
    assert str(_service(tmp_path, "tftp", 69, protocol="udp").scan_dir
               / "xml" / "udp_69_tftp_nmap.xml") in tftp
    snmp = nmap["Nmap SNMP"].build_command(
        _service(tmp_path, "snmp", 161, protocol="udp"))
    assert str(_service(tmp_path, "snmp", 161, protocol="udp").scan_dir
               / "udp_161_snmp-nmap.txt") in snmp
    assert str(_service(tmp_path, "snmp", 161, protocol="udp").scan_dir
               / "xml" / "udp_161_snmp-nmap.xml") in snmp


def test_no_unresolved_placeholders_in_any_command(tmp_path, loaded):
    svc = _service(tmp_path, "https", 443)
    for name, p in _nmap(loaded).items():
        argv = p.build_command(svc)
        assert all("{" not in a for a in argv), name
        assert argv[0] == "nmap"


# ------------------------------------------------- manual suggestions

def test_sqsh_manual_commands_are_ipv4_only(tmp_path, loaded):
    nmap = _nmap(loaded)
    t4 = parse_targets(["127.0.0.1"],
                       results_dir=str(tmp_path / "results"))[0]
    t6 = parse_targets(["::1"],
                       results_dir=str(tmp_path / "results"))[0]
    assert (t4.ipversion, t6.ipversion) == ("IPv4", "IPv6")
    s4 = Service(t4, "tcp", 1433, "mssql")
    nmap["Nmap MSSQL"].manual(s4, False)
    assert s4.manual_commands["(sqsh) interactive database shell:"] == [
        "sqsh -U <username> -P <password> -S 127.0.0.1:1433"]
    s6 = Service(t6, "tcp", 3306, "mysql")
    nmap["Nmap MYSQL"].manual(s6, False)  # IPv6 target: upstream gate
    assert not s6.manual_commands


def test_oracle_manual_command_fully_resolved(tmp_path, loaded):
    p = _nmap(loaded)["Nmap Oracle"]
    svc = _service(tmp_path, "oracle", 1521)
    p._globals = {"nmap_extra": "--min-rate 500"}
    try:
        p.manual(svc, False)
        (cmd,) = svc.manual_commands["Brute-force SIDs using Nmap:"]
        assert cmd.startswith("nmap --min-rate 500 -sV -p 1521")
        assert "oracle-sid-brute" in cmd
        assert str(svc.scan_dir) in cmd
        assert "{" not in cmd
        assert cmd.endswith("127.0.0.1")
    finally:
        p._globals = {}


# ------------------------------------------------------ engine gating

def test_engine_skips_nmap_plugins_when_binary_missing(
        tmp_path, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: None if b == "nmap" else real_which(b))
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(targets, config=CONFIG,
                    force_services={("tcp", 8080): "http"},
                    only_plugins=["Nmap HTTP"])
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    records = [
        json.loads(line)
        for line in (results / "_engagement" / "execution.jsonl")
        .read_text(encoding="utf-8").splitlines()
    ]
    skipped = [r for r in records if r["plugin"] == "Nmap HTTP"]
    assert skipped, records
    assert all(r["status"] == "skipped" for r in skipped)
    assert skipped[0]["summary"] == "missing binary: nmap"
    assert skipped[0]["service"] == "127.0.0.1:8080"
    # nothing was executed: no ok/failed record for the plugin
    assert not [r for r in records
                if r["plugin"] == "Nmap HTTP"
                and r["status"] != "skipped"]


# ------------------------------------------------------ execution path

def test_run_captures_output_for_pattern_extraction(
        tmp_path, monkeypatch, loaded, fake_containment):
    p = _nmap(loaded)["Nmap HTTP"]
    svc = _service(tmp_path, "https", 443)
    seen_argv = []

    class FakeProc:
        returncode = 0

        async def communicate(self):
            return (b"Server: nginx/1.25\nWebDAV is ENABLED\n", None)

    async def fake_exec(*args, **kwargs):
        seen_argv.extend(args)
        return FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    rc = asyncio.run(p.run(svc))
    assert rc == 0
    # the exact upstream command (scheme-resolved outfile) was executed
    assert str(svc.scan_dir / "tcp_443_https_nmap.txt") in seen_argv
    # the command is logged for the per-target _commands.log
    assert any("Nmap HTTP" in l and "nmap" in l
               for l in svc.target.log_lines)
    # stdout is captured for pattern extraction
    corpus = "\n".join(svc.target.captured_text)
    assert "Server: nginx/1.25" in corpus
    assert "WebDAV is ENABLED" in corpus
    # and the registered patterns turn it into findings
    loaded._extract_patterns(svc.target)
    assert any("Nmap HTTP" in f.title for f in svc.target.findings)


# ------------------------------------------- pivot (SOCKS) nmap via proxychains

def test_proxychains_conf_parsing(tmp_path, loaded):
    if not shutil.which("proxychains4"):
        pytest.skip("proxychains4 not installed")
    p = _nmap(loaded)["Nmap SMB"]
    svc = _service(tmp_path, "microsoft-ds", 445)
    conf = type(p)._proxychains_conf(svc.target, "socks5://127.0.0.1:1085")
    assert conf is not None
    text = conf.read_text()
    assert "[ProxyList]" in text
    assert "socks5 127.0.0.1 1085" in text
    # socks4 and http schemes map through
    assert "socks4 10.0.0.1 9050" in type(p)._proxychains_conf(
        svc.target, "socks4://10.0.0.1:9050").read_text()
    # unparseable proxy -> None
    assert type(p)._proxychains_conf(svc.target, "not a proxy") is None


def test_proxied_nmap_uses_proxychains_connect_scan(tmp_path, loaded, monkeypatch):
    """Over a pivot, the nmap plugin runs via proxychains4 in connect-scan
    mode (restoring AutoRecon-style enum on internal targets) rather than
    skipping — and throttles parallelism for the limited-worker bridge."""
    if not shutil.which("proxychains4"):
        pytest.skip("proxychains4 not installed")
    p = _nmap(loaded)["Nmap SMB"]
    svc = _service(tmp_path, "microsoft-ds", 445)
    captured = {}

    class FakeProc:
        returncode = 0
        async def communicate(self):
            return (b"nmap done", b"")

    async def fake_exec(*argv, **kw):
        captured["argv"] = list(argv)
        return FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    p._globals = {"net_proxy": "socks5://127.0.0.1:1085"}
    try:
        rc = asyncio.run(p.run(svc))
    finally:
        p._globals = {}

    assert rc == 0
    argv = captured["argv"]
    assert argv[0] == "proxychains4"
    assert "nmap" in argv
    assert "-sT" in argv and "-Pn" in argv        # unprivileged connect scan
    assert "--max-parallelism" in argv            # bridge-friendly throttle
    assert argv[-1] == "127.0.0.1"                 # target host preserved
