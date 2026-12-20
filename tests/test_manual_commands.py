"""Upstream manual-command parity: the 13 ported manual-only plugins,
placeholder resolution, and the _manual_commands.txt file format."""

from __future__ import annotations

import asyncio

from airecon.engine import Engine
from airecon.targets import Service, Target, parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

# Service names mirror upstream nmap service identifiers so the ported
# matchers fire exactly as they would against a real nmap result.
FORCED = {
    ("tcp", 2121): "ftp",
    ("tcp", 2122): "ssh",
    ("tcp", 2123): "http",
    ("tcp", 445): "microsoft-ds",
    ("tcp", 139): "netbios",
    ("tcp", 2125): "oracle",
    ("tcp", 2126): "domain",
    ("tcp", 2127): "ldap",
    ("tcp", 2128): "msrpc",
    ("tcp", 2129): "sip",
    ("tcp", 2130): "ms-wbt-server",
    ("tcp", 2131): "nacn_http",
    ("tcp", 2132): "unknown-service",
}


def _run_engine(tmp_path, forced=None, config=None):
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    # only_plugins selects no runnable plugin, so no scan tasks are queued
    # (fast, no network); the manual pass still fires for every loaded
    # plugin regardless of selection, which is upstream semantics.
    engine = Engine(targets, config=config or CONFIG,
                    force_services=forced or FORCED,
                    only_plugins=["nonexistent"])
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    return (tmp_path / "results" / "127.0.0.1" / "scans"
            / "_manual_commands.txt").read_text(encoding="utf-8")


def test_manual_commands_upstream_format_and_resolution(tmp_path):
    manual = _run_engine(tmp_path)
    # upstream heading format: [*] <service> on <protocol>/<port>
    assert "[*] ftp on tcp/2121" in manual
    assert "[*] http on tcp/2123" in manual
    assert "[*] microsoft-ds on tcp/445" in manual
    assert "[*] netbios on tcp/139" in manual
    assert "[*] oracle on tcp/2125" in manual
    # upstream description lines
    assert "\t[-] Bruteforce logins:" in manual
    assert "\t[-] RPC Client:" in manual
    # every placeholder resolved against the real target
    for placeholder in ("{address}", "{addressv6}", "{port}",
                        "{protocol}", "{scandir}", "{http_scheme}"):
        assert placeholder not in manual
    # ported tool commands with resolved address/port
    assert "ftp://127.0.0.1" in manual
    assert "ssh://127.0.0.1" in manual
    assert "crackmapexec smb 127.0.0.1 --port=445" in manual
    assert "impacket-lookupsid" in manual
    assert "python odat.py tnscmd -s 127.0.0.1 -p 2125" in manual
    assert ("patator oracle_login host=127.0.0.1 port=2125"
            in manual)
    assert 'rpcclient -p 2128 -U "" 127.0.0.1' in manual
    assert "svwar -D -m INVITE -p 2129 127.0.0.1" in manual
    assert "ldapsearch" in manual
    assert "dnsrecon -n 127.0.0.1 -d <DOMAIN-NAME>" in manual
    assert "wpscan --url http://127.0.0.1:2123/" in manual
    assert "http-get://127.0.0.1/path/to/auth/area" in manual
    # output files land in the per-service scan dir (upstream {scandir})
    assert "tcp_2123_http_wpscan.txt" in manual
    # default upstream wordlist paths are used when no globals are set
    assert "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" in manual


def test_manual_commands_negative_and_unknown_services_get_nothing(tmp_path):
    manual = _run_engine(tmp_path)
    # negative matcher excludes nacn_http from http plugins
    assert "[*] nacn_http on tcp/2131" not in manual
    assert "hydra" not in manual.split("[*] nacn_http")[1].split("[*]")[0] \
        if "[*] nacn_http" in manual else True
    # unmatched service names produce no commands at all
    assert "[*] unknown-service on tcp/2132" not in manual


def test_manual_commands_wordlist_globals_flow_through(tmp_path):
    config = {
        "engine": CONFIG["engine"],
        "report": {"include_evidence": False},
        "globals": {
            "username_wordlist": "/custom/users.txt",
            "password_wordlist": "/custom/pass.txt",
        },
    }
    manual = _run_engine(tmp_path, config=config)
    assert '"/custom/users.txt"' in manual
    assert '"/custom/pass.txt"' in manual
    assert "/usr/share/seclists/Usernames/top-usernames-shortlist.txt" \
        not in manual


def test_wpscan_api_token_option_flows_through(tmp_path):
    config = {
        "engine": CONFIG["engine"],
        "report": {"include_evidence": False},
        "plugins": {"wpscan": {"api-token": "deadbeefcafe"}},
    }
    manual = _run_engine(tmp_path, config=config)
    assert " --api-token deadbeefcafe" in manual


def test_manual_only_plugins_are_never_executed(tmp_path):
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config=CONFIG, force_services=FORCED,
                    only_plugins=["nonexistent"])
    engine.load_plugins()
    asyncio.run(engine.run())
    tdir = tmp_path / "results" / "127.0.0.1"
    commands = (tdir / "scans" / "_commands.log").read_text(encoding="utf-8")
    for name in ("Bruteforce FTP", "Bruteforce SSH", "Bruteforce HTTP",
                 "WPScan", "rpcclient", "Oracle ODAT"):
        assert name not in commands


def test_sipvicious_skips_ipv6_targets(tmp_path):
    import sys
    from importlib import util as importlib_util
    from pathlib import Path

    plugin_path = (Path(__file__).resolve().parent.parent
                   / "airecon" / "default-plugins" / "sipvicious.py")
    spec = importlib_util.spec_from_file_location("airecon_sipvicious_test",
                                                 plugin_path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load plugin file: {plugin_path}")
    loader = spec.loader
    mod = importlib_util.module_from_spec(spec)
    sys.modules["airecon_sipvicious_test"] = mod
    loader.exec_module(mod)

    v6 = Service(Target("::1", results_dir=str(tmp_path)), "tcp", 5060, "sip")
    mod.SIPVicious().manual(v6, False)
    assert v6.manual_commands == {}  # IPv6: svwar skipped

    v4 = Service(Target("127.0.0.1", results_dir=str(tmp_path)),
                 "tcp", 5060, "sip")
    mod.SIPVicious().manual(v4, False)
    commands = [c for cmds in v4.manual_commands.values() for c in cmds]
    assert any("svwar -D -m INVITE -p 5060 127.0.0.1" in c for c in commands)
