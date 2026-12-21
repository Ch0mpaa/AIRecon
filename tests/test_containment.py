"""Tests for the OS-enforced network containment layer (audit D-03).

Two tiers:

* Everywhere-runnable unit tests: the platform gate is honest, and the
  lifecycle fails closed (no scope, unsupported platform, failed setup
  — no external process, ever).
* Real-path tests (skipped unless the host supports containment):
  approved connectivity round-trips through the relay, a raw socket
  that ignores proxy settings is blocked when out of scope, failed
  setup leaves no OS residue, and stale resources are swept without
  touching live ones.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
import sys
import threading

import pytest

from airecon import containment
from airecon.engine import Engine
from airecon.scope import Scope, ScopeError
from airecon.targets import parse_targets

CONFIG = {
    "engine": {"concurrency": 8, "connect_timeout": 1.0,
               "http_timeout": 5.0},
    "report": {"include_evidence": False},
}

_supported = containment.platform_support()[0]

requires_containment = pytest.mark.skipif(
    not _supported,
    reason="requires a supported Linux containment platform "
           "(root, ip, nftables)")


# ---------------------------------------------------------- helpers

def _scoped_target(tmp_path, address="127.0.0.1"):
    target = parse_targets(
        [address], results_dir=str(tmp_path / "results"))[0]
    target.authorized_scope = Scope([address])
    return target


def _residue():
    """Every containment-named resource the OS still knows about."""
    found = []
    out = subprocess.run(["ip", "netns", "list"],
                         capture_output=True, text=True, check=False).stdout
    found += [line.split()[0] for line in out.splitlines()
              if line.strip().startswith(containment.PREFIX)]
    out = subprocess.run(["ip", "-o", "link", "show"],
                         capture_output=True, text=True, check=False).stdout
    found += [line for line in out.splitlines() if "vh-" in line]
    out = subprocess.run(["nft", "list", "tables"],
                         capture_output=True, text=True, check=False).stdout
    found += [line.strip() for line in out.splitlines()
              if containment.PREFIX in line]
    return found


def _netns_names():
    out = subprocess.run(["ip", "netns", "list"],
                         capture_output=True, text=True, check=False).stdout
    return [line.split()[0] for line in out.splitlines() if line.strip()]


class _HostServer(threading.Thread):
    """One-shot TCP server on the host loopback: reads a line, replies."""

    def __init__(self, reply):
        super().__init__(daemon=True)
        self._reply = reply
        self.received = None
        self._sock = None
        self.port = None
        self.ready = threading.Event()

    def run(self):
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self.ready.set()
        conn, _ = self._sock.accept()
        with conn:
            self.received = conn.recv(1024)
            conn.sendall(self._reply)
        self._sock.close()

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass


# ------------------------------------------- everywhere-runnable

def test_platform_support_reports_an_honest_reason():
    """Whatever the host, the verdict comes with the full truth."""
    supported, reason = containment.platform_support()
    if supported:
        assert reason == ""
    else:
        assert reason


def test_no_scope_fails_closed(tmp_path):
    """A target without a bound scope never gets containment."""
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    with pytest.raises(ScopeError) as excinfo:
        asyncio.run(target.network_containment())
    assert "no authorized engagement scope" in str(excinfo.value)
    assert "refusing to launch external tools" in str(excinfo.value)
    assert target._network_containment is None


def test_unsupported_platform_fails_closed(tmp_path, monkeypatch):
    """An unsupported platform is a hard stop, honestly reported."""
    monkeypatch.setattr(containment, "platform_support",
                        lambda: (False, "unit-test reason"))
    target = _scoped_target(tmp_path)
    try:
        with pytest.raises(containment.ContainmentError) as excinfo:
            asyncio.run(target.network_containment())
        assert "OS-level network containment is unavailable" \
            in str(excinfo.value)
        assert "unit-test reason" in str(excinfo.value)
        assert target._network_containment is None
        assert any("fails closed" in line
                   for line in target.error_lines)
    finally:
        target.stop_egress_guard()


@pytest.mark.skipif(_supported,
                   reason="gate only fires on unsupported platforms")
def test_engine_disables_external_tools_on_unsupported_platform(
        tmp_path, monkeypatch):
    """With the binary present but containment unavailable, the engine
    records honest skip rows instead of launching uncontained tools."""
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which",
        lambda b: "/fake/nmap" if b == "nmap" else real_which(b))
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(results))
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
    assert skipped[0]["summary"].startswith("external tools disabled:")
    assert skipped[0]["service"] == "127.0.0.1:8080"
    # nothing was executed: no ok/failed record for the plugin
    assert not [r for r in records
                if r["plugin"] == "Nmap HTTP"
                and r["status"] != "skipped"]
    # the target log states the platform verdict up front
    assert any("external tools disabled on this platform" in line
               for line in targets[0].log_lines)


# ----------------------------------------------- real containment

@requires_containment
def test_in_scope_connection_round_trips_through_the_relay(tmp_path):
    """S1: approved connectivity works. A contained process reaching an
    in-scope destination is carried through worker → relay → host."""
    server = _HostServer(b"RELAY-OK\n")
    server.start()
    server.ready.wait(5)
    target = _scoped_target(tmp_path)
    client = (
        "import socket, sys\n"
        "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])),"
        " timeout=15)\n"
        "s.sendall(b'ping-from-contained-process\\n')\n"
        "print(s.recv(1024).decode(errors='replace'))\n"
    )

    async def scenario():
        c = await target.network_containment()
        try:
            proc = await asyncio.create_subprocess_exec(
                *c.wrap_argv([sys.executable, "-c", client,
                              str(server.port)]),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 60)
        finally:
            await target.stop_network_containment()
        return c, out, err

    try:
        c, out, err = asyncio.run(scenario())
        assert b"RELAY-OK" in out, (out, err)
        assert server.received == b"ping-from-contained-process\n"
        assert c.refusals == []
    finally:
        target.stop_egress_guard()
        server.close()
    assert _residue() == []


@requires_containment
def test_raw_socket_out_of_scope_is_blocked(tmp_path):
    """S3: the decisive D-03 fixture. A raw socket that ignores every
    proxy setting cannot reach an out-of-scope destination; the attempt
    is refused and surfaced."""
    target = _scoped_target(tmp_path)  # scope covers 127.0.0.1 only
    client = (
        "import socket\n"
        "s = socket.create_connection(('127.0.0.2', 9), timeout=15)\n"
        "try:\n"
        "    s.sendall(b'hello\\n')\n"
        "    data = s.recv(1024)\n"
        "except OSError:\n"
        "    data = b''\n"
        "print('BLOCKED' if not data else 'LEAKED:' +"
        " data.decode(errors='replace'))\n"
    )

    async def scenario():
        c = await target.network_containment()
        try:
            proc = await asyncio.create_subprocess_exec(
                *c.wrap_argv([sys.executable, "-c", client]),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 60)
        finally:
            await target.stop_network_containment()
        return c, out, err

    try:
        c, out, err = asyncio.run(scenario())
        assert b"BLOCKED" in out, (out, err)
        assert b"LEAKED" not in out
        assert "127.0.0.2:9" in c.refusals
        assert any("127.0.0.2:9" in line
                   for line in target.error_lines)
        assert any("out-of-scope connection attempt" in line
                   for line in target.error_lines)
    finally:
        target.stop_egress_guard()
    assert _residue() == []


@requires_containment
def test_failed_setup_fails_closed_and_cleans_up(tmp_path, monkeypatch):
    """S4: when containment cannot be established (here: a simulated
    nftables failure after netns+veth+relay exist), nothing executes,
    the failure is reported, and every OS resource is removed."""

    async def boom(self):
        raise containment.ContainmentError(
            "simulated nftables failure")

    monkeypatch.setattr(
        containment.NetworkContainment, "_install_host_firewall", boom)
    target = _scoped_target(tmp_path)
    try:
        with pytest.raises(containment.ContainmentError) as excinfo:
            asyncio.run(target.network_containment())
        assert "simulated nftables failure" in str(excinfo.value)
        assert target._network_containment is None
        assert any("fails closed" in line
                   for line in target.error_lines)
    finally:
        target.stop_egress_guard()
    assert _residue() == []


@requires_containment
def test_sweep_removes_stale_but_spares_live_containment(tmp_path):
    """Crashed runs must not strand namespaces; the startup sweep
    deletes stale ones and never touches a live containment."""
    subprocess.run(["ip", "netns", "add", "airecon-deadtest"], check=True)
    assert "airecon-deadtest" in _netns_names()
    target = _scoped_target(tmp_path)

    async def scenario():
        c = await target.network_containment()
        await containment.sweep_stale()
        live = (c.namespace in _netns_names()
                and "airecon-deadtest" not in _netns_names())
        await target.stop_network_containment()
        return c, live

    try:
        _c, live = asyncio.run(scenario())
        assert live
    finally:
        target.stop_egress_guard()
    assert _residue() == []
