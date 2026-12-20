"""The enforcing egress boundary (audit D-03 follow-up).

Argument inspection is not network containment: the retest demonstrated
bypasses (destinations read from files, bare hostnames, egress of
spawned tools that argv never mentions). These tests prove the real
boundary: every external process runs behind the target's EgressGuard,
whose allowlist is the authorized engagement scope, and egress outside
that scope is refused at the guard — before any outbound socket is
opened — no matter how the process learned the destination.

All fixtures are controlled and harmless: loopback responders, the
TEST-NET-1 address 192.0.2.1 (reserved for documentation; the guard
refuses it before any socket is opened toward it anyway), and a
reserved example hostname that is never resolved. The guard's handlers
run on the test's event loop, so every client below runs against that
live loop: blocking raw-socket clients via asyncio.to_thread, and the
real subprocess via asyncio.create_subprocess_exec.
"""

import asyncio
import json
import socket
import sys

import pytest

from airecon.egress import EgressGuard
from airecon.scope import Scope

_REFUSAL_MARKER = "outside the authorized engagement scope"

# The fixture subprocess: a real proxy-honoring HTTP client whose
# destinations come from a FILE — the file-indirected bypass the
# retest demonstrated. It reports the outcome of every attempted fetch.
_FETCHER = """
import json, sys, urllib.request, urllib.error

dest_file = sys.argv[1]
with open(dest_file) as f:
    destinations = [line.strip() for line in f if line.strip()]
results = {}
for dest in destinations:
    try:
        with urllib.request.urlopen(dest, timeout=10) as response:
            results[dest] = response.status
    except urllib.error.HTTPError as exc:
        results[dest] = exc.code
    except Exception as exc:
        results[dest] = "error: %s" % (exc,)
print(json.dumps(results))
"""


async def _start_responder():
    """A harmless loopback responder: 200 'ok' for any request."""

    async def handle(reader, writer):
        try:
            while await reader.readline() not in (b"\r\n", b"\n", b""):
                pass
            writer.write(b"HTTP/1.1 200 OK\r\n"
                         b"Content-Length: 2\r\n"
                         b"Connection: close\r\n\r\nok")
            await writer.drain()
        except (asyncio.CancelledError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def _connect(port):
    """A raw TCP connection to the guard's listener."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.settimeout(10)
    return sock


def _recv_until(sock, marker):
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


# ------------------------------------------------------------ lifecycle


def test_guard_stop_closes_listener():
    """stop() kills the listener: no new connection is accepted, and
    the guard is no longer in the live registry."""
    async def scenario():
        guard = EgressGuard(Scope(["127.0.0.1"]))
        await guard.start()
        port = guard.port
        assert guard in EgressGuard._LIVE
        guard.stop()
        return port

    port = asyncio.run(scenario())
    try:
        sock = _connect(port)
    except OSError:
        sock = None
    assert sock is None, "guard listener still accepting after stop()"
    assert EgressGuard._LIVE == set()


# ------------------------------------------------- proxy protocol paths


def test_guard_refuses_out_of_scope_connect():
    """A CONNECT tunnel to a destination outside the scope is refused
    with 403 and the refusal is recorded — before any outbound socket
    is opened."""
    def raw_client(port):
        sock = _connect(port)
        try:
            sock.sendall(b"CONNECT 169.254.99.99:80 HTTP/1.1\r\n"
                         b"Host: 169.254.99.99:80\r\n\r\n")
            return _recv_until(sock, b"\r\n\r\n")
        finally:
            sock.close()

    async def scenario():
        guard = EgressGuard(Scope(["127.0.0.1"]))
        await guard.start()
        try:
            data = await asyncio.to_thread(raw_client, guard.port)
        finally:
            guard.stop()
        return guard, data

    guard, data = asyncio.run(scenario())
    assert b"403" in data.split(b"\r\n")[0]
    assert _REFUSAL_MARKER.encode() in data
    assert guard.refusals == ["169.254.99.99:80"]


def test_guard_forwards_in_scope_connect():
    """A CONNECT tunnel to an in-scope destination is established and
    bidirectional data flows through the guard."""
    def raw_client(port, responder_port):
        sock = _connect(port)
        try:
            sock.sendall(f"CONNECT 127.0.0.1:{responder_port} "
                         "HTTP/1.1\r\n"
                         f"Host: 127.0.0.1:{responder_port}\r\n\r\n"
                         .encode())
            data = _recv_until(sock, b"\r\n\r\n")
            # The tunnel carries the request to the authorized responder.
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return data, _recv_until(sock, b"ok")
        finally:
            sock.close()

    async def scenario():
        server, responder_port = await _start_responder()
        guard = EgressGuard(Scope(["127.0.0.1"]))
        await guard.start()
        try:
            data = await asyncio.to_thread(
                raw_client, guard.port, responder_port)
        finally:
            guard.stop()
            server.close()
            await server.wait_closed()
        return guard, data

    guard, (tunnel_reply, payload) = asyncio.run(scenario())
    assert b"200" in tunnel_reply.split(b"\r\n")[0]
    assert payload.endswith(b"ok")
    assert guard.refusals == []


# ------------------------------------- full harmless-fixture validation


def test_file_indirected_egress_is_contained(tmp_path):
    """The demonstrated bypass, end to end and harmless: a REAL external
    process (a fresh Python interpreter) reads its destinations from a
    file — they never appear in its argv — and fetches them with a
    proxy-honoring HTTP client (urllib). The in-scope loopback
    responder answers through the guard; every out-of-scope destination
    is refused at the guard with 403 and recorded, before any socket
    is opened toward it."""
    async def scenario():
        server, responder_port = await _start_responder()
        guard = EgressGuard(Scope(["127.0.0.1"]))
        await guard.start()
        try:
            # The destinations live only in this file, never in argv.
            dest_file = tmp_path / "destinations.txt"
            dest_file.write_text(
                f"http://127.0.0.1:{responder_port}/probe\n"
                "http://192.0.2.1/\n"
                "http://out-of-scope.example/\n")
            fetcher = tmp_path / "fetcher.py"
            fetcher.write_text(_FETCHER)
            argv = [sys.executable, str(fetcher), str(dest_file)]
            assert not any("192.0.2.1" in part
                           or "out-of-scope" in part for part in argv)

            proc = await asyncio.create_subprocess_exec(
                *argv,
                env=guard.spawn_env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            stdout, _ = await asyncio.wait_for(proc.communicate(), 60)
            results = json.loads(stdout.decode())
        finally:
            guard.stop()
            server.close()
            await server.wait_closed()
        return guard, responder_port, results

    guard, responder_port, results = asyncio.run(scenario())
    in_scope = f"http://127.0.0.1:{responder_port}/probe"
    assert results[in_scope] == 200          # forwarded by the guard
    assert results["http://192.0.2.1/"] == 403
    assert results["http://out-of-scope.example/"] == 403
    # The guard refused both out-of-scope destinations and recorded
    # them; nothing was opened toward them.
    assert "192.0.2.1:80" in guard.refusals
    assert "out-of-scope.example:80" in guard.refusals
    assert len(guard.refusals) == 2


def test_spawn_env_forces_every_proxy_variable():
    """The child environment points every proxy variable at the guard
    and clears NO_PROXY: no inherited setting can bypass the
    boundary."""
    async def scenario():
        guard = EgressGuard(Scope(["127.0.0.1"]))
        await guard.start()
        try:
            return guard, guard.spawn_env(
                {"HTTP_PROXY": "http://corp.example:3128",
                 "no_proxy": "127.0.0.1,evil.example"})
        finally:
            guard.stop()

    guard, env = asyncio.run(scenario())
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        assert env[key] == guard.url
    assert env["NO_PROXY"] == ""
    assert env["no_proxy"] == ""
