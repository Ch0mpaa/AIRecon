"""Enforcing egress boundary for external adapter processes (D-03).

Argument inspection alone is not network containment: a tool can read
its destination from a file, take it from a bare hostname token, or
connect somewhere its argv never mentions. This module is the actual
boundary. Every external adapter process is launched behind a local
:class:`EgressGuard` — a proxy whose allowlist is the target's
authorized engagement scope — with every proxy environment variable
pointing at the guard and no NO_PROXY exceptions. A connection to any
destination outside the scope is refused at the guard, before any
socket is opened, no matter how the tool learned the destination.

Honest scope of this boundary: it is a userland guard for
proxy-honoring egress (the HTTP(S) client tooling these adapters
drive), not a kernel-level sandbox. A tool that ignores proxy
environment variables is not contained by it; kernel-level containment
(network namespaces / firewall) is an operating-system capability
AIRecon does not assume. The guard is the enforceable boundary within
that reach, and it fails closed: no authorized scope, no guard; no
guard, no process.
"""

from __future__ import annotations

import asyncio
import os
import urllib.parse
from typing import ClassVar

# Every proxy variable a tool may honor, forced at the guard; NO_PROXY
# is cleared so no inherited exception can bypass the boundary.
_PROXY_VARS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
)
_REFUSAL_TEMPLATE = (
    "refused: {destination} is outside the authorized engagement scope"
)


class EgressGuard:
    """A local, enforcing proxy: the authorized network boundary.

    The guard listens on loopback only. Each client request — an HTTP
    proxy CONNECT tunnel or an absolute-form HTTP request — is resolved
    to its destination host and checked against the authorized scope
    *before* any outbound socket is opened. Authorized destinations are
    forwarded; everything else is refused with a 403 and recorded in
    :attr:`refusals`.
    """

    # Live guards, so test/engagement teardown can close every listener
    # even when the owning object was lost.
    _LIVE: ClassVar[set[EgressGuard]] = set()

    def __init__(self, scope):
        self.scope = scope
        self._server = None      # asyncio Server (close() kills listener)
        self._port = None
        self._clients = set()    # client transports (aborted on stop)
        self.refusals = []       # (destination) refused since start

    # ---- lifecycle -------------------------------------------------------
    @property
    def started(self):
        return self._server is not None

    @property
    def port(self):
        if self._port is None:
            raise RuntimeError("egress guard is not started")
        return self._port

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    async def start(self):
        """Bind the guard on an ephemeral loopback port (idempotent)."""
        if self.started:
            return self
        server = await asyncio.start_server(
            self._handle_client, "127.0.0.1", 0)
        self._port = server.sockets[0].getsockname()[1]
        self._server = server
        self._LIVE.add(self)
        return self

    def stop(self):
        """Close the guard: listener first, then every live client.

        Synchronous and best-effort by design — the engine calls this
        from its per-target teardown the moment a target's recon ends
        (including timeout abandonment), and test teardown must be able
        to call it from outside the event loop. Server.close() is the
        plain-method kill switch for the listener; on an already-dead
        loop it raises, but a dead loop's teardown has already closed
        the listener, so the refusal stands either way.
        """
        if self._server is not None:
            try:
                self._server.close()
            except Exception:
                pass
            self._server = None
        for transport in list(self._clients):
            try:
                transport.abort()
            except Exception:
                pass
        self._clients.clear()
        self._LIVE.discard(self)

    @classmethod
    def stop_all(cls):
        """Close every live guard (test/engagement safety net)."""
        for guard in list(cls._LIVE):
            guard.stop()

    # ---- child-process wiring ---------------------------------------------
    def spawn_env(self, base=None):
        """Environment for an adapter subprocess: every proxy variable
        points at this guard, with no NO_PROXY exception."""
        env = dict(os.environ if base is None else base)
        for key in _PROXY_VARS:
            env[key] = self.url
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
        return env

    # ---- proxy protocol ----------------------------------------------------
    def _covers(self, host):
        try:
            return bool(host) and self.scope.covers(host)
        except Exception:
            return False

    async def _handle_client(self, reader, writer):
        self._clients.add(writer.transport)
        try:
            try:
                line = await asyncio.wait_for(reader.readline(), 30.0)
            except (asyncio.TimeoutError, OSError):
                return
            if not line:
                return
            parts = line.decode("latin-1", "replace").split()
            if len(parts) != 3:
                await self._refuse(writer, "malformed proxy request")
                return
            method, target = parts[0], parts[1]
            if method.upper() == "CONNECT":
                await self._handle_connect(reader, writer, target)
            else:
                await self._handle_http(reader, writer, method, target)
        finally:
            self._clients.discard(writer.transport)

    async def _read_headers(self, reader):
        headers = []
        while True:
            line = await asyncio.wait_for(reader.readline(), 30.0)
            if line in (b"\r\n", b"\n", b""):
                return headers
            headers.append(line)

    async def _handle_connect(self, reader, writer, target):
        """CONNECT host:port — an outbound tunnel (e.g. HTTPS)."""
        host, port = _split_host_port(target)
        await self._read_headers(reader)
        if host is None or not self._covers(host):
            await self._refuse(writer, target)
            return
        try:
            remote_reader, remote_writer = await asyncio.open_connection(
                host, port)
        except OSError:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        await _pipe(reader, writer, remote_reader, remote_writer)

    async def _handle_http(self, reader, writer, method, target):
        """Absolute-form HTTP request (proxy-aware HTTP clients)."""
        url = urllib.parse.urlsplit(target)
        if url.scheme not in ("http", "https") or not url.hostname:
            await self._refuse(writer, target)
            return
        host = url.hostname
        port = url.port or (443 if url.scheme == "https" else 80)
        if not self._covers(host):
            await self._refuse(writer, f"{host}:{port}")
            return
        headers = await self._read_headers(reader)
        forwarded = [h for h in headers
                     if not h.lower().startswith(b"proxy-connection")]
        path = url.path or "/"
        if url.query:
            path += "?" + url.query
        request = (f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
                   + b"".join(forwarded) + b"\r\n")
        try:
            remote_reader, remote_writer = await asyncio.open_connection(
                host, port)
        except OSError:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
            return
        remote_writer.write(request)
        await remote_writer.drain()
        await _pipe(reader, writer, remote_reader, remote_writer)

    async def _refuse(self, writer, destination):
        """Refuse a destination outside the scope: fail closed, loudly."""
        self.refusals.append(destination)
        body = _REFUSAL_TEMPLATE.format(destination=destination).encode()
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + body)
        try:
            await writer.drain()
        except OSError:
            pass
        writer.close()


def _split_host_port(target):
    """Split "host:port" / "[v6]:port"; return (host, port) or (None,)."""
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    if not host or not port.isdigit():
        return None, None
    return host, int(port)


async def _pipe(client_reader, client_writer, remote_reader, remote_writer):
    """Blind bidirectional pipe between client and authorized remote."""
    async def pump(src, dst):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    await asyncio.gather(pump(client_reader, remote_writer),
                         pump(remote_reader, client_writer),
                         return_exceptions=True)
