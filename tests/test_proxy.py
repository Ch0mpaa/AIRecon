"""Proxy/pivot path: the TCP connect scan and banner grab must traverse a
SOCKS5 proxy so AIRecon can enumerate an internal segment through a pivot
(ligolo-ng/chisel/ssh -D, or a reverse-bridge relay) with no root.

Each test stands up a minimal in-process SOCKS5 CONNECT server plus a target
listener on loopback and drives the real :mod:`airecon.net` helpers through it.
"""
from __future__ import annotations

import asyncio
import struct

from airecon.net import grab_banner, tcp_connect_scan


async def _socks5_server():
    """Start a no-auth SOCKS5 CONNECT server; return (server, host, port)."""

    async def handle(reader, writer):
        try:
            _ver, nmethods = await reader.readexactly(2)
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")                      # no auth
            await writer.drain()
            _ver, _cmd, _rsv, atyp = await reader.readexactly(4)
            if atyp == 1:
                host = ".".join(map(str, await reader.readexactly(4)))
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode()
            else:
                writer.close()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            try:
                up_r, up_w = await asyncio.open_connection(host, port)
            except Exception:
                writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            async def pipe(a, b):
                try:
                    while (chunk := await a.read(65536)):
                        b.write(chunk)
                        await b.drain()
                except Exception:
                    pass
                finally:
                    b.close()

            await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    return server, host, port


async def _target(banner=b""):
    """Start a loopback TCP target that sends ``banner`` then drains."""

    async def handle(reader, writer):
        if banner:
            writer.write(banner)
            await writer.drain()
        try:
            while await reader.read(1024):
                pass
        except Exception:
            pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def test_connect_scan_traverses_socks_proxy():
    async def run():
        socks, sh, sp = await _socks5_server()
        tgt, open_port = await _target()
        proxy = f"socks5://{sh}:{sp}"
        async with socks, tgt:
            # A closed port: bind then immediately release so nothing listens.
            probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
            closed_port = probe.sockets[0].getsockname()[1]
            probe.close()
            await probe.wait_closed()
            found = await tcp_connect_scan(
                "127.0.0.1", [open_port, closed_port],
                concurrency=8, timeout=2.0, proxy=proxy)
        assert found == [open_port]

    asyncio.run(run())


def test_banner_grab_traverses_socks_proxy():
    async def run():
        socks, sh, sp = await _socks5_server()
        tgt, port = await _target(banner=b"SSH-2.0-OpenSSH_9.6\r\n")
        async with socks, tgt:
            banner = await grab_banner(
                "127.0.0.1", port, timeout=2.0, proxy=f"socks5://{sh}:{sp}")
        assert banner is not None and "OpenSSH" in banner

    asyncio.run(run())


def test_direct_scan_still_works_without_proxy():
    async def run():
        tgt, open_port = await _target()
        async with tgt:
            found = await tcp_connect_scan(
                "127.0.0.1", [open_port], concurrency=4, timeout=2.0)
        assert found == [open_port]

    asyncio.run(run())
