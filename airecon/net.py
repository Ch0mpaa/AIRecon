"""Pure-Python async network primitives (no external tools required)."""

from __future__ import annotations

import asyncio


async def _open_connection(host, port, timeout, proxy=None):
    """Open a TCP connection directly or through a SOCKS/HTTP proxy.

    ``proxy`` is a URL (``socks5h://host:port``, ``socks5://``, ``socks4://``,
    ``http://``); when set every connection is tunnelled through it so AIRecon
    can reach an internal network via a pivot (ligolo/chisel/ssh -D) with no
    root. Returns an ``(reader, writer)`` pair; raises on failure so the
    caller's existing ``except`` treats the port as closed/unreachable.
    """
    if proxy:
        # python-socks performs the SOCKS handshake and returns a plain
        # connected socket we hand to asyncio (works unprivileged).
        from python_socks.async_.asyncio import Proxy

        p = Proxy.from_url(proxy)
        sock = await asyncio.wait_for(
            p.connect(dest_host=host, dest_port=port, timeout=timeout),
            timeout,
        )
        return await asyncio.open_connection(sock=sock)
    return await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout)


async def tcp_connect_scan(host, ports, concurrency=500, timeout=2.0, proxy=None):
    """Async TCP connect scan. Returns a sorted list of open ports.

    When ``proxy`` is set every probe is tunnelled through it (internal
    pivot); concurrency is implicitly bounded by the proxy either way.
    """
    open_ports = []
    sem = asyncio.Semaphore(concurrency)

    async def probe(port):
        async with sem:
            try:
                _, writer = await _open_connection(host, port, timeout, proxy)
            except Exception:
                return
            open_ports.append(port)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(open_ports)


class _UDPProbe(asyncio.DatagramProtocol):
    """Connected-socket UDP probe: records the first datagram received and
    any ICMP error (port unreachable surfaces as error_received on a
    connected socket)."""

    def __init__(self):
        self.response = None
        self.error = None
        self.event = asyncio.Event()

    def datagram_received(self, data, addr):
        if self.response is None:
            self.response = data[:512]
        self.event.set()

    def error_received(self, exc):
        self.error = exc
        self.event.set()

    def connection_lost(self, exc):
        self.event.set()


async def udp_scan(host, ports, concurrency=100, timeout=2.0):
    """UDP probe scan without external tools.

    Sends a 1-byte datagram to each port on a connected socket (a
    zero-length datagram is silently dropped on Windows):
    - a response datagram means the port is open (service responded);
    - an ICMP port-unreachable error means the port is closed;
    - a timeout means open|filtered, which cannot be distinguished
      without a protocol-specific payload, so it is not reported
      (upstream nmap parity: only "open" lines produce services).

    Returns {port: response bytes} for responding (open) ports.
    """
    open_ports = {}
    sem = asyncio.Semaphore(concurrency)

    async def probe(port):
        async with sem:
            loop = asyncio.get_running_loop()
            try:
                transport, protocol = await loop.create_datagram_endpoint(
                    lambda: _UDPProbe(), remote_addr=(host, port))
            except Exception:
                return
            try:
                transport.sendto(b"\x00")
                try:
                    await asyncio.wait_for(protocol.event.wait(), timeout)
                except asyncio.TimeoutError:
                    return
                if protocol.response is not None:
                    open_ports[port] = protocol.response
            finally:
                transport.close()

    await asyncio.gather(*(probe(p) for p in ports))
    return open_ports


async def grab_banner(host, port, timeout=3.0, max_bytes=512, proxy=None):
    """Connect and read whatever the service sends.

    Returns None if the connection failed, "" if nothing was received.
    ``proxy`` tunnels the connection through a pivot when set.
    """
    try:
        reader, writer = await _open_connection(host, port, timeout, proxy)
    except Exception:
        return None
    try:
        data = await asyncio.wait_for(reader.read(max_bytes), timeout)
        return data.decode("utf-8", "replace")
    except Exception:
        return ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
