"""Pure-Python async network primitives (no external tools required)."""

from __future__ import annotations

import asyncio
import logging
import re

log = logging.getLogger("airecon")


class ProxyUnavailable(Exception):
    """The SOCKS/HTTP proxy itself failed (unreachable/unstable) — kept
    distinct from a closed target port so a dead pivot is never silently
    reported as 'no open ports'."""


async def proxy_preflight(proxy, timeout=4.0):
    """TCP-connect to the proxy endpoint itself (not through it) to confirm it
    is listening before a scan. Returns ``(ok, message)``."""
    m = re.search(r'://(?:[^@/]*@)?(\[[^\]]+\]|[^:/]+):(\d+)', proxy or "")
    if not m:
        return True, ""                      # unparseable — skip preflight
    phost, pport = m.group(1).strip("[]"), int(m.group(2))
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(phost, pport), timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass
        return True, ""
    except Exception as e:
        return False, f"cannot reach proxy at {phost}:{pport}: {e!r}"


async def _proxy_connect(proxy, host, port, timeout, retries=2):
    """Connect to ``host:port`` through a SOCKS/HTTP proxy, distinguishing a
    closed TARGET (raises ``ConnectionError``) from an unavailable PROXY
    (raises ``ProxyUnavailable``), and retrying transient proxy errors."""
    from python_socks import ProxyConnectionError, ProxyError, ProxyTimeoutError
    from python_socks.async_.asyncio import Proxy

    p = Proxy.from_url(proxy)
    for attempt in range(retries + 1):
        try:
            sock = await asyncio.wait_for(
                p.connect(dest_host=host, dest_port=port, timeout=timeout), timeout)
            return await asyncio.open_connection(sock=sock)
        except ProxyError as e:
            # A SOCKS reply (host-unreachable / connection-refused) means the
            # TARGET is closed — a normal negative, not a proxy fault.
            raise ConnectionError(f"target closed via proxy: {e}") from None
        except (ProxyConnectionError, ProxyTimeoutError, asyncio.TimeoutError, OSError) as e:
            if attempt < retries:
                await asyncio.sleep(0.2 * (attempt + 1))
                continue
            raise ProxyUnavailable(f"{proxy}: {e!r}") from None


async def _open_connection(host, port, timeout, proxy=None):
    """Open a TCP connection directly or through a SOCKS/HTTP proxy.

    ``proxy`` is a URL (``socks5h://host:port``, ``socks5://``, ``socks4://``,
    ``http://``); when set every connection is tunnelled through it so AIRecon
    can reach an internal network via a pivot (ligolo/chisel/ssh -D) with no
    root. Returns an ``(reader, writer)`` pair. A closed target raises a
    generic error (caller treats the port as closed); an unreachable proxy
    raises :class:`ProxyUnavailable` so it is never mistaken for a closed port.
    """
    if proxy:
        return await _proxy_connect(proxy, host, port, timeout)
    return await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout)


async def tcp_connect_scan(host, ports, concurrency=500, timeout=2.0, proxy=None):
    """Async TCP connect scan. Returns a sorted list of open ports.

    When ``proxy`` is set every probe is tunnelled through it (internal pivot)
    and proxy-level failures are counted separately: if the pivot is down or
    unstable the scan logs a loud warning instead of silently returning an
    empty list (which looks identical to 'nothing is open').
    """
    ports = list(ports)
    open_ports = []
    proxy_fails = 0
    sem = asyncio.Semaphore(concurrency)

    async def probe(port):
        nonlocal proxy_fails
        async with sem:
            try:
                _, writer = await _open_connection(host, port, timeout, proxy)
            except ProxyUnavailable:
                proxy_fails += 1
                return
            except Exception:
                return
            open_ports.append(port)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    await asyncio.gather(*(probe(p) for p in ports))
    if proxy and proxy_fails >= max(1, len(ports) // 2):
        log.warning(
            "proxy %s failed on %d/%d probes against %s — results UNRELIABLE: "
            "the pivot/proxy appears down or unstable (NOT the target). "
            "Fix the proxy and re-scan.", proxy, proxy_fails, len(ports), host)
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
