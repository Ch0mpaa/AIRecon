"""Pure-Python async network primitives (no external tools required)."""

from __future__ import annotations

import asyncio


async def tcp_connect_scan(host, ports, concurrency=500, timeout=2.0):
    """Async TCP connect scan. Returns a sorted list of open ports."""
    open_ports = []
    sem = asyncio.Semaphore(concurrency)

    async def probe(port):
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout
                )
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


async def grab_banner(host, port, timeout=3.0, max_bytes=512):
    """Connect and read whatever the service sends.

    Returns None if the connection failed, "" if nothing was received.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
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
