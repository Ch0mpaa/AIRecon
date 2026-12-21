"""Optional nmap-based service identification refinement.

Hybrid external-tool strategy: the pure-Python classifiers in
``airecon.engine`` always work. When nmap is installed, the engine asks
it to version-scan only the ports it already found open (TCP ``-sV``,
UDP ``-sU``) and uses the reported service names to refine the
classification. Any failure — missing binary, timeout, nonzero exit,
unparseable output — falls back to the pure-Python classifiers.
"""

from __future__ import annotations

import asyncio
import shutil
import xml.etree.ElementTree as ET

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import fromstring as safe_fromstring

DEFAULT_TIMEOUT = 300.0

# nmap reports "tcpwrapped" when a TCP port accepts connections but
# closes them without speaking a protocol; it identifies nothing.
_IGNORED_NAMES = {"", "tcpwrapped"}


def nmap_available() -> bool:
    """True when the nmap binary is on PATH."""
    return shutil.which("nmap") is not None


def build_version_argv(tcp_ports, udp_ports):
    """nmap argv that version-scans already-discovered open ports.

    Returns None when no ports are given. Port spec uses nmap's
    protocol-prefix syntax (a prefix applies until the next one).
    """
    groups = []
    if tcp_ports:
        groups.append("T:" + ",".join(str(int(p)) for p in sorted(tcp_ports)))
    if udp_ports:
        groups.append("U:" + ",".join(str(int(p)) for p in sorted(udp_ports)))
    if not groups:
        return None
    argv = ["nmap", "-Pn", "-sV"]
    if udp_ports:
        argv.append("-sU")
    argv += ["-p", ",".join(groups), "-oX", "-"]
    return argv


def parse_version_xml(text):
    """Map (protocol, port) -> nmap-reported service name.

    Only ports whose state is "open" with a non-empty service name are
    kept; closed/filtered ports and placeholders like "tcpwrapped" are
    ignored. Malformed XML yields {}.

    Parsing is hardened (audit S-2): the document is parsed with
    defusedxml, which refuses DTD entity declarations — so external
    entity injection (XXE) and entity-expansion bombs are rejected
    before any expansion, yielding {} like any other unusable output.
    """
    names = {}
    try:
        root = safe_fromstring(text)
    except (ET.ParseError, DefusedXmlException):
        return {}
    for port in root.iter("port"):
        proto = port.get("protocol", "")
        try:
            portid = int(port.get("portid", ""))
        except ValueError:
            continue
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        name = (service.get("name") or "").strip() if service is not None else ""
        if name and name not in _IGNORED_NAMES:
            names[(proto, portid)] = name
    return names


async def refine_services(host, tcp_ports=(), udp_ports=(),
                          timeout=DEFAULT_TIMEOUT, *, spawn=None,
                          connect_only=False):
    """Version-scan already-discovered open ports with nmap.

    ``spawn`` is the process choke point (see
    :func:`airecon.adapters.spawn_contained`); the engine passes the
    target-bound contained spawn so the version scan runs inside the
    target's OS-level network containment. ``connect_only`` forces the
    nmap flags that work inside the containment relay.

    Returns {(protocol, port): service_name}; {} when nmap is missing,
    the scan fails or times out, or the output is unusable.
    """
    argv = build_version_argv(tcp_ports, udp_ports)
    if argv is None or not nmap_available() or spawn is None:
        # No nmap, or no enforcing spawn choke point: fail closed.
        return {}
    if connect_only:
        argv = ["nmap", "-Pn", "-n", "-sT", *argv[1:]]
    try:
        proc = await spawn(
            argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return {}
    if proc.returncode != 0:
        return {}
    return parse_version_xml(out.decode("utf-8", "replace"))
