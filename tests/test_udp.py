"""UDP support: probe-scan primitive, response classification, and
end-to-end discovery of a responding UDP service."""

from __future__ import annotations

import asyncio

from airecon.engine import Engine
from airecon.net import udp_scan
from airecon.targets import parse_targets


class _UDPResponder(asyncio.DatagramProtocol):
    """Test responder: replies to every datagram with a fixed payload."""

    def __init__(self, reply):
        self.reply = reply

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(self.reply, addr)


async def _start_responder(reply):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UDPResponder(reply), local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    return transport, port


# DNS-shaped reply: 12-byte header with the QR (response) flag set.
DNS_REPLY = b"\x12\x34\x80\x00" + b"\x00" * 8 + b"garbage"


def test_udp_scan_reports_only_responding_ports():
    async def scenario():
        transport, port = await _start_responder(b"pong")
        try:
            result = await udp_scan(
                "127.0.0.1", [port, port + 1], timeout=1.0)
            return port, result
        finally:
            transport.close()

    port, result = asyncio.run(scenario())
    # the responder is reported with its payload; the closed port is not
    assert set(result) == {port}
    assert result[port] == b"pong"


def test_udp_response_classifier():
    classify = Engine._classify_udp_response
    dns_header = b"\x12\x34\x80\x00" + b"\x00" * 8

    assert classify(53, dns_header) == "domain"
    assert classify(5353, dns_header) == "mdns"
    assert classify(161, b"\x30\x02\x05\xa0junk") == "snmp"
    assert classify(123, b"\x00" * 48) == "ntp"
    assert classify(1900, b"HTTP/1.1 200 OK\r\n") == "upnp"
    # port-table fallback for unidentifiable payloads
    assert classify(69, b"unrecognized") == "tftp"
    # unknown port with unidentifiable payload: no service
    assert classify(50000, b"unrecognized") is None


def test_engine_discovers_udp_service_end_to_end(tmp_path):
    """Full pipeline: the UDP portscan plugin requests its port list, the
    engine probe-scans, the responding port is classified, the udp service
    enters the target model, and the manual pass treats it like upstream
    (dnsrecon suggestion against udp/<port> domain)."""

    async def scenario():
        transport, port = await _start_responder(DNS_REPLY)
        try:
            targets = parse_targets(
                ["127.0.0.1"], results_dir=str(tmp_path / "results"))
            engine = Engine(
                targets,
                config={
                    "engine": {"concurrency": 8, "scan_concurrency": 100,
                               "connect_timeout": 0.5, "http_timeout": 5.0},
                    "report": {"include_evidence": False},
                    "plugins": {"Port Scan (Top UDP Ports)":
                                {"extra_ports": str(port)}},
                },
                only_plugins=["Port Scan (Top UDP Ports)"])
            assert engine.load_plugins() == 62
            await engine.run()
            return port
        finally:
            transport.close()

    port = asyncio.run(scenario())
    tdir = tmp_path / "results" / "127.0.0.1"

    # service inventory (upstream parity: report/notes.txt)
    notes = (tdir / "report" / "notes.txt").read_text(encoding="utf-8")
    assert f"{port}/udp\tdomain" in notes

    # manual pass fires for the udp service exactly like upstream
    manual = (tdir / "scans" / "_manual_commands.txt").read_text(
        encoding="utf-8")
    assert f"[*] domain on udp/{port}" in manual
    assert "dnsrecon -n 127.0.0.1" in manual
