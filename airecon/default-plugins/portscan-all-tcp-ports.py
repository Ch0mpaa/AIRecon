from airecon.plugins import PortScan


class PortscanAllTcpPorts(PortScan):
    name = "Port Scan (All TCP Ports)"
    tags = ("aggressive", "portscan")
    description = "Scans all 65535 TCP ports. Not run by default; enable with --tags aggressive."

    async def run(self, target):
        return range(1, 65536)
