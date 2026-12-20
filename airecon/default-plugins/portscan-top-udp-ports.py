from airecon.engine import TOP_UDP_PORTS
from airecon.plugins import PortScan


class PortscanTopUdpPorts(PortScan):
    """UDP counterpart of the top-TCP port scan (upstream parity:
    portscan-top-100-udp-ports.py, which drives nmap -sU --top-ports 100).

    The pure-Python engine probes each port with an empty datagram and only
    reports ports that respond; closed (ICMP-unreachable) and
    open|filtered (timeout) ports produce no services, matching upstream's
    only-process-"open" behavior.
    """

    name = "Port Scan (Top UDP Ports)"
    protocol = "udp"
    tags = ("default", "portscan")
    description = ("Probes a curated list of high-value UDP ports (DNS, SNMP, "
                   "NTP, TFTP, Kerberos, RPC, mDNS, SSDP, IKE). Only "
                   "responding ports are reported as open.")

    def __init__(self):
        super().__init__()
        self.add_option("extra_ports", default="",
                        help="Comma-separated extra UDP ports to append")

    async def run(self, target):
        ports = list(TOP_UDP_PORTS)
        extra = self.get_option("extra_ports")
        if extra:
            for p in str(extra).split(","):
                p = p.strip()
                if p.isdigit():
                    ports.append(int(p))
        return ports
