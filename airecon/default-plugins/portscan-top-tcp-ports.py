from airecon.engine import TOP_TCP_PORTS
from airecon.plugins import PortScan


class PortscanTopTcpPorts(PortScan):
    name = "Port Scan (Top TCP Ports)"
    tags = ("default", "portscan")
    description = "Scans a curated list of ~190 top TCP ports, including AI-stack ports (Ollama, vLLM, Gradio, Jupyter)."

    def __init__(self):
        super().__init__()
        self.add_option("extra_ports", default="", help="Comma-separated extra ports to append")

    async def run(self, target):
        ports = list(TOP_TCP_PORTS)
        extra = self.get_option("extra_ports")
        if extra:
            for p in str(extra).split(","):
                p = p.strip()
                if p.isdigit():
                    ports.append(int(p))
        return ports
