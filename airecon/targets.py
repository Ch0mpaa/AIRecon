"""Target and service models plus target-spec parsing."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .plugins import Finding


class Service:
    """An identified service on a target."""

    def __init__(self, target, protocol, port, service_name):
        self.target = target
        self.protocol = protocol
        self.port = int(port)
        self.service_name = service_name
        self.manual_commands = []
        self.client = None  # shared httpx.AsyncClient, set by the engine

    @property
    def host(self):
        return self.target.address

    def scheme(self, override=None):
        if override:
            return override
        return "https" if self.service_name == "https" else "http"

    def url(self, path="/", scheme=None):
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.scheme(scheme)}://{self.host}:{self.port}{path}"

    # ---- HTTP helpers (pure Python, no external tools) -------------------
    async def get(self, path, **kwargs):
        return await self.client.get(self.url(path), **kwargs)

    async def post(self, path, **kwargs):
        return await self.client.post(self.url(path), **kwargs)

    # ---- reporting helpers ------------------------------------------------
    def add_manual_command(self, command):
        if command not in self.manual_commands:
            self.manual_commands.append(command)

    def report(self, title, severity="info", evidence="", mapping=None,
               recommendation="", plugin=None):
        finding = Finding(
            plugin=plugin or "unknown",
            title=title,
            severity=severity,
            evidence=evidence,
            mapping=mapping or {},
            recommendation=recommendation,
            service=f"{self.host}:{self.port}",
        )
        self.target.findings.append(finding)
        return finding


class Target:
    """A scan target with its results directory, services, and findings."""

    def __init__(self, address, results_dir="results"):
        self.address = address
        self.results_dir = Path(results_dir) / address
        self.services = []
        self.findings = []
        self.captured_text = []
        self.log_lines = []

    # ---- services ---------------------------------------------------------
    def add_service(self, protocol, port, service_name):
        service = Service(self, protocol, port, service_name)
        self.services.append(service)
        return service

    def get_service(self, port, protocol="tcp"):
        for service in self.services:
            if service.port == int(port) and service.protocol == protocol:
                return service
        return None

    # ---- evidence -----------------------------------------------------------
    def capture(self, text):
        """Store raw response text for global pattern extraction."""
        if text:
            self.captured_text.append(text)

    def save_artifact(self, name, content):
        evidence_dir = self.results_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        path = evidence_dir / name
        path.write_text(str(content), encoding="utf-8", errors="replace")
        return path

    def log(self, line):
        self.log_lines.append(line)

    # ---- summary ------------------------------------------------------------
    def findings_by_severity(self):
        counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        for f in self.findings:
            counts[f.severity] += 1
        return counts


_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,5})-(\d{1,5})$")


def parse_target_spec(spec, results_dir="results"):
    """Expand one target spec (IP, CIDR, IP range, or hostname) into Targets."""
    spec = spec.strip()
    targets = []

    try:
        net = ipaddress.ip_network(spec, strict=False)
        hosts = list(net.hosts())
        if not hosts:  # e.g. /32
            hosts = [net.network_address]
        for ip in hosts:
            targets.append(Target(str(ip), results_dir))
        return targets
    except ValueError:
        pass

    m = _RANGE_RE.match(spec)
    if m:
        base, lo, hi = m.groups()
        lo, hi = int(lo), int(hi)
        if lo <= hi and hi - lo <= 4096:
            for i in range(lo, hi + 1):
                targets.append(Target(f"{base}{i}", results_dir))
            return targets

    targets.append(Target(spec, results_dir))
    return targets


def parse_targets(specs, results_dir="results"):
    """Parse all target specs, preserving order and removing duplicates."""
    targets = []
    seen = set()
    for spec in specs:
        for target in parse_target_spec(spec, results_dir):
            if target.address not in seen:
                seen.add(target.address)
                targets.append(target)
    return targets
