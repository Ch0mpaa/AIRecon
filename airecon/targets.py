"""Target and service models plus target-spec parsing."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

import httpx

from . import containment
from .egress import EgressGuard
from .evidence import OBSERVED, EvidenceIndex
from .plugins import Finding
from .scope import ScopeError


class RequestBudgetExceeded(RuntimeError):
    """A target's core-enforced HTTP request budget is exhausted."""


class Service:
    """An identified service on a target."""

    def __init__(self, target, protocol, port, service_name):
        self.target = target
        self.protocol = protocol
        self.port = int(port)
        self.service_name = service_name
        # Description -> list of manual command suggestions (upstream parity).
        self.manual_commands = {}
        # Shared httpx.AsyncClient, bound by the engine before scanning;
        # None until then.
        self.client: httpx.AsyncClient | None = None
        # Scheme discovered by probing an unidentified port (set by
        # detect_scheme()); lets AI detectors reach agents on any port.
        self.detected_scheme: str | None = None

    @property
    def host(self):
        return self.target.address

    @property
    def scan_dir(self):
        """Per-service output directory: scans/<protocol><port>/."""
        return self.target.results_dir / "scans" / f"{self.protocol}{self.port}"

    def save_artifact(self, name, content):
        """Save an artifact into this service's per-service scan directory."""
        return self.target.save_artifact(name, content, service=self)

    def scheme(self, override=None):
        if override:
            return override
        if self.detected_scheme:
            return self.detected_scheme
        return "https" if self.service_name == "https" else "http"

    async def detect_scheme(self):
        """Probe whether this port speaks HTTP(S), trying https then http.

        Returns 'https'/'http' if the port answers like an HTTP server, else
        None. Result is cached in ``detected_scheme`` so later ``get``/``url``
        calls use the right scheme. This is what lets AI-surface detectors
        find an agent/LLM/MCP server on a non-standard or nmap-unidentified
        port — OSAI labs deliberately hide AI services off the well-known
        web ports.
        """
        if self.service_name in ("http", "https"):
            return self.scheme()
        if self.detected_scheme:
            return self.detected_scheme
        if self.client is None:
            return None
        for sch in ("https", "http"):
            try:
                resp = await self.client.get(
                    f"{sch}://{self.host}:{self.port}/",
                    timeout=15, headers={"Accept": "*/*"})
            except Exception:
                continue
            # Any HTTP status line means the port spoke HTTP.
            if getattr(resp, "status_code", 0):
                self.detected_scheme = sch
                return sch
        return None

    def url(self, path="/", scheme=None):
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.scheme(scheme)}://{self.host}:{self.port}{path}"

    # ---- HTTP helpers (pure Python, no external tools) -------------------
    # Enforcement lives in the client, not here: the engine binds only
    # enforced clients (airecon.engine.make_enforced_client), whose hook
    # scope-checks and budget-counts every wire request — including
    # every redirect hop — before it reaches the network.
    async def get(self, path, **kwargs):
        if self.client is None:
            raise RuntimeError(
                "service HTTP client not bound; the engine must bind an "
                "enforced client before scanning")
        return await self.client.get(self.url(path), **kwargs)

    async def post(self, path, **kwargs):
        if self.client is None:
            raise RuntimeError(
                "service HTTP client not bound; the engine must bind an "
                "enforced client before scanning")
        return await self.client.post(self.url(path), **kwargs)

    # ---- reporting helpers ------------------------------------------------
    def add_manual_commands(self, description, commands):
        """Register manual command suggestions under a description.

        Upstream AutoRecon parity: commands are stored per description and
        written to ``scans/_manual_commands.txt`` in upstream format.
        Placeholders (``{address}``, ``{addressv6}``, ``{port}``,
        ``{protocol}``, ``{scandir}``, ``{http_scheme}``) are resolved
        against this service at registration time.
        """
        if description not in self.manual_commands:
            self.manual_commands[description] = []
        for command in commands:
            command = self._resolve_manual_placeholders(command)
            if command not in self.manual_commands[description]:
                self.manual_commands[description].append(command)

    def add_manual_command(self, description, command):
        self.add_manual_commands(description, [command])

    def _resolve_manual_placeholders(self, text):
        host = self.host
        addressv6 = f"[{host}]" if ":" in host else host
        for key, value in {
            "{address}": host,
            "{addressv6}": addressv6,
            "{port}": str(self.port),
            "{protocol}": self.protocol,
            "{scandir}": str(self.scan_dir),
            "{http_scheme}": self.scheme(),
        }.items():
            text = text.replace(key, value)
        return text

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
        self._base = Path(results_dir)
        self.results_dir = self._base / address
        self.services = []
        self.findings = []
        self.captured_text = []
        self.log_lines = []
        self.error_lines = []
        self.pattern_hits = []
        # Engagement EvidenceIndex, bound by the engine before scanning;
        # None until then.
        self.index: EvidenceIndex | None = None
        # Core-enforced request budget: 0 = unlimited until the engine
        # binds the configured cap.
        self.request_count = 0
        self.request_budget = 0
        # Enforcing egress boundary for external adapter processes;
        # lazily started by the adapter choke point, stopped by the
        # engine when the target's recon ends (airecon/egress.py).
        self._egress_guard = None
        # OS-enforced network containment for external tool processes;
        # same lifecycle as the egress guard (airecon/containment.py).
        self._network_containment = None

    @property
    def results_root(self):
        """The engagement-wide results directory containing all targets."""
        return self._base

    @property
    def ipversion(self):
        """Upstream-style address class: "IPv4", "IPv6", or "hostname"."""
        try:
            addr = ipaddress.ip_address(self.address)
        except ValueError:
            return "hostname"
        return f"IPv{addr.version}"

    def setup_dirs(self):
        """Create the upstream-compatible per-target output tree."""
        base = self.results_dir
        (base / "scans" / "xml").mkdir(parents=True, exist_ok=True)
        (base / "exploit").mkdir(parents=True, exist_ok=True)
        (base / "loot").mkdir(parents=True, exist_ok=True)
        (base / "report" / "screenshots").mkdir(parents=True, exist_ok=True)
        # Exam-style proof placeholders the operator fills in manually.
        for name in ("local.txt", "proof.txt"):
            proof = base / "report" / name
            if not proof.exists():
                proof.write_text("", encoding="utf-8")

    # ---- services ---------------------------------------------------------
    def add_service(self, protocol, port, service_name):
        service = Service(self, protocol, port, service_name)
        # Upstream layout: per-service scan directory with an xml/ subdir.
        service.scan_dir.mkdir(parents=True, exist_ok=True)
        (service.scan_dir / "xml").mkdir(parents=True, exist_ok=True)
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

    def save_artifact(self, name, content, service=None):
        """Write an artifact: per-service scan dir when a service is given,
        otherwise the AIRecon-specific evidence/ directory."""
        if service is not None:
            out_dir = service.scan_dir
        else:
            out_dir = self.results_dir / "evidence"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / name
        path.write_text(str(content), encoding="utf-8", errors="replace")
        if self.index is not None:
            try:
                rel = path.relative_to(self._base).as_posix()
            except ValueError:
                rel = path.name
            aid = self.index.observe_entity(
                "artifact", rel, source="plugin-artifact", ref=rel)
            if service is not None:
                owner = self.index.entity_id(
                    "service",
                    f"{service.host}:{service.protocol}/{service.port}")
            else:
                owner = self.index.entity_id("host", self.address)
            self.index.relate(owner, aid, "generated", OBSERVED, evidence=rel)
        return path

    def _count_request(self, label):
        """Count one outbound wire request; refuse past the budget."""
        if self.request_budget and self.request_count >= self.request_budget:
            raise RequestBudgetExceeded(
                f"[{label}] request budget exhausted: "
                f"{self.request_budget} request(s) already issued against "
                f"{self.address}; refusing further requests")
        self.request_count += 1

    async def egress_guard(self):
        """The enforcing egress boundary for external adapter processes.

        Lazily starts this target's :class:`EgressGuard` — the local
        proxy whose allowlist is the authorized engagement scope bound
        to this target. Fail-closed: with no authorized scope there is
        no boundary, and with no boundary there must be no external
        process.
        """
        if self._egress_guard is None:
            scope = getattr(self, "authorized_scope", None)
            if scope is None:
                raise ScopeError(
                    f"no authorized engagement scope is bound to "
                    f"{self.address}; refusing to launch external tools")
            guard = EgressGuard(scope)
            await guard.start()
            self._egress_guard = guard
        return self._egress_guard

    def stop_egress_guard(self):
        """Stop the egress boundary; the target fails closed afterwards."""
        if self._egress_guard is not None:
            self._egress_guard.stop()
            self._egress_guard = None

    async def network_containment(self):
        """The OS-enforced network boundary for external tool processes.

        Lazily builds this target's network namespace: every TCP
        connection a contained process attempts — including raw sockets
        that ignore proxy settings — is redirected to a worker that
        forwards through the host-side scope-checking relay. Fail-closed:
        no bound scope, an unsupported platform, or a failed setup means
        no external process, ever.
        """
        if self._network_containment is None:
            scope = getattr(self, "authorized_scope", None)
            if scope is None:
                raise ScopeError(
                    f"no authorized engagement scope is bound to "
                    f"{self.address}; refusing to launch external tools")
            supported, reason = containment.platform_support()
            if not supported:
                self.log_error(
                    "OS-level network containment is unavailable: "
                    f"{reason}; external tool execution fails closed")
                raise containment.ContainmentError(
                    f"OS-level network containment is unavailable: "
                    f"{reason}")
            guard = await self.egress_guard()
            instance = containment.NetworkContainment(scope, guard.port)
            try:
                await instance.start()
            except containment.ContainmentError as exc:
                self.log_error(
                    "network containment failed to start; external "
                    f"tool execution fails closed: {exc}")
                raise
            self._network_containment = instance
            self.log(
                "network containment established: " + instance.status_line())
        return self._network_containment

    async def stop_network_containment(self):
        """Tear down the OS boundary; the target fails closed afterwards."""
        instance = self._network_containment
        if instance is None:
            return
        self._network_containment = None
        if instance.refusals:
            self.log_error(
                f"containment relay refused {len(instance.refusals)} "
                f"out-of-scope connection attempt(s): "
                + ", ".join(instance.refusals[:10]))
        await instance.stop()

    def log(self, line):
        self.log_lines.append(line)

    def log_error(self, line):
        self.error_lines.append(line)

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
