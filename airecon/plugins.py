"""Plugin base classes and the finding model for AIRecon.

Plugins are small Python classes loaded from the packaged ``default-plugins``
directory (and any user-supplied plugin directories). Two base classes exist:

* :class:`PortScan`  -- runs once per target *before* service scanning and
  returns an iterable of TCP ports to scan.
* :class:`ServiceScan` -- runs against identified services whose service name
  satisfies any registered matcher (upstream AutoRecon semantics).

Plugins never shell out to external tools; everything is pure Python so the
tool works identically on Windows, Linux, and macOS.
"""

from __future__ import annotations

import re

SEVERITIES = ("info", "low", "medium", "high", "critical")


class Finding:
    """A single reconnaissance finding produced by a plugin."""

    def __init__(self, plugin, title, severity="info", evidence="", mapping=None,
                 recommendation="", service=""):
        self.plugin = plugin
        self.title = title
        self.severity = severity if severity in SEVERITIES else "info"
        self.evidence = evidence
        # Framework mapping, e.g. {"owasp": "LLM01", "kill_chain": "recon", "atlas": "ML Model Poisoning"}
        self.mapping = mapping or {}
        self.recommendation = recommendation
        self.service = service

    def to_dict(self):
        return {
            "plugin": self.plugin,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
            "mapping": self.mapping,
            "recommendation": self.recommendation,
            "service": self.service,
        }

    def __repr__(self):
        return f"<Finding {self.severity}:{self.title!r}>"


class Plugin:
    """Base class for all AIRecon plugins."""

    name = "Plugin"
    tags = ()
    description = ""
    # Binaries this plugin shells out to; the engine refuses to schedule a
    # plugin whose required binaries are missing (records a skipped
    # execution instead) so the pure-Python core always works.
    requires = ()
    # Capability from the tooling-integration coverage matrix this plugin
    # owns (string or tuple of strings). The engine rejects any selection
    # where two selected plugins own the same capability: one capability,
    # one owner, per profile. None (default) means the plugin owns no
    # matrix capability — complementary enumeration plugins (port scans,
    # per-service probes) merge results by design and declare nothing.
    capability = None

    def __init__(self):
        self.options = {}
        self._option_values = {}
        self.patterns = []
        self._globals = {}

    # ---- options -------------------------------------------------------
    def add_option(self, name, default=None, help=""):
        """Declare a configurable option for this plugin."""
        self.options[name] = {"default": default, "help": help}
        self._option_values[name] = default

    def get_option(self, name):
        return self._option_values.get(name)

    def set_option(self, name, value):
        if name not in self.options:
            self.add_option(name, default=value)
        self._option_values[name] = value

    def get_global(self, name, default=None):
        """Read an engagement-wide global (e.g. wordlist paths, domain)."""
        return self._globals.get(name, default)

    # ---- pattern extraction ---------------------------------------------
    def add_pattern(self, pattern):
        """Register a regex whose matches are highlighted in captured evidence."""
        try:
            self.patterns.append(re.compile(pattern))
        except re.error:
            pass

    # ---- contract -------------------------------------------------------
    async def run(self, *args, **kwargs):
        raise NotImplementedError


class PortScan(Plugin):
    """Runs once per target before service scanning.

    ``run(target)`` must return an iterable of ports to scan; ``protocol``
    selects the scan primitive: "tcp" (connect scan) or "udp" (probe scan;
    only responding ports are reported as open). The engine performs the
    actual scan and service identification.
    """

    protocol = "tcp"

    async def run(self, target):
        raise NotImplementedError


class ServiceScan(Plugin):
    """Runs against identified services whose service name satisfies any
    registered matcher (upstream AutoRecon semantics: OR across entries).

    A positive matcher entry is satisfied when its regex matches the service
    name; a negative entry when it does not. The plugin matches a service as
    soon as ANY entry is satisfied. Additional gates mirror upstream:
    ``match_port``/``ignore_ports`` restrict ports, ``require_ssl`` restricts
    to TLS services, and ``run_once`` limits execution to the first matching
    service per target.
    """

    def __init__(self):
        super().__init__()
        self._matchers = []
        self.allowed_ports = set()
        self.blocked_ports = set()
        self.probe_unidentified = False
        self.ssl_required = False
        self.once_per_target = False

    def match_service_name(self, regex, negative_match=False):
        """Register a service-name matcher (OR semantics across entries)."""
        self._matchers.append((re.compile(regex), bool(negative_match)))

    def probe_any_port(self):
        """Also schedule this plugin against OPEN ports with no identified
        service (service_name None/''/'unknown'); the plugin then probes the
        HTTP scheme itself via ``service.detect_scheme()``.

        For AI-surface detectors: an AI agent / LLM / MCP server can listen on
        any port, and OSAI labs deliberately hide them off the well-known web
        ports. Port-based gating is the classic way these get missed."""
        self.probe_unidentified = True

    def match_port(self, *ports):
        """Restrict the plugin to services listening on these ports."""
        self.allowed_ports.update(int(p) for p in ports)

    def ignore_ports(self, *ports):
        """Never run the plugin against services on these ports."""
        self.blocked_ports.update(int(p) for p in ports)

    def require_ssl(self):
        """Only run the plugin against TLS (https) services."""
        self.ssl_required = True

    def run_once(self):
        """Run against at most one matching service per target."""
        self.once_per_target = True

    def matches(self, service_name):
        """Upstream semantics: any positive matcher must match the service
        name and no negative (exclusion) matcher may match it."""
        if not self._matchers:
            return False
        for pattern, negative in self._matchers:
            if negative and pattern.search(service_name):
                return False
        return any(
            not negative and pattern.search(service_name)
            for pattern, negative in self._matchers
        )

    def applies_to(self, service):
        """Full scheduling gate: matcher semantics plus port/SSL gating.

        If ``probe_any_port()`` was set, the plugin is also scheduled against
        open-but-unidentified ports (service_name None/''/'unknown'); it then
        resolves the scheme itself with ``service.detect_scheme()``."""
        sname = service.service_name or ""
        unidentified = sname in ("", "unknown")
        if self.probe_unidentified and unidentified:
            pass  # scheduled; the plugin probes the scheme at run time
        elif not self.matches(sname):
            return False
        if self.allowed_ports and service.port not in self.allowed_ports:
            return False
        if service.port in self.blocked_ports:
            return False
        if self.ssl_required and not unidentified and sname != "https":
            return False
        return True

    def manual(self, service, plugin_was_run):
        """Generate manual command suggestions for a matching service.

        Upstream AutoRecon parity: invoked for every plugin that defines this
        method and whose service matcher matches, regardless of tag selection.
        ``plugin_was_run`` reports whether the plugin was also scheduled to
        run automatically against the service. The base implementation adds
        nothing.
        """


class Report(Plugin):
    """Runs once after every target has been processed.

    Unlike the other plugin types, ``run(targets)`` receives the full list
    of targets so a report plugin can aggregate engagement-level results
    (upstream AutoRecon parity: upstream's reporting-markdown plugin writes
    a combined report when more than one target was scanned). The engine
    also writes a per-target ``report.md`` itself, so report plugins only
    need to cover the cross-target aggregate. The base implementation
    writes nothing.
    """

    async def run(self, targets):
        raise NotImplementedError


def parse_tag_groups(spec):
    """Parse an upstream-style tag spec ``"a+b,c"`` into tag groups.

    Groups are comma-separated alternatives; every tag inside a ``+``-joined
    group must be present for that group to select a plugin. Returns a list
    of frozensets (empty when nothing parseable is given).
    """
    groups = []
    for group in (spec or "").split(","):
        tags = frozenset(
            t.strip().lower() for t in group.split("+") if t.strip())
        if tags:
            groups.append(tags)
    return groups
