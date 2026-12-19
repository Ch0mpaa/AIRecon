"""Plugin base classes and the finding model for AIRecon.

Plugins are small Python classes loaded from the packaged ``default-plugins``
directory (and any user-supplied plugin directories). Two base classes exist:

* :class:`PortScan`  -- runs once per target *before* service scanning and
  returns an iterable of TCP ports to scan.
* :class:`ServiceScan` -- runs once per identified service whose service name
  matches every registered matcher.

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

    def __init__(self):
        self.options = {}
        self._option_values = {}
        self.patterns = []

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

    ``run(target)`` must return an iterable of TCP ports to scan. The engine
    performs the actual connect scan and service identification.
    """

    async def run(self, target):
        raise NotImplementedError


class ServiceScan(Plugin):
    """Runs once per identified service that matches all registered matchers."""

    def __init__(self):
        super().__init__()
        self._matchers = []

    def match_service_name(self, regex, negative_match=False):
        """Register a service-name matcher.

        Every registered matcher must match: positive matchers must match the
        service name, negative matchers must not.
        """
        self._matchers.append((re.compile(regex), bool(negative_match)))

    def matches(self, service_name):
        if not self._matchers:
            return False
        for pattern, negative in self._matchers:
            found = pattern.search(service_name) is not None
            if negative and found:
                return False
            if not negative and not found:
                return False
        return True
