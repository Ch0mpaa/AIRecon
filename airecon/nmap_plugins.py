"""Shared implementation for the ported upstream ``nmap-*`` script plugins.

Upstream AutoRecon ships 35 ``nmap-*`` default plugins that differ only in
their name, tags, service matchers, nmap script expression, and output
filename token; each executes ``nmap -sV`` against a matched service. They
are ported declaratively: every ``default-plugins/nmap-*.py`` file
subclasses :class:`NmapScriptScan` and declares the differing data as class
attributes, while command construction and subprocess execution live here
once.

This module is not a plugin file: the plugin loader only instantiates
ServiceScan/PortScan subclasses defined inside ``default-plugins/*.py``.
The engine refuses to schedule any plugin whose required binary (``nmap``)
is missing, recording a ``skipped`` execution instead, so the pure-Python
core keeps working on hosts without nmap.
"""

from __future__ import annotations

import asyncio
import shlex

from . import containment
from .adapters import spawn_contained
from .plugins import ServiceScan


class NmapScriptScan(ServiceScan):
    """Base for the ported upstream ``nmap-*`` script plugins."""

    name = "Nmap Script Scan"
    tags = ("default", "safe")
    requires = ("nmap",)

    # Upstream match_service_name data: ((regex, negative_match), ...).
    matchers: tuple[tuple[str, bool], ...] = ()
    # nmap --script expression (empty for plugins that pass a script list
    # directly and override build_command).
    script = ""
    # Output filename token. A string is used for both -oN and -oX; a
    # (oN_token, oX_token) pair preserves upstream's inconsistent names.
    # May contain {http_scheme}.
    outfile = ""
    # Manual command suggestions: (description, command template) pairs.
    # {nmap_extra} is resolved here; the remaining placeholders are resolved
    # by Service.add_manual_command at registration time.
    manual_entries: tuple[tuple[str, str], ...] = ()
    # Restrict manual suggestions to IPv4 targets (upstream sqsh gate).
    manual_ipv4_only = False
    # Extra regex patterns whose matches in captured output become findings
    # (upstream add_pattern data).
    extra_patterns: tuple[str, ...] = ()

    def __init__(self):
        super().__init__()
        for pattern, negative in self.matchers:
            self.match_service_name(pattern, negative_match=negative)
        for pattern in self.extra_patterns:
            self.add_pattern(pattern)

    # ---- manual suggestions ---------------------------------------------
    def manual(self, service, plugin_was_run):
        if self.manual_ipv4_only and service.target.ipversion != "IPv4":
            return
        for description, command in self.manual_entries:
            command = command.replace(
                "{nmap_extra}", self.get_global("nmap_extra", ""))
            service.add_manual_command(description, command)

    # ---- command construction ---------------------------------------------
    def _resolve_outfile(self, service, token):
        token = token.replace("{http_scheme}", service.scheme())
        return f"{service.protocol}_{service.port}_{token}"

    def _script_args(self, service) -> tuple[str, ...]:
        """Extra ``--script-args`` values; ``{port}`` is resolved by the
        base. Default: none."""
        return ()

    def build_command(self, service):
        """Full nmap argv for this plugin against ``service``."""
        argv = ["nmap"]
        extra = self.get_global("nmap_extra", "")
        if extra:
            argv.extend(shlex.split(extra))
        argv.extend(["-sV", "-p", str(service.port)])
        argv.extend(["--script", self.script])
        args = [a.replace("{port}", str(service.port))
                for a in self._script_args(service)]
        if args:
            argv.extend(["--script-args", ",".join(args)])
        if isinstance(self.outfile, tuple):
            token_n, token_x = self.outfile
        else:
            token_n = token_x = self.outfile
        base_n = self._resolve_outfile(service, token_n)
        base_x = self._resolve_outfile(service, token_x)
        argv.extend([
            "-oN", str(service.scan_dir / f"{base_n}.txt"),
            "-oX", str(service.scan_dir / "xml" / f"{base_x}.xml"),
            service.host,
        ])
        return argv

    # ---- execution ---------------------------------------------------------
    async def run(self, service):
        # nmap cannot traverse a SOCKS/HTTP pivot, and OS-level scope
        # containment for raw-socket tools needs root. In either case skip
        # this external-tool plugin cleanly (the pure-Python core already
        # classified the service) instead of failing closed, so AIRecon runs
        # unprivileged and over a pivot with no sudo.
        if self.get_global("net_proxy"):
            service.target.log(
                f"[{self.name}] skipped: nmap cannot traverse the pivot proxy")
            return None
        supported, reason = containment.platform_support()
        if not supported:
            service.target.log(
                f"[{self.name}] skipped: OS-level containment unavailable "
                f"({reason}); run as root for optional nmap enrichment")
            return None
        argv = self.build_command(service)
        boundary = await service.target.network_containment()
        if boundary.connect_only:
            # Raw SYN scans and host discovery cannot traverse the
            # containment relay; force the connect() scan mode and
            # disable DNS/host discovery so the scan works inside the
            # network namespace.
            argv = ["nmap", "-Pn", "-n", "-sT", *argv[1:]]
        service.target.log(f"{self.name} {' '.join(argv)}")
        proc = await spawn_contained(
            service.target, argv, label=self.name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        out, _ = await proc.communicate()
        # nmap writes the -oN/-oX files itself; stdout carries the same
        # report, so capture it for pattern extraction.
        service.target.capture(out.decode("utf-8", errors="replace"))
        if proc.returncode != 0:
            service.target.log_error(
                f"[{self.name}] nmap exited with code {proc.returncode} "
                f"against {service.host}:{service.port}")
        return proc.returncode
