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
import re
import shlex
import shutil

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
        # Over a SOCKS/HTTP pivot, run nmap through proxychains in connect-scan
        # mode (-sT, unprivileged) so AutoRecon-style service/script enumeration
        # (SMB, LDAP, Kerberos, HTTP, MSSQL, ...) still works against internal
        # targets reached only through the pivot — instead of skipping nmap and
        # losing the enumeration there.
        proxy = self.get_global("net_proxy")
        if proxy:
            return await self._run_via_proxy(service, proxy)
        # Direct (no pivot): OS-level scope containment for raw-socket nmap
        # needs root; if unavailable, skip cleanly instead of failing closed so
        # AIRecon still runs unprivileged.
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

    # ---- pivot (SOCKS) execution ------------------------------------------
    @staticmethod
    def _proxychains_conf(target, proxy):
        """Write a proxychains config for the pivot proxy. Returns the path,
        or None if proxychains4 is unavailable or the proxy URL is unparseable.
        Egress is governed by scope-guard: nmap connects only to the local
        SOCKS port, which tunnels out via the approved pivot."""
        if not shutil.which("proxychains4"):
            return None
        m = re.match(
            r'(?:(socks5h|socks5|socks4|http)://)?'
            r'(?:\[([^\]]+)\]|([^:/]+)):(\d+)', proxy.strip())
        if not m:
            return None
        scheme = m.group(1) or "socks5"
        host = m.group(2) or m.group(3)
        port = m.group(4)
        ptype = "socks4" if scheme == "socks4" else (
            "http" if scheme == "http" else "socks5")
        remote_dns = "proxy_dns\n" if scheme == "socks5h" else ""
        conf = target.results_dir / "proxychains-airecon.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text(
            "strict_chain\n" + remote_dns +
            "tcp_read_time_out 15000\ntcp_connect_time_out 8000\n"
            f"[ProxyList]\n{ptype} {host} {port}\n")
        return conf

    async def _run_via_proxy(self, service, proxy):
        argv = self.build_command(service)
        if "-sU" in argv:
            service.target.log(
                f"[{self.name}] skipped: UDP scans cannot traverse a SOCKS pivot")
            return None
        conf = self._proxychains_conf(service.target, proxy)
        if conf is None:
            service.target.log(
                f"[{self.name}] skipped: proxychains4 unavailable for pivot nmap")
            return None
        (service.scan_dir / "xml").mkdir(parents=True, exist_ok=True)
        # Force a connect() scan with no raw sockets / host-discovery / DNS so
        # it works unprivileged through the proxy. Throttle parallelism: the
        # reverse-SOCKS *bridge* (LocalSocksRelay) has few workers, so a normal
        # nmap connection storm would swamp it — keep concurrency low, like the
        # pure-Python core already does under --socks.
        try:
            par = int(self.get_global("proxy_nmap_parallelism") or 4)
        except (TypeError, ValueError):
            par = 4
        argv = ["proxychains4", "-f", str(conf), "-q",
                "nmap", "-Pn", "-n", "-sT",
                "--max-parallelism", str(par), "--max-retries", "2",
                "--host-timeout", "600s", *argv[1:]]
        service.target.log(f"{self.name} {' '.join(argv)}")
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        out, _ = await proc.communicate()
        service.target.capture(out.decode("utf-8", errors="replace"))
        if proc.returncode != 0:
            service.target.log_error(
                f"[{self.name}] nmap(proxychains) exited {proc.returncode} "
                f"against {service.host}:{service.port}")
        return proc.returncode
