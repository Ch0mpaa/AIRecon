"""External-tool adapter base class.

Hybrid strategy: AIRecon's pure-Python core always works on its own;
adapters drive optional external security tools when the operator has
them installed. The engine refuses to schedule an adapter whose binary
is missing and records an honest skipped execution row, so coverage
accounting stays exact whether or not a tool is present.

Every adapter normalizes its results through ``service.report()``, which
feeds the shared evidence schema (evidence index, triage, Obsidian vault,
harness interop) exactly like native plugin findings.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import urllib.parse

from .plugins import ServiceScan
from .scope import ScopeError


# Network destinations an adapter argv can carry: URL hosts (bare or
# embedded in a larger token, e.g. a JSON options blob) and bare IP
# literals (optionally in host:port or [v6]:port form). Bare dotted
# hostnames are deliberately NOT treated as destinations: they cannot be
# told apart from tool-specific dotted tokens (e.g. garak's
# "openai.OpenAICompatible" target type), and the only bare hostname a
# real adapter passes is the target's own address, which the engine's
# scope authorization already covers.
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>\\]+")
_BRACKET_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]")


def _argv_destinations(argv):
    """Yield every network destination the final argv points at."""
    destinations = set()
    for token in argv:
        text = str(token)
        for match in _URL_RE.findall(text):
            host = urllib.parse.urlsplit(match).hostname
            if host:
                destinations.add(host)
        candidates = [text]
        if ":" in text:
            candidates.append(text.rsplit(":", 1)[0])
        bracketed = _BRACKET_RE.match(text)
        if bracketed:
            candidates.append(bracketed.group(1))
        for candidate in candidates:
            candidate = candidate.strip("[]")
            try:
                destinations.add(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
    return sorted(destinations)


class ToolAdapter(ServiceScan):
    """Base class for subprocess adapters around external tools.

    Subclasses declare ``tool`` (the binary name; it becomes the plugin's
    ``requires`` entry) and implement two hooks:

    * ``build_command(service)`` (async) -- return the argv to execute, or
      ``None`` when the adapter's own gate decides there is nothing to do
      (e.g. no API schema discovered). ``None`` is an honest no-op: no
      command runs and no finding is emitted.
    * ``parse_results(service, returncode, stdout)`` -- return a list of
      finding dicts with the exact keyword arguments of
      ``service.report()`` (title, severity, evidence, mapping,
      recommendation). The base reports each one through the standard
      finding pipeline.

    The base enforces the execution budget: the subprocess is killed after
    ``timeout`` seconds (plugin option, default 300), the executed
    command is always written to the target's command log, and raw
    subprocess output is always saved as a per-service artifact.
    Request budgets are core-enforced, not tool-enforced: every wire
    request the engine's clients issue — including every redirect hop —
    is scope-checked and counted against the active target's budget by
    the enforced-client hook, and the subprocess itself is bounded by
    the wall-clock execution budget above. Scope is enforced at the
    subprocess choke point: every network destination extracted from
    the final argv must be covered by the target's authorized
    engagement scope or the invocation is refused before spawn —
    including for adapters that override ``run()``, because they share
    ``_execute``.
    """

    tool = ""
    # Wall-clock budget (seconds) for one adapter invocation.
    default_timeout = 300.0

    def __init__(self):
        super().__init__()
        if self.tool:
            self.requires = (self.tool,)
        self.add_option(
            "timeout", self.default_timeout,
            help="Subprocess wall-clock budget in seconds")

    # ---- hooks ---------------------------------------------------------
    async def build_command(self, service):
        """Return the argv to execute against ``service``, or None."""
        raise NotImplementedError

    def parse_results(self, service, returncode, stdout):
        """Normalize tool output into a list of ``service.report()`` dicts."""
        return []

    # ---- execution -------------------------------------------------------
    async def _execute(self, service, argv, timeout):
        """Run argv; return (returncode, stdout) or (None, b"") on timeout.

        The subprocess is killed and reaped when it exceeds the budget.
        This is the scope choke point for every adapter subprocess: the
        network destinations of the final argv must be covered by the
        authorized engagement scope bound to the target, or the
        invocation is refused before anything is spawned.
        """
        scope = getattr(service.target, "authorized_scope", None)
        if scope is not None:
            for destination in _argv_destinations(argv):
                if not scope.covers(destination):
                    service.target.log_error(
                        f"[{self.name}] refused: {destination} is "
                        "outside the authorized engagement scope")
                    raise ScopeError(
                        f"adapter command for {service.host} targets "
                        f"{destination}, which is outside the authorized "
                        "engagement scope")
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return None, b""
        return proc.returncode, out

    async def run(self, service):
        # The target itself is already scope-authorized by the engine
        # before any work starts; _execute enforces the scope on the
        # real egress surface — the destinations of the final argv.
        argv = await self.build_command(service)
        if not argv:
            service.target.log(
                f"[{self.name}] gate closed: nothing to fuzz against "
                f"{service.host}:{service.port}")
            return
        service.target.log(f"{self.name} {' '.join(argv)}")
        timeout = float(self.get_option("timeout") or self.default_timeout)
        returncode, out = await self._execute(service, argv, timeout)
        if returncode is None:
            service.target.log_error(
                f"[{self.name}] exceeded its {timeout:g}s execution budget "
                f"against {service.host}:{service.port}; subprocess "
                f"terminated")
            return
        raw = out.decode("utf-8", errors="replace")
        service.save_artifact(
            f"{self.tool}-{service.host}-{service.port}.log", raw)
        findings = self.parse_results(service, returncode, raw)
        for finding in findings:
            service.report(plugin=self.name, **finding)
