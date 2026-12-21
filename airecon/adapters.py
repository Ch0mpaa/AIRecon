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


async def spawn_contained(target, argv, *, label, stdout, stderr):
    """The single spawn choke point for every external tool process.

    Three enforcing layers, fail-closed on each:

    1. Pre-spawn inspection: every destination visible in ``argv`` must
       be inside the target's authorized engagement scope.
    2. The target's :class:`~airecon.egress.EgressGuard` userland
       proxy: proxy-honoring egress is scope-checked again at the guard.
    3. OS-level network containment: on supported Linux the process
       runs inside a network namespace whose nftables rules redirect
       ALL locally-generated TCP — including raw sockets that ignore
       proxy settings — through the scope-checking relay.

    No bound scope, no guard, no containment: no process.
    """
    scope = getattr(target, "authorized_scope", None)
    if scope is None:
        target.log_error(
            f"[{label}] refused: no authorized engagement scope is "
            "bound; failing closed")
        raise ScopeError(
            "no authorized engagement scope is bound to this "
            "engagement; refusing to launch external tools")
    for destination in _argv_destinations(argv):
        if not scope.covers(destination):
            target.log_error(
                f"[{label}] refused: {destination} is outside the "
                "authorized engagement scope")
            raise ScopeError(
                f"external tool command targets {destination}, which "
                f"is outside the authorized engagement scope")
    guard = await target.egress_guard()
    containment = await target.network_containment()
    return await asyncio.create_subprocess_exec(
        *containment.wrap_argv(argv),
        stdout=stdout,
        stderr=stderr,
        env=guard.spawn_env(),
    )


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
    the wall-clock execution budget above.

    Containment is enforced at the subprocess choke point ``_execute``,
    in two layers — including for adapters that override ``run()``,
    because they share ``_execute``:

    1. Pre-spawn argument inspection: every network destination
       extractable from the final argv must be covered by the target's
       authorized engagement scope, or the invocation is refused before
       spawn. This is a fast first layer, NOT containment by itself —
       a destination can hide in a file, a bare hostname token, or
       nowhere in the argv at all.
    2. The authorized network boundary: the process is launched behind
       the target's enforcing egress guard (airecon/egress.py) — a
       local proxy whose allowlist is the authorized scope — with every
       proxy environment variable pointed at it and no NO_PROXY
       exception. Connections to any destination outside the scope are
       refused at the guard, before any outbound socket is opened, no
       matter how the tool learned the destination. The boundary fails
       closed: no bound scope or no guard means no process.

    The boundary is a userland guard for proxy-honoring egress, not a
    kernel-level sandbox; see airecon/egress.py for the honest scope.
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
        Spawning goes through :func:`spawn_contained` — the choke point
        that refuses out-of-scope argv destinations pre-spawn, launches
        behind the target's enforcing egress guard, and, on supported
        Linux, inside the target's OS-level network containment so even
        proxy-ignoring raw sockets cannot egress outside the authorized
        scope. Fail-closed: no bound scope, no guard, no containment,
        no process.
        """
        proc = await spawn_contained(
            service.target, argv, label=self.name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return None, b""
        return proc.returncode, out

    async def run(self, service):
        # The target itself is already scope-authorized by the engine
        # before any work starts; _execute is the containment choke
        # point: pre-spawn argument inspection plus the enforcing
        # egress guard behind which the process must run.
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
