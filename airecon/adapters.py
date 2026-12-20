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

from .plugins import ServiceScan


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
    async def _execute(self, argv, timeout):
        """Run argv; return (returncode, stdout) or (None, b"") on timeout.

        The subprocess is killed and reaped when it exceeds the budget.
        """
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
        # Scope choke point: every adapter invocation is checked against
        # the authorized engagement scope bound to the target. Targets
        # constructed outside the engine carry no scope and pass (the
        # engine refused out-of-scope targets before any work started).
        scope = getattr(service.target, "authorized_scope", None)
        if scope is not None and not scope.covers(service.target.address):
            service.target.log_error(
                f"[{self.name}] refused: {service.host} is outside the "
                "authorized engagement scope")
            return
        argv = await self.build_command(service)
        if not argv:
            service.target.log(
                f"[{self.name}] gate closed: nothing to fuzz against "
                f"{service.host}:{service.port}")
            return
        service.target.log(f"{self.name} {' '.join(argv)}")
        timeout = float(self.get_option("timeout") or self.default_timeout)
        returncode, out = await self._execute(argv, timeout)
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
