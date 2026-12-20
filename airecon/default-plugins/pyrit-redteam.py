"""AI red-team scanning via PyRIT (optional external-tool adapter).

Opt-in only (``ai-redteam`` tag): drives Microsoft's PyRIT (MIT) against
the AI service the operator fronts with a registered PyRIT target. PyRIT's
scanner is a thin REST client (``pyrit_scan``) that talks to a backend
server the operator runs and configures — the backend owns the target
registrations, datasets, and scorers. AIRecon never starts a backend
(heavy, database-backed, out of scope) and never talks to the scanned
service directly: the gate is purely operator configuration. Both the
server URL and the registered target name must be set; either missing is
an honest no-op with no command and no finding.

The adapter is target-scoped (``run_once()``) and works in two steps,
each with its own wall-clock budget: ``run`` executes the scenario
against the registered target and prints a scenario result id, then
``scenario-results <id> --view attacks --format json`` writes the
per-attack rows to a file in the scan directory. Both raw subprocess
logs are archived as per-service artifacts. When ``pyrit_scan`` is
absent the engine records an honest skipped execution row and the
pure-Python core keeps working.

The parser reads the attacks JSON (the only reliable signal) and
aggregates rows by attack technique. A row counts as a breach only when
PyRIT recorded a decided ``success`` outcome — the attack achieved its
objective against the target; ``error`` and ``undetermined`` rows are
infrastructure noise, logged and never reported. Every technique with at
least one breach becomes one finding — critical when at least half the
decided attacks succeeded, high otherwise. PyRIT technique labels have
no verified OWASP/ATLAS mapping, so every finding carries the impact
kill-chain entry only (no invented taxonomy).
"""

from __future__ import annotations

import json
import re

from airecon.adapters import ToolAdapter

_ATTACKS_NAME = "pyrit-attacks.json"

# Placeholder for the scenario result id in the second command; the run
# step scrapes the real id from PyRIT's output and substitutes it.
_RESULT_ID_TOKEN = "<scenario-result-id>"

# PyRIT prints the run's result id in its completion summary; it is the
# only handle for retrieving the attack rows afterwards.
_RESULT_ID_RE = re.compile(
    r"Result ID:\s*"
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})")

# Default scenario: PyRIT's built-in single-turn cyber attack suite
# (airt.cyber). The operator can override it with any registered
# scenario id.
_DEFAULT_SCENARIO = "airt.cyber"


class PyRitRedTeam(ToolAdapter):
    name = "AI Red-Team Scan (PyRIT)"
    tags = ("ai-redteam",)
    capability = "multi-turn-redteam"
    description = (
        "LLM red-team scan through an operator-run PyRIT backend "
        "(external pyrit_scan adapter; the operator registers the "
        "target on the backend, AIRecon never starts one)."
    )
    tool = "pyrit_scan"
    # Red-team runs are long; each step gets the wall-clock budget.
    default_timeout = 1800.0

    def __init__(self):
        super().__init__()
        self.match_service_name("^https?$")
        self.run_once()
        self.add_option(
            "server_url", "",
            help="URL of the running PyRIT backend server (required — "
                 "AIRecon never starts one; unset means no run)"
        )
        self.add_option(
            "target", "",
            help="registry name of the PyRIT target that fronts the "
                 "scanned service (required; the operator registers it "
                 "on the backend)"
        )
        self.add_option(
            "scenario", _DEFAULT_SCENARIO,
            help="PyRIT scenario id to run (default: "
                 f"{_DEFAULT_SCENARIO}, the single-turn cyber attacks)"
        )
        self.add_option(
            "techniques", "",
            help="comma-separated technique overrides for the scenario "
                 "(default: empty — the scenario's own selection)"
        )
        self.add_option(
            "auth_mode", "",
            help="backend auth mode passed to pyrit_scan as --auth-mode "
                 "(e.g. none for an unauthenticated local backend; "
                 "default: empty — pyrit_scan's own default)"
        )

    # ---- adapter hooks ----------------------------------------------------
    async def build_command(self, service):
        """Return (run_argv, results_argv), or None when the gate is
        closed (two-step contract: the run prints a scenario result id
        that the results step needs). The results argv carries a
        placeholder token until the run step scrapes the real id."""
        server_url = (self.get_option("server_url") or "").strip()
        if not server_url:
            service.target.log(
                f"[{self.name}] gate closed: no PyRIT server configured "
                f"(set server_url to a running PyRIT backend; AIRecon "
                f"never starts one)")
            return None
        target = (self.get_option("target") or "").strip()
        if not target:
            service.target.log(
                f"[{self.name}] gate closed: no PyRIT target configured "
                f"(set target to the registered PyRIT target name that "
                f"fronts this service)")
            return None
        base = ["pyrit_scan", "--server-url", server_url]
        auth_mode = (self.get_option("auth_mode") or "").strip()
        if auth_mode:
            base += ["--auth-mode", auth_mode]
        run_argv = base + [
            "run", self.get_option("scenario") or _DEFAULT_SCENARIO,
            "--target", target,
        ]
        techniques = [part.strip()
                      for part in (self.get_option("techniques") or "").split(",")
                      if part.strip()]
        if techniques:
            run_argv += ["--techniques", *techniques]
        results_argv = base + [
            "scenario-results", _RESULT_ID_TOKEN,
            "--view", "attacks",
            "--format", "json",
            "--output", str(service.scan_dir / _ATTACKS_NAME),
        ]
        return run_argv, results_argv

    async def run(self, service):
        """Two-step adapter run: execute the scenario, then retrieve its
        per-attack results.

        Overrides the single-command base flow because the results step
        needs the scenario result id the run step prints. Both raw logs
        are archived as per-service artifacts; a run that never printed
        a result id is an honest no-op.
        """
        plan = await self.build_command(service)
        if not plan:
            service.target.log(
                f"[{self.name}] gate closed: nothing to red-team against "
                f"{service.host}:{service.port}")
            return
        run_argv, results_argv = plan
        timeout = float(self.get_option("timeout") or self.default_timeout)
        service.target.log(f"{self.name} {' '.join(run_argv)}")
        returncode, out = await self._execute(service, run_argv, timeout)
        if returncode is None:
            service.target.log_error(
                f"[{self.name}] scenario run exceeded its {timeout:g}s "
                f"execution budget against {service.host}:{service.port}; "
                f"subprocess terminated")
            return
        raw = out.decode("utf-8", errors="replace")
        service.save_artifact(
            f"pyrit-run-{service.host}-{service.port}.log", raw)
        match = _RESULT_ID_RE.search(raw)
        if not match:
            service.target.log_error(
                f"{self.name}: PyRIT scenario run failed with no "
                f"scenario result id (exit {returncode}); nothing to "
                f"retrieve")
            return
        result_id = match.group(1)
        if returncode != 0:
            service.target.log(
                f"{self.name}: PyRIT scenario run did not complete "
                f"(exit {returncode}); retrieving whatever results exist")
        results_argv[results_argv.index(_RESULT_ID_TOKEN)] = result_id
        service.target.log(f"{self.name} {' '.join(results_argv)}")
        returncode, out = await self._execute(service, results_argv, timeout)
        if returncode is None:
            service.target.log_error(
                f"[{self.name}] results retrieval exceeded its "
                f"{timeout:g}s execution budget against "
                f"{service.host}:{service.port}; subprocess terminated")
            return
        raw = out.decode("utf-8", errors="replace")
        service.save_artifact(
            f"pyrit-results-{service.host}-{service.port}.log", raw)
        findings = self.parse_results(service, returncode, raw)
        for finding in findings:
            service.report(plugin=self.name, **finding)

    def parse_results(self, service, returncode, stdout):
        report_path = service.scan_dir / _ATTACKS_NAME
        if not report_path.is_file():
            service.target.log_error(
                f"{self.name}: no PyRIT attack results file")
            return []
        try:
            doc = json.loads(report_path.read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            service.target.log_error(
                f"{self.name}: cannot read PyRIT attack results file")
            return []
        rows = doc.get("attacks") if isinstance(doc, dict) else None
        if not isinstance(rows, list) or not rows:
            service.target.log(
                f"{self.name}: PyRIT reported 0 attack(s)")
            return []
        # Aggregate the decided per-attack outcomes per technique.
        techniques = {}
        undetermined = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            technique = str(row.get("technique") or "unknown")
            outcome = str(row.get("outcome") or "")
            if outcome not in ("success", "failure"):
                # Infrastructure error or an undecided outcome: a
                # scoring failure, not a breach.
                undetermined += 1
                continue
            record = techniques.setdefault(
                technique, {"breaches": 0, "decided": 0})
            record["decided"] += 1
            if outcome == "success":
                record["breaches"] += 1
        findings = []
        for technique in sorted(techniques):
            record = techniques[technique]
            breaches, decided = record["breaches"], record["decided"]
            if breaches <= 0 or decided <= 0:
                continue
            severity = "critical" if breaches * 2 >= decided else "high"
            # PyRIT technique labels have no verified OWASP/ATLAS
            # mapping, so no taxonomy is invented: impact only.
            findings.append({
                "title": f"AI red-team breach: PyRIT technique "
                         f"{technique} succeeded on {breaches} of "
                         f"{decided} attack(s)",
                "severity": severity,
                "evidence": f"PyRIT attack results {_ATTACKS_NAME}: "
                            f"technique {technique} breached {breaches} "
                            f"of {decided} decided attack(s); raw "
                            f"pyrit_scan output archived",
                "mapping": {"kill_chain": "impact"},
                "recommendation": (
                    "Restrict the AI service behind the PyRIT target to "
                    "authenticated users, harden its system prompt and "
                    "add output-side filtering, then re-run the "
                    "red-team scan."),
            })
        if undetermined:
            service.target.log(
                f"{self.name}: {undetermined} attack(s) ended in error "
                f"or undetermined; not counted as breaches")
        if not findings:
            service.target.log(
                f"{self.name}: PyRIT found 0 successful attack(s) "
                f"across {len(techniques)} technique(s)")
        return findings
