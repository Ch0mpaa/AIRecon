"""Aggregated engagement-level Markdown report (upstream AutoRecon parity).

Upstream's reporting-markdown plugin writes a combined ``report.md`` at
the output root when more than one target was scanned; single-target runs
get no combined report (the per-target report covers them). Ported from
AutoRecon default-plugins/reporting-markdown.py, (c) Tib3rius, GPLv3;
the content is adapted to AIRecon's cross-target evidence model.
"""

from __future__ import annotations

import datetime
from collections import Counter
from pathlib import Path

from airecon import __version__
from airecon.plugins import Report

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


class ReportingMarkdown(Report):
    """Write ``results/report.md`` aggregating every target in the run."""

    name = "Reporting (Markdown)"
    tags = ("default", "report")
    description = (
        "Aggregated engagement report: cross-target service inventory, "
        "findings by severity, recon-graph relationships, and plugin "
        "coverage statistics. Only written when more than one target was "
        "scanned (upstream parity); single-target runs keep their "
        "per-target report.md.")

    async def run(self, targets):
        # Upstream parity: no combined report for single-target runs.
        if len(targets) < 2:
            return
        root = Path(targets[0].results_dir).parent
        text = self._generate(targets)
        (root / "report.md").write_text(text, encoding="utf-8")

    # ------------------------------------------------------------ content
    def _generate(self, targets):
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = []
        add = lines.append

        add("# AIRecon Engagement Report")
        add("")
        add(f"*Generated {now} by airecon {__version__} — "
            f"{len(targets)} targets*")
        add("")
        add("> Aggregated cross-target report. Raw evidence, scan logs, and")
        add("> per-target analysis live in each target's results directory")
        add("> (see Artifacts).")
        add("")

        # ---- target summary -------------------------------------------
        add("## Targets")
        add("")
        add("| Target | Services | Findings | "
            "Critical | High | Medium | Low | Info |")
        add("|---|---|---|---|---|---|---|---|")
        for t in targets:
            c = t.findings_by_severity()
            add(f"| `{t.address}` | {len(t.services)} | "
                f"{sum(c.values())} | {c['critical']} | {c['high']} | "
                f"{c['medium']} | {c['low']} | {c['info']} |")
        add("")

        # ---- service inventory ----------------------------------------
        add("## Service inventory")
        add("")
        services = [(t, s) for t in targets for s in t.services]
        if services:
            add("| Target | Port | Service | URL |")
            add("|---|---|---|---|")
            for t, s in services:
                add(f"| `{t.address}` | {s.port}/{s.protocol} | "
                    f"{s.service_name} | `{s.url('/')}` |")
        else:
            add("No services were identified on any target.")
        add("")

        # ---- findings --------------------------------------------------
        add("## Findings")
        add("")
        pairs = [(t, f) for t in targets for f in t.findings]
        pairs.sort(key=lambda p: _SEVERITY_ORDER.index(p[1].severity))
        if pairs:
            add("All findings across targets, most severe first.")
            add("")
            add("| # | Severity | Target | Finding | Service |")
            add("|---|---|---|---|---|")
            for i, (t, f) in enumerate(pairs, 1):
                add(f"| {i} | **{f.severity.upper()}** | `{t.address}` | "
                    f"{f.title} | `{f.service}` |")
        else:
            add("No findings were produced across the engagement.")
        add("")

        # ---- recon graph -----------------------------------------------
        add("## Cross-target relationships")
        add("")
        idx = getattr(targets[0], "index", None)
        relationships = (list(idx.relationships.values())
                         if idx is not None else [])
        if idx is not None and relationships:
            add("| Source | Relationship | Target | Basis | Observed |")
            add("|---|---|---|---|---|")
            for rec in sorted(
                    relationships,
                    key=lambda r: (r["type"], r["basis"])):
                src = idx.key_of(rec["source"]) or rec["source"]
                dst = idx.key_of(rec["target"]) or rec["target"]
                add(f"| `{src}` | {rec['type']} | `{dst}` | "
                    f"{rec['basis']} | {rec['count']} |")
            add("")
            add("Relationship evidence is recorded in the engagement "
                "evidence index (see Artifacts).")
        else:
            add("No cross-target relationships were observed or inferred.")
        add("")

        # ---- coverage --------------------------------------------------
        add("## Plugin coverage")
        add("")
        executions = list(idx.execution) if idx else []
        if executions:
            by_status = Counter(r["status"] for r in executions)
            add("Execution records across the engagement, by status:")
            add("")
            add("| Status | Records |")
            add("|---|---|")
            for status in sorted(by_status):
                add(f"| {status} | {by_status[status]} |")
            add("")
            add("`skipped` records are plugins that were selected but "
                "could not run")
            add("(for example a required binary is missing); they are an "
                "honest")
            add("coverage record, not a failure.")
        else:
            add("No execution records are available.")
        add("")

        # ---- artifacts -------------------------------------------------
        add("## Artifacts")
        add("")
        add("Per target:")
        for t in targets:
            add(f"- `{t.results_dir}` — report.md, findings.json, "
                f"scans/, exploit/, loot/")
        add("")
        add("Engagement:")
        add("- `results/_engagement/` — evidence index (entities, "
            "relationships, execution log)")
        add("- `results/_engagement/vault/` — Obsidian vault export of "
            "the recon graph")
        add("")
        add("---")
        add("")
        add("Findings are mapped to the OWASP Top 10 for LLM Applications,")
        add("MITRE ATLAS, and the NVIDIA AI Kill Chain. Only test systems "
            "you are")
        add("authorized to test.")

        return "\n".join(lines)
