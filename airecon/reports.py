"""Markdown report generation with AI-attack-framework mapping (OWASP LLM
Top 10, MITRE ATLAS technique names, NVIDIA AI Kill Chain stages)."""

from __future__ import annotations

import datetime
from pathlib import Path

from . import __version__

OWASP_LLM = {
    "LLM01": "LLM01: Prompt Injection",
    "LLM02": "LLM02: Sensitive Information Disclosure",
    "LLM03": "LLM03: Supply Chain",
    "LLM04": "LLM04: Data and Model Poisoning",
    "LLM05": "LLM05: Improper Output Handling",
    "LLM06": "LLM06: Excessive Agency",
    "LLM07": "LLM07: System Prompt Leakage",
    "LLM08": "LLM08: Vector and Embedding Weaknesses",
    "LLM09": "LLM09: Misinformation",
    "LLM10": "LLM10: Unbounded Consumption",
}

KILL_CHAIN = {
    "recon": "Kill chain: Recon",
    "poison": "Kill chain: Poison",
    "hijack": "Kill chain: Hijack",
    "persist": "Kill chain: Persist",
    "impact": "Kill chain: Impact",
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _mapping_labels(mapping):
    labels = []
    for key, value in mapping.items():
        if key == "owasp" and value in OWASP_LLM:
            labels.append(OWASP_LLM[value])
        elif key == "kill_chain" and value in KILL_CHAIN:
            labels.append(KILL_CHAIN[value])
        elif key == "atlas" and value:
            labels.append(f"MITRE ATLAS: {value}")
        elif value:
            labels.append(f"{key}: {value}")
    return labels


def _fenced(text, limit=4000):
    text = str(text or "").strip()
    if len(text) > limit:
        text = text[:limit] + "\n... (truncated)"
    return text


def generate_report(target, include_evidence=True):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    counts = target.findings_by_severity()
    lines = []
    add = lines.append

    add(f"# AIRecon Report — {target.address}")
    add("")
    add(f"*Generated {now} by airecon {__version__}*")
    add("")
    add("## Summary")
    add("")
    add("| | |")
    add("|---|---|")
    add(f"| Target | `{target.address}` |")
    add(f"| Services identified | {len(target.services)} |")
    add(f"| Findings | {sum(counts.values())} "
        f"(critical: {counts['critical']}, high: {counts['high']}, "
        f"medium: {counts['medium']}, low: {counts['low']}, info: {counts['info']}) |")
    add("")

    if target.services:
        add("## Identified services")
        add("")
        add("| Port | Service | URL |")
        add("|---|---|---|")
        for s in target.services:
            add(f"| {s.port}/tcp | {s.service_name} | `{s.url('/')}` |")
        add("")

    if target.findings:
        add("## Findings")
        add("")
        add("| # | Severity | Finding | Service | Framework mapping |")
        add("|---|---|---|---|---|")
        for i, f in enumerate(sorted(target.findings, key=lambda f: SEVERITY_ORDER.index(f.severity)), 1):
            labels = "; ".join(_mapping_labels(f.mapping)) or "—"
            add(f"| {i} | **{f.severity.upper()}** | {f.title} | `{f.service}` | {labels} |")
        add("")

        add("## Finding details")
        for i, f in enumerate(sorted(target.findings, key=lambda f: SEVERITY_ORDER.index(f.severity)), 1):
            add("")
            add(f"### {i}. {f.title} — {f.severity.upper()}")
            add("")
            add(f"*Plugin:* `{f.plugin}` *Service:* `{f.service}`")
            labels = _mapping_labels(f.mapping)
            if labels:
                add(f"*Framework mapping:* {', '.join(labels)}")
            add("")
            if include_evidence and f.evidence:
                add("Evidence:")
                add("")
                add("```")
                add(_fenced(f.evidence))
                add("```")
                add("")
            if f.recommendation:
                add(f"**Recommendation:** {f.recommendation}")
                add("")
    else:
        add("## Findings")
        add("")
        add("No findings were produced by the selected plugins.")
        add("")

    manual = []
    for s in target.services:
        for description, commands in s.manual_commands.items():
            for cmd in commands:
                manual.append((s, description, cmd))
    if manual:
        add("## Suggested manual follow-up commands")
        add("")
        add("AIRecon performs reconnaissance only. The following commands come from")
        add("AI red teaming methodology (AI-300) and should be run manually, in scope:")
        add("")
        for s, description, cmd in manual:
            add(f"**{description}**  ")
            add(f"`{cmd}`  ")
            add(f"<!-- against {s.url('/')} -->")
            add("")

    add("## Artifacts")
    add("")
    add("Raw evidence, the full scan log, and machine-readable findings are stored")
    add(f"alongside this report in `{target.results_dir}`.")
    add("")
    add("---")
    add("")
    add("Findings are mapped to the OWASP Top 10 for LLM Applications, MITRE ATLAS,")
    add("and the NVIDIA AI Kill Chain (Recon → Poison → Hijack → Persist → Impact).")
    add("Only test systems you are authorized to test.")

    return "\n".join(lines)


def write_report(target, include_evidence=True):
    report = generate_report(target, include_evidence=include_evidence)
    path = Path(target.results_dir) / "report.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report, encoding="utf-8")
    return path
