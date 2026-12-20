"""Model-file serialization scanning via ModelScan (optional external-tool
adapter).

Opt-in only (``model-scan`` tag): scans serialized ML model files looted
into the target's ``loot/`` directory for code-execution-on-load attacks
(malicious pickles, unsafe PyTorch/NumPy operators, Keras Lambda layers,
TensorFlow file-I/O ops). Loading a booby-trapped model file executes
attacker-controlled code, so a flagged artifact is a supply-chain
compromise of the AI stack, not just a malformed file.

The adapter is target-scoped: the loot directory belongs to the target,
not to any single service, so the plugin matches only HTTP(S) services
(every AIRecon plugin that loots artifacts operates over HTTP) and
``run_once()`` caps it at one invocation per target. The real decision
is the loot gate — no model files means no run and no finding (an honest
no-op). Requires the ``modelscan`` binary (ProtectAI, Apache-2.0); when
absent the engine records an honest skipped execution row and the
pure-Python core keeps working.

ModelScan writes its machine-readable report via ``-r json -o <file>``
(stdout is polluted by the tool's own INFO logging); every ``issues[]``
entry is normalized into an AIRecon finding with the severity the tool
itself assigned and full file provenance. A clean scan (zero issues) or
exit code 3 (no supported files) is logged, not reported.
"""

from __future__ import annotations

import json

from airecon.adapters import ToolAdapter

# ModelScan v0.8.8 supported extensions (modelscan/settings.py): pickle
# family, PyTorch, Keras/TF, NumPy, and zip containers.
_MODEL_EXTENSIONS = (
    ".pkl", ".pickle", ".joblib", ".dill", ".dat", ".data",
    ".bin", ".pt", ".pth", ".ckpt",
    ".h5", ".keras", ".pb",
    ".npy", ".npz", ".zip",
)

# ModelScan issue severities -> AIRecon severities.
_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

_REPORT_NAME = "modelscan-report.json"


class ModelScanLoot(ToolAdapter):
    name = "Model File Serialization Scan (ModelScan)"
    tags = ("model-scan",)
    capability = "model-file-scan"
    description = (
        "Scans looted model files for unsafe serialization operators "
        "that execute code on load (external ModelScan adapter)."
    )
    tool = "modelscan"

    def __init__(self):
        super().__init__()
        # Target-scoped: the loot directory belongs to the target, not to
        # any single service; run_once() caps execution at one invocation.
        self.match_service_name("^https?$")
        self.run_once()

    # ---- loot gate ---------------------------------------------------------
    def _looted_models(self, service):
        """Return the model files ModelScan supports from the target's
        loot directory (sorted, recursive)."""
        loot_dir = service.target.results_dir / "loot"
        if not loot_dir.is_dir():
            return []
        return sorted(
            path for path in loot_dir.rglob("*")
            if path.is_file()
            and path.suffix.lower() in _MODEL_EXTENSIONS)

    # ---- adapter hooks ----------------------------------------------------
    async def build_command(self, service):
        models = self._looted_models(service)
        if not models:
            return None
        report_path = service.scan_dir / _REPORT_NAME
        return [
            "modelscan",
            "-p", str(service.target.results_dir / "loot"),
            "-r", "json",
            "-o", str(report_path),
        ]

    def parse_results(self, service, returncode, stdout):
        report_path = service.scan_dir / _REPORT_NAME
        if returncode == 3:
            service.target.log(
                f"[{self.name}] modelscan found no supported model files "
                f"(exit code 3); nothing to report")
            return []
        try:
            doc = json.loads(
                report_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            service.target.log_error(
                f"[{self.name}] no parsable JSON report at {report_path}; "
                f"nothing normalized (exit code {returncode})")
            return []
        if not isinstance(doc, dict):
            service.target.log_error(
                f"[{self.name}] unexpected JSON report shape; nothing "
                f"normalized")
            return []

        summary = doc.get("summary") or {}
        if not summary.get("total_issues"):
            service.target.log(
                f"[{self.name}] modelscan reported 0 issues across "
                f"{len(summary.get('scanned') or {})} scanned file(s); "
                f"looted model files are clean")
            return []

        findings = []
        for issue in doc.get("issues") or []:
            if not isinstance(issue, dict):
                continue
            severity = _SEVERITY_MAP.get(
                str(issue.get("severity", "")).upper(), "medium")
            source = issue.get("source") or "unknown file"
            operator = issue.get("operator") or "unknown operator"
            scanner = issue.get("scanner") or "modelscan"
            description = issue.get("description") or (
                f"Use of unsafe operator '{operator}'")
            findings.append({
                "title": (f"Unsafe serialization operator '{operator}' in "
                          f"looted model file {source}"),
                "severity": severity,
                "evidence": (
                    f"ModelScan ({scanner}) flagged the looted artifact "
                    f"{source}: {description}. Loading it executes "
                    f"attacker-controlled code. Full report: "
                    f"{_REPORT_NAME} in this service's scan directory."),
                "mapping": {
                    "owasp": "LLM03",
                    "atlas": "ML Supply Chain Compromise",
                },
                "recommendation": (
                    "Quarantine the artifact and never load it in-process; "
                    "re-download the model from a trusted source and "
                    "re-scan before use. Prefer safetensors or other "
                    "data-only formats over pickle-based serialization."),
            })
        return findings
