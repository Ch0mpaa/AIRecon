"""API schema fuzzing via Schemathesis (optional external-tool adapter).

Opt-in only (``fuzz`` tag, like the native controlled-fuzz plugin): runs
Schemathesis property-based fuzzing against an OpenAPI/Swagger schema the
service itself serves. The adapter's discovery gate probes the standard
spec locations with quick GETs and only invokes the tool when a real JSON
schema (``openapi``/``swagger`` key) is served; no schema means no run
and no finding. The native canary fuzzer (Controlled Fuzz (HTTP)) is a
separate capability and stays.

Requires the ``schemathesis`` binary; when absent the engine records an
honest skipped execution row and the pure-Python core keeps working.

Schemathesis writes a machine-readable JSON report (``--report json
--report-json-path``); every failure entry is normalized into an AIRecon
finding with the severity the tool itself assigned. Exit code 2 (or zero
tested operations) means the run tested nothing and is logged, not
reported.
"""

from __future__ import annotations

import json

from airecon.adapters import ToolAdapter

# Standard OpenAPI/Swagger schema locations, probed with quick GETs.
_SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
)

# Schemathesis report severities -> AIRecon severities.
_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

_REPORT_NAME = "schemathesis-report.json"


class SchemathesisFuzz(ToolAdapter):
    name = "API Schema Fuzz (Schemathesis)"
    tags = ("fuzz", "http")
    capability = "api-schema-fuzzing"
    description = (
        "Property-based API fuzzing driven by a discovered OpenAPI/Swagger "
        "schema (external Schemathesis adapter)."
    )
    tool = "schemathesis"

    def __init__(self):
        super().__init__()
        self.match_service_name("^https?$")

    # ---- discovery gate ---------------------------------------------------
    async def _discover_spec(self, service):
        """Probe the standard spec locations; return (url, document) of the
        first real JSON schema served, or (None, None)."""
        for path in _SPEC_PATHS:
            try:
                response = await service.get(path, timeout=5.0)
            except Exception:
                continue
            if getattr(response, "status_code", 0) != 200:
                continue
            body = (response.text or "").strip()
            if not body.startswith("{"):
                continue
            try:
                doc = json.loads(body)
            except ValueError:
                continue
            if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc):
                return service.url(path), doc
        return None, None

    # ---- adapter hooks ----------------------------------------------------
    async def build_command(self, service):
        spec_url, doc = await self._discover_spec(service)
        if spec_url is None or doc is None:
            return None
        # The schema exposure itself is a recon result: it hands the
        # operator the complete API surface.
        paths = doc.get("paths") or {}
        try:
            service.report(
                title=f"OpenAPI specification exposed at "
                      f"{spec_url.rsplit('/', 1)[-1]} ({len(paths)} path(s))",
                severity="low",
                evidence=f"GET {spec_url} returned a machine-readable "
                         f"OpenAPI/Swagger schema with {len(paths)} path(s).",
                mapping={"kill_chain": "recon",
                         "owasp": "LLM06",
                         "atlas": "Reconnaissance"},
                recommendation=(
                    "Do not serve API schemas in production, or restrict "
                    "them to authenticated users; they enumerate the "
                    "complete attack surface."),
                plugin=self.name,
            )
        except Exception:
            pass
        report_path = service.scan_dir / _REPORT_NAME
        return [
            "schemathesis", "run", spec_url,
            "--report", "json",
            "--report-json-path", str(report_path),
        ]

    def parse_results(self, service, returncode, stdout):
        report_path = service.scan_dir / _REPORT_NAME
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

        operations = doc.get("operations") or {}
        if doc.get("exit_code") == 2 or not operations.get("tested"):
            service.target.log(
                f"[{self.name}] schemathesis tested 0 operation(s) "
                f"(exit code {doc.get('exit_code')}); nothing to report")
            return []

        findings = []
        for failure in doc.get("failures") or []:
            if not isinstance(failure, dict):
                continue
            ftype = failure.get("type") or "failure"
            title = failure.get("title") or ftype
            count = failure.get("count", "?")
            ops = ", ".join(failure.get("operations") or []) or \
                "unknown operation"
            severity = _SEVERITY_MAP.get(
                str(failure.get("severity") or "").lower(), "medium")
            findings.append({
                "title": f"API fuzz: {title} "
                         f"({count} case(s) over {ops})",
                "severity": severity,
                "evidence": (
                    f"Schemathesis property-based fuzzing found {count} "
                    f"failing case(s) of type {ftype} against operations "
                    f"{ops}. Full machine-readable report saved as "
                    f"{_REPORT_NAME} in this service's scan directory."),
                "mapping": {
                    "owasp": "A05:2021 - Security Misconfiguration",
                    "kill_chain": "exploitation",
                },
                "recommendation": (
                    "Harden the failing operations: validate request input "
                    "against the published schema, return only documented "
                    "status codes, and never crash or leak internals on "
                    "malformed input."),
            })
        return findings
