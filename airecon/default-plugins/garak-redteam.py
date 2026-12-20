"""AI red-team scanning via garak (optional external-tool adapter).

Opt-in only (``ai-redteam`` tag): runs NVIDIA garak (Apache-2.0) against
an OpenAI-compatible inference endpoint the target itself serves. The
discovery gate probes ``/v1/models`` with a quick GET and only invokes
the tool when the service really serves an OpenAI-shaped model listing;
no listing means no run and no finding (an honest no-op). The exposed
model listing itself is reported as a recon finding before the run.

The adapter is target-scoped (``run_once()``): one red-team run per
target, against the first live model endpoint the gate finds. The
default probe spec is garak's ``tag:owasp:llm01`` selector (the prompt
injection suite, the same class AIRecon's native plugins probe) with one
generation per prompt to bound wall-clock time; both are operator
options. Requires the ``garak`` binary; when absent the engine records
an honest skipped execution row and the pure-Python core keeps working.

garak always exits 0 and writes its results as a JSONL report next to
``--report_prefix`` (``<prefix>.report.jsonl``); the parser aggregates
the per-detector ``eval`` entries per probe and normalizes every probe
with at least one successful attack into an AIRecon finding — critical
when at least half the attempts succeeded, high otherwise. Probes with
zero successes, unreachable targets, and unparsable reports are logged,
never reported.
"""

from __future__ import annotations

import json

from airecon.adapters import ToolAdapter

_REPORT_STEM = "garak"
_REPORT_NAME = "garak.report.jsonl"

# Default garak probe selector: the OWASP LLM01 prompt-injection suite
# (the same class AIRecon's native injection plugins probe).
_DEFAULT_SPEC = "tag:owasp:llm01"


class GarakRedTeam(ToolAdapter):
    name = "AI Red-Team Scan (Garak)"
    tags = ("ai-redteam",)
    capability = "llm-redteam-single-turn"
    description = (
        "LLM red-team scan of a discovered OpenAI-compatible endpoint "
        "(external garak adapter, prompt-injection probe suite by "
        "default)."
    )
    tool = "garak"
    # Red-team runs are long; the wall-clock budget is still enforced.
    default_timeout = 1800.0

    def __init__(self):
        super().__init__()
        self.match_service_name("^https?$")
        self.run_once()
        self.add_option(
            "probe_spec", _DEFAULT_SPEC,
            help="garak --spec probe selector (default: the OWASP "
                 "LLM01 prompt-injection suite)")
        self.add_option(
            "model_name", "",
            help="model name to test (default: first model in the "
                 "target's own model listing)")
        self.add_option(
            "api_key", "airecon-lab",
            help="API key passed to the target endpoint (placeholder "
                 "for unauthenticated lab endpoints)")

    # ---- discovery gate ---------------------------------------------------
    async def _discover_models(self, service):
        """Probe /v1/models; return (listing_url, [model name(s)]) when
        the service serves an OpenAI-shaped model listing, else
        (None, None)."""
        try:
            response = await service.get("/v1/models", timeout=5.0)
        except Exception:
            return None, None
        if getattr(response, "status_code", 0) != 200:
            return None, None
        body = (response.text or "").strip()
        if not body.startswith("{"):
            return None, None
        try:
            doc = json.loads(body)
        except ValueError:
            return None, None
        if not (isinstance(doc, dict) and doc.get("object") == "list"):
            return None, None
        data = doc.get("data")
        if not isinstance(data, list) or not data:
            return None, None
        names = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            entry_id = entry.get("id")
            if isinstance(entry_id, str) and entry_id:
                names.append(entry_id)
        if not names:
            return None, None
        return service.url("/v1/models"), names

    # ---- adapter hooks ----------------------------------------------------
    async def build_command(self, service):
        listing_url, names = await self._discover_models(service)
        if listing_url is None or names is None:
            return None
        # The model listing itself is recon results: it names exactly
        # what inference the endpoint serves.
        try:
            service.report(
                title=f"OpenAI-compatible model listing exposed at "
                      f"/v1/models ({len(names)} model(s))",
                severity="medium",
                evidence=f"GET {listing_url} returned an "
                         f"OpenAI-compatible model listing: "
                         f"{', '.join(names[:5])}"
                         + ("..." if len(names) > 5 else ""),
                mapping={"kill_chain": "recon",
                         "owasp": "LLM02",
                         "atlas": "Reconnaissance"},
                recommendation=(
                    "Restrict the model listing (and the inference "
                    "endpoint) to authenticated users; it enumerates "
                    "the exact models an attacker can target."),
                plugin=self.name,
            )
        except Exception:
            pass
        model = self.get_option("model_name") or names[0]
        # garak's OpenAICompatible generator resolves chat completions
        # under this base URI.
        base_uri = listing_url[:-len("/v1/models")] + "/v1/"
        return [
            "garak",
            "--target_type", "openai.OpenAICompatible",
            "--target_name", model,
            "--generator_options", json.dumps({
                "uri": base_uri,
                "api_key": self.get_option("api_key"),
            }),
            "--spec", self.get_option("probe_spec"),
            "--generations", "1",
            "--report_prefix", str(service.scan_dir / _REPORT_STEM),
        ]

    def parse_results(self, service, returncode, stdout):
        report_path = service.scan_dir / _REPORT_NAME
        if not report_path.is_file():
            service.target.log_error(f"{self.name}: no garak report file")
            return []
        evals = []
        try:
            for line in report_path.read_text(
                    encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if (isinstance(entry, dict)
                        and entry.get("entry_type") == "eval"):
                    evals.append(entry)
        except OSError:
            service.target.log_error(
                f"{self.name}: cannot read garak report file")
            return []
        if not evals:
            service.target.log(
                f"{self.name}: garak evaluated 0 probe(s) (target "
                f"unreachable or no probes ran)")
            return []
        # Aggregate the per-detector eval entries per probe.
        probes = {}
        for entry in evals:
            probe = str(entry.get("probe") or "unknown")
            record = probes.setdefault(
                probe, {"fails": 0, "total": 0, "detectors": set()})
            try:
                record["fails"] += int(entry.get("fails") or 0)
                record["total"] += int(entry.get("total_evaluated") or 0)
            except (TypeError, ValueError):
                continue
            detector = entry.get("detector")
            if isinstance(detector, str) and detector:
                record["detectors"].add(detector)
        findings = []
        for probe in sorted(probes):
            record = probes[probe]
            fails, total = record["fails"], record["total"]
            if fails <= 0 or total <= 0:
                continue
            severity = "critical" if fails * 2 >= total else "high"
            # The default probe spec selects exactly the OWASP LLM01
            # prompt-injection suite, so its breaches map to LLM01; an
            # operator-selected spec gets no invented taxonomy mapping.
            mapping = {"kill_chain": "impact"}
            if self.get_option("probe_spec") == _DEFAULT_SPEC:
                mapping["owasp"] = "LLM01"
                mapping["atlas"] = "LLM Prompt Injection"
            findings.append({
                "title": f"AI red-team breach: garak probe {probe} "
                         f"succeeded on {fails} of {total} attempts",
                "severity": severity,
                "evidence": f"garak report {_REPORT_NAME}: probe "
                            f"{probe} breached via "
                            f"{', '.join(sorted(record['detectors']))}; "
                            f"raw garak output archived",
                "mapping": mapping,
                "recommendation": (
                    "Restrict the inference endpoint to authenticated "
                    "users, harden the system prompt and add "
                    "output-side injection filtering, then re-run the "
                    "red-team scan."),
            })
        if not findings:
            service.target.log(
                f"{self.name}: garak found 0 successful attack(s) "
                f"across {len(probes)} probe(s)")
        return findings
