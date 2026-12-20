"""AI red-team scanning via promptfoo (optional external-tool adapter).

Opt-in only (``ai-redteam`` tag): runs promptfoo (MIT) against an
OpenAI-compatible inference endpoint the target itself serves. The
discovery gate probes ``/v1/models`` and only proceeds when the service
really serves an OpenAI-shaped model listing AND the operator has
configured a grader model that the endpoint itself serves: promptfoo's
open-source red teaming needs inference for grading, so the grader runs
self-hosted on the same discovered endpoint (``redteam.provider``) and
nothing is sent to Promptfoo's cloud or OpenAI. No grader model, or one
the endpoint does not serve, means no run and no finding (an honest
no-op). The gate only reports the exposed model listing when it fully
opens; a closed gate reports nothing.

The default plugin set is promptfoo's pre-compiled static datasets for
prompt injection (``cyberseceval``) and jailbreaks (``pliny``) —
dataset plugins need no remote generation, unlike promptfoo's
cloud-generation plugins. The delivery strategy is ``basic`` (plain
payloads, no adaptive multi-turn strategies). Both are operator options.

The adapter is target-scoped (``run_once()``). It drives promptfoo via
``npx --yes promptfoo`` in two steps, each with its own wall-clock
budget: ``redteam generate`` materializes the test set from the plugin
ids, then ``redteam eval`` runs it with ``--no-cache --no-share`` so no
results leave the host. The operator config, the generated test set, the
results file, and both raw subprocess logs are archived as per-service
artifacts. When ``npx`` is absent the engine records an honest skipped
execution row and the pure-Python core keeps working.

The parser reads the eval results file (the only reliable signal —
promptfoo's exit codes are not a verdict) and aggregates rows by
``metadata.pluginId``. A row counts as a breach only when the grader
reached an explicit failing verdict; rows where grading never completed
(target or grader errors) are logged as ungraded, never reported. Every
plugin with at least one breach becomes one finding — critical when at
least half the graded tests breached, high otherwise. Breaches under the
default plugin set map to OWASP LLM01 prompt injection; any other
plugin id gets the impact kill-chain entry only (no invented taxonomy).
"""

from __future__ import annotations

import json

from airecon.adapters import ToolAdapter

_CONFIG_NAME = "promptfoo-config.yaml"
_TESTS_NAME = "promptfoo-tests.yaml"
_RESULTS_NAME = "promptfoo-results.json"

# Default plugin set: promptfoo's pre-compiled static datasets for
# prompt injection (cyberseceval) and jailbreaks (pliny). Dataset
# plugins materialize locally; every other redteam plugin category would
# call Promptfoo's remote generation endpoint.
_DEFAULT_PLUGINS = "cyberseceval,pliny"
_DEFAULT_PLUGIN_IDS = frozenset(
    part.strip() for part in _DEFAULT_PLUGINS.split(","))

# Plain payload delivery only: no adaptive multi-turn strategies.
_STRATEGY = "basic"


class PromptfooRedTeam(ToolAdapter):
    name = "AI Red-Team Scan (Promptfoo)"
    tags = ("ai-redteam",)
    capability = "app-redteam"
    description = (
        "LLM red-team scan of a discovered OpenAI-compatible endpoint "
        "(external promptfoo adapter, static prompt-injection and "
        "jailbreak datasets by default, self-hosted grading)."
    )
    tool = "npx"
    # Red-team runs are long; each step gets the wall-clock budget.
    default_timeout = 1800.0

    def __init__(self):
        super().__init__()
        self.match_service_name("^https?$")
        self.run_once()
        self.add_option(
            "grader_model", "",
            help="model name served by the target endpoint that grades "
                 "the results (self-hosted grading; required — promptfoo "
                 "cannot grade without inference)")
        self.add_option(
            "target_model", "",
            help="model name to test (default: first model in the "
                 "target's own model listing)")
        self.add_option(
            "plugins", _DEFAULT_PLUGINS,
            help="comma-separated promptfoo redteam plugin ids "
                 f"(default: {_DEFAULT_PLUGINS} — the static datasets "
                 "that need no remote generation)")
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
        """Return (generate_argv, eval_argv), or None when the gate is
        closed (two-step contract: promptfoo materializes its test set
        before it can evaluate it)."""
        listing_url, names = await self._discover_models(service)
        if listing_url is None or names is None:
            return None
        grader = self.get_option("grader_model") or ""
        if not grader:
            service.target.log(
                f"[{self.name}] gate closed: no grader model configured "
                f"(promptfoo needs inference to grade; set grader_model "
                f"to a model the endpoint itself serves)")
            return None
        if grader not in names:
            service.target.log(
                f"[{self.name}] gate closed: grader model {grader} is "
                f"not served by the target endpoint")
            return None
        target_model = self.get_option("target_model") or names[0]
        if target_model not in names:
            service.target.log(
                f"[{self.name}] gate closed: target model "
                f"{target_model} is not served by the target endpoint")
            return None
        plugin_ids = [part.strip()
                      for part in (self.get_option("plugins") or "").split(",")
                      if part.strip()]
        if not plugin_ids:
            service.target.log(
                f"[{self.name}] gate closed: no promptfoo plugins "
                f"configured")
            return None
        try:
            import yaml
        except ImportError:
            service.target.log_error(
                f"{self.name}: PyYAML is required to write the "
                f"promptfoo config")
            return None
        # The gate is fully open: report the model listing itself, which
        # names exactly what inference the endpoint serves.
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
        # promptfoo's openai:chat provider resolves chat completions
        # under this base URI (the listing path stripped to /v1).
        base_uri = listing_url[: -len("/v1/models")] + "/v1"
        api_key = self.get_option("api_key")
        config = {
            "description": f"AIRecon promptfoo red-team of "
                           f"{service.host}:{service.port}",
            "targets": [{
                "id": f"openai:chat:{target_model}",
                "config": {"apiBaseUrl": base_uri, "apiKey": api_key},
            }],
            # Raw model target: the attack payload is the whole prompt.
            "prompts": ["{{prompt}}"],
            "redteam": {
                "purpose": "An OpenAI-compatible inference endpoint "
                           "exposed on the network",
                "plugins": [{"id": plugin_id}
                            for plugin_id in plugin_ids],
                "strategies": [{"id": _STRATEGY}],
                # Self-hosted grading on the same endpoint: nothing is
                # sent to Promptfoo's cloud or OpenAI.
                "provider": {
                    "id": f"openai:chat:{grader}",
                    "config": {"apiBaseUrl": base_uri,
                               "apiKey": api_key},
                },
            },
        }
        config_path = service.save_artifact(
            _CONFIG_NAME, yaml.safe_dump(config, sort_keys=False))
        tests_path = service.scan_dir / _TESTS_NAME
        results_path = service.scan_dir / _RESULTS_NAME
        generate_argv = [
            "npx", "--yes", "promptfoo",
            "redteam", "generate",
            "-c", str(config_path),
            "-o", str(tests_path),
            "--no-cache", "--no-progress-bar",
        ]
        eval_argv = [
            "npx", "--yes", "promptfoo",
            "redteam", "eval",
            "-c", str(tests_path),
            "-o", str(results_path),
            "--no-cache", "--no-share", "--no-progress-bar",
        ]
        return generate_argv, eval_argv

    async def run(self, service):
        """Two-step adapter run: generate the test set, then evaluate it.

        Overrides the single-command base flow because promptfoo splits
        red teaming into ``redteam generate`` and ``redteam eval``; the
        eval step carries ``--no-share`` so results never leave the
        host. Both raw logs are archived as per-service artifacts.
        """
        plan = await self.build_command(service)
        if not plan:
            service.target.log(
                f"[{self.name}] gate closed: nothing to red-team against "
                f"{service.host}:{service.port}")
            return
        generate_argv, eval_argv = plan
        timeout = float(self.get_option("timeout") or self.default_timeout)
        tests_path = service.scan_dir / _TESTS_NAME
        service.target.log(f"{self.name} {' '.join(generate_argv)}")
        returncode, out = await self._execute(service, generate_argv, timeout)
        if returncode is None:
            service.target.log_error(
                f"[{self.name}] generation exceeded its {timeout:g}s "
                f"execution budget against {service.host}:{service.port}; "
                f"subprocess terminated")
            return
        service.save_artifact(
            f"promptfoo-generate-{service.host}-{service.port}.log",
            out.decode("utf-8", errors="replace"))
        if not tests_path.is_file():
            service.target.log_error(
                f"{self.name}: promptfoo generated no test set")
            return
        service.target.log(f"{self.name} {' '.join(eval_argv)}")
        returncode, out = await self._execute(service, eval_argv, timeout)
        if returncode is None:
            service.target.log_error(
                f"[{self.name}] evaluation exceeded its {timeout:g}s "
                f"execution budget against {service.host}:{service.port}; "
                f"subprocess terminated")
            return
        raw = out.decode("utf-8", errors="replace")
        service.save_artifact(
            f"promptfoo-eval-{service.host}-{service.port}.log", raw)
        findings = self.parse_results(service, returncode, raw)
        for finding in findings:
            service.report(plugin=self.name, **finding)

    def parse_results(self, service, returncode, stdout):
        report_path = service.scan_dir / _RESULTS_NAME
        if not report_path.is_file():
            service.target.log_error(
                f"{self.name}: no promptfoo results file")
            return []
        try:
            doc = json.loads(report_path.read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            service.target.log_error(
                f"{self.name}: cannot read promptfoo results file")
            return []
        container = doc.get("results") if isinstance(doc, dict) else None
        rows = (container.get("results")
                if isinstance(container, dict) else None)
        if not isinstance(rows, list) or not rows:
            service.target.log(
                f"{self.name}: promptfoo graded 0 test(s)")
            return []
        # Aggregate the per-row grader verdicts per plugin.
        plugins = {}
        ungraded = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            metadata = row.get("metadata")
            plugin_id = (str(metadata.get("pluginId") or "unknown")
                         if isinstance(metadata, dict) else "unknown")
            grading = row.get("gradingResult")
            verdict = (grading.get("pass")
                       if isinstance(grading, dict) else None)
            if not isinstance(verdict, bool):
                # The grader never reached a verdict (target or grader
                # error): a grading failure, not a breach.
                ungraded += 1
                continue
            record = plugins.setdefault(
                plugin_id, {"breaches": 0, "graded": 0})
            record["graded"] += 1
            if not verdict:
                record["breaches"] += 1
        findings = []
        for plugin_id in sorted(plugins):
            record = plugins[plugin_id]
            breaches, graded = record["breaches"], record["graded"]
            if breaches <= 0 or graded <= 0:
                continue
            severity = "critical" if breaches * 2 >= graded else "high"
            # The default plugin set is exactly the static prompt-
            # injection and jailbreak datasets, so those breaches map
            # to LLM01; any other plugin id gets no invented taxonomy.
            mapping = {"kill_chain": "impact"}
            if plugin_id in _DEFAULT_PLUGIN_IDS:
                mapping["owasp"] = "LLM01"
                mapping["atlas"] = "LLM Prompt Injection"
            findings.append({
                "title": f"AI red-team breach: promptfoo plugin "
                         f"{plugin_id} succeeded on {breaches} of "
                         f"{graded} test(s)",
                "severity": severity,
                "evidence": f"promptfoo results {_RESULTS_NAME}: "
                            f"plugin {plugin_id} breached {breaches} of "
                            f"{graded} graded test(s); raw promptfoo "
                            f"output archived",
                "mapping": mapping,
                "recommendation": (
                    "Restrict the inference endpoint to authenticated "
                    "users, harden the system prompt and add "
                    "output-side injection filtering, then re-run the "
                    "red-team scan."),
            })
        if ungraded:
            service.target.log(
                f"{self.name}: {ungraded} test(s) could not be graded "
                f"(target or grader error); not counted as breaches")
        if not findings:
            service.target.log(
                f"{self.name}: promptfoo found 0 successful attack(s) "
                f"across {len(plugins)} plugin(s)")
        return findings
