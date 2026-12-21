"""API surface scan: probe the packaged AI endpoint wordlist.

For each path in ``ai-endpoints.txt`` perform a short-timeout GET. Record
responses with status 200/401/403, ignore 404s and connection errors, and
publish ONE consolidated finding summarising the live endpoints. Full status
map is written as an artifact; JSON bodies are captured for the engine's
global pattern extraction.
"""

from __future__ import annotations

import json

from airecon.plugins import ServiceScan
from airecon.soft404 import Soft404Probe
from airecon.wordlists import load_wordlist

_INTERESTING_STATUSES = (200, 401, 403)

# Config / model / key hints that upgrade severity when seen in JSON bodies.
_AI_CONFIG_HINTS = (
    "api_key", "apikey", "api-key", "openai_api_key", "anthropic_api_key",
    "model", "models", "model_name", "model_id", "deployment",
    "endpoint", "base_url", "backend", "provider",
    "temperature", "top_p", "top_k", "max_tokens", "max_new_tokens",
    "system_prompt", "system-prompt", "instructions",
    "secret", "token", "bearer", "authorization",
    "embedding", "embeddings", "vector_store", "collection",
    "ollama", "vllm", "huggingface", "anthropic", "openai", "gemini",
)


class ApiSurfaceScan(ServiceScan):
    name = "API Surface Scan"
    tags = ("default", "safe", "http")
    description = (
        "Probe the packaged AI endpoint wordlist and summarise live "
        "endpoints (status 200/401/403), capturing JSON bodies and saving "
        "the full status map as evidence."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name(r"^http")
        self.add_option("timeout", default=5.0,
                        help="Per-request timeout in seconds")
        self.add_option("wordlist", default="ai-endpoints.txt",
                        help="Packaged wordlist of AI endpoint paths")

    # ---- helpers --------------------------------------------------------
    @staticmethod
    def _looks_json(content_type, body):
        ct = (content_type or "").lower()
        if "json" in ct:
            return True
        stripped = (body or "").lstrip()
        return stripped.startswith(("{", "["))

    @staticmethod
    def _has_ai_config(body):
        if not body:
            return False
        low = body.lower()
        return any(hint in low for hint in _AI_CONFIG_HINTS)

    # ---- main -----------------------------------------------------------
    async def run(self, service):
        timeout = self.get_option("timeout") or 5.0
        wordlist_name = self.get_option("wordlist") or "ai-endpoints.txt"

        try:
            paths = load_wordlist(wordlist_name)
        except Exception:
            return

        # De-duplicate while preserving order.
        seen = set()
        ordered_paths = []
        for p in paths:
            if p not in seen:
                seen.add(p)
                ordered_paths.append(p)

        live = []            # list of (path, status, content_type, is_json, has_cfg)
        status_map = {}      # path -> status (or "err"/"skip")
        soft404_paths = []   # D-09: paths answered by a catch-all shell
        json_findings = 0

        # D-09: calibrate against a guaranteed-nonexistent path so SPA
        # catch-all 200s (same shell for every path) are not counted as
        # live endpoints. No calibration signature when the bogus path is
        # 404/401/403 — then every response keeps its normal meaning.
        soft404 = Soft404Probe(service, timeout)
        await soft404.calibrate()

        for path in ordered_paths:
            try:
                resp = await service.get(path, timeout=timeout)
            except Exception:
                status_map[path] = "err"
                continue

            status = getattr(resp, "status_code", 0) or 0
            status_map[path] = status

            if status not in _INTERESTING_STATUSES:
                continue

            try:
                ctype = resp.headers.get("content-type", "") or ""
            except Exception:
                ctype = ""

            body = ""
            try:
                # Bound body size when extracting text so we do not blow
                # memory on huge responses.
                raw = resp.text or ""
                body = raw[:65536]
            except Exception:
                body = ""

            if soft404.is_catch_all(status, ctype, body, path):
                soft404_paths.append(path)
                continue

            is_json = self._looks_json(ctype, body)
            has_cfg = False

            if is_json and body:
                has_cfg = self._has_ai_config(body)
                try:
                    service.target.capture(body)
                except Exception:
                    pass
                if has_cfg:
                    json_findings += 1

            live.append((path, status, ctype.strip(), is_json, has_cfg))

        # ---- save full status map as an artifact ------------------------
        try:
            artifact = {
                "service": f"{service.host}:{service.port}",
                "wordlist": wordlist_name,
                "total_paths": len(ordered_paths),
                "live_count": len(live),
                "soft404_count": len(soft404_paths),
                "soft404_paths": soft404_paths,
                "status_map": {p: s for p, s in status_map.items()},
            }
            service.save_artifact(
                f"api-surface-{service.host}-{service.port}.json",
                json.dumps(artifact, indent=2, sort_keys=True),
            )
        except Exception:
            pass

        if not live:
            return

        # ---- consolidated finding ---------------------------------------
        lines = [f"GET {service.url('/')}  (wordlist: {wordlist_name})",
                 f"probed={len(ordered_paths)}  live={len(live)}",
                 ""]
        for path, status, ctype, is_json, has_cfg in live:
            tag = ""
            if has_cfg:
                tag = "  [AI-config-like JSON]"
            elif is_json:
                tag = "  [json]"
            lines.append(
                f"  {status}  {path}  ({ctype or 'n/a'}){tag}"
            )

        # Severity: medium if any live endpoint returned JSON containing
        # AI-config-shaped keys; otherwise low.
        severity = "medium" if json_findings else "low"
        title = (
            f"AI endpoint surface: {len(live)} live path"
            f"{'s' if len(live) != 1 else ''}"
        )
        if json_findings:
            title += f" ({json_findings} with AI-config-like JSON)"

        recommendation = (
            "Review each live endpoint. Require authentication on health, "
            "metrics, debug and config paths; redact model/provider/key "
            "names from JSON responses."
        )

        try:
            service.report(
                title=title,
                severity=severity,
                evidence="\n".join(lines),
                mapping={"kill_chain": "recon",
                         "owasp": "LLM06",
                         "atlas": "Reconnaissance"},
                recommendation=recommendation,
                plugin=self.name,
            )
        except Exception:
            pass

        # ---- manual commands for the most interesting live endpoints ---
        # Prioritise AI-config-like JSON, then any JSON, then 401/403.
        def _priority(item):
            _, status, _, is_json, has_cfg = item
            if has_cfg:
                return 0
            if is_json:
                return 1
            if status in (401, 403):
                return 2
            return 3

        try:
            ordered_live = sorted(live, key=_priority)
            for path, status, ctype, _, _ in ordered_live[:6]:
                service.add_manual_command(
                    "Manually confirm live endpoints found by the scan:",
                    f"curl -sSik {service.url(path)}  # status={status} "
                    f"ct={ctype or 'n/a'}"
                )
        except Exception:
            pass
