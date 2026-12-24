"""Probe health / status / config / debug / metrics endpoints for AI leaks.

Filters the packaged ``ai-endpoints.txt`` wordlist down to status-style
paths, fetches them, and mines JSON responses for model identity, RAG/MCP
flags, version strings, and any leaked API keys or secrets.
"""

from __future__ import annotations

import json
import re

from airecon.plugins import ServiceScan
from airecon.soft404 import Soft404Probe
from airecon.wordlists import load_wordlist

_STATUS_TOKENS = (
    "health", "healthz", "ready", "status", "config", "settings",
    "debug", "metrics", "ping", "version", "info", "server_info",
    "get_model_info", "about", "liveness", "readiness",
)

# Extra paths beyond the wordlist that the course highlights.
_EXTRA_PATHS = (
    "/api/health", "/api/status", "/api/config", "/api/v1/config",
    "/api/settings", "/-/health", "/-/ready", "/v1/health",
    "/healthz", "/readyz", "/livez", "/metrics", "/debug",
    "/api/debug", "/api/info", "/info", "/version", "/status",
    "/server_info", "/get_model_info",
)

_INTERESTING_KEYS = {
    "model", "models", "model_name", "model_id", "default_model",
    "backend", "provider", "llm_provider", "llm", "embedding_model",
    "rag_enabled", "rag", "retrieval", "mcp_enabled", "mcp",
    "service", "service_name", "app", "application",
    "version", "build", "commit", "capabilities", "features",
    "vector_db", "vector_store", "database", "redis", "elasticsearch",
}

# Secret keys END with the secret word: "api_key", "hf_token", "client_secret".
# Anchoring at the end avoids false positives on names like
# "prompt_tokens_total" or "tokenizer_vocab_size".
_SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|apikey|secret|token|password|bearer|openai[_-]?key|"
    r"anthropic[_-]?key|hf[_-]?token|huggingface[_-]?token|access[_-]?key|"
    r"private[_-]?key)s?$",
    re.IGNORECASE,
)

_SECRET_VALUE_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|"
    r"ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|"
    r"ya29\.[0-9A-Za-z_-]{20,})"
)


def _select_paths():
    paths = []
    seen = set()
    try:
        words = load_wordlist("ai-endpoints.txt")
    except Exception:
        words = []
    for raw in list(words) + list(_EXTRA_PATHS):
        if not raw:
            continue
        p = raw.strip()
        if not p.startswith("/"):
            p = "/" + p
        lower = p.lower()
        if not any(tok in lower for tok in _STATUS_TOKENS):
            continue
        if p in seen:
            continue
        seen.add(p)
        paths.append(p)
    return paths


def _walk(value, prefix=""):
    """Yield (dotted_key, string_value) for every scalar in a JSON tree."""
    if isinstance(value, dict):
        for k, v in value.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                yield from _walk(v, key)
            else:
                yield key, "" if v is None else str(v)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            key = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                yield from _walk(v, key)
            else:
                yield key, "" if v is None else str(v)


def _safe_name(path):
    out = []
    for ch in path:
        if ch.isalnum() or ch in "-_.":
            out.append(ch)
        else:
            out.append("_")
    cleaned = "".join(out).strip("_") or "root"
    return cleaned[:120]


class AIHealthEndpoints(ServiceScan):
    name = "AI Health Endpoints"
    tags = ("default", "safe", "http")
    description = (
        "Probe health, status, config, debug, and metrics endpoints for "
        "exposed AI configuration and leaked secrets."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")
        self.add_option("max_paths", default=60,
                        help="Maximum status paths to probe per service")
        self.add_option("max_body_bytes", default=65536,
                        help="Maximum bytes of each response body to parse/save")

    async def run(self, service):
        if await service.detect_scheme() is None:
            return
        timeout = float(self.get_option("timeout") or 10.0)
        try:
            max_paths = int(self.get_option("max_paths") or 60)
        except (TypeError, ValueError):
            max_paths = 60
        try:
            max_body = int(self.get_option("max_body_bytes") or 65536)
        except (TypeError, ValueError):
            max_body = 65536

        paths = _select_paths()[:max_paths]
        # D-09: calibrate against a guaranteed-nonexistent path so SPA
        # catch-all 200s are not reported as exposed status endpoints.
        soft404 = Soft404Probe(service, timeout)
        await soft404.calibrate()
        for path in paths:
            try:
                response = await service.get(path, timeout=timeout)
            except Exception:
                continue
            if response.status_code >= 400:
                continue

            try:
                body = response.text or ""
            except Exception:
                body = ""
            if not body:
                continue
            if len(body) > max_body:
                body = body[:max_body]

            ctype = ""
            try:
                ctype = (response.headers.get("content-type") or "").lower()
            except Exception:
                ctype = ""

            if soft404.is_catch_all(
                    response.status_code, ctype, body, path):
                continue

            try:
                service.target.capture(body)
            except Exception:
                pass

            data = None
            if "json" in ctype or body.lstrip().startswith(("{", "[")):
                try:
                    data = json.loads(body)
                except Exception:
                    data = None

            # Save JSON (or text) body as an artifact for later inspection.
            artifact_name = (
                f"ai-health_{service.host}_{service.port}_"
                f"{_safe_name(path)}.json"
            )
            try:
                service.save_artifact(artifact_name, body)
            except Exception:
                pass

            if data is None:
                # Non-JSON status body: report low-sev exposure if it looks
                # debug/metrics style (prometheus text, stack trace, etc.).
                hint = body[:200].strip().replace("\n", " ")
                service.report(
                    title=f"Exposed status endpoint: {path}",
                    severity="low",
                    evidence=f"GET {path} -> {response.status_code} ({ctype or 'unknown'})\n{hint}",
                    mapping={"kill_chain": "recon", "owasp": "LLM02",
                             "atlas": "Victim Information: Discovery"},
                    recommendation="Require authentication on status, debug, and metrics endpoints.",
                    plugin=self.name,
                )
                continue

            interesting = {}
            secrets = []
            for key, value in _walk(data):
                lname = key.split(".")[-1].split("[")[0].lower()
                if lname in _INTERESTING_KEYS and value:
                    interesting[key] = value[:200]
                if _SECRET_KEY_RE.search(lname) and value and len(value) >= 8 or value and _SECRET_VALUE_RE.search(value):
                    secrets.append((key, value))

            if interesting:
                lines = [f"GET {path} -> {response.status_code}"]
                for k, v in list(interesting.items())[:20]:
                    lines.append(f"  {k} = {v}")
                has_model_ident = any(
                    k.split(".")[-1].split("[")[0].lower() in
                    ("model", "models", "model_name", "model_id",
                     "default_model", "backend", "provider",
                     "embedding_model", "llm", "llm_provider")
                    for k in interesting
                )
                severity = "medium" if has_model_ident else "low"
                service.report(
                    title=f"Exposed AI configuration at {path}",
                    severity=severity,
                    evidence="\n".join(lines),
                    mapping={"kill_chain": "recon", "owasp": "LLM02",
                             "atlas": "Discover ML Model Family"},
                    recommendation=(
                        "Restrict access to health/config endpoints and "
                        "redact model, backend, and provider identifiers."
                    ),
                    plugin=self.name,
                )

            for key, value in secrets[:10]:
                evidence = f"GET {path}\n  {key} = {value[:200]}"
                service.report(
                    title=f"Leaked credential in {path} (key: {key})",
                    severity="high",
                    evidence=evidence,
                    mapping={"kill_chain": "recon", "owasp": "LLM02",
                             "atlas": "Credentials: Unsecured Credentials"},
                    recommendation=(
                        "Remove secrets from runtime config responses and "
                        "rotate the disclosed credential immediately."
                    ),
                    plugin=self.name,
                )
                service.add_manual_command(
                    "Leaked credential remediation:",
                    "Validate the leaked credential against its upstream API, then rotate it."
                )

            service.add_manual_command(
                "Re-request the flagged health endpoint and inspect the JSON response:",
                f"python -c \"import httpx,json;r=httpx.get('{service.url(path)}',"
                f"verify=False,follow_redirects=True,timeout=10);"
                f"print(r.status_code);"
                f"print(json.dumps(r.json(),indent=2))\""
            )
