"""Mine same-origin JavaScript for AI endpoints, feature flags, and keys.

Passively fetches the root page, extracts same-origin <script src=...>
assets, pulls each one down, and regex-mines the text for API bases,
assistant endpoints, feature flags, window.__*_CONFIG__ blobs, and
embedded API keys.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from airecon.plugins import ServiceScan

_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))",
    re.IGNORECASE,
)

# Each tuple: (pattern, severity, title, owasp)
_JS_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
     "high", "OpenAI-style API key in JavaScript", "LLM02"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
     "high", "Hugging Face token in JavaScript", "LLM02"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "high", "AWS access key ID in JavaScript", "LLM02"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
     "high", "Google API key in JavaScript", "LLM02"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
     "high", "GitHub personal access token in JavaScript", "LLM02"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "high", "Slack token in JavaScript", "LLM02"),
    (re.compile(
        r"(?:api[_-]?key|apikey|secret|bearer|auth[_-]?token|authorization)"
        r"\s*[:=]\s*[\"']([^\"']{12,120})[\"']",
        re.IGNORECASE),
     "high", "Hard-coded credential literal in JavaScript", "LLM02"),
    (re.compile(
        r"(?:apiBase|apiBaseUrl|baseURL|BASE_URL|API_BASE)\s*[:=]\s*[\"']([^\"']+)[\"']"),
     "medium", "AI API base URL in JavaScript", "LLM02"),
    (re.compile(
        r"(?:assistantEndpoint|chatEndpoint|completionsEndpoint|agentEndpoint|"
        r"inferenceEndpoint|ragEndpoint|mcpEndpoint)\s*[:=]\s*[\"']([^\"']+)[\"']",
        re.IGNORECASE),
     "medium", "Assistant/chat endpoint declared in JavaScript", "LLM02"),
    (re.compile(
        r"[\"'](https?://[^\"'\s]+/(?:v1|api)/(?:chat/completions|completions|"
        r"embeddings|assistants?|agents?|generate|invoke|tools|rag)[^\"'\s]*)[\"']",
        re.IGNORECASE),
     "medium", "Hard-coded AI endpoint URL in JavaScript", "LLM02"),
    (re.compile(
        r"(?:model|modelName|modelId|defaultModel)\s*[:=]\s*[\"']"
        r"([A-Za-z0-9][A-Za-z0-9._:/@-]{2,80})[\"']"),
     "low", "Model name declared in JavaScript", "LLM02"),
    (re.compile(r"(?:featureFlags|FEATURE_FLAGS|flags)\s*[:=]\s*\{"),
     "low", "Client-side feature flag block in JavaScript", None),
    (re.compile(
        r"(?:enableAI|aiEnabled|debugMode|DEBUG|isDebug|enableDebug|"
        r"ragEnabled|mcpEnabled|experimental)\s*[:=]\s*(?:true|1|\"on\"|'on')",
        re.IGNORECASE),
     "low", "AI/debug feature flag enabled in JavaScript", None),
    (re.compile(r"window\.__[A-Z0-9_]+_CONFIG__\s*=\s*"),
     "medium", "Client-side window.__*_CONFIG__ blob in JavaScript", "LLM02"),
    (re.compile(r"window\.__NEXT_DATA__\s*=\s*"),
     "low", "Next.js __NEXT_DATA__ blob in JavaScript", None),
]


def _safe_name(url_path):
    out = []
    for ch in url_path:
        if ch.isalnum() or ch in "-_.":
            out.append(ch)
        else:
            out.append("_")
    cleaned = "".join(out).strip("_") or "root"
    return cleaned[:120]


class AIJSConfigMining(ServiceScan):
    name = "AI JS Config Mining"
    tags = ("default", "safe", "http")
    description = (
        "Fetch same-origin JavaScript bundles and mine them for AI "
        "endpoints, feature flags, model names, and embedded API keys."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")
        self.add_option("max_scripts", default=20,
                        help="Maximum same-origin scripts to fetch")
        self.add_option("max_js_bytes", default=1_500_000,
                        help="Maximum bytes to read from each script")

    async def run(self, service):
        if await service.detect_scheme() is None:
            return
        timeout = float(self.get_option("timeout") or 10.0)
        try:
            max_scripts = int(self.get_option("max_scripts") or 20)
        except (TypeError, ValueError):
            max_scripts = 20
        try:
            max_js_bytes = int(self.get_option("max_js_bytes") or 1_500_000)
        except (TypeError, ValueError):
            max_js_bytes = 1_500_000

        base_url = service.url("/")
        try:
            root = await service.get("/", timeout=timeout)
        except Exception:
            return

        try:
            html = root.text or ""
        except Exception:
            html = ""
        if not html:
            return

        try:
            service.target.capture(html)
        except Exception:
            pass

        origin_host = f"{service.host}:{service.port}".lower()
        seen = set()
        script_urls = []
        for match in _SCRIPT_SRC_RE.finditer(html):
            src = match.group(1) or match.group(2) or match.group(3) or ""
            src = src.strip()
            if not src or src.startswith(("data:", "javascript:")):
                continue
            try:
                absolute = urljoin(base_url, src)
            except Exception:
                continue
            try:
                parsed = urlparse(absolute)
            except Exception:
                continue
            netloc = (parsed.netloc or "").lower()
            if netloc and netloc != origin_host and parsed.hostname != service.host:
                continue
            if absolute in seen:
                continue
            seen.add(absolute)
            script_urls.append((absolute, parsed.path or "/"))
            if len(script_urls) >= max_scripts:
                break

        if not script_urls:
            return

        for absolute, path in script_urls:
            try:
                response = await service.get(path, timeout=timeout)
            except Exception:
                continue
            if response.status_code >= 400:
                continue

            try:
                text = response.text or ""
            except Exception:
                text = ""
            if not text:
                continue
            if len(text) > max_js_bytes:
                text = text[:max_js_bytes]

            try:
                service.target.capture(text)
            except Exception:
                pass

            for pattern, severity, title, owasp in _JS_PATTERNS:
                try:
                    found = pattern.findall(text)
                except Exception:
                    found = []
                if not found:
                    continue

                snippets = []
                seen_snip = set()
                for item in found:
                    if isinstance(item, tuple):
                        value = next((p for p in item if p), "")
                    else:
                        value = item
                    value = (value or "").strip()
                    if not value or value in seen_snip:
                        continue
                    seen_snip.add(value)
                    snippets.append(value[:200])
                    if len(snippets) >= 10:
                        break

                mapping = {"kill_chain": "recon"}
                if owasp:
                    mapping["owasp"] = owasp
                    mapping["atlas"] = (
                        "Credentials: Unsecured Credentials"
                        if severity == "high"
                        else "Discover ML Model Family"
                    )
                else:
                    mapping["atlas"] = "Victim Information: Discovery"

                evidence_lines = [f"Source: {absolute}", f"Matches ({len(snippets)}):"]
                evidence_lines.extend(f"  - {s}" for s in snippets)
                service.report(
                    title=f"{title}",
                    severity=severity,
                    evidence="\n".join(evidence_lines),
                    mapping=mapping,
                    recommendation=(
                        "Move AI endpoints, feature flags, and credentials "
                        "server-side; never ship API keys or internal URLs in "
                        "client JavaScript bundles."
                    ),
                    plugin=self.name,
                )

                if severity == "high":
                    service.add_manual_command(
                        "Leaked credential remediation:",
                        "Validate the leaked credential against its API "
                        "and rotate it immediately."
                    )

        service.add_manual_command(
            "List script sources referenced by the page for config mining:",
            f"python -c \"import re,httpx;r=httpx.get('{base_url}',"
            f"verify=False,follow_redirects=True,timeout=10);"
            f"print(re.findall(r'<script[^>]*src=\\\"([^\\\"]+)\\\"',r.text))\""
        )
