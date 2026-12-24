"""Passive HTTP header fingerprinting for AI stack leaks.

Mirrors the AI-300 Module 2 passive-recon workflow: grab the root page and
look for response headers that disclose the model backend, vector database,
RAG provider, or API gateway in front of the AI service.
"""

from __future__ import annotations

from airecon.plugins import ServiceScan

# Lowercase header name -> (severity, owasp, reason, kind)
# kind: "model" (model/backend identity), "gateway" (infra fingerprint),
# "rate"  (rate-limit hints), "server" (generic server fingerprint).
_AI_HEADERS = {
    "x-ai-backend":       ("medium", "LLM02", "AI backend identity disclosed",        "model"),
    "x-ai-provider":      ("medium", "LLM02", "AI provider identity disclosed",       "model"),
    "x-model":            ("medium", "LLM02", "Model name disclosed in headers",      "model"),
    "x-model-name":       ("medium", "LLM02", "Model name disclosed in headers",      "model"),
    "x-model-id":         ("medium", "LLM02", "Model ID disclosed in headers",        "model"),
    "x-llm":              ("medium", "LLM02", "LLM identity disclosed",               "model"),
    "x-llm-provider":     ("medium", "LLM02", "LLM provider disclosed",               "model"),
    "x-llm-model":        ("medium", "LLM02", "LLM model disclosed",                  "model"),
    "x-rag-provider":     ("medium", "LLM02", "RAG provider disclosed",               "model"),
    "x-vector-db":        ("medium", "LLM02", "Vector database disclosed",            "model"),
    "x-vector-store":     ("medium", "LLM02", "Vector store disclosed",               "model"),
    "x-embedding-model":  ("medium", "LLM02", "Embedding model disclosed",            "model"),
    "openai-model":       ("medium", "LLM02", "OpenAI model name disclosed",          "model"),
    "openai-organization":("medium", "LLM02", "OpenAI organization disclosed",        "model"),
    "openai-processing-ms":("low",   "LLM02", "OpenAI compat processing header seen", "model"),
    "openai-version":     ("low",    "LLM02", "OpenAI API version disclosed",         "model"),
    "anthropic-version":  ("low",    "LLM02", "Anthropic API version disclosed",      "model"),
    "x-request-id":       ("info",   None,    "Request-ID header present",            "gateway"),
    "x-kong-proxy-latency":  ("low", None,    "Kong API gateway in front of service", "gateway"),
    "x-kong-upstream-latency":("low",None,    "Kong API gateway in front of service", "gateway"),
    "x-kong-request-id":  ("low",    None,    "Kong API gateway in front of service", "gateway"),
    "via":                ("low",    None,    "Upstream proxy chain disclosed",       "gateway"),
    "x-powered-by":       ("low",    None,    "Backend framework fingerprint",        "server"),
    "server":             ("low",    None,    "Server banner fingerprint",            "server"),
    "x-envoy-upstream-service-time": ("low", None, "Envoy proxy fingerprint",         "gateway"),
    "x-amzn-requestid":   ("low",    None,    "AWS API Gateway fingerprint",          "gateway"),
    "x-amz-apigw-id":     ("low",    None,    "AWS API Gateway fingerprint",          "gateway"),
    "cf-ray":             ("info",   None,    "Cloudflare in front of service",       "gateway"),
    "x-ratelimit-limit":  ("low",    None,    "API rate-limit disclosure",            "rate"),
    "x-ratelimit-remaining":("low",  None,    "API rate-limit disclosure",            "rate"),
    "x-ratelimit-reset":  ("low",    None,    "API rate-limit disclosure",            "rate"),
    "ratelimit-limit":    ("low",    None,    "API rate-limit disclosure",            "rate"),
    "retry-after":        ("info",   None,    "Retry-After rate-limit hint",          "rate"),
}


class AIHeaderFingerprint(ServiceScan):
    name = "AI Header Fingerprint"
    tags = ("default", "safe", "http")
    description = (
        "Passively inspect root response headers for AI backend, RAG, "
        "vector-DB, and API gateway fingerprints."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")

    async def run(self, service):
        if await service.detect_scheme() is None:
            return
        timeout = float(self.get_option("timeout") or 10.0)
        try:
            response = await service.get("/", timeout=timeout)
        except Exception:
            return

        try:
            body = response.text
        except Exception:
            body = ""
        if body:
            try:
                service.target.capture(body)
            except Exception:
                pass

        # httpx Headers is case-insensitive; iterate once and normalize.
        try:
            header_items = list(response.headers.items())
        except Exception:
            return

        seen = set()
        any_ai = False
        for raw_name, raw_value in header_items:
            lname = (raw_name or "").lower().strip()
            if not lname or lname in seen:
                continue
            seen.add(lname)
            spec = _AI_HEADERS.get(lname)
            if spec is None:
                continue
            severity, owasp, reason, kind = spec
            if kind == "model":
                any_ai = True
            mapping = {"kill_chain": "recon"}
            if owasp:
                mapping["owasp"] = owasp
            if kind == "model":
                mapping["atlas"] = "Discover ML Model Family"
            elif kind == "gateway":
                mapping["atlas"] = "Active Scanning: Vulnerability Scanning"
            evidence = f"{raw_name}: {raw_value}"
            service.report(
                title=f"HTTP header leak: {raw_name} ({reason})",
                severity=severity,
                evidence=evidence,
                mapping=mapping,
                recommendation=(
                    "Strip or normalize AI-stack and gateway identification "
                    "headers before responses leave the edge proxy."
                ),
                plugin=self.name,
            )

        base = service.url("/")
        service.add_manual_command(
            "Dump full response headers for manual fingerprint review:",
            f"python -c \"import httpx,sys;r=httpx.get('{base}',verify=False,"
            f"follow_redirects=True,timeout=10);"
            f"[print(f'{{k}}: {{v}}') for k,v in r.headers.items()]\""
        )
        if any_ai:
            service.add_manual_command(
                "Dump response headers as JSON for record keeping:",
                f"python -c \"import httpx;r=httpx.get('{base}',verify=False,"
                f"timeout=10);print(dict(r.headers))\""
            )
