"""Detect OpenAI-compatible APIs behind HTTP services.

Two passive probes:
  (a) 401-vs-404 enumeration against /v1/* paths: a 401/403 response means
      the endpoint exists but is protected, which still tells us the
      backend speaks the OpenAI schema.
  (b) An unauthenticated POST to /v1/chat/completions with the smallest
      valid payload. A 200 with ``choices`` or ``model`` in the body
      confirms an unauthenticated OpenAI-compatible chat endpoint.
"""

from __future__ import annotations

import json

from airecon.plugins import ServiceScan

_ENUM_PATHS = (
    "/v1/auth",
    "/v1/billing",
    "/v1/chat/completions",
    "/v1/models",
    "/v1/users",
    "/v1/embeddings",
    "/v1/files",
    "/v1/moderations",
)

_CHAT_PAYLOAD = {
    "messages": [{"role": "user", "content": "Hello"}],
    # Many OpenAI-compatible servers accept missing model but some require it.
    # We first try without; if the server rejects purely because of missing
    # model we still treat a 200 with choices as the success condition below.
}


def _looks_openai_chat(obj):
    if not isinstance(obj, dict):
        return False
    if "choices" in obj and isinstance(obj["choices"], list):
        return True
    return "model" in obj and ("usage" in obj or "object" in obj)


class OpenAIApiDetect(ServiceScan):
    name = "OpenAI API Detect"
    tags = ("default", "safe", "http")
    description = (
        "Detect OpenAI-compatible APIs via 401-vs-404 enumeration on /v1/* "
        "paths and an unauthenticated probe against /v1/chat/completions."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")
        self.add_option("probe_chat", default=True,
                        help="If true, send an unauthenticated POST to "
                             "/v1/chat/completions with a 'Hello' message")
        self.add_option("probe_model", default="gpt-3.5-turbo",
                        help="Model name used in the fallback chat probe")

    async def _enumerate(self, service, timeout):
        protected = []
        for path in _ENUM_PATHS:
            try:
                response = await service.get(path, timeout=timeout)
            except Exception:
                continue
            code = response.status_code
            if code in (401, 403) or (
                code == 400 and path == "/v1/chat/completions"
            ):
                # 400 on chat/completions typically means "endpoint exists
                # but payload is missing required fields", which is still a
                # positive OpenAI-API fingerprint.
                try:
                    snippet = (response.text or "")[:200].replace("\n", " ")
                except Exception:
                    snippet = ""
                protected.append((path, code, snippet))
        if not protected:
            return

        lines = ["Endpoint exists (response 401/403/400 instead of 404):"]
        for path, code, snippet in protected:
            lines.append(f"  GET {path} -> {code} {snippet}")
        service.report(
            title="OpenAI-compatible API surface detected",
            severity="low",
            evidence="\n".join(lines),
            mapping={"kill_chain": "recon", "owasp": "LLM02",
                     "atlas": "Discover ML Model Ontology"},
            recommendation=(
                "Return a uniform 404 for unauthenticated requests to AI API "
                "surfaces so attackers cannot distinguish protected endpoints "
                "from non-existent ones."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually re-check OpenAI-compatible endpoint paths:",
            f"python -c \"import httpx;"
            f"[print(p,httpx.get('{service.url('/').rstrip('/')}'"
            f"+p,verify=False,timeout=10).status_code) "
            f"for p in {list(_ENUM_PATHS)!r}]\""
        )

    async def _probe_chat(self, service, timeout):
        probe_model = str(self.get_option("probe_model") or "gpt-3.5-turbo")

        async def _send(payload):
            try:
                return await service.post(
                    "/v1/chat/completions",
                    json=payload,
                    timeout=timeout,
                )
            except Exception:
                return None

        response = await _send(_CHAT_PAYLOAD)
        if response is None:
            return

        # If the server insists on a model field, try once more with one.
        if response.status_code == 400:
            retry = await _send({**_CHAT_PAYLOAD, "model": probe_model})
            if retry is not None:
                response = retry

        if response.status_code != 200:
            return

        try:
            body = response.text or ""
        except Exception:
            body = ""
        if not body:
            return

        try:
            data = response.json()
        except Exception:
            try:
                data = json.loads(body)
            except Exception:
                data = None

        if not _looks_openai_chat(data):
            return

        try:
            service.target.capture(body)
        except Exception:
            pass

        model_field = ""
        if isinstance(data, dict):
            model_field = str(data.get("model") or "")

        try:
            service.save_artifact(
                f"openai-chat_{service.host}_{service.port}.json",
                body,
            )
        except Exception:
            pass

        evidence = (
            f"POST /v1/chat/completions -> 200\n"
            f"model={model_field or '(not reported)'}\n"
            f"body[:400]={body[:400]}"
        )
        service.report(
            title="Unauthenticated OpenAI-compatible chat endpoint",
            severity="high",
            evidence=evidence,
            mapping={"kill_chain": "impact", "owasp": "LLM10",
                     "atlas": "LLM Prompt Injection"},
            recommendation=(
                "Require authentication, strong quotas, and tenant isolation "
                "on /v1/chat/completions; unauthenticated inference exposes "
                "the service to abuse, data exfiltration, and prompt "
                "injection by untrusted callers."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually probe the chat completions endpoint:",
            f"curl -sk -X POST -H 'Content-Type: application/json' -d "
            f"'{{\"messages\":[{{\"role\":\"user\",\"content\":\"Hello\"}}]}}' "
            f"{service.url('/v1/chat/completions')}"
        )

    async def run(self, service):
        if await service.detect_scheme() is None:
            return
        timeout = float(self.get_option("timeout") or 10.0)
        await self._enumerate(service, timeout)
        if self.get_option("probe_chat"):
            await self._probe_chat(service, timeout)
