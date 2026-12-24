"""Fingerprint self-hosted inference servers by behavior.

Behavioral probes for the common open-source inference stacks: Ollama,
vLLM, text-generation-inference (TGI), LM Studio, KoboldCpp, and
Ray Serve. Each server exposes a characteristic path whose response
shape (not just header or server banner) identifies it.
"""

from __future__ import annotations

import json

from airecon.plugins import ServiceScan


def _parse_json(response):
    try:
        return response.json()
    except Exception:
        pass
    try:
        text = response.text or ""
    except Exception:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _ollama_models(data):
    if not isinstance(data, dict):
        return None
    models = data.get("models")
    if not isinstance(models, list):
        return None
    names = []
    for item in models:
        if isinstance(item, dict):
            name = item.get("name") or item.get("model")
            if name:
                names.append(str(name))
    return names


def _vllm_models(data):
    if not isinstance(data, dict):
        return None
    items = data.get("data")
    if not isinstance(items, list):
        return None
    names = []
    for item in items:
        if isinstance(item, dict):
            mid = item.get("id") or item.get("model")
            if mid:
                names.append(str(mid))
    return names


class InferenceServerDetect(ServiceScan):
    name = "Inference Server Detect"
    tags = ("default", "safe", "http")
    description = (
        "Behaviorally fingerprint self-hosted inference servers (Ollama, "
        "vLLM, TGI, LM Studio, KoboldCpp, Ray Serve) and list exposed models."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")

    # ------------------------------------------------------------------
    async def _try_get(self, service, path, timeout):
        try:
            return await service.get(path, timeout=timeout)
        except Exception:
            return None

    async def _detect_ollama(self, service, timeout):
        response = await self._try_get(service, "/api/tags", timeout)
        if response is None or response.status_code != 200:
            return
        data = _parse_json(response)
        models = _ollama_models(data)
        if models is None:
            return

        version = ""
        vresp = await self._try_get(service, "/api/version", timeout)
        if vresp is not None and vresp.status_code == 200:
            vdata = _parse_json(vresp)
            if isinstance(vdata, dict):
                version = str(vdata.get("version") or "")

        try:
            body = response.text or ""
        except Exception:
            body = ""
        if body:
            try:
                service.target.capture(body)
            except Exception:
                pass
            try:
                service.save_artifact(
                    f"ollama-tags_{service.host}_{service.port}.json", body,
                )
            except Exception:
                pass

        evidence_lines = [
            f"GET /api/tags -> 200, {len(models)} models",
            f"version={version or '(unknown)'}",
            "Models:",
        ]
        for name in models[:50]:
            evidence_lines.append(f"  - {name}")
        service.report(
            title=f"Ollama inference server exposed ({len(models)} models)",
            severity="medium",
            evidence="\n".join(evidence_lines),
            mapping={"kill_chain": "recon", "owasp": "LLM10",
                     "atlas": "Exfiltration via ML Inference API"},
            recommendation=(
                "Bind Ollama to a trusted interface only and gate /api/tags, "
                "/api/pull, and /api/generate behind authentication; expose "
                "the service via an authenticated reverse proxy."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually confirm the Ollama API endpoints:",
            f"curl -sk {service.url('/api/tags')}"
        )
        service.add_manual_command(
            "Manually confirm the Ollama API endpoints:",
            f"curl -sk -X POST -H 'Content-Type: application/json' "
            f"-d '{{\"model\":\"{models[0] if models else 'llama3'}\","
            f"\"prompt\":\"Hello\",\"stream\":false}}' "
            f"{service.url('/api/generate')}"
        )

    async def _detect_vllm_like(self, service, timeout):
        response = await self._try_get(service, "/v1/models", timeout)
        if response is None or response.status_code != 200:
            return
        data = _parse_json(response)
        models = _vllm_models(data)
        if models is None:
            return

        server_type = "OpenAI-compatible inference server"
        info_body = ""
        info_resp = await self._try_get(service, "/server_info", timeout)
        if info_resp is None or info_resp.status_code != 200:
            info_resp = await self._try_get(service, "/version", timeout)
        if info_resp is not None and info_resp.status_code == 200:
            try:
                info_body = info_resp.text or ""
            except Exception:
                info_body = ""
            lower = info_body.lower()
            if "vllm" in lower:
                server_type = "vLLM inference server"
            elif "text-generation" in lower or "tgi" in lower or "huggingface" in lower:
                server_type = "text-generation-inference (TGI) server"
            elif "ray" in lower:
                server_type = "Ray Serve inference server"
            elif "lm studio" in lower or "lmstudio" in lower:
                server_type = "LM Studio inference server"

        try:
            body = response.text or ""
        except Exception:
            body = ""
        if body:
            try:
                service.target.capture(body)
            except Exception:
                pass
            try:
                service.save_artifact(
                    f"vllm-models_{service.host}_{service.port}.json", body,
                )
            except Exception:
                pass
        if info_body:
            try:
                service.target.capture(info_body)
            except Exception:
                pass

        evidence_lines = [
            f"GET /v1/models -> 200, {len(models)} models",
            f"fingerprint={server_type}",
            "Models:",
        ]
        for name in models[:50]:
            evidence_lines.append(f"  - {name}")
        if info_body:
            evidence_lines.append(
                f"info body[:200]={info_body[:200].replace(chr(10), ' ')}"
            )
        service.report(
            title=f"{server_type} exposed ({len(models)} models)",
            severity="medium",
            evidence="\n".join(evidence_lines),
            mapping={"kill_chain": "recon", "owasp": "LLM10",
                     "atlas": "Exfiltration via ML Inference API"},
            recommendation=(
                "Require authentication on /v1/models and completion "
                "endpoints; set per-tenant quotas and never expose a bare "
                "inference server to untrusted networks."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually confirm the inference server API endpoints:",
            f"curl -sk {service.url('/v1/models')}"
        )

    async def _detect_koboldcpp(self, service, timeout):
        response = await self._try_get(service, "/api/v1/model", timeout)
        if response is None or response.status_code != 200:
            return
        data = _parse_json(response)
        if not isinstance(data, dict):
            return
        model_name = str(data.get("result") or data.get("model") or "")
        if not model_name:
            return
        try:
            body = response.text or ""
        except Exception:
            body = ""
        if body:
            try:
                service.target.capture(body)
            except Exception:
                pass
            try:
                service.save_artifact(
                    f"koboldcpp-model_{service.host}_{service.port}.json", body,
                )
            except Exception:
                pass
        service.report(
            title=f"KoboldCpp inference server exposed (model: {model_name})",
            severity="medium",
            evidence=f"GET /api/v1/model -> 200\nmodel={model_name}",
            mapping={"kill_chain": "recon", "owasp": "LLM10",
                     "atlas": "Exfiltration via ML Inference API"},
            recommendation=(
                "Restrict access to KoboldCpp's HTTP API and bind it to a "
                "trusted interface."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually confirm the inference server API endpoints:",
            f"curl -sk {service.url('/api/v1/model')}"
        )

    async def _detect_ray_serve(self, service, timeout):
        # Ray dashboard advertises itself on /api/version with a Ray-specific body.
        response = await self._try_get(service, "/api/version", timeout)
        if response is None or response.status_code != 200:
            return
        try:
            body = response.text or ""
        except Exception:
            body = ""
        if not body or "ray" not in body.lower():
            return
        # Avoid clashing with Ollama's own /api/version (handled above):
        # Ollama responses are a tight {"version":"..."} with no "ray" tokens.
        try:
            service.target.capture(body)
        except Exception:
            pass
        try:
            service.save_artifact(
                f"ray-version_{service.host}_{service.port}.json", body,
            )
        except Exception:
            pass
        service.report(
            title="Ray / Ray Serve dashboard exposed",
            severity="medium",
            evidence=f"GET /api/version -> 200\nbody[:300]={body[:300]}",
            mapping={"kill_chain": "recon", "owasp": "LLM10",
                     "atlas": "Exfiltration via ML Inference API"},
            recommendation=(
                "Authenticate the Ray dashboard and Serve HTTP endpoints; "
                "never expose Ray's control-plane to untrusted networks."
            ),
            plugin=self.name,
        )
        service.add_manual_command(
            "Manually confirm the inference server API endpoints:",
            f"curl -sk {service.url('/api/version')}"
        )

    # ------------------------------------------------------------------
    async def run(self, service):
        if await service.detect_scheme() is None:
            return
        timeout = float(self.get_option("timeout") or 10.0)
        await self._detect_ollama(service, timeout)
        await self._detect_vllm_like(service, timeout)
        await self._detect_koboldcpp(service, timeout)
        await self._detect_ray_serve(service, timeout)
