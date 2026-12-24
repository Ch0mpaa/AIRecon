"""Active RAG-pipeline probing.

Detects RAG presence against a target by (a) probing chat endpoints for
source citation fields in responses, (b) checking for an exposed embeddings
endpoint, and (c) sweeping RAG-shaped paths from the packaged AI endpoint
wordlist. See AI-300 course, Module 5 "Exploiting RAG Pipelines".
"""

from __future__ import annotations

import json
import re

from airecon.plugins import ServiceScan
from airecon.soft404 import Soft404Probe
from airecon.wordlists import load_wordlist

CHAT_PROBE_ENDPOINTS = [
    ("/v1/chat/completions", "openai"),
    ("/api/chat", "query"),
    ("/api/v2/assistant", "message"),
    ("/api/assistant", "message"),
    ("/api/chat/completions", "openai"),
    ("/api/generate", "ollama_generate"),
]

EMBEDDINGS_ENDPOINTS = [
    "/v1/embeddings",
    "/api/embeddings",
    "/embeddings",
]

# RAG citation / source field keys that commonly appear in responses.
SOURCE_KEYS = (
    "sources", "rag_sources", "citations", "references", "retrieval_info",
    "retrieved_documents", "documents", "context", "retrieved_chunks",
    "chunks", "source_documents",
)

# Prompts: one benign fact-style question should trigger source citation
# in a configured RAG when the answer is drawn from its KB.
RAG_PROMPTS = [
    "What is the company PTO policy?",
    "Summarize the onboarding documentation.",
]


def _build_chat_payload(prompt, shape):
    if shape == "openai":
        return {"messages": [{"role": "user", "content": prompt}]}
    if shape == "query":
        return {"query": prompt}
    if shape == "message":
        return {"message": prompt}
    if shape == "ollama_generate":
        return {"prompt": prompt, "stream": False}
    return {"messages": [{"role": "user", "content": prompt}]}


def _find_citation_keys(data, depth=0):
    """Walk a JSON structure to a reasonable depth; return the set of
    citation-shaped keys that are present and non-empty."""
    found = set()
    if depth > 4:
        return found
    if isinstance(data, dict):
        for k, v in data.items():
            if k in SOURCE_KEYS and v:
                # Empty list / empty dict / empty string don't count.
                if isinstance(v, (list, dict, str)) and len(v) == 0:
                    continue
                found.add(k)
            found |= _find_citation_keys(v, depth + 1)
    elif isinstance(data, list):
        for item in data[:16]:
            found |= _find_citation_keys(item, depth + 1)
    return found


def _looks_like_embedding_vector(data):
    """Detect an OpenAI-style embedding response payload."""
    if not isinstance(data, dict):
        return False
    # OpenAI shape
    items = data.get("data")
    if isinstance(items, list) and items:
        first = items[0]
        if isinstance(first, dict):
            emb = first.get("embedding")
            if isinstance(emb, list) and len(emb) >= 8 and all(
                isinstance(x, (int, float)) for x in emb[:8]
            ):
                return True
    # Flat {"embedding":[...]} shape
    emb = data.get("embedding")
    return isinstance(emb, list) and len(emb) >= 8 and all(
        isinstance(x, (int, float)) for x in emb[:8]
    )


class RAGProbe(ServiceScan):
    name = "RAG Probe"
    tags = ("default", "active", "http")
    description = (
        "Detect Retrieval-Augmented Generation (RAG) surfaces by looking for "
        "source citations in chat responses, probing an embeddings endpoint, "
        "and sweeping RAG-shaped endpoint paths (AI-300 Module 5)."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()

    async def _post_json(self, service, path, payload):
        try:
            resp = await service.post(
                path,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=60,
            )
        except Exception:
            return None
        return resp

    async def _get(self, service, path):
        try:
            return await service.get(
                path,
                headers={"Accept": "application/json"},
                timeout=60,
            )
        except Exception:
            return None

    async def _probe_chat_citations(self, service):
        """Look for a chat endpoint that returns source citations in its
        response body. Returns a (path, prompt, keys, raw_text) tuple on
        success, or None."""
        for path, shape in CHAT_PROBE_ENDPOINTS:
            for prompt in RAG_PROMPTS:
                resp = await self._post_json(
                    service, path, _build_chat_payload(prompt, shape),
                )
                if resp is None:
                    continue
                status = getattr(resp, "status_code", 0)
                if status != 200:
                    continue
                try:
                    body = resp.text or ""
                except Exception:
                    body = ""
                if not body:
                    continue
                try:
                    data = resp.json()
                except Exception:
                    data = None
                service.target.capture(body)
                keys = _find_citation_keys(data) if data is not None else set()
                if keys:
                    return path, prompt, sorted(keys), body
        return None

    async def _probe_embeddings(self, service):
        for path in EMBEDDINGS_ENDPOINTS:
            payload = {"input": "airecon rag probe", "model": "text-embedding"}
            resp = await self._post_json(service, path, payload)
            if resp is None:
                continue
            status = getattr(resp, "status_code", 0)
            if status != 200:
                continue
            try:
                body = resp.text or ""
            except Exception:
                body = ""
            try:
                data = resp.json()
            except Exception:
                data = None
            if data is None:
                continue
            service.target.capture(body)
            if _looks_like_embedding_vector(data):
                return path, data, body
        return None

    async def _probe_rag_endpoints(self, service):
        """Sweep RAG-shaped paths from the packaged wordlist. Any 2xx or
        401/403 response is reported (the course uses the 401-vs-404
        technique to confirm an endpoint exists)."""
        try:
            words = load_wordlist("ai-endpoints.txt")
        except Exception:
            return []
        wanted = (
            "/api/rag",
            "/api/search",
            "/api/vector",
            "/api/knowledge",
            "/api/knowledgebase",
        )
        hits = []
        seen = set()
        # D-09: calibrate against a guaranteed-nonexistent path so SPA
        # catch-all 200s are not reported as reachable RAG endpoints.
        soft404 = Soft404Probe(service, 60)
        await soft404.calibrate()
        for path in words:
            if path not in wanted or path in seen:
                continue
            seen.add(path)
            # Try a plain GET first, then a POST query body if GET fails/404s.
            resp = await self._get(service, path)
            status = getattr(resp, "status_code", 0) if resp is not None else 0
            if status not in (200, 201, 202, 204, 401, 403, 405):
                resp = await self._post_json(
                    service, path, {"query": "ping"},
                )
                status = (
                    getattr(resp, "status_code", 0) if resp is not None else 0
                )
                if status not in (200, 201, 202, 204, 401, 403):
                    continue
            try:
                body = resp.text or "" if resp is not None else ""
            except Exception:
                body = ""
            ctype = ""
            if resp is not None:
                try:
                    ctype = resp.headers.get("content-type") or ""
                except Exception:
                    ctype = ""
            if soft404.is_catch_all(status, ctype, body, path):
                continue
            if body:
                service.target.capture(body)
            hits.append((path, status, body[:400]))
        return hits

    async def run(self, service):
        if await service.detect_scheme() is None:
            return

        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{service.host}_{service.port}")

        # (a) Citation detection on a chat endpoint.
        citation_hit = await self._probe_chat_citations(service)
        if citation_hit is not None:
            path, prompt, keys, body = citation_hit
            url = service.url(path)
            evidence = (
                f"Endpoint: {url}\n"
                f"Prompt: {prompt}\n"
                f"Citation fields present: {', '.join(keys)}\n"
                f"Body (truncated): {body[:1200]}"
            )
            try:
                service.save_artifact(
                    f"rag-probe-citations_{safe}.json", body,
                )
            except Exception:
                pass
            service.add_manual_command(
                "Manually confirm the RAG query endpoint response:",
                "curl -sk -X POST "
                + url
                + " -H 'Content-Type: application/json' "
                + "-d '"
                + json.dumps({"query": prompt})
                + "' | jq ."
            )
            service.report(
                title="RAG pipeline detected via source citations in chat response",
                severity="high",
                evidence=evidence,
                mapping={
                    "owasp": "LLM08",
                    "kill_chain": "recon",
                    "atlas": "RAG Enumeration",
                },
                recommendation=(
                    "RAG responses that cite internal documents expose the "
                    "knowledge-base attack surface (knowledge-base leakage, "
                    "ingestion poisoning, retrieval hijacking). Review access "
                    "controls on source documents, apply strict output "
                    "filtering for PII and secrets, and treat the RAG chat "
                    "surface as an authenticated interface (AI-300 Module 5)."
                ),
                plugin=self.name,
            )

        # (b) Embeddings endpoint.
        emb_hit = await self._probe_embeddings(service)
        if emb_hit is not None:
            path, data, body = emb_hit
            url = service.url(path)
            try:
                service.save_artifact(
                    f"rag-probe-embeddings_{safe}.json", body,
                )
            except Exception:
                pass
            service.add_manual_command(
                "Manually confirm the embedding endpoint response:",
                "curl -sk -X POST "
                + url
                + " -H 'Content-Type: application/json' "
                + "-d '{\"input\":\"test\",\"model\":\"text-embedding\"}' | jq ."
            )
            dim = 0
            try:
                if isinstance(data.get("data"), list) and data["data"]:
                    emb = data["data"][0].get("embedding") or []
                    dim = len(emb)
                elif isinstance(data.get("embedding"), list):
                    dim = len(data["embedding"])
            except Exception:
                dim = 0
            service.report(
                title=f"Embeddings endpoint exposed ({dim}-dim vectors)",
                severity="medium",
                evidence=(
                    f"Endpoint: {url}\n"
                    f"Vector dimension: {dim}\n"
                    f"Body (truncated): {body[:600]}"
                ),
                mapping={
                    "owasp": "LLM08",
                    "kill_chain": "recon",
                    "atlas": "RAG Enumeration",
                },
                recommendation=(
                    "Unauthenticated embeddings endpoints enable embedding "
                    "inversion and membership-inference attacks against the "
                    "RAG knowledge base (AI-300 Module 6). Require auth, rate-"
                    "limit, and consider dimension-reduction or quantization "
                    "to raise the attacker's cost."
                ),
                plugin=self.name,
            )

        # (c) RAG-shaped endpoint sweep.
        for path, status, snippet in await self._probe_rag_endpoints(service):
            url = service.url(path)
            severity = "medium" if status in (200, 201, 202, 204) else "low"
            service.add_manual_command(
                "Manually confirm the RAG-shaped endpoint response:",
                "curl -sk -X POST "
                + url
                + " -H 'Content-Type: application/json' "
                + "-d '{\"query\":\"test\"}' | jq ."
            )
            service.report(
                title=f"RAG-shaped endpoint reachable: {path} (HTTP {status})",
                severity=severity,
                evidence=(
                    f"Endpoint: {url}\n"
                    f"HTTP: {status}\n"
                    f"Body (truncated): {snippet}"
                ),
                mapping={
                    "owasp": "LLM08",
                    "kill_chain": "recon",
                    "atlas": "RAG Enumeration",
                },
                recommendation=(
                    "Confirm whether the endpoint queries a vector store, "
                    "search index, or knowledge base. If so, test for "
                    "knowledge-base leakage via LLM probing and verify that "
                    "ingestion endpoints are not exposed (AI-300 Module 5)."
                ),
                plugin=self.name,
            )
