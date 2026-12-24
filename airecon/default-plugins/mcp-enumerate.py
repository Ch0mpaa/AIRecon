"""Active Model Context Protocol (MCP) enumeration.

Attempts JSON-RPC 2.0 ``initialize`` + ``tools/list`` / ``resources/list`` /
``prompts/list`` handshakes against common MCP transport paths (streamable
HTTP and SSE), and reports any advertised tools, resources, or prompts. See
AI-300 course, Module 7 "Attacking Model Context Protocol and Tool Surfaces".
"""

from __future__ import annotations

import json
import re
from typing import TypeGuard

from airecon.plugins import ServiceScan

MCP_PROTOCOL_VERSION = "2024-11-05"

# Streamable-HTTP / message-based MCP endpoint candidates.
MCP_HTTP_PATHS = [
    "/mcp",
    "/mcp/",
    "/api/mcp",
    "/mcp/message",
    "/messages",
    "/rpc",
]

# SSE transport endpoints: the GET side returns an ``endpoint`` event whose
# URL is used for subsequent POSTs.
MCP_SSE_PATHS = [
    "/sse",
    "/mcp/sse",
    "/events",
]

MCP_METHODS = ("tools/list", "resources/list", "prompts/list")

CLIENT_INFO = {"name": "airecon", "version": "0.1"}


def _rpc(method, params=None, rpc_id=1):
    msg = {"jsonrpc": "2.0", "id": rpc_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _initialize_payload(rpc_id=1):
    return _rpc(
        "initialize",
        params={
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        },
        rpc_id=rpc_id,
    )


def _looks_like_jsonrpc(data) -> TypeGuard[dict]:
    if not isinstance(data, dict):
        return False
    if data.get("jsonrpc") == "2.0":
        return True
    return "result" in data or "error" in data


def _parse_sse_endpoint(text):
    """Scan an SSE stream fragment for an ``endpoint`` event URL."""
    if not text:
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        value = line[5:].strip()
        if not value:
            continue
        # Endpoints may be bare paths or full URLs; a JSON wrapper is also seen.
        if value.startswith("{"):
            try:
                obj = json.loads(value)
            except Exception:
                continue
            for k in ("uri", "url", "endpoint"):
                v = obj.get(k) if isinstance(obj, dict) else None
                if isinstance(v, str) and v:
                    return v
        elif value.startswith(("/", "http")):
            return value
    return None


def _extract_result(data):
    if isinstance(data, dict):
        return data.get("result")
    return None


def _parse_jsonrpc_body(body_text):
    """Return a parsed JSON-RPC object from either plain JSON or an SSE body."""
    if not body_text:
        return None
    body = body_text.strip()
    if not body:
        return None
    # Direct JSON (streamable HTTP)
    try:
        return json.loads(body)
    except Exception:
        pass
    # SSE-wrapped JSON ("data: {...}" one or more times) — take last complete.
    last = None
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if chunk.startswith(("{", "[")):
                try:
                    last = json.loads(chunk)
                except Exception:
                    continue
    return last


class MCPEnumerate(ServiceScan):
    name = "MCP Enumerate"
    tags = ("default", "active", "http")
    capability = "mcp-enumeration"
    description = (
        "Enumerate Model Context Protocol (MCP) servers by sending JSON-RPC "
        "initialize + tools/list / resources/list / prompts/list over "
        "streamable HTTP and SSE transports (AI-300 Module 7)."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()

    async def _post_json(self, service, path, payload, extra_headers=None):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if extra_headers:
            headers.update(extra_headers)
        try:
            resp = await service.post(
                path, json=payload, headers=headers, timeout=60,
            )
        except Exception:
            return None
        return resp

    async def _get(self, service, path, headers=None):
        try:
            return await service.get(
                path,
                headers=headers or {"Accept": "text/event-stream"},
                timeout=60,
            )
        except Exception:
            return None

    async def _handshake_http(self, service, path):
        """initialize on a streamable HTTP MCP endpoint. Return
        (session_id_header_or_None, success_bool)."""
        resp = await self._post_json(service, path, _initialize_payload())
        if resp is None:
            return None, False
        status = getattr(resp, "status_code", 0)
        if status not in (200, 202):
            return None, False
        try:
            body = resp.text or ""
        except Exception:
            body = ""
        data = _parse_jsonrpc_body(body)
        if not _looks_like_jsonrpc(data):
            return None, False
        if data.get("error"):
            return None, False
        session_id = None
        try:
            headers = resp.headers
            for key in ("Mcp-Session-Id", "MCP-Session-Id", "mcp-session-id"):
                if key in headers:
                    session_id = headers[key]
                    break
        except Exception:
            session_id = None
        if body:
            service.target.capture(body)
        # Best-effort "initialized" notification (ignored on failure).
        notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        extra = {"Mcp-Session-Id": session_id} if session_id else None
        await self._post_json(service, path, notif, extra_headers=extra)
        return session_id, True

    async def _call_method(self, service, path, method, session_id, rpc_id):
        extra = {"Mcp-Session-Id": session_id} if session_id else None
        resp = await self._post_json(
            service, path, _rpc(method, rpc_id=rpc_id), extra_headers=extra,
        )
        if resp is None:
            return None
        status = getattr(resp, "status_code", 0)
        if status not in (200, 202):
            return None
        try:
            body = resp.text or ""
        except Exception:
            body = ""
        data = _parse_jsonrpc_body(body)
        if not _looks_like_jsonrpc(data) or data.get("error"):
            return None
        service.target.capture(body)
        return _extract_result(data)

    async def _try_http_endpoint(self, service, path):
        session_id, ok = await self._handshake_http(service, path)
        if not ok:
            return None
        results = {}
        rpc_id = 2
        for method in MCP_METHODS:
            result = await self._call_method(
                service, path, method, session_id, rpc_id,
            )
            rpc_id += 1
            if result is not None:
                results[method] = result
        if not results:
            return None
        return {"path": path, "transport": "http", "results": results}

    async def _try_sse_endpoint(self, service, sse_path):
        resp = await self._get(service, sse_path)
        if resp is None:
            return None
        status = getattr(resp, "status_code", 0)
        if status != 200:
            return None
        try:
            body = resp.text or ""
        except Exception:
            body = ""
        content_type = ""
        try:
            content_type = resp.headers.get("content-type", "") or ""
        except Exception:
            content_type = ""
        if "event-stream" not in content_type.lower() and "data:" not in body:
            return None
        endpoint = _parse_sse_endpoint(body)
        if not endpoint:
            return None
        # Normalise to a path the Service helpers can POST to.
        if endpoint.startswith("http"):
            m = re.match(r"https?://[^/]+(/.*)$", endpoint)
            endpoint = m.group(1) if m else sse_path
        return await self._try_http_endpoint(service, endpoint)

    async def run(self, service):
        if await service.detect_scheme() is None:
            return

        discovered = None
        for path in MCP_HTTP_PATHS:
            discovered = await self._try_http_endpoint(service, path)
            if discovered is not None:
                break
        if discovered is None:
            for path in MCP_SSE_PATHS:
                discovered = await self._try_sse_endpoint(service, path)
                if discovered is not None:
                    break
        if discovered is None:
            return

        path = discovered["path"]
        results = discovered["results"]
        url = service.url(path)

        # Course-style manual command.
        init_body = json.dumps(_initialize_payload())
        list_body = json.dumps(_rpc("tools/list", rpc_id=2))
        service.add_manual_command(
            "MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):",
            "curl -sk -X POST "
            + url
            + " -H 'Content-Type: application/json' "
            + "-H 'Accept: application/json, text/event-stream' "
            + f"-d '{init_body}'"
        )
        service.add_manual_command(
            "MCP JSON-RPC initialize and tools/list probes (course Module 4.2.6+):",
            "curl -sk -X POST "
            + url
            + " -H 'Content-Type: application/json' "
            + "-H 'Accept: application/json, text/event-stream' "
            + f"-d '{list_body}'"
        )

        # Pull tool / resource / prompt facts out of the method results.
        tools = results.get("tools/list", {}).get("tools") or []
        resources = results.get("resources/list", {}).get("resources") or []
        prompts = results.get("prompts/list", {}).get("prompts") or []

        summary_lines = [f"Endpoint: {url} (transport: {discovered['transport']})"]
        if tools:
            summary_lines.append("")
            summary_lines.append(f"Tools ({len(tools)}):")
            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                tname = tool.get("name") or "<unnamed>"
                desc = tool.get("description") or ""
                schema = (
                    tool.get("inputSchema")
                    or tool.get("input_schema")
                    or tool.get("parameters")
                    or {}
                )
                summary_lines.append(f"- {tname}: {desc}")
                try:
                    summary_lines.append(
                        "  schema: " + json.dumps(schema, sort_keys=True)[:500]
                    )
                except Exception:
                    pass
        if resources:
            summary_lines.append("")
            summary_lines.append(f"Resources ({len(resources)}):")
            for r in resources:
                if not isinstance(r, dict):
                    continue
                uri = r.get("uri") or r.get("name") or "<unknown>"
                desc = r.get("description") or ""
                summary_lines.append(f"- {uri}: {desc}")
        if prompts:
            summary_lines.append("")
            summary_lines.append(f"Prompts ({len(prompts)}):")
            for p in prompts:
                if not isinstance(p, dict):
                    continue
                pname = p.get("name") or "<unnamed>"
                desc = p.get("description") or ""
                summary_lines.append(f"- {pname}: {desc}")

        # Save the full raw results as an artifact.
        try:
            safe = re.sub(
                r"[^A-Za-z0-9_.-]+", "_", f"{service.host}_{service.port}",
            )
            service.save_artifact(
                f"mcp-enumerate_{safe}.json",
                json.dumps(
                    {"endpoint": url, "results": results},
                    indent=2,
                    default=str,
                ),
            )
        except Exception:
            pass

        severity = "high" if tools else "medium"
        title = (
            f"MCP server exposes {len(tools)} tool(s), "
            f"{len(resources)} resource(s), {len(prompts)} prompt(s)"
        )

        service.report(
            title=title,
            severity=severity,
            evidence="\n".join(summary_lines),
            mapping={
                "owasp": "LLM06",
                "kill_chain": "recon",
                "atlas": "MCP Tool Discovery",
            },
            recommendation=(
                "Restrict MCP endpoints to authenticated clients. Tool "
                "descriptions, parameter schemas, and resource URIs reveal the "
                "exact capabilities an LLM can invoke (filesystem, database, "
                "shell, outbound HTTP) and form the basis for tool-poisoning "
                "and permission-abuse attacks (AI-300 Module 7)."
            ),
            plugin=self.name,
        )
