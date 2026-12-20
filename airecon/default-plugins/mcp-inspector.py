"""MCP protocol validation via the official MCP Inspector CLI, with a
native JSON-RPC fallback.

Capability-ownership matrix row: "MCP enumeration | native JSON-RPC |
MCP Inspector | Inspector when present, else native". This plugin owns
the capability end to end: it first discovers a live MCP endpoint with
AIRecon's own JSON-RPC initialize handshake (identical probe surface to
the default-profile MCP Enumerate plugin), then validates that endpoint
with the official Inspector CLI when Node.js is present, and falls back
to native JSON-RPC list calls when it is not. Normalized evidence is
identical either way; only the validation depth differs (the Inspector's
--strict tool-schema portability gate has no native equivalent and is
honestly marked "not performed" on the fallback path).

Honesty contract:
- No MCP endpoint discovered -> gate closed, nothing reported.
- Endpoint discovered but no list method answered -> nothing reported
  (the default-profile MCP Enumerate plugin owns plain exposure
  reporting); every failure is logged.
- Inspector failures (auth required, unreachable, server error, rate
  limited, unparsable output) are logged with the CLI's own error code
  and never silently retried through the native path mid-run.
- One finding per error-severity Inspector schema finding; lower
  severities are folded into the enumeration finding's evidence as
  counts. No invented taxonomy: schema portability failures map to
  OWASP LLM06 only (no kill-chain stage is claimed for a conformance
  defect).
"""

from __future__ import annotations

import json
import re
import shutil

from airecon.adapters import ToolAdapter


MCP_PROTOCOL_VERSION = "2024-11-05"

# Streamable-HTTP / message-based MCP endpoint candidates (shared probe
# surface with the default-profile MCP Enumerate plugin).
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

CLIENT_INFO = {"name": "airecon", "version": "0.1"}

_INSPECTOR_PACKAGE = "@modelcontextprotocol/inspector"

# Inspector assertion set: spec-version negotiation plus the three list
# methods. tools/list additionally runs the --strict schema portability
# gate (exit 6 when error-severity findings exist; the payload is still
# emitted and parsed).
_INSPECTOR_METHODS = (
    "initialize",
    "tools/list",
    "resources/list",
    "prompts/list",
)

# Native fallback assertion set (the discovery handshake already
# performed initialize natively).
MCP_METHODS = ("tools/list", "resources/list", "prompts/list")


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


def _looks_like_jsonrpc(data):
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
        # Endpoints may be bare paths or full URLs; a JSON wrapper is
        # also seen.
        if value.startswith("{"):
            try:
                obj = json.loads(value)
            except Exception:
                continue
            for k in ("uri", "url", "endpoint"):
                v = obj.get(k) if isinstance(obj, dict) else None
                if isinstance(v, str) and v:
                    return v
        elif value.startswith("/") or value.startswith("http"):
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
    # SSE-wrapped JSON ("data: {...}" one or more times) — take last
    # complete.
    last = None
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if chunk.startswith("{") or chunk.startswith("["):
                try:
                    last = json.loads(chunk)
                except Exception:
                    continue
    return last


def _extract_json_objects(text):
    """Parse every complete top-level JSON object in a subprocess stream.

    The Inspector prints one JSON object for --format json, but the
    merged stdout/stderr stream can interleave status text with the
    payload (and the error envelope on failure), so after a whole-stream
    parse fails, scan for balanced top-level objects.
    """
    if not text:
        return []
    objects = []
    stripped = text.strip()
    if stripped:
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            objects.append(doc)
    if objects:
        return objects
    depth = 0
    start = None
    in_string = False
    escaped = False
    for i, ch in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start is not None:
                    chunk = text[start:i + 1]
                    try:
                        doc = json.loads(chunk)
                    except ValueError:
                        doc = None
                    if isinstance(doc, dict):
                        objects.append(doc)
                    start = None
    return objects


class MCPInspectorValidation(ToolAdapter):
    name = "MCP Protocol Validation (MCP Inspector)"
    tags = ("mcp-audit",)
    capability = ("mcp-enumeration", "mcp-protocol-validation")
    description = (
        "Deep MCP protocol validation of a discovered Model Context "
        "Protocol endpoint: spec-version negotiation and tool/resource/"
        "prompt enumeration via the official MCP Inspector CLI, with a "
        "native JSON-RPC fallback when Node.js is absent (capability-"
        "ownership matrix: Inspector when present, else native)."
    )
    # No ``tool``: the engine's missing-binary gate must NOT skip this
    # plugin, because the native JSON-RPC fallback owns the capability
    # when Node is absent.
    default_timeout = 600.0

    def __init__(self):
        super().__init__()
        self.match_service_name("^https?$")

    # ------------------------------------------------------------------
    # Native JSON-RPC transport (discovery + fallback), shared probe
    # surface with the default-profile MCP Enumerate plugin.
    # ------------------------------------------------------------------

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

    async def _handshake(self, service, path):
        """Native initialize probe. Return (session_id, init_result);
        (None, None) when the path is not a live MCP endpoint."""
        resp = await self._post_json(service, path, _initialize_payload())
        if resp is None:
            return None, None
        status = getattr(resp, "status_code", 0)
        if status not in (200, 202):
            return None, None
        try:
            body = resp.text or ""
        except Exception:
            body = ""
        data = _parse_jsonrpc_body(body)
        if not _looks_like_jsonrpc(data) or data.get("error"):
            return None, None
        session_id = None
        try:
            headers = resp.headers
            for key in ("Mcp-Session-Id", "MCP-Session-Id",
                        "mcp-session-id"):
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
        return session_id, _extract_result(data)

    async def _discover_endpoint(self, service):
        """Probe the shared candidate paths with the native initialize
        handshake. Return {path, transport, session_id, init} or None."""
        for path in MCP_HTTP_PATHS:
            session_id, init = await self._handshake(service, path)
            if init is not None:
                return {
                    "path": path,
                    "transport": "http",
                    "session_id": session_id,
                    "init": init,
                }
        for sse_path in MCP_SSE_PATHS:
            resp = await self._get(service, sse_path)
            if resp is None:
                continue
            status = getattr(resp, "status_code", 0)
            if status != 200:
                continue
            try:
                body = resp.text or ""
            except Exception:
                body = ""
            content_type = ""
            try:
                content_type = resp.headers.get("content-type", "") or ""
            except Exception:
                content_type = ""
            if "event-stream" not in content_type.lower() and \
                    "data:" not in body:
                continue
            endpoint = _parse_sse_endpoint(body)
            if not endpoint:
                continue
            if endpoint.startswith("http"):
                m = re.match(r"https?://[^/]+(/.*)$", endpoint)
                endpoint = m.group(1) if m else sse_path
            session_id, init = await self._handshake(service, endpoint)
            if init is not None:
                return {
                    "path": endpoint,
                    "transport": "sse",
                    "session_id": session_id,
                    "init": init,
                }
        return None

    async def _native_call(self, service, path, method, session_id, rpc_id):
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

    # ------------------------------------------------------------------
    # MCP Inspector CLI path.
    # ------------------------------------------------------------------

    def _inspector_argv(self, url, transport, method):
        argv = [
            "npx", "--yes", _INSPECTOR_PACKAGE,
            "--cli", url,
            "--transport", transport,
            "--stored-auth-only",
            "--method", method,
        ]
        if method == "tools/list":
            argv.append("--strict")
        argv.extend(["--format", "json"])
        return argv

    async def _inspector_suite(self, service, url, transport, native_init):
        """Run the Inspector assertion set. Return (init_result, lists,
        schema_findings, notes); every failure is logged, never retried
        through the native path mid-run."""
        timeout = float(self.get_option("timeout") or self.default_timeout)
        init_result = native_init
        lists = {}
        schema_findings = []
        notes = {}
        for method in _INSPECTOR_METHODS:
            argv = self._inspector_argv(url, transport, method)
            service.target.log(f"{self.name} {' '.join(argv)}")
            returncode, out = await self._execute(service, argv, timeout)
            if returncode is None:
                service.target.log_error(
                    f"[{self.name}] {method} exceeded its {timeout:g}s "
                    f"execution budget against {service.host}:{service.port}; "
                    "subprocess terminated"
                )
                notes[method] = "execution budget exceeded"
                continue
            raw = out.decode("utf-8", errors="replace")
            try:
                safe = re.sub(
                    r"[^A-Za-z0-9_.-]+", "_",
                    f"{method}_{service.host}_{service.port}",
                )
                service.save_artifact(
                    f"mcp-inspector-{safe}.log", raw,
                )
            except Exception:
                pass
            payload = None
            envelope = None
            for obj in _extract_json_objects(raw):
                if "result" in obj:
                    payload = obj
                elif "error" in obj:
                    envelope = obj
            if payload is None:
                code = ""
                message = ""
                if isinstance(envelope, dict):
                    err = envelope.get("error")
                    if isinstance(err, dict):
                        code = str(err.get("code") or "")
                        message = str(err.get("message") or "")
                detail = f"{code}: {message}" if code else \
                    f"unparsable output (exit {returncode})"
                service.target.log_error(
                    f"[{self.name}] {method}: inspector failed: {detail}"
                )
                notes[method] = f"inspector failed ({detail})"
                continue
            result = payload.get("result")
            if method == "initialize":
                if isinstance(result, dict):
                    init_result = result
                notes[method] = "ok"
            else:
                if isinstance(result, dict):
                    lists[method] = result
                notes[method] = "ok"
                if method == "tools/list":
                    found = payload.get("schemaFindings")
                    if isinstance(found, list):
                        schema_findings = [
                            f for f in found if isinstance(f, dict)
                        ]
        return init_result, lists, schema_findings, notes

    async def _native_suite(self, service, path, session_id):
        """Native fallback assertion set over the discovery session."""
        lists = {}
        notes = {}
        rpc_id = 2
        for method in MCP_METHODS:
            result = await self._native_call(
                service, path, method, session_id, rpc_id,
            )
            rpc_id += 1
            if result is None:
                service.target.log_error(
                    f"[{self.name}] {method}: native fallback call refused "
                    f"or unparsable at {service.host}:{service.port}"
                )
                notes[method] = "native call refused or unparsable"
            else:
                lists[method] = result
                notes[method] = "ok (native fallback)"
        return lists, notes

    # ------------------------------------------------------------------
    # Normalization (identical for both validation sources).
    # ------------------------------------------------------------------

    def _normalize(self, url, transport, init_result, lists,
                   schema_findings, notes, inspector_validated):
        findings = []
        if not lists:
            return findings
        server_info = {}
        if isinstance(init_result, dict):
            server_info = init_result.get("serverInfo") or {}
        server_name = str(
            server_info.get("name") or "unknown server"
        ) if isinstance(server_info, dict) else "unknown server"
        server_version = ""
        if isinstance(server_info, dict):
            server_version = str(server_info.get("version") or "")
        server_label = f"{server_name} {server_version}".strip()
        protocol_version = ""
        capabilities = []
        if isinstance(init_result, dict):
            protocol_version = str(init_result.get("protocolVersion") or "")
            caps = init_result.get("capabilities")
            if isinstance(caps, dict):
                capabilities = sorted(str(k) for k in caps.keys())

        tools = lists.get("tools/list", {}).get("tools") or []
        resources = lists.get("resources/list", {}).get("resources") or []
        prompts = lists.get("prompts/list", {}).get("prompts") or []

        summary_lines = [f"Endpoint: {url} (transport: {transport})"]
        summary_lines.append(f"Server: {server_label} "
                             f"(protocol {protocol_version or 'unknown'})")
        summary_lines.append(
            "Capabilities: " + (", ".join(capabilities) if capabilities
                                else "none declared")
        )
        if inspector_validated:
            summary_lines.append(
                "Tool-schema portability validation: MCP Inspector "
                "--strict gate"
            )
        else:
            summary_lines.append(
                "Tool-schema portability validation: not performed "
                "(MCP Inspector unavailable; native JSON-RPC fallback)"
            )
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
                        "  schema: "
                        + json.dumps(schema, sort_keys=True)[:500]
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
        summary_lines.append("")
        summary_lines.append("Method availability: " + "; ".join(
            f"{method}: {notes.get(method, 'not run')}"
            for method in _INSPECTOR_METHODS
        ))
        error_findings = [
            f for f in schema_findings
            if str(f.get("severity") or "").lower() == "error"
        ]
        lower_findings = len(schema_findings) - len(error_findings)
        if schema_findings:
            summary_lines.append(
                f"Inspector schema findings: {len(error_findings)} "
                f"error-severity (reported separately), {lower_findings} "
                "lower-severity (folded into this report)"
            )

        severity = "high" if tools else "medium"
        title = (
            f"MCP protocol validation: {server_label} at {url} exposes "
            f"{len(tools)} tool(s), {len(resources)} resource(s), "
            f"{len(prompts)} prompt(s)"
        )
        findings.append({
            "title": title,
            "severity": severity,
            "evidence": "\n".join(summary_lines),
            "mapping": {
                "owasp": "LLM06",
                "kill_chain": "recon",
                "atlas": "MCP Tool Discovery",
            },
            "recommendation": (
                "Restrict the MCP endpoint to authenticated clients and "
                "validate every advertised tool schema. Enumerated tools, "
                "resources, and prompts reveal the exact capabilities an "
                "LLM can invoke and form the basis for tool-poisoning and "
                "permission-abuse attacks (AI-300 Module 7)."
            ),
            "plugin": self.name,
        })
        for entry in error_findings:
            tool_label = str(
                entry.get("tool") or entry.get("toolName") or "unknown tool"
            )
            try:
                entry_text = json.dumps(entry, indent=2, default=str)
            except Exception:
                entry_text = str(entry)
            findings.append({
                "title": f"MCP tool schema portability failure: "
                         f"{tool_label}",
                "severity": "high",
                "evidence": (
                    f"Endpoint: {url} (transport: {transport})\n"
                    f"Server: {server_label}\n"
                    "Inspector --strict schema finding (error severity):\n"
                    + entry_text[:2000]
                ),
                "mapping": {"owasp": "LLM06"},
                "recommendation": (
                    "Fix the advertised tool schema (the Inspector finding "
                    "carries a suggested fix). Strict MCP clients reject "
                    "malformed schemas, and permissive clients may "
                    "mis-parse attacker-controlled parameters during tool "
                    "invocation."
                ),
                "plugin": self.name,
            })
        return findings

    # ------------------------------------------------------------------
    # Entry point.
    # ------------------------------------------------------------------

    async def run(self, service):
        if service.service_name not in ("http", "https"):
            return
        discovered = await self._discover_endpoint(service)
        if discovered is None:
            service.target.log(
                f"[{self.name}] gate closed: no MCP endpoint answered a "
                f"JSON-RPC initialize handshake at "
                f"{service.host}:{service.port}"
            )
            return
        path = discovered["path"]
        transport = discovered["transport"]
        url = service.url(path)
        service.add_manual_command(
            "MCP protocol validation via the official Inspector CLI:",
            "npx --yes " + _INSPECTOR_PACKAGE
            + " --cli " + url
            + " --transport " + transport
            + " --stored-auth-only"
            + " --method tools/list --strict --format json",
        )
        if shutil.which("npx"):
            service.target.log(
                f"[{self.name}] MCP Inspector found; running the CLI "
                f"assertion set against {url}"
            )
            init_result, lists, schema_findings, notes = (
                await self._inspector_suite(
                    service, url, transport, discovered["init"],
                )
            )
            inspector_validated = True
        else:
            service.target.log(
                f"[{self.name}] MCP Inspector unavailable (npx not found); "
                f"falling back to native MCP JSON-RPC enumeration of {url}"
            )
            init_result = discovered["init"]
            lists, notes = await self._native_suite(
                service, path, discovered["session_id"],
            )
            notes["initialize"] = "ok (native handshake)"
            schema_findings = []
            inspector_validated = False
            try:
                safe = re.sub(
                    r"[^A-Za-z0-9_.-]+", "_",
                    f"{service.host}_{service.port}",
                )
                service.save_artifact(
                    f"mcp-inspector-native_{safe}.json",
                    json.dumps(
                        {"endpoint": url, "transport": transport,
                         "results": lists},
                        indent=2,
                        default=str,
                    ),
                )
            except Exception:
                pass
        findings = self._normalize(
            url, transport, init_result, lists, schema_findings,
            notes, inspector_validated,
        )
        for finding in findings:
            service.report(**finding)
