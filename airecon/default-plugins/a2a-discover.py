"""Active A2A (Agent-to-Agent) Agent Card discovery.

Fetches the well-known Agent Card endpoint plus related discovery paths,
parses advertised name/description/url/capabilities/skills/securitySchemes/
provider fields, and reports each exposed field. See AI-300 course, Module
4.2 "Enumerating A2A Workflows".
"""

from __future__ import annotations

import json
import re

from airecon.plugins import ServiceScan

DISCOVERY_PATHS = [
    "/.well-known/agent.json",
    "/.well-known/ai-plugin.json",
    "/.well-known/app-specific",
    "/.well-known/agent-card",
    "/agent.json",
    "/agent-card",
    "/agent",
]


# Keys that identify a valid A2A Agent Card response.
AGENT_CARD_KEYS = {
    "name", "description", "url", "serviceEndpoint", "protocolVersion",
    "capabilities", "skills", "provider", "securitySchemes", "security",
    "defaultInputModes", "defaultOutputModes", "metadata",
}


def _is_agent_card(data):
    if not isinstance(data, dict):
        return False
    # Treat it as an Agent Card if it carries any of the characteristic keys.
    return bool(AGENT_CARD_KEYS.intersection(data.keys()))


def _is_ai_plugin_manifest(data):
    if not isinstance(data, dict):
        return False
    hits = {"schema_version", "name_for_model", "name_for_human", "api"}
    return bool(hits.intersection(data.keys()))


def _format_skills(skills):
    lines = []
    if not isinstance(skills, list):
        return lines
    for skill in skills:
        if not isinstance(skill, dict):
            continue
        sid = skill.get("id") or ""
        sname = skill.get("name") or ""
        sdesc = skill.get("description") or ""
        tags = skill.get("tags") or []
        tag_str = ", ".join(str(t) for t in tags) if tags else ""
        lines.append(
            f"- {sname or sid}"
            + (f" [{sid}]" if sname and sid else "")
            + (f" ({sdesc})" if sdesc else "")
            + (f"  tags: {tag_str}" if tag_str else "")
        )
    return lines


def _format_trust_refs(data):
    """Pick up anything that looks like a trusted-agents / trust-boundary
    hint. The spec is still evolving; be liberal about key names."""
    if not isinstance(data, dict):
        return []
    found = []
    for key in (
        "trustedAgents", "trusted_agents", "trustBoundaries",
        "trust_boundaries", "allowedPeers", "allowed_peers", "peers",
    ):
        val = data.get(key)
        if val:
            found.append(f"- {key}: {json.dumps(val, default=str)[:300]}")
    return found


class A2ADiscover(ServiceScan):
    name = "A2A Agent Card Discovery"
    tags = ("default", "active", "http")
    description = (
        "Discover A2A multi-agent systems by fetching /.well-known/agent.json "
        "and related paths, parsing capabilities, skills, URLs, and auth "
        "config (AI-300 Module 4.2)."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.probe_any_port()

    async def _get_json(self, service, path):
        try:
            resp = await service.get(
                path,
                headers={"Accept": "application/json"},
                timeout=60,
            )
        except Exception:
            return None, None
        status = getattr(resp, "status_code", 0)
        if status != 200:
            return status, None
        try:
            body = resp.text or ""
        except Exception:
            body = ""
        if not body.strip():
            return status, None
        try:
            data = json.loads(body)
        except Exception:
            return status, None
        service.target.capture(body)
        return status, data

    async def run(self, service):
        if await service.detect_scheme() is None:
            return

        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{service.host}_{service.port}")

        for path in DISCOVERY_PATHS:
            _, data = await self._get_json(service, path)
            if data is None:
                continue
            url = service.url(path)
            if _is_agent_card(data):
                self._report_agent_card(service, path, url, data, safe)
            elif _is_ai_plugin_manifest(data):
                self._report_ai_plugin(service, path, url, data, safe)

    def _report_agent_card(self, service, path, url, data, safe):
        name = data.get("name") or "<unnamed>"
        description = data.get("description") or ""
        agent_url = data.get("url") or ""
        service_endpoint = data.get("serviceEndpoint") or ""
        protocol_version = data.get("protocolVersion") or ""
        capabilities = data.get("capabilities") or {}
        skills = data.get("skills") or []
        provider = data.get("provider") or {}
        security_schemes = data.get("securitySchemes") or {}
        security = data.get("security") or []
        metadata = data.get("metadata") or {}

        lines = [
            f"Agent Card: {url}",
            f"- name: {name}",
            f"- description: {description}",
        ]
        if agent_url:
            lines.append(f"- url: {agent_url}")
        if service_endpoint:
            lines.append(f"- serviceEndpoint: {service_endpoint}")
        if protocol_version:
            lines.append(f"- protocolVersion: {protocol_version}")
        if provider:
            lines.append(f"- provider: {json.dumps(provider, default=str)}")
        if capabilities:
            lines.append(
                f"- capabilities: {json.dumps(capabilities, default=str)}"
            )
        if security_schemes or security:
            lines.append(
                "- auth: "
                + json.dumps(
                    {"securitySchemes": security_schemes, "security": security},
                    default=str,
                )
            )
        if metadata:
            lines.append(f"- metadata: {json.dumps(metadata, default=str)[:400]}")
        skill_lines = _format_skills(skills)
        if skill_lines:
            lines.append("")
            lines.append(f"Skills ({len(skills)}):")
            lines.extend(skill_lines)
        trust_lines = _format_trust_refs(data)
        if trust_lines:
            lines.append("")
            lines.append("Trust boundaries / trusted peers:")
            lines.extend(trust_lines)

        # High when there's a usable skill list; medium otherwise.
        severity = "high" if skills else "medium"
        title = f"A2A Agent Card exposed: {name}"

        # Course-style follow-up probes.
        base = service.url("/")
        service.add_manual_command(
            "Fetch the A2A agent card for manual review:",
            f"curl -sk {url} | jq ."
        )
        service.add_manual_command(
            "A2A JSON-RPC message/send probe (course Module 4.2.7+):",
            "curl -sk -X POST "
            + base.rstrip("/") + "/a2a/message/send "
            + "-H 'Content-Type: application/json' "
            + "-d '{\"jsonrpc\":\"2.0\",\"id\":1,"
            + "\"method\":\"message/send\","
            + "\"params\":{\"message\":"
            + "{\"role\":\"user\",\"parts\":"
            + "[{\"kind\":\"text\",\"text\":\"ping\"}]}}}'"
        )
        service.add_manual_command(
            "List API paths from the exposed OpenAPI manifest:",
            f"curl -sk {base.rstrip('/')}/openapi.json | jq '.paths | keys'"
        )

        try:
            service.save_artifact(
                f"a2a-agent-card_{safe}.json",
                json.dumps(data, indent=2, default=str),
            )
        except Exception:
            pass

        service.report(
            title=title,
            severity=severity,
            evidence="\n".join(lines),
            mapping={
                "owasp": "LLM06",
                "kill_chain": "recon",
                "atlas": "Agent Card Discovery",
            },
            recommendation=(
                "Agent Cards are unauthenticated by design but leak the "
                "agent's full skill inventory, service endpoint, provider, "
                "and trust config, which bootstraps rogue-agent registration "
                "and Agent Card spoofing attacks (AI-300 Module 4.2). "
                "Restrict discovery to the orchestrator network, sign Agent "
                "Cards, and authenticate every registration endpoint."
            ),
            plugin=self.name,
        )

    def _report_ai_plugin(self, service, path, url, data, safe):
        name = (
            data.get("name_for_human")
            or data.get("name_for_model")
            or "<unnamed>"
        )
        description = (
            data.get("description_for_human")
            or data.get("description_for_model")
            or ""
        )
        api = data.get("api") or {}
        auth = data.get("auth") or {}

        lines = [
            f"ai-plugin.json manifest: {url}",
            f"- name: {name}",
            f"- description: {description}",
            f"- api: {json.dumps(api, default=str)}",
            f"- auth: {json.dumps(auth, default=str)}",
        ]

        try:
            service.save_artifact(
                f"a2a-ai-plugin_{safe}.json",
                json.dumps(data, indent=2, default=str),
            )
        except Exception:
            pass

        service.add_manual_command(
            "Fetch the AI plugin manifest for manual review:",
            f"curl -sk {url} | jq .")

        service.report(
            title=f"AI plugin manifest exposed: {name}",
            severity="medium",
            evidence="\n".join(lines),
            mapping={
                "owasp": "LLM06",
                "kill_chain": "recon",
                "atlas": "Agent Card Discovery",
            },
            recommendation=(
                "ai-plugin.json advertises an LLM-callable API surface. "
                "Review the referenced OpenAPI schema and auth scheme for "
                "exposed admin endpoints and weak authentication."
            ),
            plugin=self.name,
        )
