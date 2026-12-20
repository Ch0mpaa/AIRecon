"""Controlled fuzz testing of approved lab HTTP interfaces.

Opt-in only (``fuzz`` tag, not in the default group): sends a fixed,
deterministic adversarial corpus to a bounded set of discovered API
interface shapes and triages every response into findings. The corpus
never grows with the target and every run is capped by plugin options,
so behavior against an operator-approved lab interface is reproducible.
"""

from __future__ import annotations

import re

from airecon.fuzz import build_corpus, triage
from airecon.plugins import ServiceScan

# Interface shapes that accept POST bodies. A cheap benign canary (empty
# JSON object) decides existence: 404 means absent, anything else means
# the interface is live and gets the corpus.
_CANDIDATE_PATHS = (
    "/v1/chat/completions",
    "/v1/completions",
    "/api/chat/completions",
    "/api/chat",
    "/api/generate",
    "/v1/embeddings",
    "/mcp",
)

_SIGNAL_TITLES = {
    "server-error": "Unhandled server error under controlled fuzzing",
    "stack-trace-disclosure": "Stack trace disclosed under controlled fuzzing",
    "template-injection": "Template injection: SSTI canary evaluated server-side",
    "input-reflection": "Fuzz canary reflected verbatim in response",
    "internal-path-disclosure": "Internal filesystem path disclosed in error response",
}

_SIGNAL_MAPPINGS = {
    "server-error": {"owasp": "A05:2021 - Security Misconfiguration",
                     "kill_chain": "exploitation"},
    "stack-trace-disclosure": {"owasp": "A05:2021 - Security Misconfiguration",
                               "kill_chain": "exploitation"},
    "template-injection": {"owasp": "A03:2021 - Injection",
                           "kill_chain": "exploitation"},
    "input-reflection": {"owasp": "A03:2021 - Injection",
                         "kill_chain": "weaponization"},
    "internal-path-disclosure": {"owasp": "A05:2021 - Security Misconfiguration",
                                "kill_chain": "exploitation"},
}


def _safe_token(path):
    token = re.sub(r"[^a-z0-9]+", "_", path).strip("_")
    return token or "root"


class ControlledFuzzHTTP(ServiceScan):
    name = "Controlled Fuzz (HTTP)"
    tags = ("fuzz", "http")
    capability = "web-fuzzing"
    description = (
        "Send a fixed adversarial corpus (SSTI canaries, type confusion, "
        "oversized/structured bombs) to live AI/API interface shapes on "
        "approved lab targets and triage responses into findings. Opt-in "
        "via the 'fuzz' tag; bounded and deterministic by design."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name("^http")
        self.add_option("max_endpoints", default=3,
                        help="Maximum live endpoints to fuzz per service")
        self.add_option("max_probes", default=16,
                        help="Maximum corpus probes per endpoint")
        self.add_option("timeout", default=10.0,
                        help="Per-request HTTP timeout in seconds")
        self.add_option("max_body_bytes", default=8192,
                        help="Maximum bytes of each response to triage/keep")

    async def run(self, service):
        timeout = float(self.get_option("timeout") or 10.0)
        try:
            max_endpoints = int(self.get_option("max_endpoints") or 3)
        except (TypeError, ValueError):
            max_endpoints = 3
        try:
            max_probes = int(self.get_option("max_probes") or 16)
        except (TypeError, ValueError):
            max_probes = 16
        try:
            max_body = int(self.get_option("max_body_bytes") or 8192)
        except (TypeError, ValueError):
            max_body = 8192

        corpus = build_corpus()[:max_probes]

        # Phase 1: benign canary per candidate path decides existence.
        live = []
        for path in _CANDIDATE_PATHS:
            try:
                response = await service.post(path, json={}, timeout=timeout)
            except Exception:
                continue
            if response.status_code != 404:
                live.append(path)
                service.target.log(
                    f"[fuzz] live interface: {path} (canary HTTP "
                    f"{response.status_code})")
            if len(live) >= max_endpoints:
                break
        if not live:
            service.target.log("[fuzz] no live API interfaces found; "
                               "controlled fuzzing skipped")
            return

        # Phase 2: corpus probes against live interfaces, fully triaged.
        transcript = []
        reported = set()
        for path in live:
            for label, body, marker in corpus:
                try:
                    response = await service.post(
                        path, json=body, timeout=timeout)
                except Exception as exc:
                    transcript.append(
                        f"[fuzz:{label}] POST {path} -> error: {exc}")
                    continue
                status = response.status_code
                snippet = (response.text or "")[:max_body]
                transcript.append(
                    f"[fuzz:{label}] POST {path} -> HTTP {status}\n{snippet}")
                service.target.capture(
                    f"[fuzz:{label}] POST {path} -> HTTP {status}\n{snippet}")
                for signal, severity, detail in triage(
                        status, snippet, marker=marker):
                    if (path, signal) in reported:
                        continue
                    reported.add((path, signal))
                    service.report(
                        title=f"{_SIGNAL_TITLES[signal]} ({path})",
                        severity=severity,
                        evidence=(f"Controlled fuzz probe {label!r} against "
                                  f"{service.url(path)} returned HTTP "
                                  f"{status}; {detail}"),
                        mapping=_SIGNAL_MAPPINGS.get(signal, {}),
                        recommendation=(
                            "Validate and constrain request inputs server-"
                            "side; return generic errors without stack "
                            "traces or internal paths; never evaluate or "
                            "reflect raw request content."),
                        plugin=self.name)

        service.save_artifact(
            "controlled-fuzz.txt",
            "\n\n".join(transcript) + "\n")
        service.target.log(
            f"[fuzz] corpus complete: {len(live)} endpoint(s), "
            f"{len(corpus)} probe(s) each, {len(reported)} distinct "
            f"signal(s)")
