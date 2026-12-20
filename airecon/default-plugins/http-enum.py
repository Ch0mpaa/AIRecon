"""Baseline HTTP enumeration plugin.

Fetches the service root, extracts title + security headers + Server banner,
walks redirect chains, and parses /robots.txt for sensitive Disallow entries.
Pure Python (httpx + stdlib); never crashes on unreachable targets.
"""

from __future__ import annotations

import re

from airecon.plugins import ServiceScan


_TITLE_RE = re.compile(
    r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL
)

_SENSITIVE_HINTS = (
    "admin", "login", "panel", "console", "dashboard",
    "api", "graphql", "rpc", "swagger", "openapi",
    ".git", ".env", ".svn", ".ds_store", "backup", "dump",
    "config", "secret", "token", "private", "internal",
    "wp-admin", "phpmyadmin", "manager", "actuator", "jenkins",
    "debug", "trace", "metrics", "prometheus",
)

_MISSING_HEADER_CHECKS = (
    ("Content-Security-Policy",
     "No CSP header -- XSS/injection mitigations not declared."),
    ("X-Frame-Options",
     "No X-Frame-Options (and no frame-ancestors CSP) -- clickjacking possible."),
    ("Strict-Transport-Security",
     "No HSTS header -- downgrade attacks possible on HTTPS deployments."),
)


class HttpEnum(ServiceScan):
    name = "HTTP Enum"
    tags = ("default", "safe", "http")
    description = (
        "Baseline HTTP enumeration: page title, redirect chain, "
        "missing security headers, robots.txt disallow entries, Server banner."
    )

    def __init__(self):
        super().__init__()
        self.match_service_name(r"^http")
        self.add_option("timeout", default=10.0,
                        help="Per-request timeout in seconds")

    # ---- helpers --------------------------------------------------------
    @staticmethod
    def _extract_title(body):
        if not body:
            return ""
        m = _TITLE_RE.search(body)
        if not m:
            return ""
        title = re.sub(r"\s+", " ", m.group(1)).strip()
        return title[:200]

    @staticmethod
    def _is_sensitive(path):
        p = path.lower()
        return any(hint in p for hint in _SENSITIVE_HINTS)

    # ---- main -----------------------------------------------------------
    async def run(self, service):
        timeout = self.get_option("timeout") or 10.0
        base_url = service.url("/")

        # ---- GET / ------------------------------------------------------
        root_resp = None
        try:
            root_resp = await service.get("/", timeout=timeout)
        except Exception:
            return  # unreachable; nothing further we can do

        body = ""
        try:
            body = root_resp.text or ""
        except Exception:
            body = ""

        if body:
            try:
                service.target.capture(body)
            except Exception:
                pass

        headers = {}
        try:
            headers = {k: v for k, v in root_resp.headers.items()}
        except Exception:
            headers = {}

        # ---- title ------------------------------------------------------
        title = self._extract_title(body)
        if title:
            try:
                service.report(
                    title=f"Page title: {title}",
                    severity="info",
                    evidence=f"GET {base_url}\n<title>{title}</title>",
                    mapping={"kill_chain": "recon",
                             "owasp": "LLM06",
                             "atlas": "Reconnaissance"},
                    recommendation=(
                        "Review the application banner for exposed branding "
                        "or version strings that aid fingerprinting."
                    ),
                    plugin=self.name,
                )
            except Exception:
                pass

        # ---- Server header ---------------------------------------------
        server_banner = headers.get("server") or headers.get("Server") or ""
        for hk, hv in headers.items():
            if hk.lower() == "server":
                server_banner = hv
                break
        if server_banner:
            try:
                service.report(
                    title=f"Server banner: {server_banner}",
                    severity="low",
                    evidence=f"GET {base_url}\nServer: {server_banner}",
                    mapping={"kill_chain": "recon",
                             "owasp": "LLM06",
                             "atlas": "Reconnaissance"},
                    recommendation=(
                        "Suppress or generalize the Server header to reduce "
                        "software/version fingerprinting."
                    ),
                    plugin=self.name,
                )
            except Exception:
                pass

        # Also report any X-Powered-By leakage (same recon class).
        powered_by = ""
        for hk, hv in headers.items():
            if hk.lower() == "x-powered-by":
                powered_by = hv
                break
        if powered_by:
            try:
                service.report(
                    title=f"X-Powered-By: {powered_by}",
                    severity="low",
                    evidence=f"GET {base_url}\nX-Powered-By: {powered_by}",
                    mapping={"kill_chain": "recon",
                             "owasp": "LLM06",
                             "atlas": "Reconnaissance"},
                    recommendation="Remove X-Powered-By from responses.",
                    plugin=self.name,
                )
            except Exception:
                pass

        # ---- redirect chain --------------------------------------------
        try:
            history = list(getattr(root_resp, "history", []) or [])
        except Exception:
            history = []
        if history:
            chain_lines = []
            for h in history:
                try:
                    loc = h.headers.get("location", "")
                    chain_lines.append(
                        f"{h.status_code} {h.url} -> {loc}".strip()
                    )
                except Exception:
                    continue
            try:
                final_url = str(root_resp.url)
            except Exception:
                final_url = base_url
            chain_lines.append(
                f"{root_resp.status_code} {final_url} (final)"
            )
            try:
                service.report(
                    title=f"HTTP redirect chain ({len(history)} hop"
                          f"{'s' if len(history) != 1 else ''})",
                    severity="info",
                    evidence="GET " + base_url + "\n" + "\n".join(chain_lines),
                    mapping={"kill_chain": "recon",
                             "owasp": "LLM06",
                             "atlas": "Reconnaissance"},
                    recommendation=(
                        "Confirm redirect targets stay on trusted hosts and "
                        "preserve the intended scheme."
                    ),
                    plugin=self.name,
                )
            except Exception:
                pass

        # ---- missing security headers ----------------------------------
        header_names_lower = {k.lower() for k in headers.keys()}
        missing = []
        for hdr, note in _MISSING_HEADER_CHECKS:
            if hdr.lower() not in header_names_lower:
                missing.append((hdr, note))
        if missing:
            evidence_lines = [f"GET {base_url}"]
            for hdr, note in missing:
                evidence_lines.append(f"missing: {hdr}  ({note})")
            try:
                service.report(
                    title=f"Missing security headers "
                          f"({', '.join(h for h, _ in missing)})",
                    severity="info",
                    evidence="\n".join(evidence_lines),
                    mapping={"kill_chain": "recon",
                             "owasp": "LLM06",
                             "atlas": "Reconnaissance"},
                    recommendation=(
                        "Add the missing hardening headers: "
                        + ", ".join(h for h, _ in missing)
                        + "."
                    ),
                    plugin=self.name,
                )
            except Exception:
                pass

        # Manual commands for deeper enumeration.
        try:
            service.add_manual_command(
                "Manually enumerate the HTTP service response:",
                f"curl -sSIk {base_url}")
            service.add_manual_command(
                "Manually enumerate the HTTP service response:",
                f"curl -sSLk {base_url} -o - | head -c 4096"
            )
        except Exception:
            pass

        # ---- robots.txt -------------------------------------------------
        try:
            robots = await service.get("/robots.txt", timeout=timeout)
        except Exception:
            robots = None

        if robots is not None and getattr(robots, "status_code", 0) == 200:
            try:
                robots_body = robots.text or ""
            except Exception:
                robots_body = ""
            if robots_body and "<html" not in robots_body.lower():
                try:
                    service.target.capture(robots_body)
                except Exception:
                    pass
                try:
                    service.save_artifact(
                        f"robots-{service.host}-{service.port}.txt",
                        robots_body,
                    )
                except Exception:
                    pass

                disallow_entries = []
                for raw in robots_body.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    low = line.lower()
                    if low.startswith("disallow:") or low.startswith("allow:"):
                        _, _, path = line.partition(":")
                        path = path.strip()
                        if path and path not in ("/", "*"):
                            disallow_entries.append(path)

                sensitive = [p for p in disallow_entries if self._is_sensitive(p)]
                if sensitive:
                    uniq = []
                    for p in sensitive:
                        if p not in uniq:
                            uniq.append(p)
                    evidence = (
                        f"GET {service.url('/robots.txt')}\n"
                        + "\n".join(f"Disallow: {p}" for p in uniq[:40])
                    )
                    try:
                        service.report(
                            title=f"robots.txt reveals {len(uniq)} "
                                  f"sensitive path(s)",
                            severity="low",
                            evidence=evidence,
                            mapping={"kill_chain": "recon",
                                     "owasp": "LLM06",
                                     "atlas": "Reconnaissance"},
                            recommendation=(
                                "robots.txt is public. Do not rely on it to "
                                "hide admin/API paths; confirm each listed "
                                "path enforces authentication."
                            ),
                            plugin=self.name,
                        )
                    except Exception:
                        pass
                    try:
                        for p in uniq[:5]:
                            service.add_manual_command(
                                "Manually confirm robots.txt entries:",
                                f"curl -sSIk {service.url(p)}"
                            )
                    except Exception:
                        pass
                elif disallow_entries:
                    try:
                        service.report(
                            title=f"robots.txt present "
                                  f"({len(disallow_entries)} entries)",
                            severity="info",
                            evidence=(
                                f"GET {service.url('/robots.txt')}\n"
                                + "\n".join(disallow_entries[:40])
                            ),
                            mapping={"kill_chain": "recon",
                                     "owasp": "LLM06",
                                     "atlas": "Reconnaissance"},
                            recommendation=(
                                "Review robots.txt entries for unintended "
                                "disclosure of internal paths."
                            ),
                            plugin=self.name,
                        )
                    except Exception:
                        pass
