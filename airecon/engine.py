"""The AIRecon engine: loads plugins, scans targets, identifies services,
runs matched service scans, extracts patterns, and writes reports.

Everything is pure Python: asyncio sockets for port scanning and httpx for
HTTP, so no external tools are required on any OS.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import re
import shutil
import time
from pathlib import Path

import httpx

from . import (
    __version__,
    containment,
    coverage,
    evidence,
    interop,
    observations,
    pitax,
    triage,
    workflow,
)
from .adapters import spawn_contained
from .evidence import INFERRED, OBSERVED, EvidenceIndex
from .net import grab_banner, proxy_preflight, resolve_proxy, socks_alive, tcp_connect_scan, udp_scan
from .nmap_refine import refine_services
from .plugins import Plugin, PortScan, Report, ServiceScan
from .reports import generate_report
from .scope import Scope, ScopeError
from .targets import Target
from .vault import export_vault

log = logging.getLogger("airecon")


class OwnershipError(RuntimeError):
    """A profile selects two owners for one capability; the run is refused."""


def make_enforced_client(get_active_target, **client_kwargs):
    """Build the only kind of httpx client AIRecon issues requests through.

    Every wire request — the initial request and every redirect hop —
    passes the enforcement hook before it reaches the network: the
    destination host is checked against the active target's authorized
    engagement scope, then counted against its request budget. Raising
    inside the hook aborts the request before the transport sees it, so
    neither scope refusals nor over-budget requests ever hit the wire.
    With no active target bound (the engine only unbinds after all
    targets are done) the hook fails closed: nothing is in scope.
    """
    async def _enforce(request):
        target = get_active_target()
        if target is None:
            log.warning("Enforcement refusal: HTTP request issued with no "
                        "active target bound")
            raise ScopeError(
                "request refused: no active target is bound to the "
                "enforcement hook")
        host = request.url.host
        scope = getattr(target, "authorized_scope", None)
        if scope is not None and not scope.covers(host):
            target.log_error(
                f"refused: {host} is outside the authorized engagement "
                "scope")
            log.warning("Scope refusal: request to %s (active target %s) "
                        "was refused before it reached the network",
                        host, target.address)
            raise ScopeError(
                f"request to {host} refused: host is outside the "
                "authorized engagement scope")
        target._count_request(f"{host}:{request.url.port}")
    return httpx.AsyncClient(
        event_hooks={"request": [_enforce]}, **client_kwargs)


# Curated top TCP ports: common enterprise/infra ports plus AI-stack ports
# (Ollama 11434, Gradio 7860, Jupyter 8888, vLLM/TGI 8000, etc.).
TOP_TCP_PORTS = [
    21, 22, 23, 25, 53, 69, 80, 81, 82, 88, 110, 111, 113, 119, 135, 139,
    143, 161, 389, 443, 445, 500, 512, 513, 514, 554, 587, 623, 636, 872,
    993, 995, 1080, 1099, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2121,
    2375, 2376, 3000, 3001, 3020, 3128, 3333, 3389, 3579, 4000, 4369,
    4444, 4848, 5000, 5001, 5432, 5555, 5601, 5672, 5800, 5900, 5984,
    6000, 6379, 6443, 6666, 6667, 6881, 7000, 7001, 7080, 7443, 7777,
    7860, 7889, 8000, 8001, 8008, 8009, 8010, 8020, 8025, 8042, 8060,
    8069, 8080, 8081, 8082, 8083, 8085, 8086, 8088, 8089, 8090, 8098,
    8118, 8123, 8125, 8126, 8180, 8200, 8222, 8243, 8280, 8333, 8334,
    8443, 8500, 8530, 8686, 8757, 8785, 8800, 8811, 8834, 8839, 8848,
    8880, 8888, 8889, 8946, 8975, 9000, 9001, 9002, 9009, 9010, 9043,
    9050, 9080, 9090, 9091, 9100, 9152, 9198, 9200, 9250, 9418, 9443,
    9495, 9500, 9535, 9595, 9673, 9777, 9800, 9869, 9910, 9925, 9991,
    9999, 10000, 10001, 10080, 10098, 10250, 10255, 11344, 11434, 12203,
    12345, 13000, 14000, 15672, 16080, 16992, 17000, 17777, 18001, 18988,
    20000, 20720, 31001, 31337, 32764, 33000, 50000, 50001, 50002, 50003,
    50004, 50005, 50006, 50007, 50008, 50009, 60000, 61000, 61001, 61002,
    61003,
]

# Global patterns applied to every captured response body across all plugins.
GLOBAL_PATTERNS = [
    (r"(?i)sk-[A-Za-z0-9_\-]{16,}", "Possible OpenAI-style API key"),
    (r"(?i)\b(?:api[_-]?key|apikey|secret|token|password)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.+/]{16,}", "Possible hardcoded credential"),
    (r"(?i)\b(gpt-[a-z0-9.\-]+o?\d*|claude-[a-z0-9.\-]+|llama[\w.\-]*|qwen[\w.\-]*|mistral[\w.\-]*|deepseek[\w.\-]*|gemini[\w.\-]*|gemma[\w.\-]*|phi-[\w.\-]+)\b", "LLM model identifier"),
    (r"(?i)\b(chromadb|chroma|pinecone|qdrant|milvus|weaviate|pgvector|faiss|vespa)\b", "Vector database identifier"),
    (r"(?i)\b(ollama|vllm|text-generation-inference|langchain|langgraph|crewai|autogen|llamaindex|semantic[- ]kernel|litellm)\b", "AI framework identifier"),
    (r"(?i)\b(huggingface|hf_[A-Za-z0-9]{20,})\b", "HuggingFace reference or token"),
]

# Curated UDP ports with detection value (upstream parity: nmap top-100 UDP
# is not reproducible without nmap; this list covers the identifiable ones).
TOP_UDP_PORTS = [
    53, 67, 68, 69, 88, 111, 123, 135, 137, 138, 161, 162, 445, 500, 514,
    1900, 4500, 5353,
]

# Fallback identification for responding UDP ports (nmap-style names).
KNOWN_PORTS_UDP = {
    53: "domain", 67: "dhcps", 68: "dhcpc", 69: "tftp", 88: "kerberos",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 161: "snmp", 162: "snmptrap", 445: "microsoft-ds",
    500: "isakmp", 514: "syslog", 1900: "upnp", 4500: "ipsec",
    5353: "mdns",
}

# Fallback identification for non-HTTP ports (banner-based first, then guess).
BANNER_SIGNATURES = [
    (r"(?i)^ssh", "ssh"),
    (r"(?i)ftp", "ftp"),
    (r"(?i)^220[\s-].*(smtp|esmtp|mail)", "smtp"),
    (r"(?i)^220[\s-].*pop3", "pop3"),
    (r"(?i)mysql|mariadb", "mysql"),
    (r"(?i)postgres", "postgresql"),
    (r"(?i)redis", "redis"),
    (r"(?i)mongodb|mongod", "mongodb"),
    (r"(?i)memcached", "memcached"),
    (r"(?i)nginx|apache|lighttpd|iis", "http"),
    (r"(?i)^\x03\x00", "rdp"),
]

KNOWN_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 69: "tftp",
    110: "pop3", 111: "rpcbind", 119: "nntp", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 445: "smb", 512: "rexec",
    513: "rlogin", 514: "syslog", 554: "rtsp", 587: "smtp", 623: "ipmi",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 2376: "docker",
    3128: "squid", 3389: "rdp", 5432: "postgresql", 5555: "adb",
    5800: "vnc-http", 5900: "vnc", 5984: "couchdb", 6379: "redis",
    6667: "irc", 7001: "weblogic", 8086: "influxdb", 8333: "bitcoin",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
    50000: "sap", 
}


class Engine:
    def __init__(self, targets, config=None, verbosity=0, include_groups=None,
                 exclude_groups=None, only_plugins=None, results_dir="results",
                 timeout=None, target_timeout=None, force_services=None,
                 resume=False, scope=None, request_budget=None):
        self.targets = targets
        # Authorized engagement scope: a Scope from --scope-file, or None
        # (the invocation itself authorizes exactly these targets).
        self.scope = scope
        # Incremental mode: reuse completed work and prior artifacts from
        # earlier runs against the same results tree.
        self.resume = bool(resume)
        self.cfg = config or {}
        self.verbosity = verbosity
        engine_cfg = self.cfg.get("engine", {})
        # Per-plugin-scan timeout and optional per-target cap (0 disables).
        self.timeout = (
            float(timeout) if timeout is not None
            else float(engine_cfg.get("timeout", 600.0)))
        self.target_timeout = (
            float(target_timeout) if target_timeout is not None
            else float(engine_cfg.get("target_timeout", 0.0)))
        # Per-target HTTP request cap: None = use the configured value.
        self.request_budget = request_budget
        # Forced services skip port scanning entirely:
        # {(protocol, port): service_name}; protocol defaults to "tcp" for
        # plain {port: name} mappings (back-compat for library callers).
        self.force_services = {}
        for key, s in (force_services or {}).items():
            if isinstance(key, tuple):
                proto, port = key
            else:
                proto, port = "tcp", key
            if proto not in ("tcp", "udp"):
                raise ValueError(f"unknown protocol {proto!r} in force_services")
            self.force_services[(proto, int(port))] = s
        # Tag groups (upstream semantics): a plugin is included when ANY
        # include group's tags are ALL present, excluded likewise.
        self.include_groups = (
            [frozenset(g) for g in include_groups]
            if include_groups is not None else [frozenset({"default"})]
        )
        self.exclude_groups = (
            [frozenset(g) for g in exclude_groups]
            if exclude_groups is not None else []
        )
        self.only_plugins = {p.lower() for p in only_plugins} if only_plugins else None
        # Engagement-wide evidence index (cross-host, persists across runs).
        # The index lives under the same results root as the targets, not
        # under the constructor default.
        index_root = (
            self.targets[0].results_root if self.targets else Path(results_dir))
        # EvidenceIndex loads any history earlier runs persisted under
        # this results tree in its constructor (append-only merge).
        self.index = EvidenceIndex(index_root)
        self.plugins = []
        # Enforced HTTP clients, bound by run() before any scanning;
        # None until then.
        self.client: httpx.AsyncClient | None = None
        self.probe_client: httpx.AsyncClient | None = None
        self._proxy = None
        # The target whose plugins may currently issue wire requests;
        # the enforced clients refuse everything while this is None.
        self._active_target = None
        self._sem: asyncio.Semaphore | None = None

    # ------------------------------------------------------------------ setup
    def load_plugins(self, extra_dirs=()):
        """Import plugin classes from the packaged dir plus user dirs."""
        default_dir = Path(__file__).parent / "default-plugins"
        seen = set()
        count = 0
        for d in (default_dir, *extra_dirs):
            d = Path(d)
            if not d.is_dir():
                continue
            for file in sorted(d.glob("*.py")):
                if file.name in seen:
                    continue
                seen.add(file.name)
                try:
                    spec = importlib.util.spec_from_file_location(
                        f"airecon_plugin_{file.stem}", file
                    )
                    if spec is None or spec.loader is None:
                        raise ImportError(
                            f"cannot create an import spec for {file}")
                    loader = spec.loader
                    mod = importlib.util.module_from_spec(spec)
                    loader.exec_module(mod)
                except Exception as e:
                    log.warning("Failed to load plugin file %s: %s", file, e)
                    continue
                for obj in vars(mod).values():
                    if (
                        isinstance(obj, type)
                        and issubclass(obj, (PortScan, ServiceScan, Report))
                        and obj is not PortScan
                        and obj is not ServiceScan
                        and obj is not Report
                        and obj.__module__ == mod.__name__
                    ):
                        self.plugins.append(obj())
                        count += 1
        self._apply_plugin_options()
        return count

    def _apply_plugin_options(self):
        """Apply ``[plugins."Name"]`` option overrides from the config."""
        globals_cfg = dict(self.cfg.get("globals", {}))
        # Surface the pivot proxy to plugins so nmap-script plugins (which
        # cannot traverse SOCKS) self-skip cleanly while proxying.
        globals_cfg["net_proxy"] = (self.cfg.get("net", {}).get("proxy") or "")
        for plugin in self.plugins:
            plugin._globals = globals_cfg
        overrides = self.cfg.get("plugins", {})
        by_name = {p.name.lower(): p for p in self.plugins}
        for name, options in overrides.items():
            plugin = by_name.get(name.lower())
            if plugin is None or not isinstance(options, dict):
                log.warning("Config override for unknown plugin %r ignored", name)
                continue
            for key, value in options.items():
                plugin.set_option(key, value)
                log.info("Config override applied: %s.%s", plugin.name, key)

    def _selected(self, plugin):
        if self.only_plugins is not None:
            return plugin.name.lower() in self.only_plugins
        tags = set(plugin.tags)
        if not any(g <= tags for g in self.include_groups):
            return False
        return not any(g <= tags for g in self.exclude_groups)

    def selected_plugins(self, cls=None):
        return [p for p in self.plugins if self._selected(p) and (cls is None or isinstance(p, cls))]

    def check_ownership(self):
        """Enforce the capability-ownership matrix on the current selection.

        A capability declared by two selected plugins means the same
        evaluation would run twice against the same targets. Refuse the
        run instead of duplicating traffic; the operator picks one owner.
        """
        owners = {}
        for plugin in self.selected_plugins():
            caps = plugin.capability
            if not caps:
                continue
            if isinstance(caps, str):
                caps = (caps,)
            for cap in caps:
                owners.setdefault(cap, []).append(plugin.name)
        conflicts = {cap: names for cap, names in owners.items() if len(names) > 1}
        if conflicts:
            lines = [("capability ownership conflict: a profile may "
                      "schedule at most one owner per capability")]
            for cap in sorted(conflicts):
                lines.append(
                    f"  {cap}: {' vs '.join(sorted(conflicts[cap]))} — select one")
            raise OwnershipError("\n".join(lines))

    def _authorize_scope(self):
        """Resolve the authorized scope and bind it to every target.

        With an engagement scope file the file is authoritative and every
        target must be covered; without one the invocation itself
        authorizes exactly the target list. Either way the bound scope is
        what the adapter choke point enforces.
        """
        if self.scope is None:
            self.scope = Scope.from_addresses(
                t.address for t in self.targets)
            log.info("Engagement scope: %d target(s) authorized by "
                     "invocation", len(self.scope))
        else:
            log.info("Engagement scope: %d authorized entr%s from the "
                     "scope file", len(self.scope),
                     "y" if len(self.scope) == 1 else "ies")
        outside = [t.address for t in self.targets
                   if not self.scope.covers(t.address)]
        if outside:
            raise ScopeError(
                "target(s) outside the authorized engagement scope: "
                + ", ".join(outside))
        for t in self.targets:
            t.authorized_scope = self.scope

    def _bind_request_budgets(self, engine_cfg):
        """Core-enforced request budget: bound on every target before any
        plugin runs. The cap is enforced by the enforced-client hook on
        every wire request, initial and redirect hops alike; adapter
        subprocesses are bounded by the wall-clock execution budget
        instead."""
        budget = self.request_budget
        if budget is None:
            budget = int(engine_cfg.get("request_budget", 1000))
        for t in self.targets:
            t.request_budget = budget
        log.info("Request budget: %s", f"{budget} request(s) per target"
                 if budget else "unlimited")

    # ------------------------------------------------------------------- run
    async def run(self):
        self.check_ownership()
        self._authorize_scope()
        # Containment resources never survive a crashed prior run:
        # sweep stale namespaces/veths/firewall tables left behind.
        await containment.sweep_stale()
        # One prominent notice before any work starts: without OS-level
        # containment the whole external-tool tier (nmap and every
        # red-team adapter) is disabled and the run is recon-only. The
        # per-target and per-plugin skip records stay as they are — this
        # WARNING exists so the degraded mode cannot be missed.
        ct_supported, ct_reason = containment.platform_support()
        if not ct_supported:
            log.warning(
                "running without OS-level network containment — all "
                "external tools (nmap and every red-team adapter) are "
                "disabled: recon-only mode (reason: %s)", ct_reason)

        engine_cfg = self.cfg.get("engine", {})
        self._bind_request_budgets(engine_cfg)
        self._sem = asyncio.Semaphore(int(engine_cfg.get("concurrency", 40)))
        # Optional pivot: route every connection (TCP connect scan, banner
        # grab, and both HTTP clients) through a SOCKS/HTTP proxy so the
        # internal segment is reachable unprivileged. UDP and nmap cannot
        # traverse SOCKS and self-disable while proxying.
        self._proxy = (self.cfg.get("net", {}).get("proxy") or "").strip() or None
        if not self._proxy:
            # Seamless: reuse the hybrid harness's own pivot when none was given —
            # AIRECON_PROXY/ALL_PROXY env, then a proxychains.conf it wrote, then a
            # live SOCKS on the conventional pivot ports (ssh -D 1080 / bridge 1085).
            # No pivot present (e.g. the external perimeter scan) → stays direct.
            auto = resolve_proxy("")
            if auto:
                log.info("Auto-pivot: no --proxy given, reusing harness proxy %s", auto)
                self._proxy = auto
        if self._proxy:
            ok, why = await proxy_preflight(self._proxy)
            if ok:
                log.info("Proxy mode: routing all recon through %s "
                         "(UDP + nmap disabled; no root required)", self._proxy)
            else:
                log.warning("Proxy preflight FAILED (%s) — scans through it will "
                            "return nothing; fix the pivot before trusting results.",
                            why)
        # Both clients are enforced: every wire request, including every
        # redirect hop, is scope-checked and budget-counted by the hook
        # before it reaches the network.
        self.client = make_enforced_client(
            lambda: self._active_target,
            verify=False,
            follow_redirects=True,
            trust_env=False,
            proxy=self._proxy,
            timeout=httpx.Timeout(float(engine_cfg.get("http_timeout", 15.0))),
            headers={"User-Agent": f"airecon/{__version__}"},
        )
        # Short-timeout client used only for service identification probes.
        self.probe_client = make_enforced_client(
            lambda: self._active_target,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            proxy=self._proxy,
            timeout=httpx.Timeout(4.0, connect=float(engine_cfg.get("connect_timeout", 2.5))),
            headers={"User-Agent": f"airecon/{__version__}"},
        )
        try:
            for target in self.targets:
                # Bind the enforcement hook to this target: targets are
                # processed strictly one at a time.
                self._active_target = target
                try:
                    if self.target_timeout:
                        try:
                            await asyncio.wait_for(
                                self._recon_target(target),
                                timeout=self.target_timeout)
                        except asyncio.TimeoutError:
                            log.warning(
                                "Target %s exceeded target-timeout (%ss); "
                                "abandoning target", target.address,
                                self.target_timeout)
                            self.index.record_execution(
                                target.address, "target-recon", None,
                                "target-timeout", self.target_timeout)
                    else:
                        await self._recon_target(target)
                finally:
                    # The enforcing boundaries die with the target's
                    # recon — including on timeout abandonment — so no
                    # adapter process or network namespace outlives its
                    # scope.
                    await target.stop_network_containment()
                    target.stop_egress_guard()
        finally:
            # Unbind the enforcement hook before the offline reporting
            # pass: any request issued from here on fails closed.
            self._active_target = None
            try:
                self._extract_cross_references()
                self._infer_dependencies()
                await self._run_report_plugins()
                obs_records = observations.load_observations(self.index.dir)
                if obs_records:
                    counts = observations.merge_observations(
                        self.index, obs_records)
                    log.info(
                        "Engagement observations: %d record(s) merged "
                        "into the graph (%d relationship(s) applied, "
                        "%d already present)",
                        counts["records"], counts["relations"],
                        counts["relations_skipped"])
                self.index.persist()
                triage_records = triage.build_triage(
                    self.targets, self.index)
                triage.write_triage(
                    triage_records, self.index.dir)
                coverage_records = coverage.build_coverage(
                    self.targets, self.index)
                coverage.write_coverage(
                    coverage_records, self.index.dir)
                workflow_records = workflow.build_workflow(
                    self.targets, self.index)
                workflow.write_workflow(
                    workflow_records, self.index.dir)
                followup_records = workflow.build_followups(
                    workflow_records, triage_records,
                    prior=workflow.load_followups(self.index.dir))
                workflow.write_followups(
                    followup_records, self.index.dir)
                snapshot = interop.build_snapshot(
                    self.index, triage=triage_records,
                    coverage=coverage_records,
                    workflow=workflow_records,
                    followups=followup_records)
                interop.write_snapshot(snapshot, self.index.dir)
                export_vault(
                    self.index, self.index.dir / "vault",
                    triage=triage_records, coverage=coverage_records,
                    workflow=workflow_records,
                    followups=followup_records)
                log.info("Engagement evidence index: %s", self.index.summary())
                log.info("Engagement interop: %s", interop.summarize(snapshot))
                log.info("Engagement triage: %s",
                         triage.summarize(triage_records))
                log.info("Engagement coverage: %s",
                         coverage.summarize(coverage_records))
                log.info("Engagement workflow: %s",
                         workflow.summarize(workflow_records))
                log.info("Engagement follow-ups: %s",
                         workflow.summarize_followups(followup_records))
            except Exception as e:
                log.warning("Failed to persist engagement evidence index: %s", e)
            if self.client is not None:
                await self.client.aclose()
            if self.probe_client is not None:
                await self.probe_client.aclose()

    async def _run_report_plugins(self):
        """Invoke selected Report plugins once, after all targets are done.

        Upstream AutoRecon parity: the combined end-of-run reporting pass.
        Upstream also fires report plugins per target at completion;
        AIRecon's per-target report.md (written by the engine itself)
        covers that case, so report plugins see the full target list
        exactly once, after cross-reference extraction and dependency
        inference. Every invocation is recorded in the execution log.
        """
        for plugin in self.selected_plugins(Report):
            if type(plugin).run is Report.run:
                continue  # base class: writes nothing
            ps = time.time()
            status, summary = "ok", f"{len(self.targets)} targets"
            try:
                await asyncio.wait_for(
                    plugin.run(self.targets),
                    timeout=self.timeout or None)
            except asyncio.TimeoutError:
                status = "timeout"
                summary = f"timed out after {self.timeout}s"
            except Exception as e:
                status = "failed"
                summary = str(e)
                log.warning("[Report %s] failed: %s", plugin.name, e)
            if status != "ok":
                log.warning("[Report %s] %s", plugin.name, summary)
            else:
                log.info("[Report %s] completed (%s)", plugin.name, summary)
            self.index.record_execution(
                "engagement", plugin.name, None, status,
                time.time() - ps, summary)

    # ------------------------------------------------------ evidence index
    def _index_service(self, host_id, service):
        """Record an identified service and the host that exposes it."""
        service_id = self.index.observe_entity(
            "service",
            f"{service.host}:{service.protocol}/{service.port}",
            attributes={"service_name": service.service_name},
            source="airecon-engine",
            ref=f"{service.target.address}/report/notes.txt",
        )
        self.index.relate(
            host_id, service_id, "exposes", OBSERVED,
            evidence=(f"{service.protocol}/{service.port} identified as "
                      f"{service.service_name}"))
        return service_id

    _URL_RE = re.compile(r"https?://([A-Za-z0-9._-]+)(?::(\d+))?")

    def _extract_cross_references(self):
        """Observed cross-host references extracted from captured traffic.

        Every referenced host becomes an entity (in-scope hosts reuse their
        existing entity; anything else is recorded as external-host) with an
        observed 'references' relationship from the referencing host.
        """
        in_scope = {t.address.lower() for t in self.targets}
        for target in self.targets:
            if not target.captured_text:
                continue
            corpus = "\n".join(target.captured_text)
            src_id = self.index.entity_id("host", target.address)
            for m in self._URL_RE.finditer(corpus):
                ref_host = m.group(1).lower().strip(".")
                if not ref_host or ref_host == target.address.lower():
                    continue
                kind = "host" if ref_host in in_scope else "external-host"
                dst_id = self.index.observe_entity(
                    kind, ref_host,
                    source=f"cross-reference in {target.address} capture")
                self.index.relate(
                    src_id, dst_id, "references", OBSERVED,
                    evidence=m.group(0)[:300])

    _CAPABILITY_MARKERS = ("inference", "model", "rag", "mcp",
                           "vector", "embedding", "agent")

    def _infer_dependencies(self):
        """Infer application dependencies from observations.

        Rule: an observed 'references' relationship A -> B where B is an
        in-scope host whose findings exhibit AI infrastructure capabilities
        yields an additional, separately labeled inferred 'depends-on'
        relationship. The observed record is never upgraded or merged.
        """
        caps = {}
        for t in self.targets:
            corpus = " ".join(f.title.lower() for f in t.findings)
            markers = [m for m in self._CAPABILITY_MARKERS if m in corpus]
            if markers:
                caps[t.address.lower()] = markers
        for rec in list(self.index.relationships.values()):
            if rec["type"] != "references" or rec["basis"] != OBSERVED:
                continue
            dst_key = (self.index.key_of(rec["target"]) or "").lower()
            markers = caps.get(dst_key)
            if not markers:
                continue
            self.index.relate(
                rec["source"], rec["target"], "depends-on", INFERRED,
                evidence=(f"observed reference plus "
                          f"{', '.join(sorted(markers))} capability findings "
                          f"on {dst_key}"))

    # -------------------------------------------------------------- per target
    @staticmethod
    def _load_prior_findings(target: Target):
        """Rehydrate findings persisted by a prior run (resume mode).

        Skipped-in-resume plugins produce no new findings, so the
        engagement triage and reports must build on the prior artifacts.
        """
        from .plugins import Finding
        path = target.results_dir / "findings.json"
        if not path.is_file():
            return 0
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            return 0
        known = {(f.plugin, f.title, f.service) for f in target.findings}
        added = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = (row.get("plugin"), row.get("title"), row.get("service"))
            if key in known:
                continue
            target.findings.append(Finding(
                row.get("plugin") or "unknown",
                row.get("title") or "unknown finding",
                severity=row.get("severity") or "info",
                evidence=row.get("evidence") or "",
                mapping=row.get("mapping") or {},
                recommendation=row.get("recommendation") or "",
                service=row.get("service") or "",
            ))
            known.add(key)
            added += 1
        return added

    async def _recon_target(self, target: Target):
        started = time.time()
        target.results_dir.mkdir(parents=True, exist_ok=True)
        log.info("=" * 60)
        log.info("Target: %s", target.address)
        target.setup_dirs()
        target.index = self.index
        supported, reason = containment.platform_support()
        if supported:
            target.log(
                "external tool processes will run inside OS-level "
                "network containment (network namespace + nftables "
                "redirect + scope-checking relay)")
        else:
            target.log(
                f"external tools disabled on this platform: {reason}; "
                "native engine functionality is unaffected")
        if self.resume:
            reused = self._load_prior_findings(target)
            if reused:
                log.info("Resuming %s: %d prior finding(s) reloaded",
                         target.address, reused)
        host_id = self.index.observe_entity(
            "host", target.address, source="airecon-engine")

        if self.force_services:
            # --force-services: skip discovery, scan the given services only.
            log.info("Skipping port scan: forced services on %s", target.address)
            for (proto, port), name in sorted(self.force_services.items()):
                service = target.add_service(proto, port, name)
                service.client = self.client
                self._index_service(host_id, service)
                target.log(f"forced_service: {port}/{proto} -> {name}")
                log.info("  %d/%s forced -> %s", port, proto, name)
        else:
            # ---- phase 1: port scanning ---------------------------------
            port_plugins = self.selected_plugins(PortScan)
            requested = {"tcp": set(), "udp": set()}
            for plugin in port_plugins:
                log.info("[%s] requesting port list", plugin.name)
                missing = self._missing_binaries(plugin)
                if missing:
                    summary = f"missing binary: {', '.join(missing)}"
                    log.info("[%s] skipped (%s)", plugin.name, summary)
                    target.log(f"[{plugin.name}] skipped: {summary}")
                    self.index.record_execution(
                        target.address, plugin.name, None, "skipped",
                        None, summary)
                    continue
                disabled = self._external_tools_disabled(plugin)
                if disabled:
                    summary = f"external tools disabled: {disabled}"
                    log.info("[%s] skipped (%s)", plugin.name, summary)
                    target.log_error(
                        f"[{plugin.name}] skipped: {summary}")
                    self.index.record_execution(
                        target.address, plugin.name, None, "skipped",
                        None, summary)
                    continue
                ps = time.time()
                status, summary = "ok", "no ports requested"
                try:
                    ports = await asyncio.wait_for(
                        plugin.run(target), timeout=self.timeout or None)
                    if ports:
                        proto = getattr(plugin, "protocol", "tcp")
                        requested.setdefault(proto, set()).update(
                            int(p) for p in ports)
                        summary = f"requested {len(ports)} {proto} ports"
                except asyncio.TimeoutError:
                    status = "timeout"
                    summary = f"timed out after {self.timeout}s"
                    log.warning("[%s] timed out after %ss",
                                plugin.name, self.timeout)
                    target.log_error(f"[{plugin.name}] timed out after "
                                     f"{self.timeout}s")
                except Exception as e:
                    status = "failed"
                    summary = str(e)
                    log.warning("[%s] failed: %s", plugin.name, e)
                    target.log_error(f"[{plugin.name}] failed: {e}")
                self.index.record_execution(
                    target.address, plugin.name, None, status,
                    time.time() - ps, summary)
            requested["tcp"].update(
                int(p) for p in self.cfg.get("portscan", {}).get("top_tcp_extra", []))
            if not requested["tcp"] and not requested["udp"]:
                log.warning("No ports to scan for %s (no portscan plugins selected?)", target.address)
                requested["tcp"] = set(TOP_TCP_PORTS)

            open_ports = []
            if requested["tcp"]:
                scan_conc = int(self.cfg.get("engine", {}).get("scan_concurrency", 500))
                if self._proxy:
                    # Don't saturate the pivot tunnel/bridge (few workers).
                    scan_conc = min(scan_conc, int(
                        self.cfg.get("net", {}).get("proxy_concurrency", 24)))
                log.info("Scanning %d TCP ports on %s (concurrency=%d%s)",
                         len(requested["tcp"]), target.address, scan_conc,
                         ", via proxy" if self._proxy else "")
                open_ports = await tcp_connect_scan(
                    target.address,
                    requested["tcp"],
                    concurrency=scan_conc,
                    timeout=float(self.cfg.get("engine", {}).get("connect_timeout", 2.5)),
                    proxy=self._proxy,
                )
                log.info("Open TCP ports: %s",
                         ", ".join(str(p) for p in open_ports) or "none")

                # ---- service identification (TCP) ----------------------
                # Hybrid: when nmap is installed it version-scans the
                # open ports (-sV) and its names win; every port it
                # could not identify falls back to the built-in probes.
                refined = await self._refine_services_with_nmap(
                    target, tcp_ports=open_ports)
                nmap_tcp = {p: n for (proto, p), n in refined.items()
                            if proto == "tcp"}
                unresolved = [p for p in open_ports if p not in nmap_tcp]
                results = await asyncio.gather(
                    *[self._identify_service(target, p) for p in unresolved])
                names = dict(results)
                for port in open_ports:
                    name = nmap_tcp.get(port) or names.get(port)
                    if name:
                        service = target.add_service("tcp", port, name)
                        service.client = self.client
                        self._index_service(host_id, service)
                        log.info("  %d/tcp -> %s", port, name)
                    else:
                        log.info("  %d/tcp -> unknown", port)

            udp_open = {}
            if requested["udp"] and self._proxy:
                log.info("UDP scan skipped for %s: SOCKS/HTTP proxies do not "
                         "carry UDP (pivot mode)", target.address)
            elif requested["udp"]:
                log.info("Probing %d UDP ports on %s",
                         len(requested["udp"]), target.address)
                udp_open = await udp_scan(
                    target.address,
                    requested["udp"],
                    concurrency=int(self.cfg.get("engine", {}).get("scan_concurrency", 500)),
                    timeout=float(self.cfg.get("engine", {}).get("connect_timeout", 2.5)),
                )
                target.log(f"open_udp_ports: {sorted(udp_open)}")
                log.info("Responding UDP ports: %s",
                         ", ".join(str(p) for p in sorted(udp_open)) or "none")
                refined = await self._refine_services_with_nmap(
                    target, udp_ports=sorted(udp_open))
                nmap_udp = {p: n for (proto, p), n in refined.items()
                            if proto == "udp"}
                for port in sorted(udp_open):
                    name = nmap_udp.get(port)
                    if not name:
                        name = self._classify_udp_response(port, udp_open[port])
                    if name:
                        service = target.add_service("udp", port, name)
                        service.client = self.client
                        self._index_service(host_id, service)
                        log.info("  Discovered open port udp/%d -> %s", port, name)
                    else:
                        log.info("  udp/%d responded but not identified", port)

            if not open_ports and not udp_open:
                log.info("No open ports found on %s", target.address)
                self._finish_target(target, started)
                return

        # ---- phase 2: service scans ----------------------------------------
        tasks = []
        once_done = set()
        scheduled = set()  # (plugin id, service id) pairs actually queued
        for service in target.services:
            for plugin in self.selected_plugins(ServiceScan):
                if type(plugin).run is Plugin.run:
                    continue  # manual-only plugin: no run() implementation
                if not plugin.applies_to(service):
                    continue
                if plugin.once_per_target:
                    if id(plugin) in once_done:
                        continue
                    once_done.add(id(plugin))
                scheduled.add((id(plugin), id(service)))
                tasks.append(self._run_service_scan(plugin, service))
        if tasks:
            log.info("Running %d service scans on %s", len(tasks), target.address)
            await asyncio.gather(*tasks)
        else:
            log.info("No matching service scans for %s", target.address)

        # ---- manual command suggestions (upstream parity) -------------------
        # Upstream runs every plugin's manual() hook whose service matcher
        # matches, regardless of tag selection; plugin_was_run reports whether
        # the plugin was also scheduled to run automatically.
        manual_done = set()
        for service in target.services:
            for plugin in self.plugins:
                if not isinstance(plugin, ServiceScan):
                    continue
                if type(plugin).manual is ServiceScan.manual:
                    continue
                if not plugin.applies_to(service):
                    continue
                if plugin.once_per_target:
                    if id(plugin) in manual_done:
                        continue
                    manual_done.add(id(plugin))
                plugin_was_run = (id(plugin), id(service)) in scheduled
                try:
                    plugin.manual(service, plugin_was_run)
                except Exception as e:
                    log.warning(
                        "[%s] manual command generation failed: %s",
                        plugin.name, e)
                    target.log_error(
                        f"[{plugin.name}] manual command generation failed "
                        f"against {service.host}:{service.port}: {e}")

        # ---- pattern extraction + report ------------------------------------
        self._extract_patterns(target)
        self._finish_target(target, started)

    @staticmethod
    def _classify_udp_response(port, data):
        """Identify a responding UDP service from its response bytes.

        Mirrors upstream behavior: only responding ports get a service name;
        anything unidentifiable stays unknown and produces no service.
        """
        # DNS / mDNS: 12+ byte header with the QR (response) flag set.
        if len(data) >= 12 and data[2] & 0x80:
            return "mdns" if port == 5353 else "domain"
        # SNMP: BER SEQUENCE header.
        if data[:1] == b"\x30":
            return "snmp"
        # NTP: 48-byte server reply.
        if port == 123 and len(data) == 48:
            return "ntp"
        # SSDP / UPnP: HTTP-shaped response.
        if data[:7] == b"HTTP/1.":
            return "upnp"
        return KNOWN_PORTS_UDP.get(port)

    async def _refine_services_with_nmap(self, target, tcp_ports=(),
                                        udp_ports=()):
        """Optional nmap -sV/-sU refinement of already-discovered ports.

        Returns {(protocol, port): service_name}; {} when disabled, when
        nmap is absent, or when the scan fails — the caller then falls
        back to the built-in classifiers for every port.
        """
        engine_cfg = self.cfg.get("engine", {})
        if not engine_cfg.get("nmap_refine", True):
            return {}
        if getattr(self, "_proxy", None):
            log.info("nmap -sV refinement skipped: nmap cannot traverse the "
                     "SOCKS/HTTP proxy (pivot mode); using built-in classifiers")
            return {}
        if not tcp_ports and not udp_ports:
            return {}
        supported, reason = containment.platform_support()
        if not supported:
            target.log_error(
                f"nmap -sV refinement skipped: external tools "
                f"disabled: {reason}; using built-in classifiers")
            log.info("nmap refinement unavailable for %s (%s); using "
                     "built-in classifiers", target.address, reason)
            return {}
        timeout = float(engine_cfg.get("nmap_refine_timeout", 300.0))
        try:
            boundary = await target.network_containment()
        except (containment.ContainmentError, ScopeError) as exc:
            target.log_error(
                f"nmap -sV refinement skipped: network containment "
                f"unavailable ({exc}); using built-in classifiers")
            log.info("nmap refinement unavailable for %s (%s); using "
                     "built-in classifiers", target.address, exc)
            return {}

        async def _spawn(argv, *, stdout, stderr):
            return await spawn_contained(
                target, argv, label="nmap-refine",
                stdout=stdout, stderr=stderr)

        names = await refine_services(
            target.address, tcp_ports=tcp_ports, udp_ports=udp_ports,
            timeout=timeout, spawn=_spawn,
            connect_only=boundary.connect_only)
        if names:
            target.log(f"nmap -sV refinement identified {len(names)} "
                       f"service(s)")
            log.info("nmap version scan identified %d service(s) on %s",
                     len(names), target.address)
        else:
            target.log("nmap -sV refinement unavailable or identified "
                       "nothing; using built-in classifiers")
            log.info("nmap version scan unavailable for %s; using built-in "
                     "classifiers", target.address)
        return names

    async def _identify_service(self, target, port):
        if self.probe_client is None:
            raise RuntimeError("engine not started; run() must run first")
        host = target.address
        for scheme in ("https", "http"):
            try:
                await self.probe_client.get(f"{scheme}://{host}:{port}/")
                return port, scheme
            except Exception:
                continue
        banner = await grab_banner(
            host, port,
            timeout=float(self.cfg.get("engine", {}).get("connect_timeout", 2.5)),
            proxy=self._proxy,
        )
        if banner:
            for pattern, name in BANNER_SIGNATURES:
                if re.search(pattern, banner):
                    return port, name
        return port, KNOWN_PORTS.get(port)

    @staticmethod
    def _missing_binaries(plugin):
        """Required binaries that are not installed, per plugin.requires."""
        return [b for b in getattr(plugin, "requires", ())
                if shutil.which(b) is None]

    @staticmethod
    def _external_tools_disabled(plugin):
        """Why this plugin's external tools cannot run, or None.

        Plugins that spawn external processes (non-empty ``requires``)
        need OS-level network containment; on platforms without it the
        engine disables them honestly instead of launching uncontained
        processes. Pure-Python plugins are unaffected.
        """
        if not getattr(plugin, "requires", ()):
            return None
        supported, reason = containment.platform_support()
        return None if supported else reason

    async def _run_service_scan(self, plugin, service):
        if self._sem is None:
            raise RuntimeError("engine not started; run() must run first")
        async with self._sem:
            missing = self._missing_binaries(plugin)
            if missing:
                summary = f"missing binary: {', '.join(missing)}"
                log.info("[%s] skipped (%s) against %s:%d", plugin.name,
                         summary, service.host, service.port)
                service.target.log(
                    f"[{plugin.name}] skipped against "
                    f"{service.host}:{service.port}: {summary}")
                self.index.record_execution(
                    service.target.address, plugin.name,
                    f"{service.host}:{service.port}", "skipped", None,
                    summary)
                return
            disabled = self._external_tools_disabled(plugin)
            if disabled:
                summary = f"external tools disabled: {disabled}"
                log.info("[%s] skipped (%s) against %s:%d",
                         plugin.name, summary, service.host,
                         service.port)
                service.target.log_error(
                    f"[{plugin.name}] skipped against "
                    f"{service.host}:{service.port}: {summary}")
                self.index.record_execution(
                    service.target.address, plugin.name,
                    f"{service.host}:{service.port}", "skipped",
                    None, summary)
                return
            if (self.resume
                    and (service.target.address, plugin.name,
                         f"{service.host}:{service.port}")
                    in self.index.completed_executions()):
                summary = "completed in a prior run; reused (resume mode)"
                log.info("[%s] against %s:%d skipped: %s", plugin.name,
                         service.host, service.port, summary)
                service.target.log(
                    f"[{plugin.name}] reused prior run against "
                    f"{service.host}:{service.port}")
                self.index.record_execution(
                    service.target.address, plugin.name,
                    f"{service.host}:{service.port}", "reused", None,
                    summary)
                return
            start = time.time()
            log.info("[%s] against %s:%d (%s)", plugin.name, service.host,
                     service.port, service.service_name)
            findings_before = len(service.target.findings)
            status = "ok"
            try:
                await asyncio.wait_for(
                    plugin.run(service), timeout=self.timeout or None)
            except asyncio.TimeoutError:
                status = "timeout"
                log.warning("[%s] timed out after %ss against %s:%d",
                            plugin.name, self.timeout, service.host,
                            service.port)
                service.target.log_error(
                    f"[{plugin.name}] timed out after {self.timeout}s "
                    f"against {service.host}:{service.port}")
            except Exception as e:
                status = "failed"
                log.warning("[%s] failed: %s", plugin.name, e)
                service.target.log_error(
                    f"[{plugin.name}] failed against "
                    f"{service.host}:{service.port}: {e}")
            self.index.record_execution(
                service.target.address, plugin.name,
                f"{service.host}:{service.port}", status,
                time.time() - start, summary=f"{status} against service")
            new = service.target.findings[findings_before:]
            target_log = f"{plugin.name} {service.host}:{service.port} -> {len(new)} findings ({time.time() - start:.1f}s)"
            service.target.log(target_log)
            log.info("[%s] finished: %d new findings", plugin.name, len(new))
            for f in new:
                log.info("  [%s] %s: %s", f.severity.upper(), f.service, f.title)

    # ------------------------------------------------------------- patterns
    def _extract_patterns(self, target):
        if not target.captured_text:
            return
        corpus = "\n".join(target.captured_text)
        patterns = list(GLOBAL_PATTERNS)
        for plugin in self.plugins:
            for compiled in getattr(plugin, "patterns", []):
                patterns.append((compiled.pattern, f"Pattern registered by {plugin.name}"))
        seen = set()
        for pattern, label in patterns:
            try:
                for m in re.finditer(pattern, corpus):
                    hit = m.group(0).strip()
                    key = (label, hit)
                    if key in seen or len(hit) < 4:
                        continue
                    seen.add(key)
                    target.pattern_hits.append(f"{label}: {hit[:200]}")
                    from .plugins import Finding
                    target.findings.append(Finding(
                        plugin="pattern-extraction",
                        title=f"Pattern match: {label}",
                        severity="low",
                        evidence=hit[:500],
                        mapping={"kill_chain": "recon"},
                        recommendation="Manually review the captured evidence for context.",
                        service=target.address,
                    ))
            except re.error:
                continue

    # ---------------------------------------------------------------- report
    def _finish_target(self, target, started):
        elapsed = time.time() - started
        # target-level execution history record
        self.index.record_execution(
            target.address, "target-recon", None, "completed", elapsed,
            summary=(f"{len(target.services)} services, "
                     f"{len(target.findings)} findings"))
        # index every finding as an entity linked to its host
        host_id = self.index.entity_id("host", target.address)
        findings_rel = f"{target.address}/findings.json"
        for f in target.findings:
            attributes = {"title": f.title, "severity": f.severity,
                          "service": f.service}
            pitax_cls = pitax.classify(f.mapping)
            if pitax_cls is not None:
                if pitax_cls["nodes"]:
                    attributes["pitax"] = [
                        f"{n['code']} — {n['title']} ({n['dimension']})"
                        for n in pitax_cls["nodes"]]
                elif pitax_cls["unmapped"]:
                    attributes["pitax_unmapped"] = "; ".join(
                        pitax_cls["unmapped"])
            fid = self.index.observe_entity(
                "finding",
                evidence.finding_key(
                    target.address, f.plugin, f.title, f.service),
                attributes=attributes,
                source=f.plugin, ref=findings_rel)
            self.index.relate(
                host_id, fid, "produced", OBSERVED,
                evidence=f"{f.severity}: {f.title}")
        scans = target.results_dir / "scans"
        scans.mkdir(parents=True, exist_ok=True)
        # activity log (upstream parity: scans/_commands.log)
        (scans / "_commands.log").write_text(
            "\n".join(target.log_lines), encoding="utf-8")
        # error log (upstream parity: scans/_errors.log)
        (scans / "_errors.log").write_text(
            "\n".join(target.error_lines), encoding="utf-8")
        # manual command suggestions (upstream parity: scans/_manual_commands.txt)
        manual = []
        for s in target.services:
            if s.manual_commands:
                manual.append(
                    f"[*] {s.service_name} on {s.protocol}/{s.port}")
                manual.append("")
                for description, commands in s.manual_commands.items():
                    manual.append(f"\t[-] {description}")
                    manual.append("")
                    for command in commands:
                        manual.append(f"\t\t{command}")
                        manual.append("")
        (scans / "_manual_commands.txt").write_text(
            "\n".join(manual), encoding="utf-8")
        # pattern hit log (upstream parity: scans/_patterns.log)
        (scans / "_patterns.log").write_text(
            "\n".join(target.pattern_hits), encoding="utf-8")
        # service inventory (upstream parity: report/notes.txt)
        report_dir = target.results_dir / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        if target.services:
            lines = [
                f"{s.port}/{s.protocol}\t{s.service_name}\t{s.url('/')}"
                for s in target.services
            ]
            (report_dir / "notes.txt").write_text(
                "\n".join(lines), encoding="utf-8")
        # findings JSON (AIRecon extension)
        (target.results_dir / "findings.json").write_text(
            json.dumps([f.to_dict() for f in target.findings], indent=2),
            encoding="utf-8")
        # markdown report (upstream parity: report/)
        report = generate_report(
            target, include_evidence=self.cfg.get("report", {}).get("include_evidence", True)
        )
        (report_dir / "report.md").write_text(report, encoding="utf-8")
        counts = target.findings_by_severity()
        total = sum(counts.values())
        log.info(
            "Finished %s in %.1fs: %d services, %d findings %s",
            target.address, elapsed, len(target.services), total,
            {k: v for k, v in counts.items() if v},
        )
