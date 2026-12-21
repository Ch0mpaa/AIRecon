# Changelog

## 0.1.0 — 2026-12-21

Initial release.

AIRecon is a multi-threaded network reconnaissance tool with automated
AI/LLM attack-surface enumeration, built for the OffSec OSAI (AI Red
Teamer) exam. It is derived from
[AutoRecon](https://github.com/Tib3rius/AutoRecon) (all 35 upstream
`nmap-*` script plugins ported; GPL-3.0-or-later to match) and extends
it with an AI-surface detection engine, OS-enforced network containment,
and an engagement evidence pipeline.

### Platform

- AutoRecon-parity core: port scanning (TCP/UDP), 35 ported `nmap-*`
  script plugins behind a binary gate, 13 ported manual-only plugins,
  upstream matcher semantics, config registry, output-tree layout.
- AI attack-surface enumeration: OpenAI-compatible endpoints, inference
  servers (Ollama, vLLM, TGI, Triton, Gradio, Jupyter), MCP tool
  servers, A2A agent cards, RAG-shaped endpoints, leaked model configs.
- Engagement evidence pipeline: structured findings with OWASP LLM /
  ATLAS / Kill-Chain mapping, cross-host evidence graph, triage with
  confidence tracking, coverage validation, incremental resume, Obsidian
  vault export, per-target Markdown reports.
- Security architecture: authorized engagement scope enforcement on
  every wire request, per-target request budgets, userland egress guard,
  OS-enforced network containment for external tool processes (Linux:
  dedicated network namespace + scope-checking relay; other platforms:
  external tools fail closed with honest skip records), SPA soft-404
  catch-all detection for path-sweep plugins.
- Tool integrations: Schemathesis API fuzzing, ModelScan model-file
  scanning, MCP Inspector driving, and opt-in LLM red-team adapters
  (garak, Promptfoo, PyRIT). Every adapter is binary-gated: nothing
  external runs unless the operator installs it, and missing tools are
  recorded as skipped rows, never silently ignored.

### Independent audit remediation (all defects closed)

- **D-01/D-02** — scope and request-budget enforcement on every
  core-issued wire request.
- **D-03** — OS-enforced egress boundary for external tool processes:
  scope-checked adapter command destinations, network-namespace
  containment with a host-side scope-checking relay, fail-closed on
  every unsupported platform.
- **D-08** — ground-truth tests made nmap-hermetic.
- **D-09** — SPA soft-404 catch-all detection: path-sweep plugins
  distinguish genuine endpoints from generic application fallback
  responses.
- **Q-1** — error-handling policy triaged and documented; safe lint
  findings fixed.
- **Q-3** — pyright-clean optional typing with fail-fast guards.
- **S-1** — non-security SHA-1 stable-ID digests marked
  `usedforsecurity=False`.
- **S-2** — nmap XML parsing hardened against XXE (defusedxml).
- Attribution corrected: the README states the AutoRecon derivation
  honestly and credits Tib3rius.

### Known limitations

See [docs/known-limitations.md](docs/known-limitations.md).
