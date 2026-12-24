# Changelog

## Unreleased

### Added

- Full AutoRecon-style nmap service/script enumeration now works **over a SOCKS
  pivot**: instead of skipping the `nmap-*` plugins when `--socks` is set,
  AIRecon runs nmap through `proxychains4` in connect-scan mode (`-sT -Pn -n`,
  unprivileged) so SMB/LDAP/Kerberos/HTTP/MSSQL/etc. enumeration still runs
  against internal targets reached only through the pivot. Parallelism is
  throttled (`--max-parallelism`, default 4, tunable via the `proxy_nmap_parallelism`
  global) so the limited-worker reverse-SOCKS bridge isn't swamped. UDP nmap
  plugins still skip (SOCKS is TCP-only).

- AI-surface detection on **any port**, not just nmap-identified web ports. The
  AI detectors (A2A/agent-card, AI headers, health endpoints, JS-config mining,
  model fingerprint, inference servers, MCP, OpenAI-compat, RAG) now also run
  against open ports with no identified service and auto-probe the HTTP(S)
  scheme (`Service.detect_scheme`, opt-in via `ServiceScan.probe_any_port()`).
  An AI agent / LLM / MCP server hidden on a non-standard port is no longer
  missed just because it wasn't on a well-known port.

- Optional MCP server (`airecon-mcp` / `python -m airecon.mcp_server`): exposes
  AIRecon to AI agents as one typed tool, `airecon_scan(targets, proxy, tags,
  only_plugins)`, returning a compact JSON digest (AI/MCP/A2A/RAG surface,
  services, findings) instead of making the agent hand-craft shell + parse the
  output tree. Install extra: `pip install -e .[mcp]`.

- `--socks HOST:PORT` / `--proxy URL`: route all reconnaissance (the TCP
  connect scan, banner grabs, and every HTTP/AI plugin) through a SOCKS5/4
  or HTTP proxy, so AIRecon can enumerate an internal segment through a
  pivot (ligolo-ng, chisel, `ssh -D`, or a reverse-bridge relay that
  exposes a local SOCKS port). Configurable via `[net] proxy`. While
  proxying, scan concurrency is capped (`[net] proxy_concurrency`, default
  24) so a low-worker tunnel is not saturated, and UDP/nmap self-disable
  because neither traverses SOCKS.

### Changed

- AIRecon now runs **fully unprivileged**: no `sudo` is required for any
  run. External-tool plugins (nmap) that need root-backed OS containment,
  and the nmap `-sV` refinement, now **skip cleanly** (honest skip, not a
  fail-closed error) when run without root or through a proxy; the
  pure-Python core and all HTTP/AI plugins do the recon either way.

### Fixed

- Proxy scans no longer silently report "no open ports" when the pivot itself
  is down: `--socks`/`--proxy` now distinguishes an unreachable PROXY
  (`ProxyUnavailable`, logged as a loud "results UNRELIABLE" warning) from a
  closed TARGET port, retries transient SOCKS errors, and preflights the proxy
  endpoint at startup.

- Containment teardown no longer warns "Cannot find device" on
  multi-namespace runs: teardown now deletes the host-side veth link
  before the network namespace (a veth pair dies together, so deleting
  the namespace first destroyed the host link and made the later `ip
  link del` always fail), and resources that are already absent count
  as torn down instead of as failures. The stale-resource sweep got the
  same reordering.

### Changed

- Starting a run without OS-level network containment now emits one
  prominent startup WARNING ("running without OS-level network
  containment — all external tools … disabled: recon-only mode")
  instead of only per-plugin INFO skip records.
- The AI model fingerprint plugin probes custom chat APIs harder:
  OpenAI-compatible-but-custom endpoints (`/api/chat`, `/api/generate`)
  are tried with simplified payload shapes (`message`/`prompt`/`query`)
  in addition to the standard one, and the identity/knowledge-cutoff
  probe battery grew (exact model name, catalog name, system-prompt
  repeat, tokenizer, JSON-only response, Chinese-language identity
  probe) so Qwen-family and other non-Western models behind custom
  portals resolve instead of reporting "model family unidentified".

### Documented

- Red-team backend setup is now documented
  ([docs/redteam-adapters.md](docs/redteam-adapters.md)): why there is
  no `airecon[redteam]` pip extra (garak hard-requires torch; an extra
  would drag the multi-gigabyte CUDA stack), the CPU-only garak install
  recipe, the PyRIT operator-backend requirement, and the promptfoo
  npm/self-hosted-grader requirement.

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
