# AIRecon 0.1.0 release notes

Initial release. Multi-threaded network reconnaissance with automated
AI/LLM attack-surface enumeration, built for the OffSec OSAI (AI Red
Teamer) exam. Derived from AutoRecon (35 ported `nmap-*` plugins,
GPL-3.0-or-later); see the README License section for the full
attribution.

## What this release is

- AutoRecon-parity recon core (TCP/UDP port scanning, ported nmap
  script and manual-command plugins, config registry, upstream output
  layout).
- AI attack-surface detection: OpenAI-compatible endpoints, inference
  servers, MCP tool servers, A2A agent cards, RAG-shaped endpoints,
  leaked model configs — structured findings mapped to OWASP LLM /
  ATLAS / Kill-Chain.
- Engagement evidence pipeline: cross-host evidence graph, triage with
  confidence tracking, coverage validation, incremental resume,
  Obsidian vault export, Markdown reports.
- Defense-in-depth security architecture: authorized-scope enforcement
  on every wire request, per-target request budgets, userland egress
  guard, OS-enforced network containment for external tools (fail
  closed everywhere else), SPA soft-404 catch-all detection.

## Independent audit

The codebase was audited by an independent reviewer; every safety
defect was remediated and retested before this release:

| Defect | Remediation | State |
|---|---|---|
| D-01/D-02 | Scope + request-budget enforcement on every wire request | Closed |
| D-03 | OS-enforced egress boundary and network containment for external tools | Closed |
| D-08 | Ground-truth tests made nmap-hermetic | Closed |
| D-09 | SPA soft-404 catch-all detection for path-sweep plugins | Closed |
| Q-1 | Error-handling policy triaged, documented; safe lint fixes applied | Closed |
| Q-3 | Pyright-clean optional typing, fail-fast guards | Closed |
| S-1 | Non-security SHA-1 digests marked `usedforsecurity=False` | Closed |
| S-2 | nmap XML parsing hardened against XXE (defusedxml) | Closed |

## Verification evidence (release gate, run on the merged tree)

- **Full regression suite:** 212 passed, 4 skipped, 0 failed
  (platform-appropriate skips only). One live-SUT3 network test flaked
  under full-suite load in one run; it passes in isolation and in the
  full-suite rerun.
- **Ruff:** 0 findings (11 pre-existing findings fixed in this release,
  all behavior-preserving lint hygiene).
- **Pyright** (whole `airecon` package): 0 errors, 0 warnings.
- **Semgrep `--config auto`:** 3 findings, all SHA-1 stable-ID digests
  already marked `usedforsecurity=False` (S-1 triage) — accepted.
- **Bandit:** 74 findings triaged — try/except-pass/continue is the
  documented per-probe error-isolation policy (Q-1); the remaining
  asserts are type-narrowing guards and the two "hardcoded password"
  hits are placeholder/help strings — accepted, no real findings.
- **pip-audit** (project dependencies only: defusedxml, httpx, tomli,
  networkx): no known vulnerabilities.
- **Protected benchmark baseline:** 3-run counts identical to
  `benchmarks/baseline-full.json` (plugin_calls 12, plugins_loaded 70,
  findings 32, entities 46, relationships 45, execution_rows 16,
  triage_issues 31). Timing-only differences; baseline not regenerated.

## Disabled by default

No external tool is installed or run for you. Schemathesis, ModelScan,
MCP Inspector and the LLM red-team adapters (garak, Promptfoo, PyRIT)
activate only when the operator installs their binaries; missing tools
produce honest skipped rows. The LLM red-team adapters additionally
remain unverified by the independent audit — see
[docs/known-limitations.md](docs/known-limitations.md).
