# AIRecon — Independent QA Executive Sign-off

**Subject:** `Ch0mpaa/AIRecon` (AI/LLM attack-surface reconnaissance; AutoRecon-parity native core + 6 external-tool adapters).
**Assessor:** independent QA — no application code modified at any point.
**Baseline:** verified native-core line, tag **`qa-native-core-accepted`**; all evidence on branch `qa/independent-audit`.
**Date:** 2026-12-21.

---

## Verdict

> **GO — for the native reconnaissance core and the 3 verified external adapters.**
> **NO-GO — for the 3 LLM red-team adapters (garak / PyRIT / promptfoo): blocked solely by the platform Cyber-Verification gate; a ready-to-run plan exists.**
> The one MEDIUM detection-quality defect (**D-09**, SPA soft-404 over-reporting) is **CLOSED** by commit `9ce5ad6` and independently retested (2026-12-21). The sole remaining full-GO condition is Cyber-Verification of the 3 LLM adapters.

## Scope & method
Full independent pass: clean install → source audit (~11k LOC) → runtime proofs → full test suite (nmap present **and** masked) → static analysis (Semgrep, Bandit, Gitleaks, pip-audit, Ruff, Pyright, Radon) → comparative benchmark → phased functional acceptance against **real** services. Every remediation round was re-verified; **no existing test assertion was weakened across rounds**.

## Safety-critical defects — all CLOSED
| ID | Issue | Severity | Status |
|----|-------|----------|--------|
| **D-01** | Out-of-scope egress via HTTP redirect-following | HIGH | ✅ CLOSED — request-event-hook enforces scope on every wire request |
| **D-02** | Request budget undercounts redirect chains | MEDIUM | ✅ CLOSED — hook counts every wire request |
| **D-03** | Adapter egress containment | HIGH | ✅ CLOSED **on real root** — OS-level netns + nftables redirect + `SO_ORIGINAL_DST` relay re-checking scope; proxy-ignoring raw-socket escape **blocked**, fail-closed; 4 root-gated tests pass. (Arc: argv-inspection → userland proxy → OS containment.) |
| **D-08** | Non-hermetic ground-truth tests (nmap-dependent) | MEDIUM | ✅ CLOSED |
| S-1 / S-2 | SHA-1 ID hashing / stdlib XML (XXE) | LOW/MED | ✅ CLOSED (`usedforsecurity=False` / defusedxml) |

## Quality gates
- **Test suite:** 204 passed / 0 failed / 6 skipped — **identical with nmap present and masked**.
- **Static:** Pyright 0 errors, Bandit 0 High/0 Med, pip-audit **0 CVEs**; Semgrep residuals are SHA-1 false-positives-in-context.
- **Benchmark vs AutoRecon v2.0.36** (same fixtures/tool availability): AIRecon **3/3 services + 12/12 AI surfaces, 0 FP, 2.9 s**; AutoRecon 2/3 (mislabeled a non-standard HTTP port), 0/12 AI, **>30 min, did not complete**. Tools are complementary — AutoRecon is stronger for traditional-service depth; AIRecon's AI enumeration is additive.

## Real-environment acceptance (Phases 3–5)
Validated against **real** services (Ollama, Qdrant, ChromaDB, nginx control, MCP `server-everything`, a mixed AI+traditional host, Open WebUI) — not mocks. All 9 acceptance criteria met: accurate service ID & AI inventory, evidence-backed relationship mapping (0 dangling refs / 0 unresolved backlinks), correct classification, graceful dependency failure, 0.3–0.8 s / ~50 MB resource use, navigable Obsidian vault, and **deterministic reproducibility across 3 runs**. Specificity control (nginx) returned **0 AI findings ×3**. `vLLM` was infeasible on the CPU-only lab host (documented, not faked).

## Integration matrix (corrected)
| Adapter | Status |
|---------|--------|
| ModelScan 0.8.8 | ✅ **VERIFIED** (real binary) |
| Schemathesis 4.36.4 | ✅ **VERIFIED** (real binary) |
| MCP Inspector 2.13.0 | ✅ **VERIFIED** (real external binary, `--strict`) |
| MCP **native JSON-RPC fallback** | ⚠️ **SEPARATE & LIMITED** — misses capability-gated tools (16 vs 17), no `--strict` |
| garak / PyRIT / promptfoo | ◻ **UNVERIFIED & DISABLED** — Cyber-Verification required (D-04, HIGH, gated) |

## Clarifications of record
- **Model metadata vs context capacity:** AIRecon **reads advertised model metadata and performs behavioral family fingerprinting**; it does **NOT test context capacity** — no capacity claim should be made.
- **Nmap "refinement" mislabel:** `nmap -sV` mislabels non-standard HTTP ports, but AIRecon's own HTTP probes label them correctly — an nmap-tool property, **not an AIRecon defect** (INFO, resolved-for-AIRecon).

## Residual risk / release conditions
| ID | Issue | Severity | Disposition |
|----|-------|----------|-------------|
| **D-09** | SPA soft-404 over-reporting (200+index.html on every path → ~25 FP endpoint/RAG/health findings) | MEDIUM | ✅ **CLOSED** — `9ce5ad6` calibrated soft-404 detection; independently retested (pure catch-all 28 FP → 0; all genuine endpoints preserved; suite 212/4-skip/0-fail; benchmark unchanged). `D09_REMEDIATION_RETEST.md` |
| D-04 | 3 LLM red-team adapters unproven against real tools | HIGH | **GATED** — enroll in Cyber-Verification; plan in `PHASE4B_PLAN.md` |
| — | Vector DBs identified generically (no product/version); model family not named | LOW | accept or enhance |
| D-05/06/07 | Docstring, no lockfile, no CI markers | LOW/INFO | hygiene |

**Conditions for full GO:** (1) close **D-09** — ✅ **DONE** (`9ce5ad6`, independently retested 2026-12-21, `D09_REMEDIATION_RETEST.md`); (2) Cyber-Verification + Phase-4B execution to verify or formally risk-accept the 3 LLM adapters — **remaining**. The native core + 3 verified adapters are release-ready today.

_Evidence: `INSTALLATION_REPORT`, `INDEPENDENT_CODE_AUDIT`, `STATIC_ASSESSMENT`, `DEFECT_REGISTER`, `REMEDIATION(_RETEST)`, `FINAL_VERIFICATION`, `FINAL_CONTAINMENT_VERIFICATION`, `COMPARATIVE_BENCHMARK`, `PHASE3_ACCEPTANCE`, `PHASE4A/4C_VALIDATION`, `PHASE4B_PLAN`, `REAL_ENVIRONMENT_VALIDATION`, `RELEASE_READINESS` (this branch), + `qa/evidence/`._
