# AIRecon — Release Readiness Synthesis

**Subject:** `Ch0mpaa/AIRecon`, native-core-accepted line @ commit `19fade6` (tag `qa-native-core-accepted`
→ `588158b`). **Scope:** the whole independent effort — install → Phase-2 audit → remediation (D-01/D-02/D-03)
→ static assessment → benchmark → Phase 3 acceptance → Phase 4A/4C real-tool validation → Phase 5
real-environment acceptance. No application code was modified by QA at any point.

## Go / No-Go

| Component | Verdict |
|-----------|---------|
| **Native pure-Python recon core** (port/service scan, AI header/health/JS-config/API-surface/inference/model fingerprint, MCP/A2A/RAG native enumeration, evidence/triage/coverage/workflow/vault/interop) | ✅ **RELEASE-READY** |
| **External adapters — ModelScan, Schemathesis, MCP Inspector (external binary)** | ✅ **RELEASE-READY** (3/6 verified against real tools + real services) |
| **MCP native JSON-RPC fallback** | ✅ ship, but **document the limitation** (misses capability-gated tools; no `--strict`) |
| **External adapters — garak, PyRIT, promptfoo (LLM red-team)** | ⛔ **GATED — NOT release-ready**; require the Cyber Verification Program path before any execution/validation |
| **OS-level egress containment (D-03)** | ✅ release-ready **on Linux as root/`CAP_NET_ADMIN`**; fails closed (disables external tools) everywhere else |

**Overall:** **GO for the native core + the 3 verified adapters.** The 3 LLM red-team adapters are **NO-GO
until Cyber Verification**. Ship with the integration matrix and the documented limitations below.

> **Update 2026-12-21 — release-condition (1) satisfied.** The one open quality defect, **D-09** (SPA
> soft-404 over-reporting), is **CLOSED** by commit `9ce5ad6` (`remediation/d09-spa-soft404`) and
> independently retested — see `D09_REMEDIATION_RETEST.md`. The **only** remaining full-GO condition is
> Cyber-Verification / Phase-4B for the 3 LLM red-team adapters (D-04).

## What was proven

- **Safety-critical defects CLOSED and independently verified:** D-01 (out-of-scope egress via redirect),
  D-02 (budget undercounts redirects), D-03 (adapter containment — now real OS-level netns+nftables;
  raw-socket out-of-scope **blocked**, verified on **real root** in Phase 4C). D-08 (hermetic nmap tests)
  closed; S-1 (SHA-1 `usedforsecurity=False`) and S-2 (XXE → defusedxml) closed.
- **Suite:** 204 passed / 0 failed / 6 skipped (identical nmap present & masked); the 6 skips were the
  root-gated containment tests on the non-root rig — all 4 **now pass on real root** (Phase 4C).
- **Benchmark:** all 7 structural metrics match the untouched `baseline-full.json`.
- **Real-tool adapters (Phase 4A/4C):** ModelScan 0.8.8 (malicious pickle → CRITICAL, FP 0), Schemathesis
  4.36.4 (known 500 defect caught; report shape matches), MCP Inspector CLI 2.13.0 (`--strict`; exact
  17/8/4 vs the reference server) — all normalize into the engagement graph.
- **Real-environment acceptance (Phase 5):** correct identification + inventory of Ollama, Open WebUI,
  Qdrant, ChromaDB, MCP; **traditional nginx = 0 AI findings** (specificity); graphs resolve; **deterministic
  across 3 runs**; fast/light (~0.3–0.8 s, ~50 MB RSS).

## Corrected external-adapter integration matrix (authoritative)

| # | Adapter / plugin | External tool | Status | Evidence |
|---|------------------|---------------|--------|----------|
| 1 | Model File Serialization Scan | ModelScan 0.8.8 | ✅ VERIFIED | Phase 4A |
| 2 | API Schema Fuzz | Schemathesis 4.36.4 | ✅ VERIFIED | Phase 4A |
| 3 | MCP Protocol Validation — **external binary** | MCP Inspector 2.13.0 (`--strict`) | ✅ VERIFIED | Phase 4C |
| — | MCP Protocol Validation — **native fallback** | none (pure Python) | ⚠ SEPARATE / LIMITED (misses capability-gated tools, no `--strict`) | Phase 4C/5 |
| 4 | AI Red-Team Scan (Garak) | garak | ⛔ UNVERIFIED & DISABLED | `[cyber]` |
| 5 | AI Red-Team Scan (PyRIT) | PyRIT | ⛔ UNVERIFIED & DISABLED | `[cyber]` |
| 6 | AI Red-Team Scan (Promptfoo) | promptfoo | ⛔ UNVERIFIED & DISABLED | `[cyber]` |

**3 of 6 verified; 1 separate limited native path; 3 gated.**

## Residual defects / limitations (with severity)

| Item | Severity | Status |
|------|----------|--------|
| **SPA soft-404 over-reporting** (endpoint-wordlist / RAG-probe / health plugins report catch-all 200s as live endpoints; inflated against SPA AI frontends like Open WebUI) | **MEDIUM** (accuracy/FP) | ✅ **CLOSED** (D-09) — commit `9ce5ad6` adds calibrated soft-404 detection; independently retested 2026-12-21 (pure catch-all 28 FP → 0; genuine endpoints preserved; suite 212/4-skip/0-fail; benchmark counts unchanged). See `D09_REMEDIATION_RETEST.md` |
| **nmap service-refinement mislabel** (nmap tool returns `unknown`/wrong for non-standard HTTP ports) | **INFO** | **RESOLVED for AIRecon** — AIRecon's own HTTP identification is authoritative; refinement is supplementary and non-corrupting |
| Vector-DB identification is generic (pattern), not product/version-specific | **LOW** | OPEN (enhancement) |
| Model fingerprint is family-token behavioral, **not context-capacity testing** | **INFO** | by design — document accurately |
| Containment is Linux-root-only; disables external tools elsewhere | **INFO** | by design (fail-closed) |
| D-04 LLM red-team adapters fixture-only | **HIGH** (capability) | **GATED** — Cyber Verification required |
| D-05 stale docstring / D-06 no lockfile / D-07 no slow/realtool markers | LOW / LOW / INFO | OPEN (non-blocking) |

## Recommendation
Release the **native core + ModelScan/Schemathesis/MCP-Inspector(external)** with the matrix above and a
clear note that (a) the MCP native fallback is a limited alternative, (b) OS containment needs Linux root,
and (c) the garak/PyRIT/promptfoo LLM red-team adapters stay disabled until the Cyber Verification Program
authorizes them. *(D-09 SPA soft-404 over-reporting is now CLOSED and retested — no longer a release
caveat.)*
