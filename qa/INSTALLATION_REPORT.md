# AIRecon — Installation Report (Phase 1)

**Subject:** `github.com/Ch0mpaa/AIRecon`
**Branch:** `experiment/autorecon-parity`
**Commit:** `b60eaba` — "README: fix banner, reflect the completed platform"
**Date:** 2026-12-20
**Assessor:** independent QA (no application-code changes)
**Verdict:** ✅ **PASS** — clones, installs editable, console entry point resolves, package imports, CLI help/version/plugin-discovery all succeed. No blocking defects. Two non-fatal build warnings noted.

---

## 1. Environment (as-tested)

| Item | Value |
|------|-------|
| OS | Windows 11 Pro 10.0.26300 |
| Shell | Git Bash (POSIX) |
| Python | 3.12.10 (CPython) — within declared `requires-python = ">=3.10"` |
| git | 2.53.0.windows.2 |
| Base pip | 26.2.1 → upgraded to 26.3.1 inside venv |
| Isolation | fresh venv `.qa-venv` (not system site-packages) |
| Network | package index + GitHub reachable; no TLS-interception failure on this run |

## 2. Procedure (exactly as run)

```bash
git clone https://github.com/Ch0mpaa/AIRecon
cd AIRecon
git checkout experiment/autorecon-parity          # -> b60eaba
python -m venv .qa-venv
./.qa-venv/Scripts/python.exe -m pip install --upgrade pip
./.qa-venv/Scripts/python.exe -m pip install -e '.[graph]'
./.qa-venv/Scripts/airecon.exe --help
./.qa-venv/Scripts/airecon.exe --version
./.qa-venv/Scripts/airecon.exe -l
./.qa-venv/Scripts/python.exe -c "import airecon"
```

> Note: installed with the `[graph]` extra (networkx) to exercise the P4 recon-graph substrate in later phases. The pasted quick-start used the bare `pip install -e .`; the core scanner does **not** require networkx, so a bare install is also valid — this will be re-verified in Phase 2.

## 3. Step results

| Step | Result | Evidence |
|------|--------|----------|
| Clone | ✅ | repo cloned clean |
| Checkout `experiment/autorecon-parity` | ✅ | HEAD `b60eaba`; tracks `origin/experiment/autorecon-parity` |
| venv create | ✅ | `.qa-venv` created |
| pip upgrade | ✅ | pip 25.0.1 → 26.3.1 |
| `pip install -e '.[graph]'` | ✅ (warnings) | editable wheel `airecon-0.1.0-0.editable-py3-none-any.whl` built + installed |
| `airecon --help` | ✅ exit 0 | full usage printed; 25 options, 4 examples |
| `airecon --version` | ✅ | `airecon 0.1.0` |
| `airecon -l` | ✅ | **70 plugins available** across port-scan / service-scan / report categories |
| `import airecon` | ✅ | imports without error |

## 4. Resolved dependency set (pinned, for reproducibility)

Declared deps are intentionally lean (`httpx>=0.27`, `tomli` only on <3.11; `networkx>=3.0` optional). Fully resolved transitive set installed in the QA venv:

```
airecon==0.1.0 (editable)
anyio==4.16.0
certifi==2026.11.20
h11==0.16.0
httpcore==1.0.9
httpx==0.29.0
idna==3.22
networkx==3.7        # from [graph] extra
typing_extensions==4.16.0
pip==26.3.1
```

No pinned/locked manifest ships with the repo (deps are lower-bound ranges). This is acceptable for a library but will be flagged as a reproducibility observation in the code audit (Phase 2), not an install blocker.

## 5. Warnings observed (non-fatal)

1. **SPDX license deprecation** — setuptools warns that the `License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)` *classifier* is deprecated in favor of an SPDX `license` expression. The build still succeeds. Cosmetic/packaging hygiene; does not affect runtime.
2. **Editable-install folder-shadow notice** — standard setuptools caution that a working-directory folder named like the package (`airecon/`) can shadow imports. Expected for editable installs; no action needed.

Neither warning blocks installation or use.

## 6. Smoke-test observations carried into later phases

- CLI surface is broad (scope file, request budget, resume/incremental, observation ingestion, operator follow-up review, profiles/tags). These advertised capabilities become rows in the **Feature Validation Matrix** (Phase 3).
- `-l` reports **70 plugins** including external-tool adapters (garak, promptfoo, PyRIT, Schemathesis, ModelScan, MCP Inspector). Those adapters' behavior when the external tool is **absent** is a key correctness question for Phase 2/3 (graceful skip vs. hard fail).
- README claims "192 tests" and a benchmark harness; the repo shows 35 test modules + `benchmarks/benchmark.py` + `benchmarks/baseline-full.json`. Test count and benchmark reproduction are deferred to Phase 2 (audit) and the BENCHMARK_RESULTS deliverable.

## 7. Reproduction notes

- Deliverables are written under `AIRecon/qa/` so no application code is modified (per the non-negotiable rule).
- The QA venv lives at `AIRecon/.qa-venv` (git-ignored working artifact; not committed).

## 8. Lab test-rig deployment — the Kali lab rig (the VPN host)

The functional/e2e and benchmark phases must run from the host that holds the lab VPN route. AIRecon was deployed there too, identically.

| Item | Value |
|------|-------|
| Host | internal Kali lab rig (details redacted) |
| OS/user | Kali, user `kali` |
| Python | **3.14.10** |
| git / venv / pip | 2.53.0 / OK / pip 26.3 |
| Checkout | `~/AIRecon` @ `b60eaba` (branch `experiment/autorecon-parity`) |
| Install | `./.qa-venv/bin/python -m pip install -e '.[graph]'` → exit 0 (same two non-fatal warnings) |
| Smoke | `--version`→`airecon 0.1.0`; `--help`→exit 0; `-l`→70 plugins; `import airecon`→OK |

**VPN / lab reachability (from the lab rig):** *(specific addresses redacted — internal lab/VPN)*
- A VPN `tun0` interface is up with a route into the engagement lab subnet.
- **3 lab hosts respond** and are the live targets reserved for Phase 3/benchmark e2e against the real lab.

**External-adapter state on the Kali lab rig (ground truth for graceful-skip testing):** `nmap` present; **garak, promptfoo, pyrit, modelscan, node/npx all ABSENT**. This is the real-world condition under which the external-tool adapter plugins (and MCP Inspector's native fallback) must degrade cleanly rather than crash — a primary Phase-2/3 correctness check.

### Observations carried forward
- **Python 3.14** exceeds the newest classifier (3.13) though it satisfies `requires-python = ">=3.10"` (no upper bound). Works in smoke test; full test-suite behavior on 3.14 to be confirmed in Phase 2.
- Two independent clean installs (local Win/py3.12, the Kali lab rig/py3.14) both reached identical `b60eaba` and passed smoke — install is portable.

---

**Phase 1 conclusion: installation is clean and reproducible on both the local QA host and the Kali lab rig (VPN-connected, 3 live lab targets confirmed). No application code modified. Safe to proceed to Phase 2 (independent code audit) on explicit go-ahead.**
