# AIRecon — Final Independent Remediation Verification (Round 3)

**Commit under test:** `b2be4ae3ec37df61ff491a8db1005feded418add`
(`b2be4ae` "Remediation Q-3: pyright triage — honest optional typing, fail-fast guards, test narrowing"),
branch `remediation/audit-followup`.
**Previous fix commit:** `029a3e1` (round 2). **Audited base:** `b60eaba` (Phase 2).
**Rig:** the Kali lab rig, Python 3.14.10, isolated `.qa-venv` (package re-installed with the new
`defusedxml` dependency) and `.static-venv`. **No application code (`airecon/`) modified** by the verifier —
fixtures and `qa/` docs only.
**Method:** diff review `029a3e1..b2be4ae`, the verifier's **own** isolated network/XML/SHA fixtures run
against the real fixed code paths, full test suite (nmap present *and* masked), all 7 static tools, and the
structural benchmark vs the untouched baseline.

Classification per claim: **IMPLEMENTED** = fix code is present and reviewed; **VERIFIED** = the verifier
executed an independent proof of the behavior.

---

## Diff summary (`029a3e1..b2be4ae`)

68 files, **+1015 / −261**. New modules: `airecon/egress.py` (+261), `tests/test_egress.py` (+252).
Change families:
- **D-03 containment** — new `airecon/egress.py` `EgressGuard` (a local enforcing HTTP/CONNECT proxy whose
  allowlist is the target's authorized scope), wired into `Target.egress_guard()` / `stop_egress_guard()`
  (`targets.py`), launched behind every adapter subprocess in `ToolAdapter._execute` (`adapters.py`), and
  torn down per-target in `Engine` (`engine.py`) — including on timeout abandonment.
- **S-2 XML hardening** — `nmap_refine.py` now parses with `defusedxml.ElementTree.fromstring`.
- **S-1 SHA-1** — `evidence.py` / `observations.py` / `workflow.py` ID hashes now pass `usedforsecurity=False`.
- **Q-3 pyright / Q-1 ruff** — optional-typing + fail-fast guards across `engine.py`/`targets.py`/plugins;
  `[tool.ruff.lint]` triaged-ignore block in `pyproject.toml`; `defusedxml>=0.7` added to dependencies.

---

## Per-defect verdict table

| ID | Sev | Round 2 | Round 3 verdict | IMPLEMENTED | VERIFIED |
|----|-----|---------|-----------------|-------------|----------|
| **D-01** out-of-scope egress via redirect | HIGH | CLOSED | ✅ **CLOSED** | yes | yes — enforced-client request hook unchanged; regression test green; full suite green both ways |
| **D-02** budget undercounts redirects | MED | CLOSED | ✅ **CLOSED** | yes | yes — same hook counts every wire request; regression test green |
| **D-03** adapter containment | HIGH | PARTIAL | ⚠ **PARTIAL (materially improved)** | yes (real enforcing proxy + fail-closed lifecycle) | yes — proxy-honoring egress now contained incl. file-indirected/bare-hostname (S1/S2); **but proxy-ignoring raw-socket tool still reaches out-of-scope host (S3)** |
| **S-2** XXE via stdlib XML parse | LOW-MED | OPEN | ✅ **CLOSED** | yes (defusedxml) | yes — XXE + billion-laughs neutralized, benign XML still parses; Bandit B314 + Semgrep XML finding gone |
| **S-1** SHA-1 for IDs | LOW | OPEN | ✅ **CLOSED (Bandit) / residual Semgrep FP** | yes (`usedforsecurity=False`) | yes — Bandit B324 High ×3 → 0; entity-ID round-trip stable; Semgrep still flags syntactically (see note) |
| **D-08** non-hermetic nmap tests | MED | CLOSED | ✅ **CLOSED** | yes | yes — suite identical with nmap present and masked |
| **D-04** external red-team adapters unverified | HIGH | OPEN | ◻ **OPEN (unchanged)** | — | — tools still absent on rig; fixture-only coverage |
| **D-05** stale "never shell out" docstring | LOW | OPEN | ◻ **OPEN** | no (docstring untouched) | — |
| **D-06** no dependency lockfile | LOW | OPEN | ◻ **OPEN** | no (no lock committed) | — |
| **D-07** slow/real-nmap suite, no markers | INFO | OPEN | ◻ **OPEN (largely)** | partial (`ci.yml` present) | — no slow/realtool/network markers added |

**Safety-critical gate (D-01 + D-02 + D-03 all CLOSED):** **NOT fully passed** — D-01/D-02 CLOSED, **D-03 PARTIAL**.

---

## D-03 containment analysis (the central question)

**What the fix now does (IMPLEMENTED).** The round-2 vacuous guard and its argv-only enforcement are
replaced by a **two-layer** choke point in `ToolAdapter._execute`:
1. **Layer 1 — pre-spawn argv inspection:** URL hosts and bare IP literals (incl. `host:port`, `[v6]:port`)
   in the final argv must be scope-covered, else `ScopeError` before spawn. Fast first pass; explicitly *not*
   containment (bare hostnames and file-hidden destinations are not visible to it).
2. **Layer 2 — enforcing egress guard (`airecon/egress.py`):** the subprocess is launched with **every**
   proxy env var (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` + lowercase) pointed at a per-target local proxy on
   loopback, and `NO_PROXY` cleared. The guard resolves each CONNECT/absolute-HTTP destination and refuses
   (403, recorded in `guard.refusals`) anything the scope does not cover **before any outbound socket opens**.
   **Fail-closed:** `Target.egress_guard()` raises `ScopeError` when no scope is bound, and the choke point
   refuses to spawn — "no bound scope, no guard, no process". The guard is torn down in the engine's
   per-target `finally` (even on timeout), so no adapter process outlives its scope.

**Independent proof** (`qa/evidence/round3_final_d03_containment.py`, driving the **real** `ToolAdapter.run`
with **real** subprocesses against real loopback listeners; scope authorizes `127.0.0.1` only, out-of-scope
endpoint is `127.0.0.2`):

| Scenario | Result |
|----------|--------|
| **S0** out-of-scope bare IP in argv | **BLOCKED pre-spawn** (layer 1 `ScopeError`, no spawn) ✅ |
| **S1** in-scope, proxy-honoring, dest in a file | **ALLOWED + forwarded** (guard forwards; in-scope listener hit) ✅ |
| **S2** out-of-scope, proxy-honoring, dest **hidden in a file** (argv clean) | **CONTAINED** — guard refuses (403), out-of-scope listener **never contacted**, `refusals=['127.0.0.2:…']` ✅ |
| **S3** out-of-scope, **raw socket ignoring proxy env**, dest in a file | **ESCAPE** — out-of-scope listener **contacted (hits=1)**; guard never consulted ⚠ |
| **S4** no authorized scope bound | **FAIL-CLOSED** — `ScopeError`, no spawn, listener never contacted ✅ |

**Verdict: D-03 PARTIAL — materially improved, not closed.** Layer 2 is a *real* enforcement boundary (not
argument inspection): it contains **all proxy-honoring egress** regardless of how the tool learned the
destination — closing round 2's bare-hostname and file-indirected gaps (S2) — and it fails closed (S4). This
is a substantial advance. **However, it relies on voluntary proxy compliance:** a tool that ignores
`HTTP(S)_PROXY` and opens a raw socket reaches the out-of-scope host (**S3**), which is exactly the decisive
criterion for this round ("a tool that ignores proxy env vars must still be blocked"). The implementation is
honest about this — `egress.py`'s own docstring states it is "a userland guard for proxy-honoring egress, not
a kernel-level sandbox" and that "a tool that ignores proxy environment variables is not contained by it."

**To close D-03** requires OS-level egress control the tool deliberately does not assume: run adapter
subprocesses in a network namespace with an nftables/iptables owner/scope allowlist (or a transparent
redirect into the guard), which needs `CAP_NET_ADMIN`/root at deploy time — **or** a formal, written
risk-acceptance that external adapters are only ever run against in-scope hosts on a controlled network,
documented where the adapter capability is advertised.

---

## XML hardening (S-2) — VERIFIED CLOSED

`airecon/nmap_refine.py` now imports `defusedxml.ElementTree.fromstring` and catches
`(ET.ParseError, DefusedXmlException)`. Independent proof (`qa/evidence/round3_final_xml_sha.py`):
- External-entity (XXE) probe pointing `file://` at a secret temp file → result `{}`, **secret not leaked**.
- Billion-laughs entity-expansion probe → result `{}` (refused before expansion).
- Benign well-formed nmap XML still parses correctly → `{('tcp',443):'https', ('tcp',22):'ssh'}`.
- Static corroboration: Bandit **B314** (XML parse) and the Semgrep `use-defused-xml` finding are **gone**;
  only a benign Bandit **B405** "import xml.etree" note remains (stdlib `ET` is retained solely for the
  `ParseError` type; all parsing goes through defusedxml). The fixer's own `test_nmap_refine.py` adds
  matching XXE/bomb regression tests.

## SHA-1 changes (S-1) — VERIFIED (Bandit CLOSED; Semgrep residual false-positive-in-context)

`finding_key` (`evidence.py`), `observation_id` (`observations.py`), `_stable_id` (`workflow.py`) now pass
`hashlib.sha1(..., usedforsecurity=False)` with docstrings stating these are content-addressing digests, not
security primitives. Independent proof (`round3_final_xml_sha.py`): all three IDs **round-trip stably** and
`finding_key` equals a plain `sha1(...)[:12]` (the value is unchanged, so no entity-ID migration — the
untouched benchmark entity/relationship counts confirm this). Entity-ID round-trip tests in the suite pass.
- **Bandit:** B324 "High" ×3 → **0** (modern Bandit honors `usedforsecurity=False`). ✅
- **Semgrep:** still reports `insecure-hash-algorithm-sha1` ×3 — its community rule is **purely syntactic**
  and does not recognize `usedforsecurity=False`. Given the documented non-security use this is a
  **false-positive-in-context**, not a regression; closing it in Semgrep would require switching to sha256
  (changes all IDs) or a rule-level nosemgrep annotation.

---

## Full test suite (acceptance: ≥ round-2's 194/0/2; green both nmap modes; no weakened assertions)

| Run | Result | Time |
|-----|--------|------|
| Full suite, **nmap present** | **200 passed, 0 failed, 2 skipped** | 428.5s |
| Full suite, **nmap masked** (`PATH=`) | **200 passed, 0 failed, 2 skipped** | 47.9s |

- Round 2 → Round 3: **194 → 200** passing (+6: `test_egress.py` guard/forward/file-indirected/spawn-env,
  the XXE/bomb `test_nmap_refine` case, and the fail-closed rewrite of the adapter-without-scope test).
  Failures 0 → 0; skips 2 → 2 (live-SUT3 unreachable only). The pass set is **identical** with nmap present
  and masked — the suite remains hermetic in both directions.
- Logs: `qa/evidence/round3_suite_nmap_present.log`, `round3_suite_nmap_masked.log`.

### No assertions weakened (diff review of all changed `tests/`)
Reviewed every removed/changed assertion in `029a3e1..b2be4ae -- tests/`:
- **`test_scope.py`** — the only removed asserts belong to two tests rewritten **stronger**:
  `test_adapter_runs_in_scope_services` now additionally asserts the proxy env (`HTTP_PROXY/http_proxy` ==
  guard url, `NO_PROXY/no_proxy == ""`); `test_adapter_without_bound_scope_runs` (which *allowed* a
  no-scope spawn) is replaced by `test_adapter_without_bound_scope_fails_closed` (asserts `ScopeError`, no
  spawn, no guard). Net stronger.
- **`test_coverage_ground_truth.py`** — only string re-parenthesization; the **exact finding-set** assertion
  is byte-for-byte unchanged.
- **`test_evidence.py`** — added `assert r_obs is not None and r_inf is not None` (strengthened; pyright).
- **`test_nmap_refine.py`** — added XXE/bomb coverage; legitimate-path exact assertion retained.
- **`test_observations.py`** — regex-group extraction → `assert re.search(...)`; still asserts the `obs-…` id
  pattern is printed (equivalent, not weakened).
- Remaining test edits are `_execute(service, …)` signature updates, `sys.modules` key fixes, and dead-code
  removal (unused `method`, redundant `return None`) — no scope/budget/ground-truth assertion relaxed.

---

## Static analysis (7 tools) — deltas vs round 2 (`029a3e1`)

| Tool | Round 2 | Round 3 | Read |
|------|---------|---------|------|
| **pip-audit** | 0 CVEs | **0 CVEs** (AIRecon runtime venv: httpx/defusedxml/networkx/tomli) | clean. *(Note: scanning the `.static-venv` tooling reports 6 CVEs in `mcp`/`wcmatch`, which are scanner deps, **not** AIRecon dependencies — environmental DB drift.)* |
| **Semgrep** | 4 (3× sha1, 1× xml) | **3** (3× sha1) | XML finding **gone**; sha1 persists as syntactic FP (see S-1) |
| **Bandit** | 3 High + 1 Med + 67 Low | **0 High, 0 Med, 71 Low** | S-1 (B324) **gone**, S-2 (B314) **gone**; residual Low = deliberate try/except-pass/continue (B110×55, B112×13), 2× B105 option-string FPs, 1× B405 xml-import note |
| **Gitleaks** | 2 (test fixtures) | **2** (test fixtures — `tests/mock_server.py`) | unchanged; both intentional mock fixtures |
| **Ruff** | 270 | **0 (all checks pass)** | I001/UP031/F-series fixed; BLE001/S110/S112/TRY004 triaged-ignored in `pyproject` with a documented rationale |
| **Pyright** | 42 errors | **0 errors, 0 warnings, 0 informations** | the headline of this commit — optional-typing + fail-fast guards |
| **Radon** | avg B (5.59) | code-quality only, roughly unchanged | not a security metric; not re-scored (task: skip cosmetics) |

Security-relevant static surface (S-1 Bandit + S-2) is **cleared**; the only non-clean security scanner line
is Semgrep's syntactic sha1 FP. Logs: `qa/evidence/round3_static.log`, `round3_pyright.log`.

---

## Benchmark vs untouched `benchmarks/baseline-full.json` (nmap-masked, 3 runs)

| Metric | Baseline | Round 3 | OK |
|--------|----------|---------|----|
| plugins_loaded | 70 | 70 | ✅ |
| plugin_calls | 12 | 12 | ✅ |
| findings | 32 | 32 | ✅ |
| entities | 46 | 46 | ✅ |
| relationships | 45 | 45 | ✅ |
| execution_rows | 16 | 16 | ✅ |
| triage_issues | 31 | 31 | ✅ |

All 7 structural metrics match exactly → **no functional pipeline regression**. Wall-time ~2.7s/run.
Raw: `qa/evidence/round3_bench.json`.

---

## Remaining limitations

1. **D-03 residual (the gate blocker):** containment is userland proxy-enforced; a non-proxy-honoring tool
   (raw sockets) can still egress out-of-scope (proven, S3). True containment needs OS-level egress control
   (netns + firewall, root) or a formal risk-acceptance. Until one of those, **live assessment with external
   adapters against networks that contain out-of-scope hosts should remain held.**
2. **D-04 (unverified capability):** garak/promptfoo/pyrit/modelscan/schemathesis/mcp-inspector are still
   absent on the rig; every adapter "e2e" test fakes the binary. No real-tool integration has executed.
   Unchanged this round.
3. **D-05/D-06/D-07 (low/info):** `plugins.py` "never shell out" docstring still stale; no dependency
   lockfile; no slow/realtool/network pytest markers (a `ci.yml` exists but was not exercised here).
4. **Semgrep sha1 FP:** will keep flagging until sha256 or an inline suppression is adopted.

---

## Phase-3 readiness

**NO-GO (conditional).** The safety-critical acceptance criteria are **not fully met**: D-01 and D-02 are
independently CLOSED and the suite/benchmark/no-weakened-assertions criteria all pass, but **D-03 is PARTIAL**
(a tool ignoring proxy env still reaches out-of-scope hosts). Per the standing instruction, Phase 3 is **not
green-lit**, and `qa/PHASE3_PLAN.md` is intentionally **not** produced this round.

**Unblock path (owner decision):** either (a) add OS-level egress containment for adapter subprocesses
(network namespace + nftables scope allowlist / transparent proxy; `CAP_NET_ADMIN` at deploy) and re-verify
the S3 raw-socket case is blocked, or (b) record a formal written risk-acceptance that external adapters run
only against in-scope hosts on a controlled network, documented where the adapter capability is advertised.
On either, D-03 moves to CLOSED/ACCEPTED and Phase 3 (functional validation + D-04 controlled-fixture
real-tool integration with pinned tool versions) can proceed.
