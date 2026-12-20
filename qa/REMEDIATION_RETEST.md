# AIRecon — Independent Remediation Retest (D-01, D-02, D-03, D-08)

**Fix under test:** branch `remediation/audit-d01-d03`, commit `029a3e1d960d16e221c17201ef33c5faffe2cac4`
(`029a3e1` "Remediation D-03: enforce scope on adapter command destinations"), over the audited base `b60eaba`.
**Acceptance criteria:** the original Phase-2 audit + `DEFECT_REGISTER.md` (D-01, D-02, D-03, D-08 entries).
**Rig:** Kali lab rig, Python 3.14.10, QA venv (same environment as the Phase-2 baseline). **No application code modified by the retester.**
**Independence:** verified with the retester's **own** isolated fixtures (`qa/evidence/retest_*.py`), exercising the real fixed code paths — not the fixer's added tests — plus a full-suite run and a diff review for weakened assertions.

**Scope of this document:** functional remediation retest only. The separate static security / code-quality assessment (Semgrep, Bandit, Gitleaks, pip-audit, Ruff, Pyright, Radon) is tracked in its own deliverable and is **not** part of this retest.

---

## Verdicts

| Defect | Original severity | Retest verdict | Basis |
|--------|-------------------|----------------|-------|
| **D-01** scope egress via redirect | HIGH | **CLOSED** | runtime fixture + code review + regression test present |
| **D-02** budget undercounts redirects | MEDIUM | **CLOSED** | runtime fixture + code review + regression test present |
| **D-03** adapter containment | HIGH | **PARTIAL** | real argv-destination enforcement added, but it is argument inspection, not containment (demonstrated bypasses) |
| **D-08** non-hermetic nmap tests | MEDIUM | **CLOSED** | hermetic via `which` mask; original strict assertions preserved; suite green with nmap present |
| D-04, D-05, D-06, D-07 | — | **OPEN** (unchanged) | out of scope for this fix, per instruction |

**Safety-critical status:** D-01 and D-02 are independently **CLOSED**. **D-03 remains PARTIAL** — adapter-subprocess egress is not fully contained — so, per the standing instruction, **live assessment testing should not begin** until D-03's residual containment gap is closed or formally accepted.

---

## How the fix works (diff review, `b60eaba..029a3e1`)

Three commits, 17 files, +408/-107. Application changes:

- **D-01 + D-02 (keystone, `engine.py` + `targets.py`)** — new `make_enforced_client(get_active_target, **kw)` installs an httpx **`request` event hook** on the client. The hook runs **before the transport** for *every* wire request (initial request and each redirect hop): it checks the destination host against the active target's `authorized_scope` (raising `ScopeError`), then calls `_count_request` (raising `RequestBudgetExceeded` past the cap). Both `self.client` (`follow_redirects=True`) and `self.probe_client` are built through it. `_active_target` is bound per target in the run loop and **unbound (`None`) in `finally` before the offline reporting pass → fails closed** (no target bound ⇒ nothing is in scope). `Service.get/post` no longer pre-count — the hook is the single counter, so redirects can no longer be uncounted. This is exactly the mechanism the Phase-2 `REMEDIATION.md` prescribed.
- **D-03 (`adapters.py` + 3 adapter plugins)** — the vacuous `run()` check (`scope.covers(target.address)`, which `_authorize_scope` already guaranteed true) is **removed**. `_execute` now takes `service` and, before spawning, extracts network destinations from the **final argv** via `_argv_destinations` (URL hosts + bare IP literals, incl. `host:port` and `[v6]:port`) and refuses (`ScopeError`) any not covered by scope. Applied to all adapters (the overriding adapters `mcp-inspector`/`promptfoo`/`pyrit` were updated to pass `service`).
- **D-08 (`tests/` only)** — the two non-hermetic ground-truth tests now `monkeypatch shutil.which` to mask `nmap` inside the test, asserting the engine's documented pure-Python baseline. **No application code involved.**

## Assertions were not weakened (diff review of `tests/`)

- `test_budgets.py` — rewritten for the hook-based counter; **all** original invariants kept (counts-and-refuses, 0=unlimited, per-target, engine-binds-configured, holds-in-pipeline, cli-passes) **plus** a new `test_budget_counts_every_wire_request_including_redirects`. Net **stronger**.
- `test_scope.py` — the vacuous `test_adapter_refuses_out_of_scope_services` is removed (correctly), replaced by `test_redirect_to_out_of_scope_host_is_refused` (D-01) and three argv-destination tests (`..._command_destinations`, `..._bare_out_of_scope_addresses`, `test_pyrit_out_of_scope_server_url_is_refused`). All original scope parsing/membership/file/engine-refusal tests retained verbatim. Net **stronger**.
- `test_coverage_ground_truth.py` / `test_evidence.py` — only a `which`-mask added; the **exact** finding-set and `status=="skipped"` assertions are unchanged. Not weakened.
- Adapter test edits (`test_garak`/`test_modelscan`/`test_pyrit`/`test_promptfoo`/`test_schemathesis`/`test_mcp_inspector`/`test_pitax`, ±2–6 lines) are signature updates for the new `_execute(service, argv, timeout)`. No assertion relaxed.

---

## Independent runtime evidence (retester's own fixtures)

### D-01 — scope violation prevented  → **CLOSED**
`qa/evidence/retest_d01_d02_scope_budget.py`, via the real `make_enforced_client` + `MockTransport`:
```
D-01 wire requests: ['127.0.0.1/'] | off-host: [] | refused: ScopeError: request to 169.254.99.99 refused: host is outside the authorized engagement scope | count: 1
D-01: PASS — out-of-scope redirect blocked before the wire
```
An in-scope target 302-redirecting to an out-of-scope host (`169.254.99.99`): the hook raises **before** the transport, the out-of-scope host is **never contacted**, and the engine logs a scope refusal. (Original D-01 proof showed that host *was* contacted.)

### D-02 — request accounting includes redirects  → **CLOSED**
```
D-02a hops: ['/', '/hop2', '/final'] | request_count: 3   → PASS (all 3 wire requests, incl. 2 redirects, counted)
D-02b hops: ['/'] | count: 1 | err: ...request budget exhausted...  → PASS (redirect hop past the cap refused before the wire)
```
A 3-hop redirect chain now counts as 3; a chain that would cross a budget of 1 is refused at the second hop before it reaches the wire. (Original D-02 proof: a 2-request redirect counted as 1.)

### D-03 — adapter containment: argument inspection, not containment  → **PARTIAL**
`qa/evidence/retest_d03_adapter_containment.py`, exercising the real `ToolAdapter._execute` choke point with a stubbed spawn:
```
A) destinations the fix DOES inspect (expect refused):
   out-of-scope URL in argv   -> spawned=False  refused=ScopeError   ✅
   bare out-of-scope IP       -> spawned=False  refused=ScopeError   ✅
B) containment GAPS (argv inspection cannot see these -> SPAWNED = escape):
   bare out-of-scope HOSTNAME             -> spawned=True   refused=no   ⚠ escape
   destination only inside a tool's file  -> spawned=True   refused=no   ⚠ escape
```
**Finding:** the fix adds *real* enforcement for URL and bare-IP destinations in the argv, pre-spawn, for every adapter — a genuine improvement over the Phase-2 vacuous guard. But it is **argv string inspection**, not containment:
1. **Bare out-of-scope hostnames are not inspected** (the implementation deliberately excludes them, per its own comment) → an adapter argv carrying `evil.example.com` spawns unchecked.
2. **File-indirected destinations** (a tool told to read its target from a config/schema file the adapter wrote — the real pattern for promptfoo/schemathesis/pyrit) never appear in argv → not inspected.
3. **The spawned tool's egress is unrestrained** — nothing stops the external binary from connecting wherever it wants once launched. True containment would require network-level egress control (namespace/firewall/proxy), not argv parsing.

This is exactly the question posed ("actual containment rather than relying solely on argument inspection"): the answer is that it still relies on argument inspection. D-03 is therefore **PARTIAL** — materially improved, not closed.

---

## Full test suite (acceptance: compare to Phase-2 baseline; no weakened assertions)

**Phase-2 baseline (`b60eaba`, nmap present):** `188 passed, 2 failed, 2 skipped` (the 2 failures were D-08).

**Fixed code (`029a3e1`):**

| Run | Result | Time | Notes |
|-----|--------|------|-------|
| Full suite, **nmap present** | **194 passed, 0 failed, 2 skipped** | 430.1s | the 2 D-08 failures now pass; +6 new regression tests all pass; only the expected live-SUT3 skips remain |
| Full suite, **nmap masked** (`PATH=`) | **194 passed, 0 failed, 2 skipped** | 48.5s | identical pass set with the optional dependency absent |

- **Comparison to baseline:** failures `2 → 0` (both were D-08, now fixed); passing count `188 → 194` (+6 new regression tests: D-01 redirect, D-02 redirect-budget, 3 adapter argv-destination tests, + hook/engine cases); skips unchanged (live-SUT3 only). No test regressed.
- **Reproducibility with/without the optional dependency (D-08):** the pass set is **identical** with nmap present and with nmap masked (194/0/2 both ways) — the suite is now hermetic in both directions. The nmap-absent run is also ~9× faster (48.5s vs 430s), consistent with the real-nmap tests no longer running.

**Benchmark vs untouched `benchmarks/baseline-full.json`** (fixed code, nmap-masked to match the baseline's nmap-absent environment, 3 runs):

| Metric | Baseline | Fixed | |
|--------|----------|-------|---|
| plugins_loaded | 70 | 70 | OK |
| plugin_calls | 12 | 12 | OK |
| findings | 32 | 32 | OK |
| entities | 46 | 46 | OK |
| relationships | 45 | 45 | OK |
| execution_rows | 16 | 16 | OK |
| triage_issues | 31 | 31 | OK |

**All structural pipeline metrics match the untouched baseline exactly** → the scope/budget enforcement hook introduced no functional regression in pipeline output (expected: against an in-scope mock target every request is in scope and counted, so observable results are unchanged). Wall-time is comparable (~2.7s/run).

---

## Residual / still-open
- **D-03 (PARTIAL)** — close the containment gap (inspect bare-hostname argv tokens and file-indirected destinations, or enforce egress at the network layer), or formally accept the residual risk and document it where the adapter capability is advertised.
- **D-04, D-05, D-06, D-07** — unchanged by this fix, remain **OPEN** (per instruction); see `DEFECT_REGISTER.md`.
