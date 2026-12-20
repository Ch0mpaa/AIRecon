# AIRecon — Independent Code Audit (Phase 2)

**Subject:** `github.com/Ch0mpaa/AIRecon` @ `experiment/autorecon-parity` `b60eaba`
**Scope of audit:** full package read (~11k LOC, 134 files), test-suite execution on the Kali lab rig, and targeted runtime proofs. **No application source modified.**
**Mandate:** independently audit the code; run the test suite; verify scope enforcement; distinguish mocked integration tests from actual runtime validation; document every defect with evidence + file references.
**Companion deliverable:** `DEFECT_REGISTER.md` (D-01…D-07, full evidence). This report is the narrative + method; the register is the itemized ledger.

---

## 1. What AIRecon is (as built)

A multi-threaded, pure-Python network-recon engine with an upstream-AutoRecon-compatible plugin model, extended for AI/LLM attack-surface enumeration (OWASP LLM Top-10 / MITRE ATLAS / NVIDIA AI kill-chain mappings). Architecture:

- **`engine.py` (992 LOC)** — async orchestrator: plugin loading, tag/profile selection, capability-ownership check, scope authorization, request-budget binding, port scan → service identification (hybrid: real nmap `-sV` when present, else built-in probes) → service-scan plugins → report/aggregate → engagement index/triage/coverage/workflow/vault/interop export.
- **`plugins.py` / `adapters.py`** — plugin base classes (`PortScan`, `ServiceScan`, `Report`) and the `ToolAdapter` subprocess base for optional external tools.
- **`targets.py`** — `Target`/`Service` model, the HTTP helpers (`Service.get/post`), and the per-target request-budget counter.
- **`scope.py`** — authorized-scope grammar + membership.
- **`evidence.py` / `triage.py` / `coverage.py` / `workflow.py` / `graph.py` / `vault.py` / `interop.py` / `observations.py` / `pitax.py`** — the engagement-wide "honest accounting" substrate: cross-host entity/relationship graph, triage clustering, coverage/gap accounting, follow-up workflow, Obsidian vault, harness interop snapshot.
- **70 plugins** (`default-plugins/`) — port scans, ~40 nmap NSE wrappers, native AI-surface probes (headers, health, JS-config mining, API surface, inference-server/model fingerprint, MCP/A2A/RAG enumeration), and 6 external-tool adapters (garak, promptfoo, pyrit, modelscan, schemathesis, mcp-inspector).

The design thesis — verification-first, anti-completion-bias — is **genuinely realized** in the accounting layer (see §5).

## 2. Method

1. Static read of every core module + the pivoting/AI plugins + all test modules and both mock harnesses.
2. Full `pytest` run on the Kali lab rig (Python 3.14, the rig that also holds the lab VPN). See §6.
3. Two runtime proofs in the QA venv using the **real** `Target`/`Service`/`Scope` classes and the engine's exact client flags, to confirm/deny the two scope/budget hypotheses (`qa/evidence/scope_redirect_proof.py`).
4. Cross-check of each capability's *test* against whether it drives real I/O or a fixture.

## 3. Scope-enforcement verification (central ask)

Scope has **two** layers; they are not equally strong:

- **Target selection — SOUND.** `_authorize_scope` (`engine.py:268-292`) refuses the run before any client is created if a scope file fails to cover every target, binds the scope to each target, and names offenders. Well tested (`test_scope.py:94-108`), including v4/v6/range/hostname membership and malformed-file refusal.
- **Runtime egress — NOT ENFORCED.** The claim that "the adapter choke point refuses anything outside it" is overstated:
  - The adapter guard (`adapters.py:92`) only re-checks `scope.covers(target.address)`, which `_authorize_scope` already guarantees True → the refuse-branch is **unreachable in production** (**D-03**). The sole refusal test manufactures an engine-impossible state (`test_scope.py:144-162`).
  - The real HTTP path follows redirects (`engine.py:316 follow_redirects=True`) to **any** host with **no** scope check. Reproduced: an in-scope target 302-redirecting to `169.254.99.99` (out of scope) is fetched (**D-01, CONFIRMED**).

  Net: AIRecon enforces *who you may target*, not *where traffic may go during a run*. For a tool whose core promise is scope containment under authorization, this is a HIGH-severity gap. Native plugins mitigate it in practice by only ever requesting relative paths on the target host (verified across the plugin set), so the exposure is specifically the redirect path (and any future off-host request).

## 4. Mocked integration vs. actual runtime validation (central ask)

The suite's "integration" tests are **real HTTP over real sockets** against in-process stdlib servers — stronger than monkeypatched transports — but the boundary differs sharply by capability:

| Capability | HTTP/socket path | External tool | Verdict |
|---|---|---|---|
| Native AI-surface plugins (headers, health, JS-config, API surface, inference/model fingerprint, MCP/A2A/RAG) | **Real** — `MockAIServer`/`MockHostPair` threaded `ThreadingHTTPServer` on loopback, real httpx client | n/a (pure Python) | **Real runtime validation** (target *behavior* simulated, stack real) |
| Port scan + service identification | **Real** — `tcp_connect_scan`/`udp_scan` + **real `nmap -sV`+NSE** against loopback (observed executing in-suite) | real nmap | **Real runtime validation** |
| External red-team/fuzz/scan adapters (garak, promptfoo, pyrit, modelscan, schemathesis, mcp-inspector) | Real for the *discovery gate* only | **Faked** — `_execute` monkeypatched, `shutil.which` faked, parsing driven by **hand-written fixture reports** (`test_garak.py:357,370`) | **Mocked** — no real-tool execution anywhere (**D-04**) |
| Engagement accounting (index/triage/coverage/workflow/vault/interop) | Real file I/O, real data | n/a | **Real runtime validation** |

**Consequence:** the native recon core is genuinely validated end-to-end; the **AI red-team adapters — the headline feature — are validated only at the parse/wiring layer against assumed output shapes.** On the Kali lab rig all six external tools are absent, so those plugins currently resolve to `skipped` (the skip path *is* really tested, `test_garak.py:320-342`). The capability is therefore inert in this deployment and unproven against any real tool version.

## 5. Strengths (verification-first thesis — realized)

- **Honest coverage** (`coverage.py`): computed from the append-only execution log + evidence index, *never* plugin self-reports, with an explicit gap list (unidentified services; failed/timeout/skipped plugins). This is the anti-completion-bias design done correctly.
- **Honest skip accounting** (`engine.py:578-586`, `adapters.py` docstring): a missing binary yields a recorded `skipped` row, not a silent pass — coverage stays exact whether or not a tool is present.
- **Plugin isolation**: per-plugin `wait_for`+`try/except`, status-typed; no single plugin can crash the engagement (`engine.py:587-611`).
- **Evidence integrity**: atomic writes, observed-vs-inferred never merged, cumulative execution history, deterministic entity IDs/backlinks (`evidence.py`).
- **Capability-ownership**: refuses selections that would duplicate traffic (`engine.py:243-266`).
- **Lean, portable core**: 2 required deps; native plugins are pure Python.

## 6. Test-suite results (the Kali lab rig, Python 3.14)

> _Collection reconciled the README "192 tests" claim: **192 tests collected** across 35 modules (`pytest --collect-only`)._

**Full run (the Kali lab rig, Python 3.14.10, QA venv):**

```
188 passed, 2 failed, 2 skipped in 566.70s (0:09:26)
```

- **2 skipped** — `test_live_sut3.py:43` and `:70`, reason *"SUT3 endpoint not reachable."* Expected, correct graceful skip (no live inference endpoint reachable from the rig).
- **2 failed** — `test_coverage_ground_truth.py::test_restricted_target_specificity` and `test_evidence.py::test_cross_host_index_from_independent_fixture`. **Both fail for one reason, and it is NOT an engine bug:** each hard-codes a ground-truth baseline captured in a **nmap-absent** environment (the second test's own comment: *"the Nmap HTTP plugin (recorded as skipped: nmap is not required for the pure-Python core)"*). the Kali lab rig has `nmap` installed, so the engine — correctly, per its hybrid design — ran `nmap -sV`+NSE, which (a) added `Pattern match: Pattern registered by Nmap HTTP` findings the specificity baseline didn't list, and (b) made the `Nmap HTTP` plugin execute (`status=ok`) instead of `skipped`. The assertions (`assert titles == [...]` exact set; `assert any(... status == "skipped")`) therefore fail. This is a **non-hermetic test defect → D-08**, runtime-confirmed. The engine behaved as designed.
- **All behavioral/logic tests passed** — including the full request-budget suite (`test_budgets.py`, 6/6), scope target-selection (`test_scope.py`), resume/incremental, triage/coverage/evidence round-trip, concurrent ingestion, and **every** missing-binary skip test (garak/promptfoo/pyrit/modelscan/nmap). Note the budget tests pass precisely because none exercise a redirect — confirming D-02 is a genuine gap with no covering test.

**Net:** no application-logic failure surfaced. The only two failures are the suite's own coupling to nmap presence — ironic for a recon tool whose deployment target (Kali) always ships nmap, and the reason the suite must run on a rig that matches the deployment.

## 7. Defects (see DEFECT_REGISTER.md for full evidence + repro + acceptance)

Classification: **RUNTIME-CONFIRMED** (reproduced by execution) · **STATIC** (established by source+test read) · **UNVERIFIED-CAPABILITY** (feature whose correctness this audit could not establish because it is never really exercised).

| ID | Sev | Class | Summary |
|----|-----|-------|---------|
| D-01 | HIGH | RUNTIME-CONFIRMED | Out-of-scope egress via redirect-following |
| D-02 | MEDIUM | RUNTIME-CONFIRMED | Request budget undercounts redirect chains |
| D-08 | MEDIUM | RUNTIME-CONFIRMED | Non-hermetic ground-truth tests fail when nmap is installed (2 test failures) |
| D-03 | HIGH | STATIC | Adapter scope guard vacuous; only an engine-impossible state is tested |
| D-04 | HIGH | UNVERIFIED-CAPABILITY | External red-team capability has no real-tool coverage (fixtures only) |
| D-05 | LOW | STATIC | `plugins.py` docstring falsely claims "never shell out" |
| D-06 | LOW | STATIC | No lockfile; runtime Python beyond declared classifiers |
| D-07 | INFO | STATIC | Suite real-nmap-bound/slow; no markers or CI |

## 8. Audit verdict

The **native reconnaissance core and the evidence/accounting substrate are well-engineered, honestly instrumented, and genuinely validated at runtime** — the verification-first thesis is real, not marketing. The **gaps concentrate at the two most safety-relevant seams**: (1) runtime scope containment is weaker than documented (redirects escape scope; the adapter guard is vacuous — D-01/D-03), and (2) the marquee external AI red-team capability is fixture-validated only and inert without six absent tools (D-04). None of these block installation or native-recon use; D-01/D-03 should be fixed before the tool is relied on for scope containment in a live authorized engagement, and D-04 should be closed or clearly documented before the red-team features are represented as validated.

**Live assessment testing (Phase 3+) is held pending review of this report, per instruction.**
