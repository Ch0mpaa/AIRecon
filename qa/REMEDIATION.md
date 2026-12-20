# AIRecon — Consolidated Remediation Work-Order (for GLM)

**Target:** `Ch0mpaa/AIRecon` @ `experiment/autorecon-parity` (audited at `b60eaba`).
**Source of record:** `qa/DEFECT_REGISTER.md` (full evidence, repro, acceptance) and `qa/INDEPENDENT_CODE_AUDIT.md`.
**Rules for the fixer:** this is a Phase-2 hand-off — **implement fixes on a branch, do not touch unrelated code, keep every existing green test green, and add the isolated test named in each item.** Each item is done only when its *Acceptance* line is objectively met (run the suite **twice: with nmap present and with nmap masked**).

Two of the eight defects are the keystone: **D-01 + D-02 are one fix.** Do that first.

---

## Priority 1 — Keystone: enforce scope + count every request at the HTTP choke point  (fixes D-01, D-02; enables D-03)

**Problem.** The shared `httpx.AsyncClient` is created with `follow_redirects=True` (`engine.py:316`). `Service.get/post` (`targets.py:53-61`) count **one** budget unit per call, then hand off to the client, which may follow redirects to **any host** — uncounted and unchecked against `authorized_scope`. Runtime-proven: an in-scope target 302-redirecting out of scope is fetched; 2 wire requests counted as 1. The adapter guard that supposedly prevents this (`adapters.py:92`) only re-checks the target's own address, which is already guaranteed in-scope (D-03), so it does nothing.

**Fix (single mechanism).** Enforce at the one place every wire request passes — an httpx **request event hook** on the shared client, bound to the engagement scope. In `engine.run()` where the client is built (`engine.py:314-320`):

```python
def _make_request_guard(get_scope):
    async def guard(request):
        host = request.url.host
        scope = get_scope()                      # scope bound for the active target
        if scope is not None and not scope.covers(host):
            raise ScopeError(f"refused: request to {host} is outside the authorized scope")
        # count EVERY wire request (initial + each redirect hop) against the active budget
        _charge_active_budget()                  # raises RequestBudgetExceeded past the cap
    return guard

self.client = httpx.AsyncClient(
    verify=False, follow_redirects=True, trust_env=False,
    timeout=httpx.Timeout(...), headers={...},
    event_hooks={"request": [_make_request_guard(self._active_scope)]},
)
```

Then make `Service.get/post` stop pre-counting (remove the `_count_request` pre-increment in `targets.py:56,60`) and let the hook be the single counter, so redirects and any future internal requests all count exactly once each. The engine already processes targets sequentially (`engine.py:330`), so an "active target" scope+budget can be set per target without cross-talk; if concurrency across targets is ever enabled, bind the scope/budget via `httpx` request extensions instead of engine state. `ScopeError`/`RequestBudgetExceeded` raised in the hook surface as the per-plugin `failed` status already handled by the run loop — add a dedicated log line so refusals read as refusals, not crashes.

**Tests to add** (from the register, both hermetic via `MockTransport`):
- `tests/test_scope.py::test_redirect_to_out_of_scope_host_is_refused`
- `tests/test_budgets.py::test_budget_counts_every_wire_request_including_redirects`

**Acceptance.**
- D-01: no request is ever sent to a host failing `scope.covers(host)`; the two new/relevant scope tests pass; an out-of-scope redirect yields a logged refusal and no artifact for that host.
- D-02: `request_count == wire requests`; a target with `--request-budget K` issues ≤ K wire requests; existing `test_budgets.py` (6 tests) still green.

---

## Priority 2 — Make the adapter scope guard real (D-03)

**Problem.** `ToolAdapter.run` (`adapters.py:87-97`) checks `scope.covers(service.target.address)`, which `_authorize_scope` guarantees true — unreachable refuse-branch. The only refusal test (`test_scope.py:151`) builds an engine-impossible state.

**Fix.** With Priority 1 in place, the HTTP egress is covered centrally. For adapters that shell out to a tool targeting a host, enforce scope on the **actual argv target** (the host/URL the subprocess will hit), not the target address. Keep `_authorize_scope` (target selection) unchanged — it is correct. Replace the vacuous test with one that exercises the real enforcement path (reuse D-01's test for HTTP; for subprocess adapters, assert `build_command` output targets only in-scope hosts).

**Test to add:** `tests/test_scope.py::test_authorize_scope_makes_adapter_guard_unreachable` (documents the current dead branch) **plus** a replacement that drives a reachable refusal.

**Acceptance.** Static review shows the enforcement refuse-branch is reachable from a normal engine run; a test proves a mid-run out-of-scope target is refused; the old vacuous test is removed or re-pointed.

---

## Priority 3 — Make the suite hermetic w.r.t. nmap (D-08)  *(fast; unblocks a green suite on Kali)*

**Problem.** `test_coverage_ground_truth.py::test_restricted_target_specificity` and `test_evidence.py::test_cross_host_index_from_independent_fixture` hard-code a baseline captured with **nmap absent**. On any host with nmap (every Kali — the deployment target) the engine correctly runs nmap and both tests fail (2 failures in the audited run). The engine is **not** at fault.

**Fix (pick one, apply to both tests):**
- (a) Neutralize nmap in the test: `monkeypatch.setattr(shutil, "which", lambda b: None if b=="nmap" else real(b))` (or monkeypatch `Engine._refine_services_with_nmap` to a no-op), so they assert the intended pure-Python baseline; **or**
- (b) Loosen the assertions to environment-tolerant invariants: required findings ⊆ actual findings; `Nmap HTTP` execution status ∈ {`ok`, `skipped`}.

Prefer (a) for the specificity test (it is explicitly a pure-Python ground-truth), (b) where the test means to allow either path.

**Acceptance (measurable).** Both tests pass **with nmap in PATH and with nmap masked** — i.e. the full suite is `0 failed` in both configurations. No test asserts an exact finding set that depends on nmap presence.

---

## Priority 4 — Prove or disclose the external red-team capability (D-04)

**Problem.** garak/promptfoo/pyrit/modelscan/schemathesis/mcp-inspector adapters are validated only via monkeypatched `_execute`/`which` + hand-written fixture reports (`test_garak.py:357,370`). No real tool is ever run; on the Kali lab rig all six are absent → the plugins only `skipped`. The marquee capability is unproven against real tools and inert in the deployment.

**Fix.** Add one `@pytest.mark.realtool` smoke test per adapter (template in the register's D-04 entry): no monkeypatch of `_execute`/`which`, run the real binary against the in-process mock's OpenAI-compatible surface, assert ≥1 parsed finding and `status=="ok"`. Pin each parser to the tool version its fixture assumes (comment + a version probe). If real-tool CI is out of scope now, **document explicitly** in README/DEPLOY that adapter integrations are fixture-validated only, listing assumed versions (e.g. garak 0.18.0 JSONL).

**Acceptance.** Either (1) one passing `@realtool` smoke test per adapter in an environment with the tool installed, each parser version-pinned; or (2) an explicit, located disclosure of the fixture-only validation with assumed versions. No silent gap.

---

## Priority 5 — Hygiene (D-05, D-06, D-07)

- **D-05 (docstring).** Fix `plugins.py:10-12`: native plugins are pure-Python; `ToolAdapter` plugins drive optional external binaries. *Acceptance:* the absolute "never shell out" claim is gone; D-05's assertion test passes against the new wording.
- **D-06 (reproducibility).** Commit a lockfile (`requirements.lock`/`uv.lock`); add a Python 3.14 classifier or set an upper `requires-python`. *Acceptance:* lock installs a reproducible set; suite green on 3.10 and 3.14 (after D-08).
- **D-07 (markers + CI).** Register `slow`/`network`/`live`/`realtool` markers; mark the nmap/live/real-tool tests; add a fast hermetic default lane (`pytest -m "not slow and not realtool and not network"`, target < ~60s) and a CI workflow. *Acceptance:* fast lane is hermetic (green with nmap present and absent) and runs in CI on push.

---

## Suggested fix order (one line)
**P1 (D-01+D-02 keystone) → P3 (D-08, fast green suite) → P2 (D-03) → P4 (D-04 prove/disclose) → P5 (D-05/06/07 hygiene).**

## Do-not-regress checklist (run after every item)
```bash
# on the Kali lab rig, nmap present:
./.qa-venv/bin/python -m pytest -q
# and nmap masked (hermeticity):
PATH_NO_NMAP=1 ... ./.qa-venv/bin/python -m pytest -q   # mask nmap, expect identical pass set
```
Green criterion for the whole hand-off: **0 failed in both configurations; live-SUT3 tests may remain skipped when no endpoint is reachable.**
