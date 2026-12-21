# AIRecon — Defect Register (Phase 2, final)

**Subject:** `Ch0mpaa/AIRecon` @ `experiment/autorecon-parity` `b60eaba`
**Method:** independent read of ~11k-LOC package + runtime proof scripts + full test-suite run on the Kali lab rig (Python 3.14.10). **No application code modified.**
**Test baseline for this register:** `188 passed, 2 failed, 2 skipped in 566.70s`.

**Severity:** CRITICAL · HIGH · MEDIUM · LOW · INFO.
**Classification (per mandate):**
- **RUNTIME-CONFIRMED** — reproduced by executing code.
- **STATIC** — established from source + tests; not separately executed.
- **UNVERIFIED-CAPABILITY** — a feature whose correctness could not be established because it is never exercised against the real thing.

Every defect below carries four fixed fields: **Evidence · Reproducible isolated test case · Expected behavior · Acceptance criteria (measurable).**

| ID | Sev | Class | One-line |
|----|-----|-------|----------|
| D-01 | HIGH | RUNTIME-CONFIRMED | Out-of-scope egress via HTTP redirect-following |
| D-02 | MEDIUM | RUNTIME-CONFIRMED | Request budget undercounts redirect chains |
| D-08 | MEDIUM | RUNTIME-CONFIRMED | Non-hermetic ground-truth tests fail when nmap is installed |
| D-03 | HIGH | STATIC | Adapter "scope choke point" vacuous in production |
| D-04 | HIGH | UNVERIFIED-CAPABILITY | External red-team adapters have no real-tool execution coverage |
| D-05 | LOW | STATIC | `plugins.py` docstring falsely claims "plugins never shell out" |
| D-06 | LOW | STATIC | No dependency lockfile; runtime Python beyond declared classifiers |
| D-07 | INFO | STATIC | Suite real-nmap-bound/slow; no markers or CI |
| D-09 | MEDIUM | RUNTIME-CONFIRMED | SPA soft-404 catch-all over-reporting — **CLOSED** (`9ce5ad6`, retested 2026-12-21) |

---

## D-09 closure — 2026-12-21 (commit `9ce5ad6`, independent focused retest)

**Status: CLOSED.** Remediation `9ce5ad6` ("SPA soft-404 catch-all detection") adds `airecon/soft404.py`
(a per-service `Soft404Probe`) and wires it into the three path-sweep plugins (`api-surface-scan`,
`rag-probe`, `ai-health-endpoints`). Independently retested against a QA-authored hermetic SPA catch-all
fixture (not the developer's mock). Full method + actuals: `D09_REMEDIATION_RETEST.md`;
raw evidence: `qa/evidence/d09_retest/`.

- **Diff review:** app-code confined to the detector + its wiring in the 3 named plugins; test changes are
  **purely additive** (no prior assertion weakened/deleted); the detector is a genuine calibrated
  catch-all/soft-404 check (random bogus-path signature: 200 + matching content-type + path-normalised body
  digest), **not** a blanket suppression — 401/403/404 and distinct JSON are never filtered. *(Clean
  isolation is `19fade6..9ce5ad6`; the `qa-native-core-accepted` tag is off the remediation line — see
  retest §1.)*
- **Pre-fix reproduction (parent `19fade6`, pure catch-all):** 28 FPs — "61 live paths" + 22 status-endpoint
  + 5 RAG-shaped. **Post-fix (`9ce5ad6`): 0** (artifact `soft404_count` 61).
- **Over-correction guard:** behind the catch-all shell, post-fix still reports **all 11 genuine findings**
  (config/version/health, HIGH leaked-credential, embeddings, RAG citation, the one genuine `/api/rag`) —
  **identical to a plain non-SPA server (11 == 11)**; the inflated live-path count is corrected 61 → 4.
  Plain-server behavior unchanged pre-vs-post. **No genuine signal lost.**
- **Regression (actuals):** `test_soft404.py` **6 passed**; full suite **212 passed / 4 skipped / 0 failed**;
  protected benchmark **plugin_calls 12, findings 32, entities 46, relationships 45, execution_rows 16,
  triage_issues 31, plugins_loaded 70** — unchanged vs `baseline-full.json` (timing-only diff).

---

## Phase 5 real-environment acceptance — 2026-12-21 (commit `19fade6`, dedicated root lab machine)

Real-service matrix (Ollama 0.40.25, Open WebUI 0.7.2, Qdrant 1.20.4, ChromaDB, MCP server-everything 2.5.0,
nginx 1.31.11, mixed host; vLLM infeasible — no GPU). Detail: `REAL_ENVIRONMENT_VALIDATION.md`,
`RELEASE_READINESS.md`, `qa/evidence/phase5_*`.

- **Specificity CONFIRMED:** traditional nginx → **0 AI findings** (×3 deterministic runs). Reproducibility
  deterministic across 3 runs (per-service + mixed 24/24/24). Graphs resolve (mixed: 48 entities, 0 dangling,
  0 unresolved backlinks). Fast/light (~0.3–0.8 s, ~50 MB RSS).
- **NEW FINDING — D-09 (MEDIUM): SPA soft-404 over-reporting.** Against a single-page-app AI frontend
  (Open WebUI) that returns `200 + index.html` for every path, AIRecon's endpoint-wordlist / RAG-probe /
  health-endpoint plugins report catch-all 200s as live endpoints → ~25 false positives (5 "RAG-shaped
  endpoint reachable", ~18 "status endpoint", inflated "61 live paths"). Genuine signals (`/api/config`,
  `/api/version`) are true positives. Recommend soft-404/catch-all detection. Evidence:
  `phase5_analysis/openwebui_spa_soft404.txt`.
  **→ CLOSED 2026-12-21** by commit `9ce5ad6` (branch `remediation/d09-spa-soft404`); independently retested
  — see **D-09 closure** below and `D09_REMEDIATION_RETEST.md`.
- **Nmap refinement re-check → RESOLVED for AIRecon (INFO).** On real root, `nmap -sV` itself still mislabels
  non-standard HTTP ports (Qdrant `6333 → unknown`; cf. benchmark `8888 → sun-answerbook?`), but AIRecon's
  own HTTP-probe identification labels every service `http` correctly and the root nmap refinement
  (*Nmap HTTP* `ok` ×4) does not corrupt it. The mislabel is an nmap-tool property, not an AIRecon defect.
- **Metadata vs capacity (clarification):** AIRecon READS model metadata (`/api/tags`, `/v1/models`) and does
  behavioral family fingerprinting (chat probes); it does **not** test context capacity. No capacity claim.
- **Graceful dependency failure CONFIRMED:** service down (Ollama/MCP) → honest no-finding, no crash;
  external tools/nmap skipped honestly when unavailable.

**Corrected external-adapter integration matrix (authoritative):** **3 of 6 VERIFIED** — ModelScan 0.8.8,
Schemathesis 4.36.4, MCP Inspector external binary 2.13.0 (`--strict`). **MCP native JSON-RPC fallback = a
SEPARATE, LIMITED path** (misses capability-gated tools e.g. `get-roots-list` → 16 vs 17; no `--strict`).
**3 UNVERIFIED & DISABLED** — garak / PyRIT / promptfoo (`[cyber]`-gated, Phase 4B plan only).

**Release readiness:** **GO** for the native core + the 3 verified adapters; **NO-GO** for the 3 LLM
red-team adapters (Cyber Verification required). See `RELEASE_READINESS.md`.

---

## Phase 4C root-enabled validation — 2026-12-21 (commit `19fade6`, dedicated root lab machine)

Performed on a genuinely root-capable Kali machine (real passwordless sudo, Node v24.21.0). Detail +
evidence: `PHASE4C_ROOT_VALIDATION.md`, `qa/evidence/phase4c_*`.

- **D-03 containment — privilege caveat CLOSED (REAL root).** The 4 root-gated `tests/test_containment.py`
  tests now **execute and pass** under genuine root (7 passed / 1 skipped); and the decisive raw-socket
  behavior was **re-proven on real root** (not mapped-root userns): a proxy-ignoring raw socket to an
  out-of-scope host is BLOCKED (netns+nftables, relay refusal recorded), in-scope reachable, fail-closed.
  The round-4 caveat is formally closed.
- **MCP Inspector CLI — VERIFIED (external binary).** With Node present, the real
  `@modelcontextprotocol/inspector` **v2.13.0** CLI (`--strict`) was driven through the adapter under OS
  containment against the reference server `@modelcontextprotocol/server-everything 2.5.0`: inventory
  **17 tools / 8 resources / 4 prompts = EXACT match to ground truth**; `--strict` schema-portability gate
  performed. The earlier "Inspector CLI `--strict` path UNVERIFIED" (Phase 4A) is now **VERIFIED**.
  Side-by-side: the **native JSON-RPC fallback** got 16/8/4 — close but misses one **capability-gated** tool
  (`get-roots-list`, exposed only to clients advertising the `roots` capability) and cannot perform `--strict`.
  Operational note: `npx --yes` inside containment is blocked from the npm registry by the egress guard (by
  design) — the contained CLI path requires an offline-provisioned package.
- **Real AI-service functional test (NEW).** AIRecon native AI-recon pointed at a real **Ollama 0.40.25**
  (model `qwen2.5:0.5b`) on loopback: correctly identified the Ollama inference server + OpenAI-compatible
  API + 1-model listing; **0 false positives on absent surfaces** (MCP/A2A/RAG ran and found nothing);
  consistent host→service→artifacts/findings graph; wall 0.32 s / 50 MB RSS; the active model fingerprint
  drove 11 real chat inferences. Benign, recon-only. Test service torn down; machine left clean.

**D-04 (garak/pyrit/promptfoo):** still **DEFERRED / UNVERIFIED** — `[cyber]`-gated (Phase 4B), not executed.

---

## Phase 4A real-tool validation — 2026-12-20 (commit `19fade6`)

Real external tools driven through AIRecon's **actual adapters** (no `_execute`/`which` monkeypatch) against
isolated fixtures with written ground truth. Detail + evidence: `PHASE4A_VALIDATION.md`, `qa/evidence/phase4a_*`.

| Tool / plugin | Version | Verdict | TP vs ground truth | FP | Normalized |
|---------------|---------|---------|--------------------|----|------------|
| ModelScan ("Model File Serialization Scan") | 0.8.8 (CPython 3.12 via uv) | ✅ VALIDATED | malicious pickle → CRITICAL (1/1) | 0 (clean not flagged) | ✅ graph+triage+vault |
| Schemathesis ("API Schema Fuzz") | 4.36.4 | ✅ VALIDATED | `/boom` 500 caught + real `/ok` TRACE behavior | 0 fabricated | ✅ 4 findings |
| MCP Inspector ("MCP Protocol Validation") | native JSON-RPC fallback (Node ABSENT) | ✅ VALIDATED (fallback) | exact 2 tools/1 resource/1 prompt | 0 | ✅ graph+triage+vault |

Compatibility confirmed for all three (argv accepted, real output parsed; no schema drift). Ran through real
OS containment under a **mapped-root user namespace** (rig has no passwordless sudo); MCP native fallback
needed no containment. Restrictions documented, not bypassed: containment-needs-root; ModelScan needs
Python <3.13 (uv-provisioned 3.12); Node absent so the **Inspector CLI `--strict` path stays UNVERIFIED**.

**D-04 (external red-team adapters garak/pyrit/promptfoo):** still **UNVERIFIED** — Phase 4B is **PLAN ONLY**
(`PHASE4B_PLAN.md`); that offensive-LLM class was terminated by the platform `[cyber]` safeguard and needs the
Cyber Verification Program path. Not executed, not bypassed, not folded into "verified."

---

## Final containment verification — 2026-12-20 (fix `19fade6`, branch `remediation/d03-os-containment`)

Round-4 independent verification against `19fade689bef566eaa7a8492789e331bb548dee8`. Full detail +
decisive fixture evidence in `FINAL_CONTAINMENT_VERIFICATION.md`; Phase-3 acceptance in
`PHASE3_ACCEPTANCE.md`; fixtures/logs in `qa/evidence/d03os_*`.

| Defect | Round-4 verdict | Evidence |
|--------|-----------------|----------|
| **D-03** | ✅ **CLOSED** (VERIFIED + IMPLEMENTED) | round-3's userland proxy replaced by real **OS-level containment** (per-target netns + nftables nat-`redirect` → in-ns worker w/ `SO_ORIGINAL_DST` → host relay re-checking scope). **Decisive proof:** the proxy-ignoring raw-socket vector that escaped in round 3 (S3) is now **BLOCKED** — out-of-scope loopback listener never contacted, relay refusal recorded; in-scope still reachable (no over-block); fail-closed on non-root/unsupported/no-scope. Verified by running AIRecon's real `containment` code under mapped-root `CAP_NET_ADMIN` (rig lacks passwordless sudo; the fixer's 4 root-gated containment tests skip on the rig). |
| **D-01 / D-02** | ✅ **CLOSED** (unchanged) | enforced-client hook intact; suite green |
| **D-04** | ◻ **OPEN — UNVERIFIED (separately classified)** | containment now lets adapters run contained, but the real external tools (garak/promptfoo/pyrit/modelscan/schemathesis/mcp-inspector) remain **absent** on the rig → integration still fixture-only; NOT folded into "verified" |
| **S-1 / S-2 / D-08** | ✅ CLOSED (unchanged) | sha1 `usedforsecurity=False`; defusedxml; hermetic nmap |
| **D-05 / D-06 / D-07** | ◻ OPEN (low/info) | unchanged |

**Suite:** `204 passed / 0 failed / 6 skipped` — identical nmap present (48.9s) and masked (48.5s); up from
round-3's 200/0/2 (+4 containment tests pass, +4 root-gated skip). **Benchmark:** all 7 structural metrics
match `baseline-full.json`. **Static:** Pyright 0/0/0, Ruff 1 (cosmetic), Bandit 0 High/0 Med (76 Low,
+5 B101 asserts), Semgrep 3 (sha1 FPs, unchanged), Gitleaks 3 (all fixtures/QA-evidence), pip-audit 0 CVEs.
**No assertions weakened.**

**Safety gate:** D-01/D-02/D-03 **all CLOSED** → safety-critical **PASSES**. Phase 3 acceptance of the
native core performed (see `PHASE3_ACCEPTANCE.md`); **D-04 external-adapter integration remains UNVERIFIED**
and separately classified until the real tools are installed and driven against a controlled endpoint.

---

## Final verification — 2026-12-20 (fix `b2be4ae`, branch `remediation/audit-followup`)

Round-3 independent verification against commit `b2be4ae3ec` on the Kali lab rig (Python 3.14.10). Full
detail + evidence in `FINAL_VERIFICATION.md`; isolated fixtures in `qa/evidence/round3_*.py`.

| Defect | Round-3 verdict | Evidence |
|--------|-----------------|----------|
| **D-01** | ✅ **CLOSED** (verified) | enforced-client hook unchanged; suite green both nmap modes |
| **D-02** | ✅ **CLOSED** (verified) | hook counts every wire request; regression test green |
| **D-03** | ⚠ **PARTIAL (materially improved)** | new `egress.py` enforcing proxy contains ALL proxy-honoring egress incl. file-indirected/bare-hostname (fixture S2) and fails closed (S4); **but a proxy-ignoring raw-socket tool still reaches an out-of-scope host (fixture S3)** — relies on voluntary proxy compliance, not OS-level containment |
| **S-2** (XXE) | ✅ **CLOSED** (verified) | `defusedxml` parse; XXE + billion-laughs neutralized, benign XML still parses; Bandit B314 + Semgrep XML finding gone |
| **S-1** (SHA-1) | ✅ **CLOSED** (Bandit) / residual Semgrep FP | `usedforsecurity=False`; Bandit B324 ×3→0; IDs round-trip stable; Semgrep still flags syntactically (FP-in-context) |
| **D-08** | ✅ **CLOSED** | suite identical nmap present vs masked |
| **D-04** | ◻ **OPEN** (unchanged) | real red-team tools still absent; fixture-only |
| **D-05/06/07** | ◻ **OPEN** | docstring untouched; no lockfile; no slow/realtool markers |

**Suite:** `200 passed / 0 failed / 2 skipped` — **identical** nmap present (428s) and masked (48s); up from
round-2's 194 (+6 new tests). **Benchmark:** all 7 structural metrics match the untouched `baseline-full.json`.
**Static:** Pyright 42→0; Ruff 270→0; Bandit 3 High/1 Med→0 High/0 Med; pip-audit 0 CVEs (AIRecon runtime
deps). **No assertions weakened** (two scope tests rewritten stronger; ground-truth exact set unchanged).

**Safety gate:** D-01/D-02 **CLOSED**; **D-03 PARTIAL** → safety-critical **NOT fully passed**. **Phase 3 is
NO-GO** and `PHASE3_PLAN.md` is not produced until D-03 is closed (OS-level egress containment) or the
residual userland-proxy limitation is formally risk-accepted.

---

## Remediation retest status — 2026-12-20 (fix `029a3e1`, branch `remediation/audit-d01-d03`)

Independently retested against the fix commit on the Kali rig (Python 3.14.10). Full detail + evidence in `REMEDIATION_RETEST.md`; isolated fixtures in `qa/evidence/retest_*.py`.

| Defect | Retest verdict | Evidence |
|--------|----------------|----------|
| **D-01** | ✅ **CLOSED** | enforced-client request hook refuses out-of-scope redirects before the wire; retester fixture — out-of-scope host never contacted; regression test `test_scope.py::test_redirect_to_out_of_scope_host_is_refused` |
| **D-02** | ✅ **CLOSED** | hook counts every wire request incl. redirect hops; fixture — 3-hop chain counts 3, over-budget hop refused pre-wire; regression test `test_budgets.py::test_budget_counts_every_wire_request_including_redirects` |
| **D-03** | ⚠️ **PARTIAL** | vacuous guard replaced by real pre-spawn argv-destination enforcement (URL + bare IP refused — confirmed); **but** bare-hostname and file-indirected destinations still spawn (fixture), and spawned-tool egress is unrestrained → argument inspection, not containment |
| **D-08** | ✅ **CLOSED** | nmap masked via `shutil.which` inside both tests, original strict assertions preserved; full suite `194 passed / 0 failed / 2 skipped` **identical** with nmap present and masked |
| **D-04** | ◻ **OPEN** | unchanged by this fix (per instruction) |
| **D-05** | ◻ **OPEN** | unchanged by this fix |
| **D-06** | ◻ **OPEN** | unchanged by this fix |
| **D-07** | ◻ **OPEN** | partly mitigated (nmap hermeticity, D-08) but markers/CI not added |

**Suite:** baseline `188 passed / 2 failed / 2 skipped` → fixed `194 passed / 0 failed / 2 skipped` (nmap present *and* masked). **Benchmark:** all 7 structural metrics match the untouched `baseline-full.json` (no functional regression). **No assertions were weakened** (diff review of all changed test files; budget + scope suites are strengthened).

**Safety gate:** D-01 and D-02 (the safety-critical egress/accounting defects) are independently **CLOSED**; **D-03 is PARTIAL**, so live assessment testing remains **held** until D-03's residual containment gap is closed or formally accepted.

---

## D-01 — Out-of-scope egress via HTTP redirect-following  **[HIGH · RUNTIME-CONFIRMED]**

**Files:** `airecon/engine.py:314-320` (shared client `follow_redirects=True`); `airecon/targets.py:53-61` (`Service.get/post`→`_count_request`→`self.client.get(self.url(path))`); `airecon/scope.py` (the module whose guarantee this breaks).

**Evidence:** The core `httpx.AsyncClient` follows redirects. `Service.get("/")` builds a URL on the in-scope target host and issues it; an out-of-scope `Location` is followed with **no** `Scope.covers()` check anywhere on the HTTP path. Runtime proof (`qa/evidence/scope_redirect_proof.py`, real `Target`/`Service`/`Scope`, engine's exact client flags):
```
wire requests issued: ['127.0.0.1:None/', '169.254.99.99:None/collected']
request_count charged to budget: 1
out-of-scope host in authorized scope?  False
  scope-escape: client contacted out-of-scope host(s) ['169.254.99.99:None/collected']
```

**Reproducible isolated test case** (drop into `tests/test_scope.py`; hermetic, uses `MockTransport`, no network):
```python
def test_redirect_to_out_of_scope_host_is_refused(tmp_path):
    import asyncio, httpx
    from airecon.targets import Target, Service
    from airecon.scope import Scope
    seen = []
    def handler(req):
        seen.append(req.url.host)
        if req.url.host == "127.0.0.1":
            return httpx.Response(302, headers={"Location": "http://169.254.99.99/x"})
        return httpx.Response(200, text="REACHED OUT OF SCOPE")
    async def go():
        client = httpx.AsyncClient(follow_redirects=True, verify=False,
                                   trust_env=False, transport=httpx.MockTransport(handler))
        t = Target("127.0.0.1", results_dir=str(tmp_path)); t.authorized_scope = Scope(["127.0.0.1"])
        t.request_budget = 5
        svc = Service(t, "tcp", 80, "http"); svc.client = client
        try: await svc.get("/")
        except Exception: pass
        await client.aclose()
    asyncio.run(go())
    assert "169.254.99.99" not in seen, "client contacted an out-of-scope host"
```

**Expected behavior:** No request is ever sent to a host outside the target's `authorized_scope`. A redirect pointing out of scope is refused and logged (like the adapter refusal in `adapters.py:94`); the recon of that target continues.

**Acceptance criteria (measurable):** (1) the test above passes; (2) with enforcement in place, grepping an engagement's traffic/logs shows zero requests to hosts failing `scope.covers(host)`; (3) an out-of-scope redirect produces a logged refusal line and no `save_artifact` for the out-of-scope host.

---

## D-02 — Request budget undercounts redirect chains  **[MEDIUM · RUNTIME-CONFIRMED]**

**Files:** `airecon/targets.py:53-61, 205-212` (`_count_request` once per `get`/`post`); `airecon/engine.py:316` (`follow_redirects=True`); `airecon/adapters.py:42-44` (claims "every request … counts against the … budget").

**Evidence:** `_count_request` increments once per `Service.get/post` call; httpx then follows up to `max_redirects` (default 20) further wire requests, none counted. Same proof run: `budget-undercount: 2 wire requests but request_count=1`.

**Reproducible isolated test case** (drop into `tests/test_budgets.py`):
```python
def test_budget_counts_every_wire_request_including_redirects(tmp_path):
    import asyncio, httpx
    from airecon.targets import Target, Service
    hops = {"n": 0}
    def handler(req):
        hops["n"] += 1
        if req.url.path == "/":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/final"})
        return httpx.Response(200, text="ok")
    async def go():
        client = httpx.AsyncClient(follow_redirects=True, verify=False,
                                   trust_env=False, transport=httpx.MockTransport(handler))
        t = Target("127.0.0.1", results_dir=str(tmp_path)); t.request_budget = 5
        svc = Service(t, "tcp", 80, "http"); svc.client = client
        await svc.get("/"); await client.aclose()
        return t.request_count
    counted = asyncio.run(go())
    assert counted == hops["n"], f"counted {counted} but {hops['n']} wire requests were issued"
```

**Expected behavior:** every wire request (initial + each redirect hop + any retry) decrements the per-target budget; the (N+1)-th wire request past the cap raises `RequestBudgetExceeded`, regardless of redirects.

**Acceptance criteria (measurable):** (1) the test passes (`request_count == wire requests`); (2) a target configured with `--request-budget K` issues at most K wire requests (verified by counting at a request event-hook); (3) existing `test_budgets.py` still passes.

---

## D-08 — Non-hermetic ground-truth tests fail when nmap is installed  **[MEDIUM · RUNTIME-CONFIRMED]**

**Files:** `tests/test_coverage_ground_truth.py::test_restricted_target_specificity` (asserts an exact finding set, ~line 91); `tests/test_evidence.py::test_cross_host_index_from_independent_fixture` (asserts `Nmap HTTP` execution `status == "skipped"`). Both encode a baseline captured with **nmap absent** (comment in the latter: *"the Nmap HTTP plugin (recorded as skipped: nmap is not required for the pure-Python core)"*).

**Evidence:** Full run on the Kali lab rig (nmap present): `2 failed, 188 passed, 2 skipped`. Both failures:
```
FAILED test_coverage_ground_truth.py::test_restricted_target_specificity
  At index 5 diff: 'Pattern match: Pattern registered by Nmap HTTP' != 'Server banner: nginx/1.24.0'
  Left contains 2 more items   # real nmap added findings the baseline didn't list
FAILED test_evidence.py::test_cross_host_index_from_independent_fixture
  assert any(r["plugin"] == "Nmap HTTP" and r["status"] == "skipped" ...)  ->  assert False
  # nmap is installed, so the plugin ran (status=ok) instead of skipping
```
The engine behaved **correctly** (hybrid nmap refinement, as designed). The dedicated skip tests that monkeypatch `shutil.which` (`test_nmap_plugins::test_engine_skips_nmap_plugins_when_binary_missing`, etc.) all PASS — only these two ground-truth tests forgot to neutralize nmap, so they are non-hermetic.

**Reproducible isolated test case:** on any host with `nmap` in `PATH` (every Kali/pentest host — the deployment target):
```bash
command -v nmap   # present
./.qa-venv/bin/python -m pytest -q \
  tests/test_coverage_ground_truth.py::test_restricted_target_specificity \
  tests/test_evidence.py::test_cross_host_index_from_independent_fixture
# => 2 failed  (both pass only when nmap is absent from PATH)
```

**Expected behavior:** the test suite is hermetic — results do not depend on whether optional external tools are installed on the runner. Ground-truth/specificity assertions should either neutralize nmap (monkeypatch `_refine_services_with_nmap` or `shutil.which("nmap")→None`) to assert the pure-Python baseline, or assert tolerant invariants (required findings ⊆ actual; `Nmap HTTP` status ∈ {ok, skipped}).

**Acceptance criteria (measurable):** both tests pass deterministically **with and without** nmap in `PATH` (run the suite twice — once as-is on the Kali lab rig, once with nmap masked — both green); no test asserts an exact finding set that includes or excludes nmap-only entries.

---

## D-03 — Adapter "scope choke point" is vacuous in production  **[HIGH · STATIC]**

**Files:** `airecon/adapters.py:87-97`; `airecon/engine.py:268-292`; `tests/test_scope.py:144-162`.

**Evidence:** `ToolAdapter.run` guards with `scope.covers(service.target.address)`. `_authorize_scope()` already raises `ScopeError` (engine.py:285-290) unless every target is covered, then binds that scope to each target — so in any real run `scope.covers(target.address)` is **always True** and the refuse-branch is unreachable. The only refusal test (`test_scope.py:151`) manufactures `authorized_scope = Scope(["10.0.0.0/8"])` on a target whose address is `127.0.0.1` (`:144-148`) — a state `_authorize_scope` structurally prevents. The guard checks the target's *own* address, not where a tool/request actually goes (see D-01).

**Reproducible isolated test case** (demonstrates the branch is unreachable via the real construction path — drop into `tests/test_scope.py`):
```python
def test_authorize_scope_makes_adapter_guard_unreachable(tmp_path):
    from airecon.engine import Engine
    from airecon.scope import Scope
    from airecon.targets import parse_targets
    targets = parse_targets(["127.0.0.1", "127.0.0.2"],
                            results_dir=str(tmp_path / "r"))
    eng = Engine(targets, config={}, scope=Scope(["127.0.0.0/8"]))
    eng._authorize_scope()                      # the only path that binds scope
    # Post-condition the adapter guard relies on is ALWAYS true here:
    for t in eng.targets:
        assert t.authorized_scope.covers(t.address)   # guard can never refuse
```

**Expected behavior:** scope is enforced where traffic actually leaves — a per-request host check at the HTTP client choke point (D-01) and for any adapter that could act on a non-target host — with a reachable, tested refuse path. Target-selection enforcement at `_authorize_scope` stays (it is correct).

**Acceptance criteria (measurable):** (1) after the fix, a test drives a reachable out-of-scope request mid-run and asserts refusal (D-01's test); (2) static review shows the enforcement point's refuse-branch is reachable from the normal engine run path (not only from a hand-built fixture); (3) the vacuous `test_adapter_refuses_out_of_scope_services` is replaced or re-pointed at the real choke point.

---

## D-04 — External red-team adapters have no real-tool execution coverage  **[HIGH · UNVERIFIED-CAPABILITY]**

**Files:** adapters `garak-redteam.py`, `promptfoo-redteam.py`, `pyrit-redteam.py`, `modelscan-loot.py`, `schemathesis-fuzz.py`, `mcp-inspector.py`; tests `test_garak.py:345-459` (monkeypatches `ToolAdapter._execute` at :370 and `shutil.which` at :357), and peers `test_promptfoo.py`/`test_pyrit.py`/`test_modelscan.py`/`test_schemathesis.py`/`test_mcp_inspector.py`.

**Evidence:** Every adapter "e2e" test fakes the binary (`shutil.which`→fake path) and replaces `_execute` with a stub that writes a **hand-authored fixture report** (`BREACH_REPORT_LINES`). The real tool is never run. Validated: argv construction, discovery gate (real loopback HTTP), fixture-report parsing, pipeline wiring. **Not** validated: that the argv is accepted by the real tool, or that the real tool's output matches the fixture shape (e.g. garak v0.18.0 JSONL). Deployment reality (Installation Report §8): on the Kali lab rig `garak`/`promptfoo`/`pyrit`/`modelscan`/`node`/`npx` are **absent**, so these plugins resolve to `skipped` (that skip path *is* genuinely tested and passes). The capability is therefore inert here and unproven against any real tool version.

**Reproducible isolated test case** (the real-tool smoke test that is currently *missing* — template per adapter, gated so CI without the tool skips):
```python
import shutil, asyncio, pytest
from airecon.engine import Engine
from airecon.targets import parse_targets

@pytest.mark.realtool
@pytest.mark.skipif(not shutil.which("garak"), reason="garak not installed")
def test_garak_real_tool_against_mock(mock_ai_server):
    # Uses the REAL garak binary (no _execute/which monkeypatch) against the
    # OpenAI-compatible surface of the in-process mock; asserts the adapter
    # parses real garak output into >=1 finding and records status "ok".
    eng = Engine(parse_targets(["127.0.0.1"], results_dir="results"),
                 force_services={("tcp", mock_ai_server.port): "http"},
                 only_plugins=["AI Red-Team Scan (Garak)"])
    eng.load_plugins(); asyncio.run(eng.run())
    # assert an execution row with status=="ok" and >=1 parsed finding
```

**Expected behavior:** each external-tool integration is proven at least once against the real tool at a pinned version, or the limitation is documented explicitly where the capability is advertised.

**Acceptance criteria (measurable):** (1) one `@realtool` smoke test per adapter exists and passes in an environment with the tool installed (CI lane or a documented manual run on the Kali lab rig with tools installed); (2) each adapter's parser documents the exact tool version its fixture shape matches; (3) if (1) is deferred, README/DEPLOY state plainly that adapter integrations are fixture-validated only, listing assumed versions.

---

## D-05 — Stale docstring: "plugins never shell out"  **[LOW · STATIC]**

**File:** `airecon/plugins.py:10-12`.

**Evidence:** Docstring: *"Plugins never shell out to external tools; everything is pure Python…"* — contradicted by `ToolAdapter` (`adapters.py`), which runs subprocesses via `asyncio.create_subprocess_exec` and whose subclasses are first-class plugins listed in `-l`.

**Reproducible isolated test case:**
```python
def test_adapter_is_a_plugin_that_shells_out():
    import inspect, airecon.adapters as a
    from airecon.plugins import ServiceScan
    assert issubclass(a.ToolAdapter, ServiceScan)                 # it IS a plugin
    assert "create_subprocess_exec" in inspect.getsource(a.ToolAdapter._execute)  # it DOES shell out
    # => the plugins.py module docstring's absolute claim is false
```

**Expected behavior:** the docstring states native plugins are pure-Python while `ToolAdapter` plugins drive optional external binaries (hybrid model).

**Acceptance criteria (measurable):** the `plugins.py` docstring no longer contains the absolute "never shell out" claim and references the adapter path; the test above (adjusted to assert the corrected wording) passes.

---

## D-06 — No dependency lockfile; runtime Python beyond declared classifiers  **[LOW · STATIC]**

**Files:** `pyproject.toml:39-46` (deps are lower bounds, no lock); Installation Report §8 (the Kali lab rig Python 3.14 vs newest classifier 3.13).

**Evidence:** Recon behavior depends on httpx redirect/transport semantics (directly tied to D-01/D-02); unpinned upgrades can change behavior. No lockfile/SBOM. Python 3.14 satisfies `requires-python>=3.10` but exceeds the declared classifier set (and the suite does surface two failures on it — though those are D-08 nmap-coupling, not 3.14-specific).

**Reproducible isolated test case:**
```bash
grep -E "httpx|networkx" pyproject.toml   # only '>=' lower bounds, no lock/pin
ls requirements.lock uv.lock poetry.lock 2>/dev/null || echo "no lockfile present"
```

**Expected behavior:** a reproducible pinned environment is shippable; supported Python versions are declared accurately.

**Acceptance criteria (measurable):** (1) a committed lock (`requirements.lock`/`uv.lock`) installs a byte-reproducible set; (2) a 3.14 classifier is added or `requires-python` upper bound set; (3) the suite is green on both the declared minimum (3.10) and the runtime (3.14) once D-08 is fixed.

---

## D-07 — Suite real-nmap-bound/slow; no markers or CI  **[INFO · STATIC]**

**Evidence:** Multiple tests spawn real `nmap -sV`+NSE against loopback (e.g. `test_full_engine_against_mock_ai_target`); full-suite wall-clock **566.70s** on the Kali lab rig. No `@pytest.mark.slow`/`network`/`realtool`, no `pytest.ini`, no CI workflow wired (`.github/` present; contents unverified). This coupling is also the mechanism of D-08.

**Reproducible isolated test case:**
```bash
grep -rEl "pytest.mark" tests/ || echo "no pytest markers in suite"
ls .github/workflows/ 2>/dev/null || echo "no CI workflows"
# full-run wall clock already measured at 566.70s
```

**Expected behavior:** a fast, hermetic default lane; slow/network/live/real-tool tests marked and run in separate lanes; CI present.

**Acceptance criteria (measurable):** (1) `pytest -m "not slow and not realtool and not network"` runs in < ~60s and is hermetic (green with nmap absent *and* present); (2) markers registered in `pyproject`/`pytest.ini`; (3) a CI workflow runs the fast lane on push.

---

## Areas reviewed and found SOUND (no defect)
- **Plugin isolation / resilience** — per-plugin `wait_for`+`try/except`, status-typed `ok|timeout|failed|skipped`; one plugin cannot abort the run (`engine.py:587-611, 404-436`). *(All relevant tests green.)*
- **Target-selection scope enforcement** — `_authorize_scope` refuses out-of-scope targets before any client work (`engine.py:285-290`; `test_scope.py:94-108` green). D-03 concerns the *runtime egress* path, not this.
- **Request budget (non-redirect path)** — counts and refuses correctly; `test_budgets.py` 6/6 green. The gap is redirects only (D-02).
- **Honest coverage accounting** — computed from the append-only execution log + evidence index, never plugin self-reports, with explicit gap list (`coverage.py`; `test_coverage.py` green).
- **Evidence index integrity** — atomic `tmp`+`replace`, observed/inferred never merged, cumulative execution history, deterministic IDs/backlinks (`evidence.py`; `test_evidence.py::test_index_semantics_and_roundtrip`, `test_concurrent_ingestion.py` green).
- **Capability-ownership guard** — refuses duplicate-capability selections (`engine.py:243-266`).
- **Missing-binary skip** — honest `skipped` rows for every absent external tool (all `*::test_engine_skips_when_binary_missing` green).
- **CLI** — clean arg handling + exit codes (`cli.py:215-344`; `test_core.py`, `test_scope.py` CLI cases green).

## Not fully verified (flagged for Phase 3, not claimed as defects)
- **Argument-injection via discovered values** into external-tool argv (hostile model id / schema URL reaching `build_command`). `create_subprocess_exec` precludes *shell* injection; *argument* injection into the external tool was not exhaustively traced. Verify in Phase 3.
- **`--resume` correctness** across real multi-run engagements beyond the single `test_coverage::test_resume_reuses_completed_work` case.
