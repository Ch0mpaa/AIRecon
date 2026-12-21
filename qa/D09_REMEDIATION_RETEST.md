# AIRecon — D-09 Remediation Retest (focused, independent)

**Defect:** D-09 — SPA soft-404 / catch-all over-reporting (MEDIUM, detection-quality).
**Remediation under test:** branch `remediation/d09-spa-soft404`, commit **`9ce5ad6`**
("Remediation D-09: SPA soft-404 catch-all detection for path-sweep plugins").
**Accepted baseline:** tag `qa-native-core-accepted`.
**Assessor:** independent QA — **no application code modified** (QA authored only the fixture/driver below).
**Date:** 2026-12-21 · **Host:** Windows 11, CPython 3.12.10, isolated venv (no editable `airecon` finder).
**Verdict:** ✅ **PASS — D-09 CLOSED.** The fix suppresses the catch-all false positives, preserves every
genuine endpoint, and leaves non-SPA behavior and the protected benchmark unchanged. No test assertion was
weakened; no blanket-suppression.

---

## 1. Provenance

| Check | Result |
|-------|--------|
| `remediation/d09-spa-soft404` HEAD | **`9ce5ad6`** (`9ce5ad6fe7a64b96ae4db8e803589d2157dd6303`) ✅ |
| Parent | `19fade6` ("test: scope refinement-disabled seam to nmap via fake_containment") |
| Tag `qa-native-core-accepted` | points at `588158b` (QA-branch synthesis commit for app-code line `19fade6`) |

**Topology note (important, and a correction to the mandate's suggested command).** The tag
`qa-native-core-accepted` sits on the **QA-audit branch lineage**, not on the remediation line:
`git merge-base qa-native-core-accepted 9ce5ad6` = `b60eaba` (the original install commit), and the tag is
**not** an ancestor of `9ce5ad6`. Therefore `git diff qa-native-core-accepted..9ce5ad6` is polluted by
branch divergence (it shows the mass deletion of `qa/*` docs that live only on the QA branch, plus every
intervening remediation commit D-01…D-03/egress/containment). The **clean isolation of the D-09 change** is
its own commit, `git diff 19fade6..9ce5ad6`. That isolation is used for the diff review below. (The
app-code at the tag equals the app-code at `b60eaba`; app-code at the D-09 parent `19fade6` is the correct
pre-fix control — see §3.)

## 2. Diff review (isolated D-09 commit: `19fade6..9ce5ad6`)

```
 airecon/default-plugins/ai-health-endpoints.py | 19 +-
 airecon/default-plugins/api-surface-scan.py    | 15 +
 airecon/default-plugins/rag-probe.py           | 13 +
 airecon/soft404.py                             | 92 +   (new)
 tests/mock_server.py                           | 16 +
 tests/test_soft404.py                          | 230 +  (new)
 6 files changed, 380 insertions(+), 5 deletions(-)
```

- **(a) App-code scope — CONFINED.** The only app-code touched is the new detector `airecon/soft404.py`
  and its wiring into exactly the three named path-sweep plugins (`api-surface-scan`, `rag-probe`,
  `ai-health-endpoints`). The 5 deletions are a benign re-order in `ai-health-endpoints.py` (the
  `target.capture(body)` block was moved to *after* the catch-all check so shell bodies are not captured) —
  no behavior removed. **No other plugin, engine, scope, or containment code changed.** ✅
- **(b) No weakened/deleted tests.** The test side is **purely additive**: `tests/test_soft404.py` is new
  (+230) and `tests/mock_server.py` gains an opt-in `spa-catchall` surface (+16, additive). A scan for
  removed/changed assertions in `tests/` for this commit returned **nothing** — no prior assertion was
  weakened or deleted. ✅
- **(c) Genuine detector, not a blanket suppressor.** `Soft404Probe` calibrates against **one random
  guaranteed-nonexistent path** (`/airecon-nonexistent-<16-hex>`). It records a signature **only if that
  bogus path returns HTTP 200 with a body**; `is_catch_all()` then returns `True` only when a probe
  response **(i)** is 200, **(ii)** has the **same content-type**, and **(iii)** has the same
  **path-normalised SHA-256 body digest** as the calibrated shell. If the bogus path is 404/401/403 there is
  **no signature** and nothing is ever filtered (the 401-vs-404 existence technique is explicitly
  preserved). This is a catch-all/soft-404 detector, not "suppress all path-sweep findings." ✅ (Confirmed
  behaviorally in §3 and §4 — genuine endpoints and plain servers are untouched.)

## 3. Pre-fix reproduction (negative control) vs post-fix — pure catch-all

An **independent** hermetic fixture (`qa/evidence/d09_retest/d09_fixture_driver.py` — QA-authored, **not**
the developer's `mock_server`) stands up a local HTTP server returning **`200` + an identical `index.html`
shell for every path, including random nonexistent ones** (a pure soft-404 catch-all), and drives the three
path-sweep plugins through the real `Engine` (`force_services` → no nmap; fully hermetic). Run on the D-09
**parent `19fade6`** (pre-fix; no `soft404.py`) and on **`9ce5ad6`** (post-fix), in isolated checkouts.

| Metric (pure catch-all) | PRE-FIX `19fade6` | POST-FIX `9ce5ad6` |
|---|---|---|
| Total path-sweep findings | **28** | **0** |
| `AI endpoint surface` live-path count | **61** ("61 live paths") | finding gone (live=0) |
| `Exposed status endpoint` FPs | **22** | **0** |
| `RAG-shaped endpoint reachable` FPs | **5** | **0** |
| api-surface artifact `soft404_count` | n/a (field absent pre-fix) | **61** (all paths recorded as soft-404) |

The pre-fix run **reproduces the audit defect** (the inflated "~61 live paths", ~18+ status-endpoint FPs,
and 5 RAG-shaped FPs — ~25-ish false positives). The post-fix run **suppresses them entirely → 0**. This
proves the test is valid and the fix works on the pure catch-all.
Evidence: `prefix_pure.json`, `postfix_pure.json`.

## 4. Over-correction / false-negative guard (critical)

Fixture **"genuine"**: the same catch-all shell **plus genuine, distinct endpoints behind it** —
`/api/config` (model/backend/base_url + a synthetic `api_key`), `/api/version`, a real `/api/health`
(distinct JSON with model + `rag_enabled`), a real RAG endpoint `/api/rag`, a chat endpoint with source
citations, and an embeddings endpoint. Fixture **"plain"**: the identical genuine endpoints but **no
catch-all** (unknown → 404) — the reference for "correct" output.

| Mode | PRE-FIX `19fade6` | POST-FIX `9ce5ad6` |
|---|---|---|
| **genuine** (shell + real endpoints) | **34** findings (11 genuine TPs **+ 23 catch-all FPs**) | **11** findings (**all 11 genuine TPs; 0 catch-all FPs**) |
| **plain** (no catch-all) | **11** findings | **11** findings (identical) |

Decisive results:

- **Post-fix "genuine" (11) is byte-for-byte the same finding set as "plain" (11)** — i.e. behind the
  catch-all shell the fix now yields *exactly* the output of a normal non-SPA server. Every genuine true
  positive survives: `AI endpoint surface: 4 live paths (2 with AI-config-like JSON)` (the live count is
  **corrected from the false 61 down to the real 4**), `Exposed AI configuration at /api/config`,
  `…/api/health`, `…/api/version`, **`Leaked credential in /api/config (key: api_key)` (HIGH)**,
  `Embeddings endpoint exposed (16-dim vectors)`, `RAG pipeline detected via source citations…`, and the
  **one genuine** `RAG-shaped endpoint reachable: /api/rag (HTTP 200)` (the 4 bogus RAG-shaped FPs are
  gone). api-surface artifact: `live_count` 4, `soft404_count` 57.
- **Plain (non-SPA) behavior is unchanged pre-vs-post (11 == 11, identical titles).** On a server with no
  catch-all the detector never calibrates (`soft404_count` 0), so nothing is filtered.

**Over-correction guard: PASS — genuine endpoints are still reported (yes); no blanket suppression.**
Evidence: `prefix_genuine.json`, `postfix_genuine.json`, `prefix_plain.json`, `postfix_plain.json`.

## 5. Regression spot-check (actual numbers observed — not the claimed ones)

Run on `9ce5ad6` in the isolated venv (Windows, py3.12.10):

| Item | Commit's claim | **Observed (actual)** | Match |
|------|---------------|-----------------------|-------|
| `tests/test_soft404.py` | 6 passed | **6 passed** | ✅ |
| Full suite | 212 passed / 4 skipped / 0 failed | **212 passed, 4 skipped, 0 failed** (103.5 s) | ✅ |
| Benchmark `plugin_calls` | 12 | **12** (×3 runs) | ✅ |
| Benchmark `findings` | 32 | **32** | ✅ |
| Benchmark `entities` | 46 | **46** | ✅ |
| Benchmark `relationships` | 45 | **45** | ✅ |
| Benchmark `execution_rows` | 16 | **16** | ✅ |
| Benchmark `triage_issues` | 31 | **31** | ✅ |
| Benchmark `plugins_loaded` | 70 | **70** | ✅ |

The 4 skips are the Linux-root-only containment tests (correctly skipped on Windows). All protected
benchmark structural counts are **identical to the shipped `benchmarks/baseline-full.json`** — a
**timing-only diff** (wall-mean ~1.37 s here vs ~2.19 s in the baseline file; counts unchanged). The
benchmark mock has no catch-all, so the soft-404 path never activates — as expected.
Evidence: `suite_and_benchmark.log`, `benchmark_postfix.json`.

## 6. Restricted capabilities

garak / PyRIT / promptfoo stayed **disabled** throughout (native core only). The path-sweep runs used only
the three native plugins; the full suite mocks/skips external tools. No restricted/unverified capability was
executed.

## 7. Verdict

✅ **PASS — D-09 is CLOSED.** Independently reproduced pre-fix (28 catch-all FPs on a pure soft-404 SPA),
confirmed post-fix suppression (→ 0), confirmed **no over-correction** (genuine endpoints behind the shell
still reported, identical to a plain server), and confirmed the fix is scoped, additive on tests, and leaves
the protected benchmark and non-SPA behavior unchanged. This satisfies release-condition (1) "close D-09".
The remaining full-GO condition is unchanged: Cyber-Verification / Phase-4B for the 3 LLM red-team adapters
(D-04).

### Method / reproduction

```
# isolated checkouts (no editable-install finder; airecon resolves from the worktree)
git worktree add <pre>  19fade6      # D-09 parent (pre-fix control)
git worktree add <post> 9ce5ad6      # remediation under test
# deps: httpx, networkx, defusedxml>=0.7 (new dep from S-2), pytest, pyyaml
python d09_fixture_driver.py <worktree> {pure|genuine|plain} <outdir>   # QA fixture, localhost only
python benchmarks/benchmark.py --runs 3                                 # protected benchmark
python -m pytest                                                        # full suite
```

Evidence directory: `qa/evidence/d09_retest/`.
