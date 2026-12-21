# AIRecon — Phase 3 Functional Acceptance (verified capabilities)

**Commit:** `19fade689bef566eaa7a8492789e331bb548dee8` (`19fade6`, branch `remediation/d03-os-containment`).
**Gate:** safety-critical **PASSES** — D-01, D-02, **D-03 all CLOSED** (see `FINAL_CONTAINMENT_VERIFICATION.md`).
**Rig:** the Kali lab rig, Python 3.14.10, `.qa-venv`. **No application code modified.** Loopback only.

This promotes the restricted `PHASE3_VALIDATION.md` (native core) to **acceptance level** now that D-03 is
closed. **Scope of "accepted/verified" = the native pure-Python recon capabilities + the evidence/accounting
layer.** External-tool adapter integrations (**D-04**) are **separately classified as UNVERIFIED** (see the
final section) and are **not** part of this acceptance.

**Acceptance verdict: ACCEPTED (native core).** Coverage complete with adapters provably excluded; accuracy
FP=0 / FN=0 against known ground truth; fast and deterministic; the engagement entity graph is complete and
internally consistent; operator output is clear and honest about gaps.

---

## Fixtures & commands

Two in-repo `MockAIServer` instances on loopback (via `qa/evidence/d03os_harness.py`'s sibling
`mock_launch.py` pattern): **full AI mock** (`surfaces=None`, sensitivity) and **plain HTTP control**
(`surfaces=frozenset()`, specificity). The real CLI, run as the normal (non-root) rig user, with adapters
excluded:
```
env ./.qa-venv/bin/python -m airecon 127.0.0.1 --force-services "<PORT>:http" \
    -o <out> --exclude-tags ai-redteam,fuzz,model-scan,mcp-audit
```
Scorers (read-only): the round-3 `phase3_analyze.py` / `phase3_resolve.py`, repointed to the acceptance
output dirs. Raw outputs: `qa/evidence/d03os_acc_full/`, `d03os_acc_plain/`, `d03os_p3acc_analysis.log`,
`d03os_p3acc_resolve.log`.

---

## 1. COVERAGE — native exercised; adapters + uncontained tools excluded

- 70 plugins loaded, 62 selected (`default` profile; adapter opt-in tags additionally `--exclude-tags`'d).
- 14 execution rows: **12 native plugins `ok`**, `Nmap HTTP` **skipped**, `target-recon` completed,
  `Reporting` `ok`. Native AI-recon capabilities all fired: AI Header Fingerprint, AI Health Endpoints,
  AI JS Config Mining, AI Model Fingerprint, API Surface Scan, HTTP Enum, Inference Server Detect, MCP
  Enumerate (native), OpenAI API Detect, RAG Probe, A2A Agent Card Discovery.
- **Adapters executed: 0 / 6** (verified by name in `execution.jsonl`, both runs).
- **`coverage.totals.executions` == execution-history** exactly (both runs); **1 honest gap** declared —
  now *"Nmap HTTP … external tools disabled: OS-level network containment requires root"* (the fail-closed
  path at work on a non-root runner; nmap is an external tool and is correctly gated behind containment).

## 2. ACCURACY — vs the mock's known ground truth

| Direction | Target | Result |
|-----------|--------|--------|
| **Sensitivity** | full AI mock | **12 / 12** ground-truth AI surfaces → **FN = 0** (32 findings total; 21 AI) |
| **Specificity** | plain HTTP control | **0** AI findings → **FP = 0** (5 generic HTTP findings only) |

Identical to the restricted round and unaffected by the containment change (native HTTP recon runs the same
on a non-root runner). **FP = 0, FN = 0.**

## 3. EXECUTION TIME

Full 2.87s · plain 2.82s wall (loopback, single HTTP service). Benchmark corroborates ~2.7s/run. Per-plugin
durations are not populated in `execution.jsonl` (status-only); wall-clock is the measured surface.

## 4. EVIDENCE COMPLETENESS — complete & internally consistent

Full run: **46 entities** (host 1, service 1, artifact 11, finding 32, external-host 1), **45 relationships**
(all observed-basis), **31 triage issues**, **4-node workflow DAG** (portscan→service-recon→report, resolving
`depends_on`, honest statuses incl. `service-recon = incomplete` from the nmap skip), **51 vault notes**,
interop + followups present. Matches the untouched benchmark baseline exactly. Plain run: 9/8/14, consistent.
**Internal consistency (verified):** 0 dangling relationship refs, 0 unresolved backlink targets, every entity
+ backlink resolves to a vault note, all workflow `depends_on` resolve. (report.md's raw per-target count vs
the 32 engagement finding-entities is expected engagement-scope de-duplication.)

## 5. USABILITY

Clean CLI with an explicit recon-only disclaimer; per-target `report.md` with a severity rollup and every
finding mapped to OWASP LLM Top-10 + MITRE ATLAS + NVIDIA AI Kill Chain plus `curl` follow-ups;
Obsidian-navigable vault with resolving `[[wikilink]]` backlinks and engagement-level index/coverage/triage/
workflow/followups notes; coverage and workflow honestly surface the skipped nmap refinement. No blocking
issues. (Containment also adds an up-front engine log line stating whether OS-level containment is active or
why external tools are disabled — good operator transparency.)

---

## UNVERIFIED — separately classified (D-04 external-tool adapters)

**NOT part of this acceptance.** The six external-tool adapters — **garak, promptfoo, pyrit, modelscan,
schemathesis, mcp-inspector** — remain **UNVERIFIED**:
- The real tools are **absent on the rig**, so their argv/output-parsing against real tool versions has never
  executed. Every adapter "e2e" test still fakes the binary and feeds a hand-authored fixture report.
- D-03 closure now makes it *safe* to run them (contained), but **safe-to-run ≠ functionally verified.** They
  are not folded into the "accepted/verified" native set.
- **To verify (future round, requires root on Linux):** install each tool pinned to the version its parser
  assumes, run it under `spawn_contained` (OS containment active) against a controlled mock AI endpoint, and
  assert each adapter parses real output into ≥1 finding with an `ok` execution row — plus confirm the
  contained tool cannot egress out of scope (extend the `d03os_harness` raw-socket proof to the real tool).

## Bottom line

**Native recon core: ACCEPTED** at commit `19fade6` — coverage complete (adapters excluded), accuracy
FP=0/FN=0, fast/deterministic, evidence graph complete and consistent, usable and honest output.
**External-tool adapter integration (D-04): UNVERIFIED, separately classified**, pending real-tool
installation and a contained real-tool run.
