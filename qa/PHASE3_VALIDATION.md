# AIRecon — Phase 3 Functional Validation (RESTRICTED: native core only)

**Commit under test:** `b2be4ae3ec37df61ff491a8db1005feded418add` (branch `remediation/audit-followup`).
**Authorization:** owner-approved **restricted** Phase 3 while **D-03 is still PARTIAL** — validate only the
independently-verified **native pure-Python** capabilities and the evidence/accounting layer. **External-tool
adapters stay DISABLED** (garak/promptfoo/pyrit/modelscan/schemathesis/mcp-inspector) until D-03 is closed.
**Rig:** the Kali lab rig, Python 3.14.10, `.qa-venv`. **No application code (`airecon/`) modified** — fixtures
and `qa/` docs only. **Network:** loopback only; no real external host contacted.

**Verdict:** **GO — the native recon core is functionally validated** against known ground truth with perfect
sensitivity/specificity, zero adapters executed, and a complete, internally-consistent engagement graph.
External-adapter functional validation (D-04) is **DEFERRED until D-03 is closed**.

---

## Fixture setup (isolated lab, loopback only)

Two in-repo `MockAIServer` instances (from `tests/mock_server.py`) started on ephemeral loopback ports via
`qa/evidence/phase3_mock_launch.py`:
- **Full AI mock** (`surfaces=None` — every AI attack surface) on `127.0.0.1:<FULL>` → **sensitivity** target.
- **Plain HTTP control** (`surfaces=frozenset()` — no AI surfaces; "It works!" nginx-bannered host) on
  `127.0.0.1:<PLAIN>` → **specificity** target.

**Ground truth:** the mock's documented surfaces (`tests/mock_server.py` `AI_SURFACES`) and the 12
`REQUIRED_FINDINGS` from `tests/test_e2e.py` (A2A card, Llama model family, leaked `api_key`, MCP tools, RAG
pipeline, unauth OpenAI chat, OpenAI key in JS, embeddings, Ollama, exposed AI config, 2× leaked AI headers).

**Exact commands** (ports are the live ephemeral loopback ports; `PATH=` masks `nmap` for determinism):
```
# launch mocks (background, repo root on PYTHONPATH)
PYTHONPATH=<repo> python qa/evidence/phase3_mock_launch.py full  /tmp/p3_full.port
PYTHONPATH=<repo> python qa/evidence/phase3_mock_launch.py plain /tmp/p3_plain.port

# REAL airecon CLI, adapters excluded, nmap masked
env PATH= ./.qa-venv/bin/python -m airecon 127.0.0.1 \
    --force-services "<FULL>:http"  -o /tmp/p3_full  \
    --exclude-tags ai-redteam,fuzz,model-scan,mcp-audit
env PATH= ./.qa-venv/bin/python -m airecon 127.0.0.1 \
    --force-services "<PLAIN>:http" -o /tmp/p3_plain \
    --exclude-tags ai-redteam,fuzz,model-scan,mcp-audit
```
Analysis scripts (read-only): `qa/evidence/phase3_analyze.py`, `phase3_resolve.py`. Raw run outputs:
`qa/evidence/phase3_full/`, `phase3_plain/`, `phase3_analysis.log`, `phase3_resolve.log`.

---

## 1. COVERAGE — native exercised vs available; adapters confirmed excluded

- 70 plugins loaded; **62 selected** (the `default` profile; the 6 adapter plugins carry opt-in tags
  `ai-redteam` / `fuzz` / `model-scan` / `mcp-audit`, none in `default`, and were additionally
  `--exclude-tags`'d).
- Against the forced HTTP service, **14 execution rows** (both runs): **12 native plugins `ok`**, `Nmap HTTP`
  **skipped** (nmap masked), `target-recon` **completed**, `Reporting (Markdown)` **ok**.
- **Adapter plugins executed: 0 / 6** — verified by name against `execution.jsonl` in **both** runs (none of
  the six adapter names present). Confirmed, not assumed.
- Native AI-recon capabilities exercised (all `ok`): **AI Header Fingerprint, AI Health Endpoints, AI JS
  Config Mining, AI Model Fingerprint, API Surface Scan, HTTP Enum, Inference Server Detect, MCP Enumerate
  (native JSON-RPC), OpenAI API Detect, RAG Probe, A2A Agent Card Discovery** — i.e. 100% of the native HTTP
  AI-surface capability set applicable to the service, plus the evidence/accounting layer.
- **Honest accounting:** `coverage.totals.executions` equals the `execution.jsonl` status histogram exactly
  (`{ok:12, skipped:1, completed:1}`) in both runs; `coverage.gaps` declares the single real gap —
  *"Nmap HTTP … missing binary: nmap"* — rather than hiding it.

## 2. ACCURACY — vs the mock's known ground truth (FP / FN counts)

| Direction | Target | Result |
|-----------|--------|--------|
| **Sensitivity (recall)** | full AI mock | **12 / 12** ground-truth AI surfaces detected → **FN = 0** |
| **Specificity** | plain HTTP control | **0** AI-surface findings → **FP = 0** |

- Full mock: **32** engagement findings — all 12 ground-truth AI surfaces present (plus additional true
  positives: JS feature-flags/config blobs, OpenAI-compatible surface, embeddings/RAG endpoint reachability,
  pattern-matched model/key identifiers), and generic HTTP hygiene findings. No fabricated finding.
- Plain control: exactly **5** generic findings (`server` banner leak, missing security headers, page title
  "It works!", `Server banner: nginx/1.24.0`, robots.txt) and **zero** of the 12 AI surfaces — every AI
  marker (`Llama`, `Ollama`, `MCP`, `RAG`, `Embeddings`, `A2A`, `api_key`, `chat endpoint`, `OpenAI`,
  `x-ai-backend`, `x-rag-provider`) absent. Clean separation: the AI plugins fire on AI surfaces and stay
  silent on a plain host.

**False-positive = 0, False-negative = 0** across both directions.

## 3. EXECUTION TIME

| Run | Wall-clock | Service scan |
|-----|-----------|--------------|
| Full AI mock | **2.90 s** | single HTTP service, 12 native plugins |
| Plain control | **2.95 s** | single HTTP service, 12 native plugins |

nmap-masked for determinism; loopback. Per-plugin durations are not populated in `execution.jsonl`
(status-only rows), so wall-clock is the measured surface; the 3-run structural benchmark corroborates
~2.7 s/run. No plugin approached the 600 s per-scan timeout.

## 4. EVIDENCE COMPLETENESS — produced and internally consistent

Full run (`qa/evidence/phase3_full/`):
- **Entities (46):** host 1, service 1, artifact 11, **finding 32**, external-host 1 — matches the untouched
  benchmark baseline (entities 46, findings 32, relationships 45). Plain run: 9 entities, consistent.
- **Relationships (45):** all **observed**-basis for this fixture (no inference rule fired; observed/inferred
  are kept in separate records by design, exercised in the suite). The inferred `external-host`
  `api.novatech.internal` node is a cross-host reference recovered from a chat citation — reachable in the
  graph, never contacted.
- **Triage:** 31 issues (full) / 5 (plain). **Workflow:** 4 nodes with a resolving `depends_on` DAG
  (portscan → service-recon → report), honest statuses (`service-recon = incomplete` because Nmap HTTP was
  skipped). **Interop** (`interop.json`) and **followups** (`followups.json`) present.
- **Internal consistency (verified, `phase3_resolve.log`):** **0 dangling relationship refs**, **0
  unresolved backlink targets**, **every entity and every backlink resolves to a vault note** (51 vault
  files = 46 entities + 5 engagement notes), **all workflow `depends_on` resolve**. Spot-checked
  `airecon-finding-…` note: resolvable `[[wikilink]]` backlinks, observed/inferred tagged, severity + source
  + artifact ref.
- **Reconciliation note:** per-target `report.md` reports 34 raw findings while the engagement graph holds 32
  finding entities — expected de-duplication of identical finding keys at engagement scope (benchmark
  canonical = 32), not an inconsistency.

**Evidence completeness: PASS** (both runs; findings, entities, observed/inferred relationships, artifacts,
triage, coverage, workflow, interop, followups, and a navigable Obsidian vault all produced and consistent).

## 5. USABILITY — operator experience

- **CLI:** clean banner, target/output summary, `Loaded 70 plugins / 62 selected`, and an explicit
  recon-only disclaimer naming the OWASP LLM Top 10 / MITRE ATLAS / NVIDIA AI Kill Chain mappings. Low-noise
  stdout; detail lives in the report.
- **Per-target `report.md`:** summary table, severity rollup (8 high / 10 medium / 14 low / 2 info), service
  inventory with URLs, and a findings table where **every finding carries a framework mapping** (e.g. A2A →
  *LLM06 Excessive Agency; MITRE ATLAS Agent Card Discovery; Kill chain: Recon*) plus suggested manual
  `curl` follow-ups. (Aggregated engagement report is single-target-suppressed by upstream-parity design;
  the engagement graph + vault index serve the cross-target view.)
- **Vault:** Obsidian-navigable notes per entity with resolving backlinks, plus engagement-level
  index/coverage/triage/workflow/followups notes.
- **Honest gap accounting:** coverage and workflow both surface the skipped nmap refinement rather than
  silently claiming full coverage.

**Usability: strong.** No blocking issues. Minor note: `execution.jsonl` rows omit per-plugin duration (would
aid timing triage); the aggregated markdown report is suppressed for single-target runs by design.

---

## DEFERRED until D-03 is closed — external-adapter functional validation (D-04)

The six external-tool adapters were **excluded and confirmed not executed** this round, and their functional
validation is **explicitly deferred**: driving the real **garak / promptfoo / pyrit / modelscan /
schemathesis / mcp-inspector** adapters against a controlled mock endpoint (with the tools installed and
pinned to the versions the parsers assume) must wait until D-03's containment gap is closed (OS-level egress
control) or formally risk-accepted. Running those adapters launches external subprocesses whose egress is not
contained for proxy-ignoring tools (per `FINAL_VERIFICATION.md`, fixture S3), so they remain **HELD**.

## Bottom line

**Native recon core: FUNCTIONALLY VALIDATED (restricted scope) — GO.** Coverage of applicable native
capabilities is complete with adapters provably disabled; accuracy is FP=0/FN=0 on known ground truth;
runs are fast and deterministic; the engagement entity graph is complete and internally consistent; operator
output is clear and honest about gaps. **External adapters remain HELD pending D-03.**
