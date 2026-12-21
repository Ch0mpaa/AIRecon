# AIRecon — Phase 5: Real-Environment Functional Acceptance

**AIRecon commit:** `19fade6` (native-core-accepted line). **Machine:** the dedicated root lab machine (Kali
Rolling, Python 3.14.7, 6 CPU / ~6 GB free, CPU-only, Docker 28.5.2). **No application code modified.**
Baseline + all prior qa/ evidence preserved (append-only). Restricted LLM red-team (garak/pyrit/promptfoo)
**disabled, not run** (`[cyber]`-gated). Benign recon only, loopback only. Services torn down after; the
machine's pre-existing containers were scanned read-only and left running.

## Service matrix — stood up vs. not

| Target | Stood up? | Version / detail | Ground truth (AI surface) |
|--------|-----------|------------------|---------------------------|
| **Ollama** | ✅ (installed + `qwen2.5:0.5b`) | 0.40.25 @ :11434 | inference server + OpenAI-compat API, 1 model; **no** MCP/A2A/RAG/creds |
| **Open WebUI** | ✅ **pre-existing** (scanned read-only, not disrupted) | 0.7.2 @ :3000 | AI web UI; real `/api/config`,`/api/version`; **SPA returns 200+index for every path** |
| **Qdrant** | ✅ (docker) | 1.20.4 @ :6333 | vector database |
| **ChromaDB** | ✅ (docker) | v2 API @ :8000 | vector database |
| **MCP server** | ✅ (npm) | server-everything 2.5.0 @ :3001 | MCP: 17 tools / 8 resources / 4 prompts |
| **Traditional web app** | ✅ (docker) | nginx 1.31.11 @ :8085 | **ZERO AI** (specificity control) |
| **Mixed traditional+AI** | ✅ | 5 services on one host | union of the above |
| **vLLM** | ❌ **infeasible** | needs a GPU; host is CPU-only | documented as infeasibility + graceful-dependency case |
| **RAG application** | ↪ represented by **Open WebUI** (RAG-capable frontend) | — | a dedicated synthetic RAG was not stood up (would be mock-like) |

## Acceptance scorecard (per-service + mixed; all 9 criteria)

| Criterion | Result |
|-----------|--------|
| **1. Service identification** | ✅ Ollama → *"Ollama inference server exposed"* + *"OpenAI-compatible inference server exposed"*; MCP → *"MCP server exposes …"*; nginx → plain HTTP; Qdrant/Chroma → HTTP + vector-DB pattern. All services correctly typed `http` by AIRecon's own probing |
| **2. AI component inventory** | ✅ mostly accurate: inference server + OpenAI API (Ollama), MCP 17/8/4 (root) / 16 (native), vector-DB category (Qdrant/Chroma via pattern), RAG/config (Open WebUI). ⚠ **limitations:** vector DBs detected only as a generic *"Vector database identifier"* pattern (no per-service "Qdrant/Chroma vector DB" finding); model **family not named** in a dedicated finding |
| **3. Relationship mapping** | ✅ graphs resolve — mixed engagement: 48 entities / 47 relationships / 53 vault notes, **0 dangling refs, 0 unresolved backlinks, 0 entities without a vault note**; host→service→artifacts/findings correct |
| **4. Finding classification** | ✅ sensible severities: MCP exposure **high**, inference-server/OpenAI/RAG **medium**, config/pattern **low**, missing-headers **info** |
| **5. False positives / negatives** | ✅ **specificity: nginx = 0 AI findings (×3 runs)**. ⚠ **FP: Open WebUI SPA catch-all** — ~25 findings (5 "RAG-shaped endpoint reachable", ~18 "status endpoint", inflated "61 live paths") are **false positives** from the SPA returning `200 + index.html` for every path (soft-404 not detected). **FN:** vector-DB product/version not individually named; model family not asserted |
| **6. Graceful dependency failure** | ✅ Ollama **down** → 0 findings, no crash; MCP server **down** → MCP Enumerate `ok` with no finding, no crash; external tools / nmap **honestly skipped** when unavailable (non-root). vLLM absent → not a crash, just not stood up |
| **7. Time / resource** | ✅ per-service scan **0.27–0.48 s**; mixed 4–5 services **0.63–0.80 s**; AIRecon RSS **~50 MB**, ~0.3–0.6 s CPU. Root run with real nmap NSE = **38 s** (real `-sV`+scripts, connect-mode in containment) |
| **8. Obsidian usability** | ✅ vault notes resolve; backlinks + relationships navigable (verified: ALL RESOLVE on the mixed engagement) |
| **9. Reproducibility (3×)** | ✅ **deterministic** — Ollama 6/6/6 (no model) and 7 (model), nginx 4/4/4 with **0 AI** each, mixed **24/24/24** findings with identical per-service distribution; wall variance < 0.05 s |

**FP/FN totals:** specificity control (nginx) = **0 FP** AI findings. The one material FP source is the
**Open WebUI SPA soft-404** (path-reachability plugins over-report against SPAs). FN: generic (not
product-specific) vector-DB identification; no model-family assertion. No fabricated services/ports.

## Metadata collection vs. actual context-capacity testing

**AIRecon reads model METADATA and does behavioral family fingerprinting; it does NOT test context
capacity.** Evidence (`airecon/default-plugins/`): *Inference Server Detect* reads `/api/tags` / `/v1/models`
(name/size/digest metadata); *AI Model Fingerprint* sends IDENTITY / CONTRADICTION / KNOWLEDGE-CUTOFF **chat
probes** and matches model-family tokens in the responses (active behavioral fingerprint). Neither reads a
`context_length` field nor sends escalating-length inputs to probe the usable context window. **Do not claim
context-capacity testing — AIRecon performs metadata collection + family fingerprinting only.**

## Nmap service-refinement re-check (PRESENT vs RESOLVED)

Re-checked on **real root** (nmap NSE + refinement active, `qa/evidence/phase5_analysis/`):
- **The nmap tool itself still mislabels/fails on non-standard HTTP ports** — standalone `nmap -sT -sV`:
  `8085 → http nginx 1.31.11` ✓, `11434 → http (Golang net/http)` ✓, but **`6333 (Qdrant) → unknown`** (and
  the earlier benchmark's `8888 → sun-answerbook?`). This property is **PRESENT in nmap**.
- **AIRecon is NOT affected:** its own HTTP-probe identification labels every service `http` correctly, and
  the nmap refinement under root ran (*Nmap HTTP* `ok` ×4) **without corrupting** those labels. AIRecon does
  not depend on nmap for service identification.
- **Verdict: RESOLVED for AIRecon** (the mislabel is an nmap-tool limitation that AIRecon's own
  identification overrides; refinement is supplementary and non-corrupting). Recorded as INFO.

## Resource table (representative)

| Scenario | wall | CPU (user) | RSS |
|----------|------|-----------|-----|
| Ollama (1 model) | 0.32 s | 0.27 s | 50 MB |
| nginx (control) | 0.30 s | — | ~50 MB |
| Mixed (4–5 svc) | 0.63–0.80 s | 0.58 s | 51 MB |
| Root + real nmap NSE | 38 s | — | — |

## Corrected external-adapter integration matrix

| Adapter | Status |
|---------|--------|
| **ModelScan** (Model File Serialization Scan) | ✅ **VERIFIED** (0.8.8, Phase 4A) |
| **Schemathesis** (API Schema Fuzz) | ✅ **VERIFIED** (4.36.4, Phase 4A) |
| **MCP Inspector — external binary** (MCP Protocol Validation) | ✅ **VERIFIED** (v2.13.0, `--strict`, Phase 4C — exact 17/8/4 vs reference server) |
| **MCP native JSON-RPC fallback** | ⚠ **SEPARATE / LIMITED** — misses capability-gated tools (`get-roots-list`: 16 vs 17) and cannot perform `--strict`; close but not equivalent to the Inspector CLI |
| **garak / PyRIT / promptfoo** (AI Red-Team) | ⛔ **UNVERIFIED & DISABLED** — `[cyber]`-gated (Phase 4B plan only) |

**Exactly 3 of 6 external adapters are VERIFIED** (ModelScan, Schemathesis, MCP Inspector external binary);
the MCP native fallback is a separate, limited implementation; the 3 LLM red-team adapters remain unverified
and disabled.

## Infeasibility / limitations (honest)
- **vLLM**: not stood up (CPU-only host, no GPU). Represents the "optional heavy dependency unavailable" case.
- **Open WebUI SPA FP**: AIRecon's endpoint-wordlist / RAG-probe / health-endpoint plugins **over-report
  against SPAs** (no soft-404/catch-all detection). Real finding; see `phase5_analysis/openwebui_spa_soft404.txt`.
- **Vector-DB characterization** is generic (pattern), not product/version-specific.
- **MCP native fallback** mis-counts capability-gated tools (documented).
- **Model fingerprint** is family-token behavioral, not capacity testing.
- Pre-existing lab containers (openwebui, chopshop-bench) were present; only Open WebUI was scanned (read-only).
