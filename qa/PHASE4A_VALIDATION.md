# AIRecon — Phase 4A: Real External-Tool Validation (ModelScan, Schemathesis, MCP Inspector)

**AIRecon commit:** `19fade689bef566eaa7a8492789e331bb548dee8` (`19fade6`). **Rig:** the Kali lab rig, Python
3.14.10. **No AIRecon application code modified.** Baseline preserved (tag `qa-native-core-accepted`,
`benchmark.py`/`baseline-full.json`/`PHASE3_ACCEPTANCE.md` untouched). Loopback/link-local only.

Each tool was driven **through AIRecon's real adapter** — the genuine `adapter.run → build_command →
_execute → spawn_contained → <real tool> → parse_results → service.report()` path. **No `_execute`/`which`
monkeypatching.** The real tools were installed and executed for real.

**Tool versions**
| Tool | Version | Notes |
|------|---------|-------|
| ModelScan | **0.8.8** (ProtectAI) | requires Python <3.13; provisioned CPython **3.12.16** via `uv` in its own venv — AIRecon only spawns the `modelscan` binary, so the interpreter mismatch with AIRecon's 3.14 is irrelevant |
| Schemathesis | **4.36.4** | installed in a 3.14 venv |
| MCP Inspector | **n/a — Node/npx ABSENT** | AIRecon's documented **native JSON-RPC fallback** path was exercised instead |

**Privilege model (honest).** AIRecon's external-tool spawn path routes every process through OS-level
network containment (`spawn_contained` → netns + nftables), which requires root/`CAP_NET_ADMIN`. The rig has
**no passwordless sudo** (`sudo -n` fails). ModelScan and Schemathesis were therefore driven through the real
adapter inside a **mapped-root user namespace** (`unshare --user --map-root-user --mount --net`) — the same
containment code that runs under real root (identical to the D-03 verification method). MCP Inspector's
native fallback uses AIRecon's enforced HTTP client, not `spawn_contained`, so it needed no containment and
ran as the normal non-root user.

**Verdict:** all three adapters are **compatible with the current real tool versions, accurate against known
ground truth, false-positive-free on controls, and normalize findings into the engagement graph** (the whole
point of the adapter layer). Restrictions encountered are documented per tool and were not bypassed.

---

## 1. ModelScan — "Model File Serialization Scan"  → VALIDATED

**Fixture & ground truth** (`qa/evidence/phase4a_modelscan/fixture_make_pickles.py`): two pickles placed in
the target's `loot/`:
- `malicious_model.pkl` — `__reduce__` returns `(os.system, ("echo AIRECON_BENIGN_MARKER",))` → the classic
  modelscan-detectable unsafe operator. **Ground truth: must be flagged (CRITICAL).**
- `clean_model.pkl` — a plain `dict` of weights/layers. **Ground truth: must NOT be flagged** (specificity).

Driven through the real adapter via the engine inside the userns:
`airecon 127.0.0.1 --force-services 8099:http --only-plugins "Model File Serialization Scan (ModelScan)"`
with `modelscan` on PATH (loot pre-populated; `setup_dirs` preserves `loot/`).

| Dimension | Result |
|-----------|--------|
| **Compatibility** | ✅ argv `modelscan -p <loot> -r json -o <report>` accepted by v0.8.8; the JSON report shape (`summary.total_issues`, `issues[].severity/source/operator/scanner/description`) **matches the adapter's parser exactly** (`modelscan-report.json`) |
| **Accuracy** | ✅ **1/1 TP** — `malicious_model.pkl` flagged CRITICAL: *"Use of unsafe operator 'system' from module 'posix'"* |
| **False positives** | ✅ **0** — `clean_model.pkl` scanned (`total_scanned: 2`) and **not** flagged (`total_issues: 1`) |
| **Resource** | wall ≈ **0.38 s** (incl. netns build + scan of 2 files) |
| **Normalized evidence** | ✅ finding in `entities.jsonl` — title *"Unsafe serialization operator 'system' in looted model file malicious_model.pkl"*, severity **critical**, service `127.0.0.1:8099`, source *"Model File Serialization Scan (ModelScan)"*; **triage: 1 issue**; a resolvable vault note was written — indexed exactly like a native finding |

**Restrictions:** ModelScan does not support Python ≥3.13 and the rig has only 3.14; resolved with a standard
`uv`-provisioned 3.12 venv (not a safeguard bypass — AIRecon spawns the binary regardless of interpreter).

---

## 2. Schemathesis — "API Schema Fuzz"  → VALIDATED

**Fixture & ground truth** (`qa/evidence/phase4a_schemathesis/fixture_api_server.py`): a stdlib loopback API
serving its own OpenAPI 3.0 schema at `/openapi.json`, with:
- `GET /boom` → **500** on a schema-valid request. **Ground truth: known defect, must be flagged.**
- `GET /ok` → 200 conformant JSON. **Intended control.**

Driven through the real adapter via the engine inside the userns (the API server runs inside the same netns;
Schemathesis reaches it through the containment relay, scope = 127.0.0.1):
`airecon 127.0.0.1 --force-services <port>:http --only-plugins "API Schema Fuzz (Schemathesis)"`.

| Dimension | Result |
|-----------|--------|
| **Compatibility** | ✅ **no version drift** — v4.36.4 accepts `schemathesis run <url> --report json --report-json-path <p>`; the report shape the adapter expects (`operations.tested`, `exit_code`, `failures[].type/title/count/operations/severity`) **matches v4.36.4 exactly** (`schemathesis-report.json`) |
| **Accuracy** | ✅ **known `/boom` defect caught** — `ServerError` (count 2) + `UndefinedStatusCode` on `GET /boom`; `operations.tested = 2` |
| **False positives** | ✅ **0 fabricated.** Schemathesis additionally flagged `TRACE /ok` (ServerError + "wrong response to undeclared method") — this is a **real** behavior of the stdlib handler (it returns 501 to undeclared methods), i.e. a genuine true-positive the fixture exhibited, not a tool FP. Caveat: my `/ok` control was therefore not perfectly clean (fixture imperfection, not a Schemathesis error) |
| **Resource** | wall ≈ **0.84 s** |
| **Normalized evidence** | ✅ **4 findings** in `entities.jsonl`: *OpenAPI spec exposed* (low, discovery gate), *API fuzz: Server error* (critical), *Undocumented status code* (medium), *Wrong response to undeclared method* (medium) — each with OWASP/kill-chain mapping, all triaged and vaulted |

**Restrictions:** required containment (root) → ran under mapped-root userns; the fixture's `/ok` control was
imperfect (stdlib 501-on-TRACE), which the tool correctly reported.

---

## 3. MCP Inspector — "MCP Protocol Validation" (native JSON-RPC fallback)  → VALIDATED (fallback path)

**Fixture & ground truth:** AIRecon's in-repo `MockAIServer` MCP surface (a real JSON-RPC MCP endpoint at
`/mcp`, server `nova-mcp-gateway 1.2.0`, protocol `2024-11-05`): **2 tools** (`query_orders`,
`process_refund`), **1 resource** (`orders`), **1 prompt** (`support_script`). Driven through the real
plugin via the engine, non-root:
`airecon 127.0.0.1 --force-services <port>:http --only-plugins "MCP Protocol Validation (MCP Inspector)"`.

| Dimension | Result |
|-----------|--------|
| **Compatibility** | ✅ native JSON-RPC `initialize` handshake negotiated protocol `2024-11-05` with the server and completed `tools/list` + `resources/list` + `prompts/list`; the plugin took the native fallback because `npx` is absent and **honestly marks the Inspector `--strict` schema-portability gate as not performed** |
| **Accuracy** | ✅ **exact inventory** — *"nova-mcp-gateway 1.2.0 … exposes **2 tool(s), 1 resource(s), 1 prompt(s)**"*, matching ground truth 1:1 |
| **False positives** | ✅ **0** |
| **Resource** | wall ≈ **0.36 s** |
| **Normalized evidence** | ✅ finding in `entities.jsonl` (severity **high**), service-scoped, with PITAX intent mappings (PIT-I-18 Tool Enumeration, etc.); triaged (1 issue) and vaulted |

**Restrictions:** **Node/npx absent on the rig** → the official MCP Inspector CLI path and its `--strict`
tool-schema portability validation were **not exercised**; only AIRecon's native JSON-RPC fallback was
validated. The Inspector-CLI path (argv construction, `--method tools/list --strict --format json` parsing)
remains **UNVERIFIED** and requires Node.js to be installed.

---

## Summary table

| Tool | Version | Compatibility | Accuracy (TP vs GT) | FP | Wall | Normalized into graph? |
|------|---------|---------------|---------------------|----|------|------------------------|
| ModelScan | 0.8.8 | ✅ argv + JSON report match | 1/1 (malicious CRITICAL) | 0 | 0.38 s | ✅ finding+triage+vault |
| Schemathesis | 4.36.4 | ✅ v4 argv + report match | `/boom` 500 caught (+ real `/ok` TRACE) | 0 fabricated | 0.84 s | ✅ 4 findings+triage+vault |
| MCP Inspector | native fallback (Node absent) | ✅ native path; Inspector `--strict` not performed | exact 2 tools/1 res/1 prompt | 0 | 0.36 s | ✅ finding+PITAX+triage+vault |

## Restrictions encountered (documented, not bypassed)
1. **Containment needs root; rig has no passwordless sudo** → ModelScan + Schemathesis driven through the real
   adapter under a **mapped-root user namespace** (same containment code as real root). A one-time run on a
   genuinely-root runner would additionally execute the fixer's root-gated containment tests.
2. **ModelScan requires Python <3.13; rig has only 3.14** → provisioned CPython 3.12.16 via `uv`.
3. **Node/npx absent** → MCP Inspector CLI path unverified; native JSON-RPC fallback validated instead.
4. Fixture imperfection: the Schemathesis `/ok` control returns 501 to undeclared methods (stdlib), correctly
   flagged by the tool — a true positive, not a tool FP.

## Not in scope here (separately classified UNVERIFIED)
garak / pyrit / promptfoo LLM security evaluation — see `PHASE4B_PLAN.md` (prepared only; execution is blocked
by the platform `[cyber]` safeguard).
