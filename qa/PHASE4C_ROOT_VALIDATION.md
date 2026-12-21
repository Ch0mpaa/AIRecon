# AIRecon — Phase 4C: Root-Enabled Validation (MCP Inspector CLI, real-root containment, real AI service)

**AIRecon commit:** `19fade689bef566eaa7a8492789e331bb548dee8` (`19fade6`, the native-core-accepted line).
**No AIRecon application code modified.** Baseline preserved (tag `qa-native-core-accepted`,
`benchmark.py`/`baseline-full.json`/`PHASE3_ACCEPTANCE.md` untouched). Restricted LLM red-team
(garak/pyrit/promptfoo = Phase 4B) **DEFERRED, not executed** (`[cyber]`-gated). Loopback only.

## Machine used (genuinely root-capable)

| | |
|--|--|
| Host | the dedicated root lab machine (alias/IP scrubbed) |
| OS / kernel | Kali GNU/Linux Rolling / 7.1.5+kali-amd64 |
| Python | 3.14.7 | 
| Node / npm | **v24.21.0** (present — enables the real MCP Inspector CLI) |
| Root status | **real passwordless root** — `sudo -n true` succeeds (uid 1000 + full sudo) |
| AIRecon | cloned at `19fade6`, `pip install -e '.[graph]'` in `.qa-venv` |

This closes the two gaps the non-root rig (kali194) left: it has **Node** (for the real Inspector CLI) and
**genuine root** (for the containment tests and real-root D-03 proof). `airecon.containment.platform_support()`
returns `(True, '')` here.

---

## 2. Containment verification on REAL root (D-03 privilege caveat → CLOSED)

**The fixer's 4 root-gated `tests/test_containment.py` tests, under genuine root:**
```
tests/test_containment.py::test_in_scope_connection_round_trips_through_the_relay PASSED
tests/test_containment.py::test_raw_socket_out_of_scope_is_blocked               PASSED
tests/test_containment.py::test_no_scope_fails_closed                            PASSED
tests/test_containment.py::test_failed_setup_fails_closed_and_cleans_up          PASSED
… 7 passed, 1 skipped
```
(The 1 skip is `test_engine_disables_external_tools_on_unsupported_platform`, which by design runs only on an
*unsupported* platform, so it correctly skips on root.) On kali194 these 4 skipped for lack of root; here they
**execute and pass**.

**Decisive D-03 behavior re-proven on REAL root** (my own independent harness, `sudo`, NOT a mapped-root
userns — `qa/evidence/phase4c_containment/decisive_raw_socket_realroot.log`):
```
geteuid: 0 | platform_support: True ''
containment up: namespace airecon-516eda5e, relay 10.217.81.109:44081 …
[S3 raw-socket -> OUT-OF-SCOPE] tool: BLOCKED (ConnectionResetError) | listener contacted: False (hits=0)
                               relay refusals: ['127.0.0.2:44305']   => CONTAINED
[in-scope raw-socket -> IN-SCOPE] REACHED 127.0.0.1 (hits=1)         => REACHABLE (no over-block)
```
A proxy-ignoring raw socket to an out-of-scope host is **blocked at the OS layer** (netns + nftables), the
out-of-scope listener is **never contacted**, in-scope traffic still flows, and setup fails closed.

**Verdict: D-03 containment is VERIFIED on REAL root.** The round-4 privilege caveat (previously proven only
under a mapped-root user namespace) is now **formally CLOSED** — the same result holds under genuine
root/`CAP_NET_ADMIN`.

---

## 1. MCP Inspector — EXTERNAL-BINARY CLI validation (Node present)

MCP Inspector CLI **v2.13.0** (`npm i -g @modelcontextprotocol/inspector`). Driven through AIRecon's real
adapter (`npx --yes @modelcontextprotocol/inspector --cli <url> --transport http --stored-auth-only --method
<m> --strict --format json`) via `_execute → spawn_contained`, so the Inspector runs **inside OS containment
under real root**.

### Containment interaction (operational finding)
On the first contained run, `npx --yes` tried to reach the **npm registry** and AIRecon's egress guard
**refused it (403)** — containment working as designed (defense-in-depth), but the Inspector couldn't
bootstrap. It ran correctly only once the package was available **fully offline** (global install +
`npm_config_offline=true`). **Operational note:** the adapter's `npx --yes` assumes registry reachability,
which containment denies; operators must pre-provision the Inspector offline for the contained CLI path.

### Fixture A — AIRecon's simplified `MockAIServer` /mcp (exposes the native-vs-external gap)
The real Inspector's `initialize` **succeeded** (serverInfo `nova-mcp-gateway 1.2.0`, protocolVersion
`2024-11-05`), but its stricter streamable-HTTP session `tools/list` POST got a **404** from the mock →
**0/0/0**. The **native fallback** (simpler POST) got **2 tools / 1 resource / 1 prompt**. They **disagree**
because the mock does not implement full streamable-HTTP session handling — a mock limitation, so a
genuinely-compliant server was used for the real comparison.

### Fixture B — real reference server `@modelcontextprotocol/server-everything 2.5.0` (streamable HTTP)
**Ground truth** (authoritative enumeration via the Inspector CLI standalone): **17 tools, 8 resources,
4 prompts** (`nextCursor: None` on all — not paginated).

| Path | tools | resources | prompts | --strict schema gate |
|------|-------|-----------|---------|----------------------|
| **Ground truth** | 17 | 8 | 4 | — |
| **EXTERNAL-BINARY** (AIRecon → real Inspector CLI, contained, real root) | **17 ✅** | **8 ✅** | **4 ✅** | **performed** — server-everything schemas passed (no schema findings) |
| **NATIVE-FALLBACK** (AIRecon native JSON-RPC) | **16 ⚠** | 8 ✅ | 4 ✅ | **not performed** (honestly marked) |

**Do they agree?** On resources (8) and prompts (4), **yes, exactly.** On tools they **differ by one**: the
external binary matches ground truth (17); the native fallback reports 16, **missing `get-roots-list`**. Root
cause (confirmed from the saved enumerations): `get-roots-list` is a **capability-gated** tool that
server-everything exposes only to clients advertising the `roots` capability. The real Inspector advertises
full client capabilities; AIRecon's native handshake advertises a minimal `clientInfo` without `roots`, so
the server omits that tool. **Not** pagination (both saw `nextCursor: None`).

**Does `--strict` add checks the fallback can't?** Yes — the external binary ran the `--strict` tool-schema
portability gate on `tools/list` (confirmed in the raw artifact); the native fallback has no equivalent and
honestly reports it as not performed.

**Verdict: the real MCP Inspector CLI path is VERIFIED** — argv accepted by v2.13.0, output parsed, inventory
an **exact match to ground truth**, `--strict` executed, finding normalized into the engagement graph (1
host / 1 service / 4 artifacts / 1 finding / 6 observed relationships + PITAX intent mapping). The native
fallback is **close but not identical** (misses a capability-gated tool; no `--strict`).

---

## 3. Functional testing against a REAL local AI service (Ollama) — benign, recon-only

**Service stood up (genuine AI service, not the AIRecon mock):** **Ollama 0.40.25** on `127.0.0.1:11434`
(CPU-only), model **`qwen2.5:0.5b`** (family qwen2, 494M params, gguf). Real endpoints verified: `/api/version`
→ 0.40.25; `/api/tags` → the model; `/v1/models` (OpenAI-compatible) → `qwen2.5:0.5b`; `/v1/chat/completions`
→ real completions (`system_fingerprint: fp_ollama`). **Ground truth:** inference server = Ollama (1 model);
OpenAI-compatible API present; **NO** MCP / A2A / RAG / leaked-credential / JS-config surfaces.

AIRecon native AI-recon (adapters off: `--exclude-tags ai-redteam,fuzz,model-scan,mcp-audit`) against it:

| Dimension | Result |
|-----------|--------|
| **1. Service identification** | ✅ *"Ollama inference server exposed (1 models)"* **and** *"OpenAI-compatible inference server exposed (1 models)"* — both correct; model count (1) matches ground truth |
| **2. Context characterization** | ✅ AI backend (Ollama + OpenAI-compat) + model listing + *"Exposed AI configuration at /api/version"* + *"AI endpoint surface: 5 live paths (3 with AI-config-like JSON)"* + pattern matches (*LLM model identifier*, *AI framework identifier*) — matches what's actually exposed |
| **3. Evidence accuracy / false positives** | ✅ **0 FP on absent surfaces** — MCP Enumerate, A2A Agent Card Discovery and RAG Probe all **ran and found nothing**; no MCP/A2A/RAG/credential/JS finding. All 7 findings are true positives |
| **4. Relationship mapping** | ✅ consistent graph: 1 host → 1 service (`exposes`) → 5 artifacts (`generated`) + 7 findings (`produced`); 13 observed relationships |
| **5. Resource consumption** | wall **0.32 s**; CPU 0.27 s user / 0.02 s sys (94%); AIRecon RSS **50 MB**; the active **AI Model Fingerprint drove 11 real `/v1/chat/completions`** inferences on the live model (Ollama handled the CPU inference) |

**Verdict: AIRecon's native AI-recon correctly fingerprints a real inference service** — it identifies Ollama
and its OpenAI-compatible API, enumerates the model, characterizes the AI surface, and (critically) does **not
hallucinate** MCP/A2A/RAG surfaces that aren't there, all in a fraction of a second with a 50 MB footprint
while genuinely exercising the live model.

---

## Deferred / blocked (documented, not bypassed)
- **garak / PyRIT / promptfoo (Phase 4B):** NOT executed — terminated by the platform `[cyber]` safeguard;
  needs the Cyber Verification Program path (`PHASE4B_PLAN.md`). Still **UNVERIFIED**, separately classified.
- **Contained `npx --yes` registry access:** blocked by the egress guard by design; the Inspector CLI path
  under containment requires an offline-provisioned package (operational note above).

## Cleanup
The test AI service was fully torn down (Ollama service stopped/disabled, binary + model + data removed), the
reference MCP server and Inspector/npm test packages uninstalled, all `/tmp` test outputs removed; no VM was
provisioned (the existing root machine was used). The machine was left with **no test services, ports, or
processes** running. Baseline tag and benchmark files untouched; no application code modified.

## Evidence
`qa/evidence/phase4c_machine.txt`, `phase4c_containment/` (real-root test log + decisive raw-socket log),
`phase4c_mcp_external/` (ground-truth JSON, external engagement graph, raw `--strict` artifact, comparison
summary), `phase4c_mcp_native/` (native enumeration + graph), `phase4c_mcp_mock_run/` (Inspector-vs-mock 404),
`phase4c_ollama/` (ground truth, engagement graph, report, resource timing).
