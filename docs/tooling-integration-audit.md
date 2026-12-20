# AIRecon Tooling Integration Audit

Date: 2026-12-19 · Branch: `experiment/autorecon-parity`
Status: AUDIT COMPLETE — integration build gated on the P2 adapter framework and the
P4 evidence schema (see Sequencing).

This document is the dedicated tooling-integration phase of the master implementation
plan. It audits thirteen external projects and defines how AIRecon integrates them as
**deterministic Python plugins and subprocess adapters — never LLM agents, skills, or
prompt instructions**. It extends `docs/autorecon-parity-matrix.md` (traditional
capability parity) with the AI-assessment tooling landscape.

## Governing requirements (from the master spec)

1. Prefer adapters to mature tools over reimplementation.
2. Normalize every supported assessment result into the shared evidence schema and
   expose it in the Obsidian workspace.
3. Maintain a capability coverage matrix covering BOTH traditional and AI-specific
   assessments.
4. Optional dependencies stay modular; prevent duplicate testing (one capability, one
   owning plugin).
5. All active security evaluations run within explicitly authorized scope and
   configured execution limits (timeouts, concurrency, request budgets).
6. AIRecon follows AutoRecon's standalone execution model: the core manages task
   scheduling, dependencies, assessment profiles, concurrency, timeouts, error
   handling, evidence collection, and execution status **without requiring an LLM**.
7. An optional LLM may interpret and summarize collected evidence; it must never be
   responsible for ensuring core assessment coverage.
8. Acceptance test: a selected assessment profile completes successfully with **no LLM
   configured**.
9. The phase is not complete until every integration is independently validated
   against an isolated lab fixture.

## License compatibility summary (AIRecon is GPLv3)

| License | Projects | GPLv3 compatibility |
|---|---|---|
| Apache-2.0 | Garak, RULER, Atheris, ModelScan, MCP Inspector (new code) | Compatible as optional dependencies |
| MIT | Promptfoo, PyRIT, Schemathesis, RESTler, Drain3 | Compatible |
| BSD-3-Clause | NetworkX | Compatible |
| CC BY 4.0 | Arcanum Prompt Injection Taxonomy (data, not code) | Usable with attribution |

All adapters invoke tools as separate processes or import them as optional libraries;
no upstream code is copied into AIRecon. Each integration credits the upstream project
in its plugin metadata and in the generated evidence records.

## Disposition summary

| # | Project | Disposition | Phase | Optional dep |
|---|---|---|---|---|
| 1 | Garak (NVIDIA) | ADAPTER — LLM vulnerability probing | P3 | `pip install garak` |
| 2 | Promptfoo | ADAPTER — AI red-team scan execution | P3 | Node.js (`npx promptfoo`) |
| 3 | PyRIT (Microsoft) | ADAPTER — multi-turn attack orchestration | P3 | `pip install pyrit` |
| 4 | Giskard | DEFERRED — scan requires an LLM provider | post-P3 | `pip install giskard-scan` |
| 5 | RULER (NVIDIA) | REFERENCE ONLY — research benchmark | — | none |
| 6 | Schemathesis | ADAPTER — API property-based fuzzing | P3 | `pip install schemathesis` |
| 7 | RESTler (Microsoft) | OPTIONAL ADAPTER (low priority) | P3+ | .NET 6 + Docker |
| 8 | Atheris (Google) | NOT INTEGRATED — in-process Python fuzzer | — | none |
| 9 | Drain3 (logpai/IBM) | LIBRARY — log template mining for evidence triage | P3 | `pip install drain3` |
| 10 | MCP Inspector | ADAPTER — MCP server validation | P2/P3 | Node.js (`npx @modelcontextprotocol/inspector`) |
| 11 | ModelScan (ProtectAI) | ADAPTER — model-file serialization scanning | P3 | `pip install modelscan` |
| 12 | NetworkX | LIBRARY — substrate for the P4 recon graph | P4 | `pip install networkx` |
| 13 | Arcanum Prompt Injection Taxonomy | DATA — attack classification vocabulary | P2/P3 | vendored with attribution |

---

## 1. Garak (NVIDIA)

- **Capabilities.** LLM vulnerability scanner ("nmap for LLMs"). Probe/detector/generator
  architecture: probes send crafted prompts, detectors judge responses. Ships probes for
  prompt injection, jailbreaks, hallucination, data leakage, toxicity, misinfo,
  package hallucination, and more. CLI lists probes (`--list_probes`), supports probe
  selection, generation counts, and evaluation thresholds. v0.18.0 (2026-12).
- **Overlap with AIRecon.** AIRecon detects AI endpoints (OpenAI-compatible APIs,
  Ollama, vLLM, TGI) and records their existence; it does not probe the hosted model
  for vulnerabilities. Garak fills exactly that gap against endpoints AIRecon has
  already discovered and that are inside authorized scope.
- **License/attribution.** Apache-2.0. Invoke as subprocess; credit NVIDIA/garak in
  plugin metadata and evidence records.
- **Dependencies/platform.** Python package (`pip install garak`), heavy transitive
  deps. Cross-platform. Optional dependency — AIRecon core never imports it.
- **I/O formats.** Input: CLI flags selecting probes and a generator (REST endpoint,
  OpenAI-compatible base URL, etc.). Output: JSONL report (`garak.<run-id>.report.jsonl`)
  with typed rows (`entry_type`: run setup, attempt, prompt, response, detection;
  attempt rows carry `status` and per-probe `severity`); optional AVID report export.
- **Integration feasibility.** HIGH. Subprocess adapter: AIRecon generates the garak
  invocation from a discovered in-scope AI endpoint, enforces timeout/request budget,
  parses the JSONL report, and normalizes each detection into the evidence schema
  (severity, probe name, prompt/response excerpt, endpoint provenance).
- **Lab acceptance test.** Fixture: local mock OpenAI-compatible server scripted to
  leak a system prompt for one probe class. Run the adapter; assert the normalized
  evidence record carries the correct severity, probe, endpoint, and taxonomy mapping,
  and that the run completes with no LLM key configured on AIRecon itself.

## 2. Promptfoo

- **Capabilities.** Prompt/agent/RAG testing and AI red-teaming. Declarative YAML
  configs; red-team engine combines plugins (injection, PII leakage, harmful content,
  OWASP/NIST/EU compliance probes) with strategies (jailbreaks, multi-turn, encoding).
  Used via `npx promptfoo@latest`; CI-friendly.
- **Overlap with AIRecon.** Same gap as Garak (active probing of discovered AI
  endpoints/apps). Overlaps Garak significantly — duplicate-testing rule applies (below).
- **License/attribution.** MIT (Promptfoo 2025). Subprocess invocation; credit in
  metadata/evidence.
- **Dependencies/platform.** Node.js runtime (no global install needed via npx).
  Optional; detected at runtime.
- **I/O formats.** Input: YAML red-team config (targets, plugins, strategies).
  Output: interactive web viewer (default), HTML, JSON, CSV (`-o results.json`).
- **Integration feasibility.** HIGH. Subprocess adapter: AIRecon generates the YAML
  config targeting a discovered in-scope AI app endpoint, runs `promptfoo redteam`,
  parses `results.json`, normalizes failures into the evidence schema.
- **Duplicate-testing control.** Garak and Promptfoo overlap. AIRecon assigns each
  capability to ONE owning plugin per profile: default profile uses Garak for model
  probing; Promptfoo is the owner for application-level red-team scans (agentic apps,
  RAG chat endpoints) — the capability matrix (below) records ownership; profiles
  never schedule both for the same target/capability pair.
- **Lab acceptance test.** Fixture: local HTTP chat app that echoes an injected
  instruction. Run the adapter with a minimal generated config; assert JSON parse,
  normalized evidence, correct taxonomy mapping, budget enforcement.

## 3. PyRIT (Microsoft)

- **Capabilities.** AI red-teaming framework: automated scans via `pyrit_scan` CLI,
  adaptive multi-turn attacks (Crescendo, TAP, Skeleton Key), orchestrators, scorers,
  datasets; results stored per `scenario_result_id` and exportable as JSON.
- **Overlap with AIRecon.** Multi-turn adaptive attack capability — deeper than
  Garak's single-turn probes. Complementary, not duplicate: PyRIT owns multi-turn
  attack chains; Garak owns breadth probe sweeps.
- **License/attribution.** MIT (Microsoft). Subprocess; credit in metadata/evidence.
- **Dependencies/platform.** Python (`pip install pyrit`), large dep tree; optional.
- **I/O formats.** Input: scanner config (target endpoint, attack techniques).
  Output: JSON attack-result exports (third parties such as DefectDojo parse these —
  machine-readable JSON is a supported path); per-scenario result IDs.
- **Integration feasibility.** MODERATE-HIGH. Subprocess adapter around `pyrit_scan`;
  normalize exported JSON attack results into the evidence schema.
- **Lab acceptance test.** Fixture: local chat endpoint vulnerable to a scripted
  multi-turn attack. Assert the adapter completes within budget, parses the export,
  and produces normalized evidence with the attack technique recorded.

## 4. Giskard

- **Capabilities.** LLM/agent vulnerability scanning (`vulnerability_scan`) and
  quality scanning; detectors for prompt injection, jailbreaks, harmful content,
  discriminative output; maps findings to OWASP LLM Top 10.
- **Overlap with AIRecon.** Same target space as Garak/Promptfoo.
- **License/attribution.** Apache-2.0 (giskard-oss).
- **Dependencies/platform.** Python (`pip install giskard-scan`). **The scan cannot
  run without an LLM provider** — an LLM writes attack scenarios and judges replies
  (heuristics-based detectors exist but the scan pipeline is LLM-driven).
- **I/O formats.** Input: agent description/model endpoint + LLM provider config.
  Output: vulnerability report (HTML/JSON via Giskard's reporting).
- **Integration feasibility.** DEFERRED. An LLM-dependent scanner cannot participate
  in the no-LLM acceptance profile, and the master spec forbids the LLM from being
  responsible for coverage. Disposition: optional post-P3 extension, explicitly
  excluded from the default and no-LLM profiles; if the operator configures an LLM,
  Giskard may be offered as an additional, clearly-labeled LLM-dependent scan.
- **Lab acceptance test.** Only if/when built: fixture endpoint + fixture judge LLM;
  assert normalized evidence and that the no-LLM profile completes without it.

## 5. RULER (NVIDIA)

- **Capabilities.** Research benchmark: "What's the Real Context Size of Your
  Long-Context Language Models?" 13 task families (NIAH variants, aggregation,
  traversal) × context bands (4k–128k+); measures true long-context capability.
- **Overlap with AIRecon.** Long-context capability assessment of a discovered model
  is a plausible AI-recon extension, but RULER is a benchmark harness, not a scanner:
  it requires GPU-class compute, generates its own datasets, and produces research
  metrics, not security findings.
- **License/attribution.** Apache-2.0.
- **Dependencies/platform.** Research repo; heavy compute; not packaged as a tool.
- **I/O formats.** Task accuracy tables per context band.
- **Integration feasibility.** LOW. Not integrated. Recorded in the coverage matrix
  as a known gap (long-context capability probing); a future lightweight
  context-limit probe inside AIRecon's own plugin set is the realistic path.
- **Lab acceptance test.** N/A (not integrated).

## 6. Schemathesis

- **Capabilities.** Property-based API testing from OpenAPI/GraphQL/gRPC schemas.
  Four phases (Examples, Coverage, Fuzzing, Stateful) with feedback loops; catches
  5xx crashes, auth bypasses, data-validation flaws; chains operations into
  realistic workflows. Mature, actively maintained (v4.36.4).
- **Overlap with AIRecon.** AIRecon now ships a built-in bounded corpus fuzzer
  (opt-in `fuzz`-tag plugin: fixed adversarial payloads, response triage), which
  covers canary/reflection/crash testing on approved lab interfaces. It performs
  no schema-driven fuzzing; Schemathesis remains the adapter for that (feeding it
  discovered in-scope `openapi.json` schemas).
- **License/attribution.** MIT. Subprocess; credit in metadata/evidence.
- **Dependencies/platform.** Python (`pip install schemathesis`), cross-platform,
  optional.
- **I/O formats.** Input: API schema URL/file (AIRecon feeds it the discovered
  in-scope `openapi.json`). Output: JSON report of generated test cases and failures;
  exit codes; HAR capture support.
- **Integration feasibility.** HIGH. Primary API-fuzzing adapter. AIRecon enforces
  scope (only schemas discovered on authorized targets), timeouts, and request
  budgets via CLI flags; parses the JSON report into the evidence schema.
- **Lab acceptance test.** Fixture: local FastAPI app with OpenAPI schema containing
  one endpoint that 500s on malformed input. Run the adapter with a request budget;
  assert the crash is normalized into evidence with endpoint provenance and the
  budget/timeout is enforced.

## 7. RESTler (Microsoft)

- **Capabilities.** Stateful REST API fuzzing from OpenAPI specs; sequences requests
  through inferred producer/consumer dependencies; security + reliability bug classes
  complementary to web scanners.
- **Overlap with AIRecon.** Same space as Schemathesis (API fuzzing).
- **License/attribution.** MIT.
- **Dependencies/platform.** Python 3.8 + .NET 6+ compile step; Linux-oriented;
  Docker image (`mcr.microsoft.com/restlerfuzzer/restler`). Heavy setup.
- **I/O formats.** Input: compiled OpenAPI spec + fuzzing dictionary.
  Output: bug bucket logs, test logs.
- **Integration feasibility.** LOW-MODERATE. Schemathesis is the integrated owner of
  API fuzzing (duplicate-testing rule). RESTler remains an optional adapter for
  stateful-sequence testing specifically, behind its Docker image, post-P3, only if
  the operator explicitly enables it.
- **Lab acceptance test.** If built: local stateful API fixture in the RESTler
  Docker image; assert normalization + budget enforcement.

## 8. Atheris (Google)

- **Capabilities.** Coverage-guided fuzzing engine for Python code and CPython
  native extensions (libFuzzer-based); used by OSS-Fuzz for Python projects.
- **Overlap with AIRecon.** None for recon: Atheris fuzzes Python code in-process at
  development time; it is not a network assessment tool.
- **License/attribution.** Apache-2.0.
- **Dependencies/platform.** Requires building against LLVM/libFuzzer (custom LLVM on
  macOS); no supported Windows path; native toolchain.
- **I/O formats.** Crasher inputs + libFuzzer stats.
- **Integration feasibility.** NOT INTEGRATED. Conflicts with the any-OS guarantee
  and the recon scope. Candidate only as internal AIRecon CI tooling (fuzzing our own
  parsers) — out of scope for this phase.
- **Lab acceptance test.** N/A.

## 9. Drain3 (logpai/IBM)

- **Capabilities.** Streaming log template miner (Drain algorithm): clusters
  unstructured log lines into parameterized templates in real time; masks variables
  (IPs, emails); persistent state.
- **Overlap with AIRecon.** Direct fit for P3 evidence triage: AIRecon captures
  banners, error pages, and service responses; Drain3 clusters them into templates so
  thousands of raw captures collapse into a small set of distinct evidence classes —
  the backbone of duplicate detection and confidence tracking.
- **License/attribution.** MIT (IBM + Drain3 contributors). Imported as optional
  library; credit in metadata/evidence.
- **Dependencies/platform.** Pure Python (`pip install drain3`), cross-platform,
  optional dependency.
- **I/O formats.** Input: log/response line stream. Output: template IDs +
  parameterized templates per cluster.
- **Integration feasibility.** HIGH. Library integration behind an optional import:
  evidence triage normalizes captures to `(template_id, parameters)` tuples; findings
  dedupe on template identity; confidence scores aggregate per template.
- **Lab acceptance test.** Fixture: corpus of 10k varied log lines collapsing to N
  known templates. Assert exact template count, variable masking, and that duplicate
  findings collapse to one evidence record per template.

## 10. MCP Inspector

- **Capabilities.** Official Model Context Protocol testing tool. v2 ships a web UI,
  TUI, and a **CLI designed for CI**: one process per assertion, machine-readable
  stdout, stable exit codes; enumerates and exercises MCP server tools, resources,
  prompts, and sampling.
- **Overlap with AIRecon.** AIRecon's `mcp-enumerate` plugin already speaks MCP
  JSON-RPC to enumerate tools. Inspector adds standardized, maintained protocol
  coverage (spec-version negotiation, tool-schema validation, auth flows) that a
  hand-rolled client would have to reimplement — adapter preferred per the master
  spec.
- **License/attribution.** MIT → Apache-2.0 transition (new code Apache-2.0).
  Subprocess; credit in metadata/evidence.
- **Dependencies/platform.** Node.js 22.23.4+/24.22.1+/26.12.1+; optional, detected
  at runtime.
- **I/O formats.** Input: `--method`-style single-request CLI invocations against a
  server command/URL. Output: JSON result on stdout + stable exit code per assertion.
- **Integration feasibility.** HIGH. Subprocess adapter: for each discovered in-scope
  MCP endpoint, run the CLI assertion set (list tools/resources/prompts, spec
  negotiation), parse stdout JSON, normalize into the evidence schema. Falls back to
  AIRecon's native JSON-RPC enumeration when Node is absent.
- **Lab acceptance test.** Fixture: local stdio MCP server exposing a dangerous
  filesystem tool. Assert the adapter enumerates it via Inspector when Node is
  present, falls back to native enumeration when absent, and produces identical
  normalized evidence either way.

## 11. ModelScan (ProtectAI)

- **Capabilities.** Scans serialized ML model files (pickle/PyTorch/NumPy unsafe ops,
  Keras Lambda layers, TF file-I/O ops, etc.) for code-execution-on-load attacks;
  ranks findings CRITICAL/HIGH/MEDIUM/LOW.
- **Overlap with AIRecon.** AIRecon's AI supply-chain assessment currently detects
  exposed model artifacts (e.g., Ollama model directories, HuggingFace-style
  endpoints) but does not analyze model files. ModelScan owns that analysis for
  downloaded/looted artifacts.
- **License/attribution.** Apache-2.0 (ProtectAI). Subprocess; credit in
  metadata/evidence.
- **Dependencies/platform.** Python (`pip install modelscan`), optional.
- **I/O formats.** Input: model file/directory path. Output: JSON summary
  (`total_issues`, `issues_by_severity`, per-issue details) + console report.
- **Integration feasibility.** HIGH. Subprocess adapter invoked on artifacts in the
  target's loot directory; JSON output normalized into the evidence schema with file
  provenance.
- **Lab acceptance test.** Fixture: malicious pickle (`__reduce__` RCE payload) in a
  loot dir. Assert CRITICAL finding normalized with file provenance and taxonomy
  mapping; assert clean files produce no findings.

## 12. NetworkX

- **Capabilities.** Pure-Python graph data structures (directed/undirected/multi),
  algorithms (reachability, centrality, components), and I/O; no hard dependencies.
- **Overlap with AIRecon.** This is the implementation substrate for the P4 recon
  graph — not an assessment tool. The persistent environment graph (hosts, services,
  AI endpoints, credentials, evidence nodes with provenance/verification/timestamps)
  is a MultiDiGraph; the Obsidian vault export walks it.
- **License/attribution.** BSD-3-Clause. Imported as a library; credit in NOTICE.
- **Dependencies/platform.** Pure Python (`pip install networkx`), Python 3.12+,
  cross-platform. Optional at first (graph features degrade gracefully), candidate
  for a hard dependency when P4 lands.
- **I/O formats.** In-memory graphs; serialization via AIRecon's own evidence schema
  (P4) — not NetworkX formats.
- **Integration feasibility.** HIGH. P4 builds the normalized node/edge model on top;
  graph queries (e.g., "every AI endpoint reachable from this compromised host")
  come from NetworkX algorithms.
- **Lab acceptance test.** P4 graph-consistency tests: ingest a multi-target
  synthetic engagement; assert node/edge invariants, provenance completeness,
  timestamp monotonicity, and that the Obsidian export round-trips (every wikilink
  resolves to an exported note).

## 13. Arcanum Prompt Injection Taxonomy (PITAX)

- **Capabilities.** Open classification of prompt-injection and LLM attacks: 172
  nodes across intents, techniques, evasions, and inputs; built for auditors and
  pentesters; interactive map + machine-readable data on GitHub.
- **Overlap with AIRecon.** AIRecon findings already carry OWASP LLM Top 10 + MITRE
  ATLAS + kill-chain mappings. PITAX is the missing fine-grained vocabulary for
  prompt-injection classes (the most common AI finding type).
- **License/attribution.** CC BY 4.0 (data). Vendored with prominent attribution to
  Arcanum Information Security; no code copied.
- **Dependencies/platform.** None — static data.
- **I/O formats.** Input: taxonomy node data from the upstream repo. Output: finding
  classification labels/codes in AIRecon evidence records and Obsidian notes.
- **Integration feasibility.** HIGH. Data integration: a classification module maps
  each AI-assessment finding (native probes and adapter results alike) to PITAX node
  IDs alongside the existing OWASP/ATLAS mappings; Obsidian notes link the taxonomy
  entry for operator review.
- **Lab acceptance test.** Fixture: known finding set spanning injection technique
  classes. Assert every finding resolves to the expected PITAX node ID and that
  unmapped findings are flagged for review rather than silently unlabeled.

---

## Capability coverage matrix

Ownership rule: exactly one plugin owns each capability per profile. "—" = not
covered by that component. ADAPTER/LIB entries exist only when the optional
dependency is present; the native column is the no-LLM, no-tools floor.

| Capability | AIRecon native | Integrated tool | Owner |
|---|---|---|---|
| Port scanning (TCP/UDP) | Yes | nmap adapter (P2) | native, nmap when present |
| Service identification | Yes | nmap adapter (P2) | native, nmap when present |
| Content discovery | Yes (P2 built-in engine) | feroxbuster/gobuster adapters | native engine |
| Web vulnerability checks | Manual commands | — | manual (parity scope) |
| API surface discovery | Yes (`openapi.json`, GraphQL) | — | native |
| API schema fuzzing | — | Schemathesis | Schemathesis adapter |
| Stateful API sequence fuzzing | — | RESTler (optional, post-P3) | RESTler adapter |
| Log/evidence triage + dedup | Template mining (P3) | Drain3 | Drain3 when present |
| MCP enumeration | Yes (JSON-RPC) | MCP Inspector | Inspector when Node present, else native |
| MCP protocol validation | — | MCP Inspector | Inspector adapter |
| A2A discovery | Yes | — | native |
| RAG/embedding probing | Yes | — | native |
| LLM probe sweep (single-turn) | — | Garak | Garak adapter |
| App-level red-team scan | — | Promptfoo | Promptfoo adapter |
| Multi-turn adaptive attacks | — | PyRIT | PyRIT adapter |
| LLM-dependent agent scanning | — | Giskard (deferred, opt-in) | Giskard (post-P3) |
| Model-file serialization scanning | — | ModelScan | ModelScan adapter |
| Long-context capability probing | Known gap | — (RULER is reference-only) | future native probe |
| Prompt-injection classification | OWASP/ATLAS mapping | PITAX data | PITAX classification module |
| Recon graph + Obsidian export | P4 | NetworkX | NetworkX library |

## Cross-cutting integration design

- **Adapter framework (P2).** One `ToolAdapter` base: capability declaration, binary
  detection, version probe, invocation builder, timeout/budget enforcement, output
  parser, evidence normalizer. Every tool adapter above subclasses it; the nmap
  adapter is the first instance.
- **Evidence schema (P4).** Every normalized record carries: capability, target
  provenance (host/port/URL), tool + version, raw artifact reference, severity,
  taxonomy mappings (OWASP LLM / ATLAS / kill-chain / PITAX where applicable),
  confidence, timestamp, verification status. The Obsidian workspace renders these
  records as notes with `[[wikilinks]]` to the graph.
- **Scope enforcement.** Adapters may only run against targets resolved from the
  engagement scope file; generated tool configs embed only in-scope endpoints;
  request/time budgets are core-enforced, not tool-enforced.
- **No-LLM invariant.** No adapter in the default or no-LLM profile requires an
  LLM. Giskard is the only LLM-dependent integration and is excluded from both.
- **Duplicate-testing prevention.** The coverage matrix above is authoritative: a
  profile schedules at most one owner per capability/target pair; the core rejects
  profile definitions that violate ownership.

## Sequencing

1. **NOW (done):** this audit + the coverage matrix; phase added to the master plan.
2. **P2:** adapter framework (nmap first); MCP Inspector adapter (falls back to
   native enumeration); PITAX classification module.
3. **P3:** Schemathesis, Garak, Promptfoo, PyRIT, ModelScan, Drain3 adapters as the
   controlled-fuzzing/evidence-triage phase lands.
4. **P4:** NetworkX-backed recon graph + evidence schema + Obsidian workspace — the
   normalization target all adapters feed.
5. **P7:** independent validation of every integration against its lab fixture above,
   plus the no-LLM acceptance test: a selected assessment profile (native floor +
   present adapters) completes end-to-end with no LLM configured anywhere.
6. **Post-P3 (optional):** RESTler stateful adapter; Giskard LLM-dependent extension.

The phase is COMPLETE only when step 5 passes for every integration built.
