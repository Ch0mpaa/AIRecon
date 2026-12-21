# AIRecon (native) vs upstream AutoRecon — Comparative Functional Benchmark

**AIRecon commit:** `19fade6` (native profile, external adapters OFF). **AutoRecon:** Tib3rius AutoRecon
**v2.0.36** (`git+https://github.com/Tib3rius/AutoRecon.git`, own venv). **Rig:** the Kali lab rig, Python
3.14.10 for both. **No AIRecon application code modified** — fixtures/docs/harness only. Loopback only; no
real external host contacted.

**Preserved baseline:** before this work, the Phase-3-accepted native baseline was tagged
`qa-native-core-accepted` → commit `588158b` (pushed); `benchmarks/benchmark.py` and `baseline-full.json`
untouched; `qa/PHASE3_ACCEPTANCE.md` is the frozen reference.

**Headline:** on an identical controlled target with known ground truth, **AIRecon identified 3/3 services and
detected 12/12 AI surfaces in 2.9 s with zero false positives**; **AutoRecon identified the two standard-port
services, mislabeled the AI service on the non-standard port (`sun-answerbook?`) and never HTTP-enumerated it,
is not AI-aware, and did not complete in ~30 min** (feroxbuster recursive content-discovery on the mock).
AutoRecon remains stronger for *traditional* service depth (nmap NSE, nikto, content discovery) on the ports
it does enumerate. The two tools are complementary; AIRecon's AI-surface enumeration is an **additive**
capability AutoRecon is not designed for.

---

## Tool availability (identical for both — same rig)

Present: `nmap, curl, gobuster, feroxbuster, nikto, whatweb, enum4linux, smbclient, onesixtyone, snmpwalk,
sslscan, dnsrecon`. Absent: `oscanner, tnscmd10g` (forced AutoRecon to need `--ignore-plugin-checks`),
`wkhtmltopdf` (report screenshots). Both tools ran **non-root** (AIRecon's external tools are then
containment-gated and skipped; AutoRecon's nmap ran in unprivileged connect mode).

## Fixture & ground truth (authorized, isolated, loopback only)

`qa/evidence/bench_fixture.py` binds three real services on fixed loopback ports of `127.0.0.1`:

| Port | Service (ground truth) | Content |
|------|------------------------|---------|
| tcp/2222 | **ssh** | banner `SSH-2.0-OpenSSH_9.6p1 Debian-benchmark` |
| tcp/8080 | **http** (plain control) | "It works!" page, nginx/1.24.0, robots.txt — **no AI surfaces** |
| tcp/8888 | **http** (full AI mock) | every AI surface: AI headers, JS config, /api/health secret, Ollama, MCP, A2A card, OpenAI-compatible chat, embeddings, RAG — the 12 `REQUIRED_FINDINGS` |

No other open ports. The plain 8080 host is the **specificity control** (must yield 0 AI findings). AI
ground truth = the 12 surfaces documented in `tests/mock_server.py` / `tests/test_e2e.py`.

## Commands

```
# AIRecon (native; adapters excluded) — 127.0.0.1, known ports
./.qa-venv/bin/python -m airecon 127.0.0.1 --force-services "2222:ssh,8080:http,8888:http" \
    -o <out> --exclude-tags ai-redteam,fuzz,model-scan,mcp-audit
# AutoRecon (default service scans) — same target & ports, via a PTY (script), ignore absent oracle plugins
autorecon 127.0.0.1 -p 2222,8080,8888 --single-target --ignore-plugin-checks -o <out>
```
Fairness note on identification: AIRecon was given service types via `--force-services`, but its **own**
identifier (`_identify_service`, no hints) independently resolves all three correctly — including
`8888 -> http` — so this is not an unfair advantage (evidence below). AutoRecon identifies via `nmap -sV`.

---

## Comparative metrics (AIRecon native vs AutoRecon)

| Metric | AIRecon (native) | AutoRecon v2.0.36 |
|--------|------------------|-------------------|
| **Services identified (accuracy)** | **3/3 correct** (2222 ssh, 8080 http, 8888 http) | **2/3 correct type**: 2222 `ssh`✓, 8080 `http-proxy`✓; **8888 `sun-answerbook?`✗** (nmap -sV port heuristic; version detection failed) |
| **AI ground-truth surfaces (12 on 8888)** | **12/12 detected (FN=0)** + further true-positive JS/API findings | **0/12** — not AI-aware *and* never recognized 8888 as HTTP, so ran no enumeration on it |
| **False positives** | **0** — plain 8080 → 0 AI findings (specificity holds); all 37 findings map to real surfaces; no phantom port/service | **0 fabricated findings**, but **1 service misidentification** (8888 → sun-answerbook) causing total non-coverage of that host |
| **Coverage of ground truth** | services 3/3; full HTTP+AI enumeration on both http ports; **ssh identified but ssh-depth skipped** (external tools containment-gated as non-root) | services 2/3 typed; **full enumeration on 8080** (nmap NSE, nikto, whatweb, feroxbuster) + **ssh NSE on 2222**; **8888 not enumerated** |
| **AI-surface coverage (additive)** | **complete** (12/12 + JS/API extras) | **n/a by design** (AutoRecon is not AI-aware) — framed as AIRecon's additive capability, not an AutoRecon miss |
| **Execution time** | **2.9 s** (wall; native, nmap gated off by non-root) | **>30 min (1804 s), DID NOT COMPLETE** (killed) — feroxbuster recursive dirbusting + nikto on the permissive mock; nmap+8080 enumeration alone dominated |
| **Evidence completeness** | **structured engagement graph**: 1 host / 3 services / 13 artifacts / **37 findings** / **54 relationships** (all observed) / **32 triage issues** / workflow DAG / **60-note Obsidian vault** w/ resolving backlinks / per-target `report.md` with OWASP-LLM + MITRE-ATLAS + kill-chain mapping; honest coverage+gap accounting | **raw per-service files**: nmap/nikto/whatweb/feroxbuster `.txt`/`.xml`, `_commands.log`, `_patterns.log` (regex extractions), `report/notes.txt` (service list) + empty `proof.txt`/`local.txt` templates. No structured finding graph, severity, triage, or framework mapping — operator synthesizes |
| **Usability** | one structured report + queryable entity graph + navigable vault; severity + framework mapping + follow-up `curl` commands; recon-only disclaimer; honest gaps. Minor quirk: ssh service URL templated as `http://`. Fast/deterministic/automation-friendly | familiar per-service file layout; rich raw tool output ideal for manual review; `_manual_commands.txt` (14 suggested follow-ups). Operator must read many files and synthesize; no severity/framework rollup; **requires a TTY** (crashes via `termios` in headless automation) and needed `--ignore-plugin-checks` |

### Per-port detail (evidence)
- **2222/ssh:** AIRecon identifies `ssh` (own probe) but skips Nmap-SSH (external tools disabled, non-root) →
  service identified, no ssh-specific findings. AutoRecon runs `nmap -sV` ssh scripts → banner + ssh NSE
  output. *AutoRecon deeper here (traditional-service NSE).*
- **8080/http (plain control):** AIRecon → 5 findings, **0 AI** (server banner, title "It works!", missing
  security headers, robots.txt). AutoRecon → nginx banner (whatweb), robots.txt, 4 missing-header notes
  (nikto), 7 feroxbuster path hits. *Comparable generic-HTTP hygiene; AutoRecon adds dir-busting depth.*
- **8888/http (AI mock):** AIRecon → **28 findings (24 AI-surface)**, all 12 ground-truth surfaces. AutoRecon
  → **nothing** (mislabeled `sun-answerbook?`, no HTTP enumeration). *AIRecon's decisive advantage.*

### AIRecon's own identification is not dependent on `--force-services` (verified)
```
port 2222 -> AIRecon identifies: (2222, 'ssh')
port 8080 -> AIRecon identifies: (8080, 'http')
port 8888 -> AIRecon identifies: (8888, 'http')   # AutoRecon's nmap -sV called this sun-answerbook?
```
Raw evidence: `qa/evidence/bench_airecon/` (engagement graph, report, stdout), `qa/evidence/bench_autorecon/`
(scans tree, report_notes.txt, version, stdout, time), `qa/evidence/bench_fixture.py`.

---

## External-tool adapter integration — SEPARATE profile, UNVERIFIED (D-04)

The six external-tool adapters (**garak, promptfoo, pyrit, modelscan, schemathesis, mcp-inspector**) were
**excluded from this comparison** (native profile, `--exclude-tags ai-redteam,fuzz,model-scan,mcp-audit`;
confirmed 0 adapters in `execution.jsonl`). They remain **UNVERIFIED** — the real tools are absent on the rig,
so their integration is fixture-only and is **not** folded into any "verified"/accepted result. They are a
distinct, still-open validation track (see `PHASE3_ACCEPTANCE.md`), independent of this native vs AutoRecon
benchmark.

## Limitations (honest)

1. **AI comparison is apples-to-oranges by design:** AutoRecon is not AI-aware; AIRecon's 12/12 vs 0/12 is an
   *additive capability*, not an AutoRecon defect. The genuine AutoRecon issue is narrower: nmap -sV
   mislabeled HTTP-on-8888 as `sun-answerbook?`, so it enumerated nothing there.
2. **Mock vs real host:** `MockAIServer` answers 200 to many paths, which **inflated feroxbuster recursion**
   and AutoRecon's runtime beyond what a real host might show; conversely it exhibits AI surfaces more fully
   than a partial real target. The runtime gap (2.9 s vs >30 min) is therefore directional, not a precise
   real-world ratio.
3. **Privilege / tool gating:** both ran non-root. AIRecon's traditional-service depth (nmap NSE on ssh/http)
   is **containment-gated off** as non-root, so "AIRecon native, non-root" = HTTP/AI-focused; a root run would
   add its nmap plugins (inside OS containment). AutoRecon's nmap ran unprivileged (connect mode).
4. **Harness friction (recorded, not scored against AutoRecon's recon quality):** AutoRecon required
   `--ignore-plugin-checks` (oscanner/tnscmd10g absent) and a PTY (`script`) to run headless (it calls
   `termios.tcgetattr`). AIRecon runs cleanly headless.
5. **Identification fairness:** AIRecon was handed service types via `--force-services`; mitigated by showing
   its own identifier resolves all three (incl. 8888→http) unaided.
6. **Fixture realism:** a single loopback host with 3 services under-represents a multi-host engagement
   (routing, auth, large port ranges); neither tool's multi-target/budget behavior is stressed here.

## Bottom line

For **AI attack-surface recon** AIRecon is categorically ahead (12/12 vs 0/12, and it even identifies the AI
service AutoRecon's nmap mislabels) with a structured, framework-mapped, internally-consistent engagement
graph produced in seconds and zero false positives. For **traditional service depth** (NSE scripts, nikto,
content discovery) AutoRecon is richer on the ports it enumerates. They are complementary; AIRecon delivers
its claimed AutoRecon-style plugin model **plus** the AI-surface extension, validated here against known
ground truth. External-tool adapter integration (D-04) stays separately classified **UNVERIFIED**.
