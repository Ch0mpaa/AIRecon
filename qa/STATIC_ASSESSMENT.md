# AIRecon — Independent Static Security & Code-Quality Assessment

**Subject:** `Ch0mpaa/AIRecon` @ commit `029a3e1` (branch `remediation/audit-d01-d03`; package `airecon/`, ~9.4k LOC).
**Rig:** Kali lab rig, Python 3.14.10, isolated `.static-venv`. **No application code modified.**
**Scope:** this is a **standalone** static assessment, deliberately kept **separate** from the functional remediation retest (`REMEDIATION_RETEST.md`) and the Phase-2 functional audit. Tool output is advisory; each finding is triaged for real-world risk in context.

**Tools & versions:** Semgrep 1.190.0 · Bandit 1.9.4 · Gitleaks 8.30.1 · pip-audit 2.10.1 · Ruff 0.17.8 · Pyright 1.1.414 · Radon 6.0.1.

---

## Headline

No **exploitable** security defect was surfaced by static analysis. Dependencies are clean (pip-audit: 0 CVEs). The security scanners (Semgrep + Bandit) converge on exactly **two real items**, both low real-risk and both trivially fixable: SHA-1 used as a non-security content hash (×3) and stdlib XML parsing of nmap output (×1 — the one worth fixing with `defusedxml`). Gitleaks' 2 "secrets" are intentional **test fixtures**. The large Ruff count (270) and the `engine.py` complexity hotspot are **code-quality**, not security, and echo findings already in the functional audit (broad-except style; `engine.py` size/complexity).

| Tool | Result | Real-risk read |
|------|--------|----------------|
| **pip-audit** | **0 known vulnerabilities** in the resolved dependency set | ✅ clean |
| **Semgrep** (201 rules) | **4 findings** (3× SHA1, 1× defusedxml) | low; 1 worth fixing |
| **Bandit** | **3 High, 1 Medium, 67 Low** | High = the same SHA1 (false-positive-in-context); Low = broad-except style |
| **Gitleaks** (42 commits) | **2 findings** | ✅ both are test fixtures, not real secrets |
| **Ruff** | **270 lint findings** (20 auto-fixable) | code quality; ~210 are the deliberate blind-except/try-pass style |
| **Pyright** | **42 errors, 0 warnings** | mostly optional-dep (`drain3`) + `client=None` typing noise; no type-checking discipline |
| **Radon** | avg complexity **B (5.59)**; `engine.py` MI grade **C** | maintainability hotspot in `engine.py` |

---

## Security findings (triaged)

### S-1 — SHA-1 used for identifier/dedup hashing  (Bandit B324 ×3 "High" · Semgrep sha1 ×3) · **LOW real-risk**
- **Where:** `airecon/evidence.py:47` (`finding_key`), `airecon/observations.py:129` (`obs-` id), `airecon/workflow.py:42` (workflow digest).
- **Context:** SHA-1 is used purely to derive short, stable, deterministic IDs/dedup keys from non-secret content (`address|plugin|title|service`, etc.) — **not** as a cryptographic signature or for security authentication. Collision-resistance is not a security property here; a crafted collision would at worst merge two evidence entities, with no trust/authz consequence. The scanners rate it "High" by rule, but the real risk is **low**.
- **Fix (cheap, removes the flag):** pass `usedforsecurity=False` to `hashlib.sha1(...)`, or switch to `hashlib.sha256(...)[:12]` (Semgrep offers this autofix). Changing the algorithm changes existing IDs, so do it as a deliberate one-time migration or keep SHA-1 with `usedforsecurity=False`.
- **Acceptance:** Bandit/Semgrep report 0 SHA1 findings; entity-ID round-trip tests still pass.

### S-2 — stdlib XML parse of nmap output (XXE class)  (Bandit B314 "Medium" · Semgrep use-defused-xml) · **LOW–MEDIUM**
- **Where:** `airecon/nmap_refine.py:58` (`xml.etree.ElementTree.fromstring` on nmap's `-oX` output).
- **Context:** the XML is produced by the operator's own `nmap`, but its content is partly attacker-influenced (service banners/scripts from the scanned target can land in the XML). `xml.etree` is vulnerable to XXE / entity-expansion. Real risk is bounded (nmap sanitizes much, and parsing runs on the operator host), but this is the **one genuinely worth fixing**.
- **Fix:** use `defusedxml.ElementTree.fromstring`, or call `defusedxml.defuse_stdlib()` once at startup. Adds a dependency (`defusedxml`).
- **Acceptance:** Bandit/Semgrep report 0 XML findings; nmap-refine tests still pass.

### S-3 — Gitleaks: 2 secrets in history — both **test fixtures** (FALSE POSITIVE) · **INFO**
- **Where:** `tests/mock_server.py:46` and `tests/test_core.py:95` (`generic-api-key`). These are the mock AI target's **intentional fake "leaked" key** and a test token — fixtures that exercise AIRecon's own secret-detection. No real credential is committed.
- **Action (optional hygiene):** add a `.gitleaksignore` (by fingerprint) or an allowlist path for `tests/` so a CI secret-scan runs clean without masking real leaks elsewhere.
- **Acceptance:** Gitleaks reports 0 unignored findings; the two fixtures are explicitly allowlisted.

### Accepted-by-design (not a finding)
- **`httpx.AsyncClient(verify=False)`** (TLS verification disabled) — intentional for recon against self-signed/lab targets; standard for this tool class. Not flagged by the rule packs; noted for completeness. If ever hardened, make it a config toggle.

---

## Code-quality findings

### Q-1 — Ruff: 270 lint findings · **LOW (quality)**
Dominated by the project's deliberate best-effort probing style:
- `BLE001` blind `except Exception/BaseException` ×146, `S110` try-except-pass ×51, `S112` try-except-continue ×13 → ~210 of 270. This is the same observability concern raised functionally (silent exception swallowing; cf. Phase-2 audit "broad excepts"). Not a bug, but it hides failures.
- Remainder: `I001` unsorted imports ×15, `UP031` printf-format ×11, plus single `F401` unused import, `F841` unused variable, `F541` empty f-string, etc. **20 are auto-fixable** (`ruff check --fix`).
- **Recommendation:** auto-fix the 20 trivials; add a `# noqa`/narrowed-exception policy or at least log-on-swallow for the broad-except sites (ties to the functional D-07/observability item).

### Q-2 — Radon: `engine.py` is the complexity/maintainability hotspot · **LOW (quality)**
- Maintainability Index: `engine.py` = **C (6.87)** — the only file below grade B; everything else A (mcp-inspector.py B).
- Cyclomatic complexity (avg **B/5.59**): F-grade blocks — `Engine._recon_target` (51), `HttpEnum.run` (65), `AIJSConfigMining.run` (51), `MCPInspectorValidation._normalize` (48); E-grade — `AIHealthEndpoints.run` (35), `MCPEnumerate.run` (33), `ApiSurfaceScan.run` (32).
- **Recommendation:** decompose `_recon_target` and the largest plugin `run()`/parse methods; these are the natural refactor targets and the highest regression-risk surfaces.

### Q-3 — Pyright: 42 errors, 0 warnings · **LOW (quality)**
- Largely non-bugs: optional dependency `drain3` not installed (`templating.py:73` + downstream `add_message` on the `Literal[True]` fallback flag), and `Service.client` typed `None` at init so `.get/.post` access is flagged. Indicates **no type-checking in CI** and missing optional-dep typing guards rather than real defects.
- **Recommendation:** type `Service.client: httpx.AsyncClient | None` and guard; make `drain3` a typed optional; run pyright (basic) in CI to hold the line.

---

## Cross-tool convergence & relation to the functional audit
- **Security scanners agree:** Semgrep's 4 findings ⊆ Bandit's High/Medium set — the 3 SHA-1 + 1 XML. No divergence; high confidence the real static-security surface is exactly S-1/S-2.
- **Consistent with the functional audit:** the broad-except volume (Ruff BLE001/S110) is the static echo of the functional "silent exception swallowing" observation; `engine.py` complexity (Radon) matches the functional note that `engine.py` is the heaviest module.
- **No overlap with D-01…D-03:** static analysis did **not** surface the scope/budget/containment issues — those are semantic (authorization-flow) defects invisible to these rules, which is expected and underscores that static scanning complements, not replaces, the functional audit.

## Suggested remediation order (static only; independent of the functional defects)
1. **S-2** defusedxml for nmap XML (the one real security fix).
2. **S-1** `usedforsecurity=False` (or sha256) on the three ID hashes — removes all 3 Bandit "High".
3. **Q-1** `ruff --fix` the 20 trivials; decide a policy for the broad-except sites (log-on-swallow).
4. **S-3** `.gitleaksignore` for the two test fixtures.
5. **Q-3 / Q-2** CI: add `ruff`, `bandit`, `pip-audit`, `pyright` lanes; decompose `engine.py` hotspots over time.

_All tool raw outputs are preserved on the rig under `/tmp/static/` for the duration of the session; key counts and locations are transcribed above._
