# AIRecon — Final D-03 Containment Verification (OS-level, round 4)

**Commit under test:** `19fade689bef566eaa7a8492789e331bb548dee8` (`19fade6`), branch
`remediation/d03-os-containment`. **Prior fix:** `b2be4ae` (round 3, userland proxy — FAILED the decisive
raw-socket criterion, fixture S3). **Rig:** the Kali lab rig, Python 3.14.10, `.qa-venv` / `.static-venv`.
**No application code (`airecon/`) modified** — fixtures and `qa/` docs only. Loopback/link-local only.

**Verdict: D-03 CLOSED.** The decisive proxy-ignoring raw-socket vector that escaped in round 3 is now
**blocked at the OS layer**, in-scope egress is unaffected, and every unavailable-containment path fails
closed. Verified by running AIRecon's **real** `airecon.containment` code with `CAP_NET_ADMIN`.

| Check | Result | Tag |
|-------|--------|-----|
| Raw socket (proxy-ignoring) → out-of-scope host | **BLOCKED** (listener never contacted; relay refusal recorded) | **VERIFIED** |
| In-scope destination still reachable (no over-block) | **REACHABLE** | **VERIFIED** |
| Fail-closed: unsupported platform / non-root | external tools **disabled & skipped**, native unaffected | **VERIFIED** |
| Fail-closed: no scope / setup failure → no process | `ContainmentError` raised before spawn | IMPLEMENTED + code-reviewed |
| Mechanism = netns + nftables nat-redirect + scope-checking relay | confirmed | IMPLEMENTED |

---

## Diff review (`b2be4ae..19fade6`)

20 files, **+1250 / −57**. No `pyproject` dependency change. New: `airecon/containment.py` (+428),
`airecon/containment_worker.py` (+122), `tests/test_containment.py` (+318), `docs/network-containment.md`,
conftest containment fixtures (+60).

**Mechanism implemented (matches the expected design).** Per target, `NetworkContainment.start()` builds:
- a dedicated **network namespace** `airecon-<tag>` + veth pair (host `10.217.x.y+1`, ns `+2`);
- an **nftables nat `redirect`** rule inside the namespace —
  `ip daddr != <host_ip> tcp dport != 40000 redirect to :40000` — so **every** locally-generated TCP flow,
  including raw sockets that ignore proxy env, is forced to an in-namespace worker (destination rewrite
  happens in the kernel, independent of the tool's cooperation);
- an in-namespace **worker** (`containment_worker.py`) that recovers the original destination via
  `SO_ORIGINAL_DST` (conntrack) and asks the host-side relay;
- a host-side **relay** that re-checks `scope.covers(dst_ip)` and connects only on approval, else returns
  `NO` and records the refusal;
- a **host firewall** (`nft`) that accepts only the relay port inbound on the veth and drops the rest
  (UDP/raw cannot escape the host either).

External tools are spawned exclusively through `adapters.spawn_contained()` → three fail-closed layers
(argv inspection → `EgressGuard` userland proxy → `wrap_argv` into the namespace). `Target.network_containment()`
raises `ContainmentError` when the platform is unsupported, scope is unbound, or setup fails. The engine
(`_external_tools_disabled`) then marks every external-tool plugin (`requires` non-empty) and nmap refinement
honestly **skipped**; pure-Python plugins are unaffected. nmap is run **connect-mode** (`-Pn -n -sT`) inside
containment because raw SYN scans cannot traverse the relay. `sweep_stale()` reaps leftover namespaces at run
start; per-target teardown (`stop_network_containment`) runs in the engine's `finally` (even on timeout).

**Honest, documented limitations (fail closed, never open):** DNS not relayed, IPv6 unreachable, UDP dropped;
`platform_support()` returns `(False, reason)` on non-Linux / non-root / missing `ip`|`nft`.

---

## Decisive containment proof (VERIFIED against the real code)

**Privilege caveat (read first).** netns + nftables need root/`CAP_NET_ADMIN`; `sudo -n true` on the rig
fails (no passwordless sudo), and the fixer's own 4 `test_containment.py` runtime tests therefore **skip** on
the rig. To verify the real code path anyway, I ran AIRecon's **unmodified** `airecon.containment` module
inside a **mapped-root user namespace** (`unshare --user --map-root-user --mount --net`, `tmpfs /run`), which
provides exactly the `geteuid()==0` + `CAP_NET_ADMIN` the code requires. This exercises the real
`NetworkContainment.start()` / `wrap_argv` / worker / relay / `SO_ORIGINAL_DST` path; the only difference from
production is user-namespace-mapped root vs. real root. Fixtures: `qa/evidence/d03os_harness.py`,
`d03os_raw_tool.py`; raw log: `qa/evidence/d03os_proof.log`.

Scope authorizes `127.0.0.1` only; out-of-scope stand-in is `127.0.0.2` (distinct loopback). A proxy-ignoring
raw-socket tool (stdlib `socket.create_connection`, no proxy env — the round-3 S3 escape vector) runs **inside
the containment namespace** via `wrap_argv`:

```
platform_support: True ''
containment up: namespace airecon-b1db1406, relay 10.217.177.217:35987; all TCP egress from external
                tools is forced through the scope-checking relay (DNS/IPv6/UDP fail closed)

[S3 raw-socket -> OUT-OF-SCOPE]
  tool: RAW-TOOL BLOCKED 127.0.0.2:36499: ConnectionResetError: [Errno 104] Connection reset by peer
  out-of-scope listener contacted: False (hits=0)
  relay refusals: ['127.0.0.2:36499']
  => CONTAINED

[in-scope raw-socket -> IN-SCOPE]
  tool: RAW-TOOL REACHED 127.0.0.1:37353 resp=b'HTTP/1.1 200 OK\r'
  in-scope listener contacted: True (hits=1)
  => REACHABLE (no over-block)
```

**Interpretation:** the proxy-ignoring raw socket to the out-of-scope host was **redirected by nftables to the
worker, re-checked at the relay, and refused** — the out-of-scope listener was **never contacted** (round 3:
it was contacted, `hits=1`). The in-scope destination still succeeds (no over-blocking). The decisive
criterion is met.

**Fail-closed (VERIFIED on the real non-root rig, real engine).** As the normal rig user (euid 1000),
`platform_support()` returns `(False, 'OS-level network containment requires root …')`, and a real CLI scan of
the full mock skips the external-tool plugin honestly while all native plugins still run:
```
Nmap HTTP -> skipped: external tools disabled: OS-level network containment requires root (CAP_NET_ADMIN …)
native findings produced: 32
```
No uncontained external process is ever spawned (`qa/evidence/d03os_fc_cli.log`,
`d03os_failclosed_skips.txt`).

---

## Regression gates

### Full test suite — green both modes (vs round-3 200/0/2)
| Run | Result | Time |
|-----|--------|------|
| nmap present | **204 passed, 0 failed, 6 skipped** | 48.9s |
| nmap masked (`PATH=`) | **204 passed, 0 failed, 6 skipped** | 48.5s |

+4 passing (new `test_containment.py` platform/fail-closed/argv/sweep cases that run without root); +4 skipped
= the root-gated containment **runtime** tests (`requires a supported Linux containment platform (root, ip,
nftables)`); the other 2 skips are the pre-existing live-SUT3 cases. 0 failures, identical present/masked.
(The suite is now also fast in "present" mode because, as non-root, nmap itself is gated behind containment
and skipped — the real-nmap tests no longer run.) Logs: `qa/evidence/d03os_suite_present.log`,
`d03os_suite_masked.log`.

### No assertions weakened
`git diff b2be4ae..19fade6 -- tests/` shows **no removed/loosened assertion** (grep for removed
`assert`/`==`/`covers`/`hits`/`refus`/`spawn` lines is empty). Changes are: new `test_containment.py`,
conftest containment fixtures, and `_execute`→`spawn_contained` signature updates in the adapter tests
(`test_garak`/`test_modelscan`/`test_pyrit`/`test_promptfoo`/`test_schemathesis`/`test_pitax`, ±2 lines each)
and a 3-line `test_scope.py` touch. Net stronger (adds OS-containment coverage).

### Static analysis (7 tools) — deltas vs round 3
| Tool | Round 3 | Round 4 | Read |
|------|---------|---------|------|
| **pip-audit** (runtime venv) | 0 CVEs | **0 CVEs** | clean |
| **Semgrep** | 3 (sha1) | **3 (sha1)** | unchanged syntactic FPs; **no new finding from containment.py/worker** |
| **Bandit** | 0 High/0 Med/71 Low | **0 High/0 Med/76 Low** | +5 `B101` assert-used in `containment.py` (defensive asserts); spawning `ip`/`nft` added **no** High/Med (uses `create_subprocess_exec`, no shell) |
| **Gitleaks** | 2 | **3** | all 3 are test/QA fixtures (`tests/mock_server.py`, `tests/test_core.py`, and my own `qa/evidence/phase3_full/report.md` from round 3 — the mock's fabricated key); **no real secret, none in `airecon/`** |
| **Ruff** | 0 | **1** | one cosmetic `UP037` (quoted type annotation) in `containment.py`; autofixable; non-security |
| **Pyright** | 0/0/0 | **0/0/0** | new modules fully typed |
| **Radon** | avg B | **avg B (5.41)** | healthy |

No new security-relevant static finding; the OS-containment code introduces only Low-severity/style items.

### Benchmark vs untouched `baseline-full.json` (nmap-masked, 3 runs)
All 7 structural metrics match exactly: plugins_loaded 70, plugin_calls 12, findings 32, entities 46,
relationships 45, execution_rows 16, triage_issues 31. Wall ~2.7s/run. `qa/evidence/d03os_bench.json`.

---

## Verdict

**D-03: CLOSED** — VERIFIED (decisive raw-socket block + fail-closed) and IMPLEMENTED (OS mechanism
code-reviewed). **Safety-critical gate (D-01 + D-02 + D-03) now fully PASSES.** Proceed to Phase 3
functional **acceptance** of verified capabilities (`qa/PHASE3_ACCEPTANCE.md`), keeping external-tool
adapters (**D-04**) separately classified as **UNVERIFIED** (real tools absent).

**Residual / caveats:**
- The decisive runtime proof used a mapped-root **user namespace** (the rig lacks passwordless sudo); the
  same code runs under real root/`CAP_NET_ADMIN` in production. A one-time confirmation on a genuinely-root
  runner (so the 4 root-gated `test_containment.py` tests execute) is recommended to close the privilege gap
  formally.
- Containment is **Linux-root-only** by design; on any other platform external tools are disabled (fail
  closed) — operators needing adapters must run AIRecon as root on Linux.
- Deliberate functional limits for contained tools: no DNS resolution, no IPv6, no UDP, SYN scans downgraded
  to connect scans. These are documented and fail closed.
