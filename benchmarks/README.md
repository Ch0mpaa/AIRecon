# AIRecon Pipeline Benchmarks

`benchmark.py` measures the AIRecon engine pipeline — scheduling, service
identification, plugin execution, evidence indexing,
triage/coverage/workflow/interop build-out, and report generation —
against the local mock AI target (`tests/mock_server.py`).

Port discovery is stubbed (the mock server's port is returned directly),
so the numbers measure AIRecon's own overhead, not raw socket timeouts.
Results are for comparing AIRecon versions and configurations on one
host; they are not cross-host comparable.

## Running

```
python benchmarks/benchmark.py                          # 3 full runs
python benchmarks/benchmark.py --runs 5 --output out.json
python benchmarks/benchmark.py --only-plugin "AI Header Fingerprint"
```

Each run gets a fresh results directory (no resume), the full 64-plugin
inventory is loaded, and every phase is timed. The result document
(schema `airecon-benchmark` v1) records the environment, per-run
metrics, and a summary; `--output` writes it as JSON.

## Baseline (2026-12-20, this repo's development host)

`baseline-full.json` — 3 full runs, Windows 10 x64, 32 CPUs,
Python 3.12.10, commit `c4729cb8f8`:

| metric | value |
|---|---|
| wall time (mean ± stdev) | 2.19 s ± 0.11 s |
| service-scan phase | ~1.47 s of the wall time |
| plugin calls per run | 12 (the http-matching subset of the inventory) |
| findings / triage issues | 32 / 32 |
| entities / relationships | 46 / 45 |
| execution rows | 16 |

## Interpreting results

- **Counts must be deterministic.** Findings, entities, relationships,
  execution rows, and triage issues are properties of the mock target
  and plugin inventory: any change in those numbers is a behavior
  change, not noise. A count change without an intended behavior change
  is a regression.
- **Wall time is noisy; counts are not.** Compare wall-time means
  against the recorded stdev; a regression beyond one stdev on the same
  host warrants investigation before it is accepted.
- **Per-phase timings localize regressions.** `service_scan_seconds`
  measures the plugin dispatch loop; `report_seconds` the report/export
  phase (including vault and interop build-out).
