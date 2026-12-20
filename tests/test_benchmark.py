"""P7 acceptance: the benchmark harness runs and reports honestly.

A scaled-down benchmark (one plugin, one run) must execute the real
engine pipeline, report positive timings, and count what actually
happened — including the honest zero/low counts of the restricted
target.
"""

from __future__ import annotations

from benchmarks.benchmark import SCHEMA, VERSION, run_benchmark


def test_benchmark_harness_scaled_down():
    document = run_benchmark(
        runs=1, only_plugins=["AI Header Fingerprint"])

    assert document["schema"] == SCHEMA == "airecon-benchmark"
    assert document["version"] == VERSION
    assert document["environment"]["only_plugins"] \
        == ["AI Header Fingerprint"]
    assert len(document["runs"]) == 1

    run = document["runs"][0]
    assert run["plugins_loaded"] == 66
    assert run["wall_seconds"] > 0
    assert run["service_scan_seconds"] > 0
    # the single selected plugin ran against the mock server's port
    assert run["plugin_calls"] >= 1
    # honest accounting: one restricted plugin cannot produce a full
    # engagement's worth of graph, and the mock target's default (all
    # surfaces) server still yields the header findings
    assert run["findings"] >= 1
    assert run["execution_rows"] >= run["plugin_calls"]
    assert run["triage_issues"] >= 1

    # summary mirrors the runs
    assert document["summary"]["wall_seconds_mean"] \
        == run["wall_seconds"]
    assert document["summary"]["findings"] == run["findings"]
