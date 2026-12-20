"""AIRecon pipeline benchmark harness.

Measures the engine pipeline — scheduling, service identification,
plugin execution, evidence indexing, triage/coverage/workflow/interop
build-out, and report generation — against the local mock AI target.
Port discovery is stubbed (the mock server's port is returned directly)
so the numbers measure AIRecon's own overhead, not raw socket timeouts.

Usage:
    python benchmarks/benchmark.py                 # 3 full runs
    python benchmarks/benchmark.py --runs 1 --only-plugin "AI Header Fingerprint"
    python benchmarks/benchmark.py --output results.json

Results are written as JSON and printed as a table. They are for
comparing AIRecon versions and configurations on one host; they are not
cross-host comparable.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from airecon.engine import Engine  # noqa: E402
from airecon.targets import parse_targets  # noqa: E402
from tests.mock_server import MockAIServer  # noqa: E402

SCHEMA = "airecon-benchmark"
VERSION = 1

CONFIG = {
    "engine": {"concurrency": 8, "scan_concurrency": 50,
               "connect_timeout": 1.0, "http_timeout": 10.0},
    "report": {"include_evidence": True},
}


def _count_jsonl(path):
    if not path.is_file():
        return 0
    return sum(1 for line in
               path.read_text(encoding="utf-8").splitlines() if line.strip())


def _load_json(path):
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def run_once(server, only_plugins=None):
    """One instrumented engine run; returns the metrics dict."""
    results = tempfile.mkdtemp(prefix="airecon-bench-")

    async def fake_scan(host, ports, **kwargs):
        return [server.port]

    import airecon.engine as engine_mod
    original_scan = engine_mod.tcp_connect_scan
    engine_mod.tcp_connect_scan = fake_scan
    try:
        targets = parse_targets(["127.0.0.1"], results_dir=results)
        engine = Engine(targets, config=CONFIG,
                        only_plugins=only_plugins)
        plugin_count = engine.load_plugins()

        service_seconds = 0.0
        plugin_calls = 0
        original_service_scan = engine._run_service_scan

        async def timed_service_scan(plugin, service):
            nonlocal service_seconds, plugin_calls
            start = time.perf_counter()
            try:
                return await original_service_scan(plugin, service)
            finally:
                service_seconds += time.perf_counter() - start
                plugin_calls += 1

        engine._run_service_scan = timed_service_scan

        report_seconds = 0.0
        original_report = engine._run_report_plugins

        async def timed_reports():
            nonlocal report_seconds
            start = time.perf_counter()
            try:
                return await original_report()
            finally:
                report_seconds += time.perf_counter() - start

        engine._run_report_plugins = timed_reports

        start = time.perf_counter()
        asyncio.run(engine.run())
        wall = time.perf_counter() - start
    finally:
        engine_mod.tcp_connect_scan = original_scan

    engagement = Path(results) / "_engagement"
    entities = _count_jsonl(engagement / "entities.jsonl")
    relationships = _count_jsonl(engagement / "relationships.jsonl")
    execution = _count_jsonl(engagement / "execution.jsonl")
    triage = _load_json(engagement / "triage.json") or []
    findings = sum(1 for line in
                   (engagement / "entities.jsonl")
                   .read_text(encoding="utf-8").splitlines()
                   if '"kind": "finding"' in line)
    return {
        "wall_seconds": round(wall, 3),
        "service_scan_seconds": round(service_seconds, 3),
        "report_seconds": round(report_seconds, 3),
        "plugin_calls": plugin_calls,
        "plugins_loaded": plugin_count,
        "findings": findings,
        "entities": entities,
        "relationships": relationships,
        "execution_rows": execution,
        "triage_issues": len(triage),
    }


def run_benchmark(runs=3, only_plugins=None):
    """Run the benchmark; returns the full result document."""
    server = MockAIServer()
    server.start()
    try:
        measurements = [run_once(server, only_plugins)
                        for _ in range(runs)]
    finally:
        server.stop()
    document = {
        "schema": SCHEMA,
        "version": VERSION,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": __import__("os").cpu_count(),
            "only_plugins": only_plugins,
        },
        "runs": measurements,
    }
    wall = [m["wall_seconds"] for m in measurements]
    document["summary"] = {
        "wall_seconds_mean": round(statistics.mean(wall), 3),
        "wall_seconds_stdev": (
            round(statistics.stdev(wall), 3) if len(wall) > 1 else 0.0),
        "findings": measurements[-1]["findings"],
        "triage_issues": measurements[-1]["triage_issues"],
    }
    return document


def _print_table(document):
    runs = document["runs"]
    columns = ("wall_seconds", "service_scan_seconds", "report_seconds",
               "plugin_calls", "findings", "entities", "relationships",
               "execution_rows", "triage_issues")
    print(f"AIRecon pipeline benchmark ({len(runs)} run(s), "
          f"{document['environment']['cpu_count']} CPU(s), "
          f"Python {document['environment']['python']})")
    header = "run  " + "  ".join(f"{c:>18}" for c in columns)
    print(header)
    for i, m in enumerate(runs, 1):
        row = f"{i:<3}  " + "  ".join(
            f"{m[c]:>18}" for c in columns)
        print(row)
    s = document["summary"]
    print(f"\nwall-time mean {s['wall_seconds_mean']}s "
          f"(stdev {s['wall_seconds_stdev']}s) · "
          f"findings {s['findings']} · triage issues "
          f"{s['triage_issues']}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AIRecon pipeline benchmark against the mock AI target")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--only-plugin", default=None,
                        help="restrict to one plugin by name")
    parser.add_argument("--output", default=None,
                        help="write the JSON result document here")
    args = parser.parse_args(argv)

    only_plugins = [args.only_plugin] if args.only_plugin else None
    document = run_benchmark(runs=args.runs, only_plugins=only_plugins)
    _print_table(document)
    if args.output:
        Path(args.output).write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8")
        print(f"\nresults written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
