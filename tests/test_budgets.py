"""Core-enforced request budgets (tooling-integration item 4).

The audit's rule: request/time budgets are core-enforced, not
tool-enforced. Time budgets already exist (per-plugin and per-target
timeouts, subprocess wall-clock kills). This milestone adds the request
budget: one per-target cap on core-issued HTTP requests, bound by the
engine before any plugin runs, enforced at the single Service HTTP
choke point, configurable (config file or --request-budget, 0
disables).
"""

import asyncio

import pytest

from airecon.engine import Engine
from airecon.targets import RequestBudgetExceeded, Service, parse_targets

FUZZ_PLUGIN = "Controlled Fuzz (HTTP)"


class _StubClient:
    """Records every request actually issued."""

    def __init__(self):
        self.issued = []

    async def get(self, url, **kwargs):
        self.issued.append(("GET", url))

    async def post(self, url, **kwargs):
        self.issued.append(("POST", url))


def _service(tmp_path, budget):
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    target.request_budget = budget
    service = Service(target, "tcp", 8080, "http")
    service.client = _StubClient()
    return target, service


# ------------------------------------------------------- choke point


def test_request_budget_counts_and_refuses(tmp_path):
    """Requests up to the budget are issued; the next one is refused
    with the target and budget named, and never reaches the client."""
    target, service = _service(tmp_path, budget=3)
    for i in range(3):
        asyncio.run(service.get(f"/probe{i}"))
    assert target.request_count == 3
    assert len(service.client.issued) == 3
    with pytest.raises(RequestBudgetExceeded) as exc:
        asyncio.run(service.post("/one-too-many", json={}))
    assert "request budget exhausted" in str(exc.value)
    assert "127.0.0.1" in str(exc.value)
    assert "3" in str(exc.value)
    # the refused request was never issued
    assert len(service.client.issued) == 3
    assert target.request_count == 3


def test_zero_budget_is_unlimited(tmp_path):
    """Budget 0 disables the cap (the documented semantics)."""
    target, service = _service(tmp_path, budget=0)
    for i in range(25):
        asyncio.run(service.get(f"/probe{i}"))
    assert target.request_count == 25
    assert len(service.client.issued) == 25


def test_budget_is_per_target_not_per_service(tmp_path):
    """The cap covers every service on the target: requests through a
    second service count against the same budget."""
    target, service_a = _service(tmp_path, budget=3)
    service_b = Service(target, "tcp", 9090, "http")
    service_b.client = _StubClient()
    asyncio.run(service_a.get("/a1"))
    asyncio.run(service_a.get("/a2"))
    asyncio.run(service_b.post("/b1", json={}))
    assert target.request_count == 3
    with pytest.raises(RequestBudgetExceeded):
        asyncio.run(service_b.get("/b2"))
    assert len(service_b.client.issued) == 1


# ---------------------------------------------------- engine binding


def test_engine_binds_configured_budget(tmp_path):
    """The engine binds the configured per-target budget before any
    plugin runs; an explicit value wins over the config file."""
    targets = parse_targets(
        ["127.0.0.1", "127.0.0.2"], results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config={"engine": {"request_budget": 7}})
    engine._bind_request_budgets(engine.cfg.get("engine", {}))
    assert all(t.request_budget == 7 for t in targets)

    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config={"engine": {"request_budget": 7}},
                    request_budget=5)
    engine._bind_request_budgets(engine.cfg.get("engine", {}))
    assert targets[0].request_budget == 5

    # no config value, no explicit value: the documented default
    targets = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))
    engine = Engine(targets, config={})
    engine._bind_request_budgets(engine.cfg.get("engine", {}))
    assert targets[0].request_budget == 1000


# ---------------------------------------------------- end-to-end cap


def test_budget_holds_in_the_full_pipeline(tmp_path):
    """In a real engine run the counter never exceeds the budget: with
    a 2-request budget the fuzz plugin's probe loop is capped at 2
    issued requests, exactly, and nothing past the cap executes."""
    results = tmp_path / "results"
    targets = parse_targets(["127.0.0.1"], results_dir=str(results))
    engine = Engine(
        targets,
        config={"engine": {"concurrency": 8, "connect_timeout": 1.0,
                           "http_timeout": 5.0},
                "report": {"include_evidence": False}},
        force_services={("tcp", 58080): "http"},
        only_plugins=[FUZZ_PLUGIN],
        request_budget=2)
    assert engine.load_plugins() == 70
    asyncio.run(engine.run())
    # the cap held exactly: the plugin wanted a full probe sweep, the
    # target issued exactly its budget and not one request more
    assert targets[0].request_count == 2


# ------------------------------------------------------------- CLI path


def test_cli_passes_request_budget(tmp_path, monkeypatch, capsys):
    """--request-budget reaches the engine; absent, it is None (the
    engine then uses the configured value)."""
    import airecon.cli as cli_module
    from airecon.cli import main as cli_main

    captured = {}

    class StubEngine:
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)

        def load_plugins(self, *args, **kwargs):
            return 70

        def selected_plugins(self, *args, **kwargs):
            return [object()]

        async def run(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(cli_module, "Engine", StubEngine)
    rc = cli_main(["127.0.0.1", "--output", str(tmp_path / "out"),
                   "--request-budget", "9"])
    assert rc == 130
    assert captured["request_budget"] == 9

    captured.clear()
    rc = cli_main(["127.0.0.1", "--output", str(tmp_path / "out")])
    assert rc == 130
    assert captured["request_budget"] is None
