"""Core-enforced request budgets (tooling-integration item 4).

The audit's rule: request/time budgets are core-enforced, not
tool-enforced. Time budgets already exist (per-plugin and per-target
timeouts, subprocess wall-clock kills). This milestone adds the request
budget: one per-target cap on core-issued wire requests, bound by the
engine before any plugin runs, enforced by the enforced-client hook on
every wire request — the initial request and every redirect hop —
configurable (config file or --request-budget, 0 disables).
"""

import asyncio

import httpx
import pytest

from airecon.engine import Engine, make_enforced_client
from airecon.targets import RequestBudgetExceeded, Service, parse_targets

FUZZ_PLUGIN = "Controlled Fuzz (HTTP)"


def _wire(target, **client_kwargs):
    """The enforced client the engine builds, with a recording
    MockTransport as the only network. ``seen`` records every request
    that actually reached the wire."""
    seen = []

    async def handler(request):
        seen.append((request.method, request.url.host, request.url.path))
        return httpx.Response(200, text="ok")

    client = make_enforced_client(
        lambda: target,
        transport=httpx.MockTransport(handler),
        **client_kwargs)
    return client, seen


def _service(tmp_path, budget):
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    target.request_budget = budget
    client, seen = _wire(target)
    service = Service(target, "tcp", 8080, "http")
    service.client = client
    return target, service, seen


# ------------------------------------------------------- choke point


def test_request_budget_counts_and_refuses(tmp_path):
    """Requests up to the budget are issued; the next one is refused
    with the target and budget named, and never reaches the wire."""

    async def scenario():
        for i in range(3):
            await service.get(f"/probe{i}")
        with pytest.raises(RequestBudgetExceeded) as exc:
            await service.post("/one-too-many", json={})
        return exc.value

    target, service, seen = _service(tmp_path, budget=3)
    err = asyncio.run(scenario())
    assert target.request_count == 3
    assert len(seen) == 3
    assert "request budget exhausted" in str(err)
    assert "127.0.0.1" in str(err)
    assert "3" in str(err)
    # the refused request never reached the wire
    assert len(seen) == 3
    assert target.request_count == 3


def test_zero_budget_is_unlimited(tmp_path):
    """Budget 0 disables the cap (the documented semantics)."""

    async def scenario():
        for i in range(25):
            await service.get(f"/probe{i}")

    target, service, seen = _service(tmp_path, budget=0)
    asyncio.run(scenario())
    assert target.request_count == 25
    assert len(seen) == 25


def test_budget_is_per_target_not_per_service(tmp_path):
    """The cap covers every service on the target: requests through a
    second service count against the same budget."""

    async def scenario():
        await service_a.get("/a1")
        await service_a.get("/a2")
        await service_b.post("/b1", json={})
        with pytest.raises(RequestBudgetExceeded):
            await service_b.get("/b2")

    target, service_a, seen = _service(tmp_path, budget=3)
    service_b = Service(target, "tcp", 9090, "http")
    service_b.client = service_a.client
    asyncio.run(scenario())
    assert target.request_count == 3
    assert len(seen) == 3


def test_budget_counts_every_wire_request_including_redirects(tmp_path):
    """A redirect chain is N wire requests and counts as N: the budget
    covers every hop, and a chain that would cross the cap is refused
    mid-chain, before the remaining hops reach the wire (audit D-02:
    a redirect chain used to count as one request)."""
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    target.request_budget = 2
    hops = []

    async def handler(request):
        hops.append(request.url.path)
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/hop2"})
        if request.url.path == "/hop2":
            return httpx.Response(302, headers={"Location": "/hop3"})
        return httpx.Response(200, text="ok")

    client = make_enforced_client(
        lambda: target,
        follow_redirects=True,
        transport=httpx.MockTransport(handler))
    service = Service(target, "tcp", 8080, "http")
    service.client = client

    async def scenario():
        with pytest.raises(RequestBudgetExceeded) as exc:
            await service.get("/")
        return exc.value

    err = asyncio.run(scenario())
    # the first two hops reached the wire and were counted; the third
    # hop was refused before the wire
    assert hops == ["/", "/hop2"]
    assert target.request_count == 2
    assert "request budget exhausted" in str(err)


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
