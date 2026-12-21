"""Shared fixtures for the AIRecon test suite."""

from __future__ import annotations

import asyncio

import pytest

from airecon import containment
from airecon.egress import EgressGuard

from .mock_pair import MockHostPair
from .mock_server import MockAIServer


@pytest.fixture(autouse=True)
def _stop_egress_guards():
    """Close every live egress guard after each test.

    Safety net: any test that (directly or through the adapter choke
    point) started an enforcing egress guard must not leak a live
    proxy listener into other tests or the developer's machine.
    """
    yield
    EgressGuard.stop_all()


@pytest.fixture(autouse=True)
def _stop_containment():
    """Tear down every live network containment after each test.

    Safety net mirroring _stop_egress_guards: real OS containment
    resources (network namespaces, veth pairs, nftables tables, relay
    listeners) must never leak out of a test into the host.
    """
    yield
    if containment._LIVE:
        asyncio.run(containment.stop_all())


class _FakeContainment:
    """Test double for NetworkContainment: no OS resources at all."""

    connect_only = False

    def __init__(self, scope, guard_port):
        self.scope = scope
        self.guard_port = guard_port
        self.refusals = []

    async def start(self):
        return None

    async def stop(self):
        return None

    @staticmethod
    def wrap_argv(argv):
        return list(argv)

    def status_line(self):
        return "fake network containment (test seam)"


@pytest.fixture
def fake_containment(monkeypatch):
    """Stand in for the Linux-only OS containment layer.

    Tests that exercise the spawn choke point's other enforcing layers
    (pre-spawn scope refusal, egress guard proxy environment) or the
    engine's plugin pipeline use this double, which reports the
    platform as supported and wraps argv unchanged — exactly what the
    real layer does on a supported Linux host, minus the netns.
    """
    async def _no_sweep():
        return None

    monkeypatch.setattr(
        containment, "platform_support", lambda: (True, ""))
    monkeypatch.setattr(
        containment, "NetworkContainment", _FakeContainment)
    monkeypatch.setattr(containment, "sweep_stale", _no_sweep)


@pytest.fixture
def mock_ai_server():
    """A running NovaTech-style mock AI target on an ephemeral localhost port."""
    server = MockAIServer()
    server.start()
    yield server
    server.stop()


@pytest.fixture
def mock_host_pair():
    """A running portal+backend host pair on distinct loopback IPs."""
    pair = MockHostPair()
    pair.start()
    yield pair
    pair.stop()
