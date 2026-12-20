"""Shared fixtures for the AIRecon test suite."""

from __future__ import annotations

import pytest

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
