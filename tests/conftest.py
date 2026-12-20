"""Shared fixtures for the AIRecon test suite."""

from __future__ import annotations

import pytest

from .mock_pair import MockHostPair
from .mock_server import MockAIServer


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
