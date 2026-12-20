"""Recon graph tests.

The graph is the P4 query substrate over the persisted evidence index:
nodes are entities (traditional and AI unified in one normalized model),
edges are relationships labeled observed vs inferred. NetworkX is an
optional dependency; tests skip when it is absent.
"""

from __future__ import annotations

import pytest

from airecon.evidence import INFERRED, OBSERVED, EvidenceIndex

nx = pytest.importorskip("networkx")

from airecon.graph import (build_graph, dependency_chains, inferred_edges,  # noqa: E402
                           load_graph, observed_edges, summary)


def _chain_index(tmp_path):
    """A → B (observed reference + inferred dependency), B → C same."""
    idx = EvidenceIndex(tmp_path)
    a = idx.observe_entity("host", "10.5.5.1", source="test")
    b = idx.observe_entity("host", "10.5.5.2", source="test")
    c = idx.observe_entity("host", "10.5.5.3", source="test")
    idx.relate(a, b, "references", OBSERVED, evidence="http://10.5.5.2/")
    idx.relate(a, b, "depends-on", INFERRED, evidence="rule")
    idx.relate(b, c, "references", OBSERVED, evidence="http://10.5.5.3/")
    idx.relate(b, c, "depends-on", INFERRED, evidence="rule")
    idx.observe_entity(
        "finding", "abc123def456",
        attributes={"title": "Ollama inference server exposed",
                    "severity": "high", "service": "http"},
        source="test")
    idx.observe_entity(
        "finding", "789abc123012",
        attributes={"title": "Server banner: nginx", "severity": "low",
                    "service": "http"},
        source="test")
    return idx, a, b, c


def test_graph_structure_and_persistence_roundtrip(tmp_path):
    idx, a, b, c = _chain_index(tmp_path)
    idx.persist()

    # roundtrip through the persisted JSONL, as a later session would
    graph = load_graph(tmp_path)
    assert graph.number_of_nodes() == idx.summary()["entities"]
    assert graph.number_of_edges() == idx.summary()["relationships"]

    # observed and inferred stay distinct edges, never merged
    assert len(observed_edges(graph)) == 2
    assert len(inferred_edges(graph)) == 2
    keys = {(u, v, k) for u, v, k, _ in graph.edges(keys=True, data=True)}
    assert (a, b, ("references", OBSERVED)) in keys
    assert (a, b, ("depends-on", INFERRED)) in keys

    # edge payloads carry basis and evidence
    u, v, d = inferred_edges(graph)[0]
    assert d["basis"] == INFERRED
    assert d["type"] == "depends-on"

    # unified normalized model: traditional and AI findings on one axis
    cats = {d["key"]: d["category"] for _, d in graph.nodes(data=True)}
    assert cats["10.5.5.1"] == "host"
    assert cats["abc123def456"] == "ai-finding"
    assert cats["789abc123012"] == "traditional-finding"

    # dependency chains follow inferred depends-on edges, longest first
    chains = dependency_chains(graph)
    assert chains[0] == [a, b, c]
    assert [a, b] in chains and [b, c] in chains

    s = summary(graph)
    assert s["nodes"] == 5
    assert s["edges"] == 4
    assert s["edges_by_basis"] == {OBSERVED: 2, INFERRED: 2}
    assert s["nodes_by_category"]["ai-finding"] == 1
    assert s["nodes_by_category"]["traditional-finding"] == 1


def test_graph_empty_index(tmp_path):
    graph = load_graph(tmp_path)
    assert graph.number_of_nodes() == 0
    assert graph.number_of_edges() == 0
    assert dependency_chains(graph) == []
    assert summary(graph) == {
        "nodes": 0, "edges": 0,
        "nodes_by_kind": {}, "nodes_by_category": {},
        "edges_by_type": {}, "edges_by_basis": {},
    }
