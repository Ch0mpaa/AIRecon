"""Persistent recon graph over the engagement evidence index.

The index JSONL files under ``<results>/_engagement/`` are the persistent
store; this module builds the in-memory query substrate: a NetworkX
MultiDiGraph whose nodes are entities and whose edges are relationships,
each edge labeled with its type and basis (observed vs inferred). The
graph unifies traditional infrastructure entities and AI-specific entities
in one normalized model.

NetworkX is an optional dependency (``pip install airecon[graph]``); the
core scanner never requires it.
"""

from __future__ import annotations

from .evidence import INFERRED, OBSERVED, EvidenceIndex

_CAPABILITY_MARKERS = ("inference", "model", "rag", "mcp",
                      "vector", "embedding", "agent")


def _normalized_category(rec):
    """One category axis for traditional and AI entities alike."""
    kind = rec["kind"]
    if kind == "finding":
        title = str((rec.get("attributes") or {}).get("title", "")).lower()
        return ("ai-finding" if any(m in title for m in _CAPABILITY_MARKERS)
                else "traditional-finding")
    return kind  # host, service, artifact, external-host


def build_graph(index):
    """Build a MultiDiGraph from an EvidenceIndex.

    Nodes carry the full entity record plus a normalized category; edges
    carry type, basis, evidence, and sighting counts. Observed and
    inferred relationships are distinct edges (different keys), never
    merged.
    """
    import networkx as nx  # optional dependency

    graph = nx.MultiDiGraph()
    for rec in index.entities.values():
        graph.add_node(
            rec["id"],
            kind=rec["kind"],
            key=rec["key"],
            wikilink_id=rec["wikilink_id"],
            category=_normalized_category(rec),
            attributes=rec.get("attributes") or {},
            sources=list(rec.get("sources") or []),
            refs=list(rec.get("refs") or []),
            first_seen=rec.get("first_seen"),
            last_seen=rec.get("last_seen"),
        )
    for rec in index.relationships.values():
        if rec["source"] not in graph or rec["target"] not in graph:
            continue
        graph.add_edge(
            rec["source"], rec["target"],
            key=(rec["type"], rec["basis"]),
            type=rec["type"],
            basis=rec["basis"],
            evidence=list(rec.get("evidence") or []),
            count=rec.get("count", 0),
            first_seen=rec.get("first_seen"),
            last_seen=rec.get("last_seen"),
        )
    return graph


def load_graph(results_dir):
    """Load the persisted index from a results directory and build the
    graph (incremental engagements: prior content is merged)."""
    return build_graph(EvidenceIndex(results_dir))


def inferred_edges(graph):
    """All edges whose basis is 'inferred' — never treated as fact."""
    return [(u, v, d) for u, v, d in graph.edges(data=True)
            if d.get("basis") == INFERRED]


def observed_edges(graph):
    return [(u, v, d) for u, v, d in graph.edges(data=True)
            if d.get("basis") == OBSERVED]


def dependency_chains(graph):
    """Paths along inferred depends-on edges, longest first.

    Each chain is a list of node ids; the first node depends on the last.
    """
    import networkx as nx

    dep = nx.DiGraph()
    for u, v, d in inferred_edges(graph):
        if d.get("type") == "depends-on":
            dep.add_edge(u, v)
    chains = []
    for node in dep:
        for endpoint in nx.descendants(dep, node):
            for path in nx.all_simple_paths(dep, node, endpoint):
                if len(path) > 1:
                    chains.append(path)
    chains.sort(key=len, reverse=True)
    return chains


def summary(graph):
    """Node/edge rollups by kind, category, type, and basis."""
    nodes_by_kind = {}
    nodes_by_category = {}
    for _, d in graph.nodes(data=True):
        nodes_by_kind[d["kind"]] = nodes_by_kind.get(d["kind"], 0) + 1
        cat = d["category"]
        nodes_by_category[cat] = nodes_by_category.get(cat, 0) + 1
    edges_by_type = {}
    edges_by_basis = {}
    for _, _, d in graph.edges(data=True):
        edges_by_type[d["type"]] = edges_by_type.get(d["type"], 0) + 1
        edges_by_basis[d["basis"]] = edges_by_basis.get(d["basis"], 0) + 1
    return {
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "nodes_by_kind": nodes_by_kind,
        "nodes_by_category": nodes_by_category,
        "edges_by_type": edges_by_type,
        "edges_by_basis": edges_by_basis,
    }
