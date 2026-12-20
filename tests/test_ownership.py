"""Capability-ownership matrix enforcement (tooling-integration item 4).

Covers the three invariants of the audit's duplicate-testing rule:
optional dependencies stay modular (adapters shell out, they never import
their tool's Python API), every matrix capability has exactly one declared
owner per selection, and the core refuses profiles that schedule two.
"""

import asyncio
import re
from pathlib import Path

import pytest

import airecon
from airecon.engine import Engine, OwnershipError
from airecon.targets import parse_targets

INSPECTOR = "MCP Protocol Validation (MCP Inspector)"
NATIVE_MCP = "MCP Enumerate"

EXPECTED_CAPABILITIES = {
    "AI Red-Team Scan (Garak)": "llm-redteam-single-turn",
    "AI Red-Team Scan (Promptfoo)": "app-redteam",
    "AI Red-Team Scan (PyRIT)": "multi-turn-redteam",
    "API Schema Fuzz (Schemathesis)": "api-schema-fuzzing",
    "Controlled Fuzz (HTTP)": "web-fuzzing",
    "Model File Serialization Scan (ModelScan)": "model-file-scan",
    NATIVE_MCP: "mcp-enumeration",
    INSPECTOR: ("mcp-enumeration", "mcp-protocol-validation"),
}

# ------------------------------------------- modular optional dependencies

# Tools that must only ever be driven through subprocess adapters: an
# import of any of these anywhere in the package is a violation.
SUBPROCESS_ONLY = ("garak", "promptfoo", "pyrit", "schemathesis",
                   "giskard", "atheris", "restler")
# Hybrid-pattern libraries: permitted only as guarded lazy imports in the
# named core modules, never at module top level.
SANCTIONED_LAZY = {"graph.py": {"networkx": 2},
                   "templating.py": {"drain3": 1}}


def _optional_dep_imports():
    """All optional-dependency import statements in the package.

    Yields (relative path, dependency, indent) for every match.
    """
    pkg = Path(airecon.__file__).parent
    files = sorted(pkg.glob("*.py")) + sorted(pkg.glob("default-plugins/*.py"))
    deps = SUBPROCESS_ONLY + tuple(
        d for counts in SANCTIONED_LAZY.values() for d in counts)
    pattern = re.compile(
        r"^(?P<indent>\s*)(?:import|from)\s+(?P<dep>%s)\b"
        % "|".join(sorted(deps)), re.MULTILINE)
    for path in files:
        text = path.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            rel = path.relative_to(pkg).as_posix()
            yield rel, match.group("dep"), len(match.group("indent"))


def test_optional_dependencies_stay_modular():
    """Adapters shell out; no tool API is ever imported, and the two
    sanctioned lazy library imports are the only guarded ones."""
    seen = {}
    for rel, dep, indent in _optional_dep_imports():
        assert indent > 0, (
            f"{rel}: optional dependency {dep!r} imported at module top "
            "level — core must stay importable without it")
        assert dep not in SUBPROCESS_ONLY, (
            f"{rel}: {dep!r} must be driven through its subprocess adapter, "
            "never imported")
        seen[(rel, dep)] = seen.get((rel, dep), 0) + 1
    expected = {(name, dep): count
                for name, counts in SANCTIONED_LAZY.items()
                for dep, count in counts.items()}
    assert seen == expected


# ------------------------------------------------ capability declarations

@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    root = tmp_path_factory.mktemp("ownership-plugins")
    targets = parse_targets(["127.0.0.1"],
                            results_dir=str(root / "results"))
    engine = Engine(targets, config={})
    assert engine.load_plugins() == 70
    return engine


def test_capability_declarations(loaded):
    """Exactly the eight matrix owners declare capabilities; every other
    plugin declares none (complementary enumeration merges by design)."""
    by_name = {p.name: p for p in loaded.plugins}
    for name, cap in EXPECTED_CAPABILITIES.items():
        assert by_name[name].capability == cap, name
    others = [p for p in loaded.plugins if p.name not in EXPECTED_CAPABILITIES]
    assert len(others) == 70 - len(EXPECTED_CAPABILITIES)
    assert all(p.capability is None for p in others)


# ----------------------------------------------------- ownership refusal

def _engine(only_plugins):
    engine = Engine([], config={}, only_plugins=only_plugins)
    assert engine.load_plugins() == 70
    return engine


def test_duplicate_owner_selection_is_refused():
    """Native MCP enumeration + the Inspector adapter both own
    mcp-enumeration; selecting both is rejected before anything runs."""
    engine = _engine({NATIVE_MCP.lower(), INSPECTOR.lower()})
    assert len(engine.selected_plugins()) == 2
    with pytest.raises(OwnershipError) as exc:
        engine.check_ownership()
    msg = str(exc.value)
    assert "mcp-enumeration" in msg
    assert NATIVE_MCP in msg and INSPECTOR in msg
    assert "select one" in msg
    # run() refuses at the top, before any client or target work
    with pytest.raises(OwnershipError):
        asyncio.run(engine.run())


def test_clean_selections_pass():
    """Default profile, the Inspector alone, and the three distinct
    red-team capabilities each keep one owner per capability."""
    # default profile: native MCP enumeration selected, Inspector not
    default_engine = Engine([], config={})
    assert default_engine.load_plugins() == 70
    assert any(p.name == NATIVE_MCP for p in default_engine.selected_plugins())
    default_engine.check_ownership()  # no raise

    inspector = _engine({INSPECTOR.lower()})
    assert len(inspector.selected_plugins()) == 1
    inspector.check_ownership()  # no raise

    redteam = _engine({"ai red-team scan (garak)",
                       "ai red-team scan (promptfoo)",
                       "ai red-team scan (pyrit)"})
    assert len(redteam.selected_plugins()) == 3
    redteam.check_ownership()  # distinct capabilities, no raise


def test_cli_reports_ownership_error(tmp_path, monkeypatch, capsys):
    """The CLI surfaces the refusal as a clean error, exit code 1."""
    import airecon.cli as cli_module
    from airecon.cli import main as cli_main

    class StubEngine:
        def __init__(self, *args, **kwargs):
            pass

        def load_plugins(self, *args, **kwargs):
            return 70

        def selected_plugins(self, *args, **kwargs):
            return [object(), object()]

        async def run(self):
            raise OwnershipError(
                "capability ownership conflict: a profile may schedule at "
                "most one owner per capability")

    monkeypatch.setattr(cli_module, "Engine", StubEngine)
    rc = cli_main(["127.0.0.1", "--output", str(tmp_path / "out")])
    assert rc == 1
    assert "capability ownership conflict" in capsys.readouterr().err
