"""Authorized engagement scope (tooling-integration item 4).

Covers the audit's scope rule: active evaluations run only against
explicitly authorized targets. The scope file is authoritative when
given (every target must be covered, refusal is loud), the invocation
authorizes exactly its target list otherwise, and the adapter choke
point enforces the bound scope on every subprocess invocation.
"""

import asyncio
import sys

import httpx
import pytest

from airecon.adapters import ToolAdapter
from airecon.engine import Engine, make_enforced_client
from airecon.scope import Scope, ScopeError, load_scope_file
from airecon.targets import Service, parse_targets

# ------------------------------------------------------- scope resolution


def test_scope_parsing_and_membership():
    """CIDRs, literals, ranges, and hostnames resolve to exact,
    deterministic membership; nothing else matches."""
    scope = Scope(["127.0.0.0/24", "10.0.0.5", "lab.example.com",
                   "192.168.1.10-192.168.1.20"])
    assert scope.covers("127.0.0.1")       # inside the /24
    assert scope.covers("10.0.0.5")        # literal
    assert scope.covers("192.168.1.15")    # inside the range
    assert scope.covers("192.168.1.10")    # range endpoints
    assert scope.covers("192.168.1.20")
    assert scope.covers("lab.example.com")
    assert scope.covers("LAB.Example.COM")  # hostnames case-insensitive
    assert not scope.covers("127.0.1.1")
    assert not scope.covers("10.0.0.6")
    assert not scope.covers("192.168.1.21")
    assert not scope.covers("192.168.1.105")
    assert not scope.covers("other.example.com")
    assert not scope.covers("lab.example.com.evil.net")
    assert not scope.covers("")

    v6 = Scope(["::1/128", "2001:db8::/32"])
    assert v6.covers("::1")
    assert v6.covers("2001:db8::5")
    assert not v6.covers("::2")
    assert not v6.covers("2001:db9::1")

    with pytest.raises(ScopeError):
        Scope(["not a valid host!name"])
    with pytest.raises(ScopeError):
        Scope(["http://example.com/path"])


def test_scope_file_loading(tmp_path):
    """Comments and blanks are stripped; unreadable, empty, or malformed
    files are refused with ScopeError."""
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "# engagement scope\n"
        "\n"
        "10.10.0.0/16   # corporate range\n"
        "lab.example.com\n"
        "192.168.5.10-192.168.5.12\n",
        encoding="utf-8")
    scope = load_scope_file(scope_file)
    assert len(scope) == 3
    assert scope.covers("10.10.7.7")
    assert scope.covers("lab.example.com")
    assert scope.covers("192.168.5.11")

    malformed = tmp_path / "malformed.txt"
    malformed.write_text("10.0.0.0/8\nbad entry!!\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope_file(malformed)

    empty = tmp_path / "empty.txt"
    empty.write_text("# only comments\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope_file(empty)

    with pytest.raises(ScopeError):
        load_scope_file(tmp_path / "missing.txt")


# ---------------------------------------------------- engine enforcement


def _engine(target_specs, scope, tmp_path):
    targets = parse_targets(target_specs, results_dir=str(tmp_path / "results"))
    return Engine(targets, config={}, scope=scope)


def test_engine_refuses_out_of_scope_targets(tmp_path):
    """A scope file that does not cover every target refuses the run
    before any client or target work, naming the out-of-scope targets."""
    engine = _engine(["127.0.0.1", "127.0.0.2"],
                     Scope(["127.0.0.1"]), tmp_path)
    with pytest.raises(ScopeError) as exc:
        engine._authorize_scope()
    assert "127.0.0.2" in str(exc.value)
    assert "authorized engagement scope" in str(exc.value)
    # run() refuses at the top, before any client is created
    engine2 = _engine(["127.0.0.1", "127.0.0.2"],
                      Scope(["127.0.0.1"]), tmp_path)
    with pytest.raises(ScopeError):
        asyncio.run(engine2.run())
    assert engine2.client is None


def test_default_scope_covers_targets(tmp_path):
    """Without a scope file the invocation authorizes exactly the target
    list: every target carries a bound scope covering its own address."""
    engine = _engine(["127.0.0.1", "127.0.0.2"], None, tmp_path)
    engine._authorize_scope()
    for target in engine.targets:
        bound = getattr(target, "authorized_scope", None)
        assert isinstance(bound, Scope)
        assert bound.covers(target.address)
    # a target that never entered the invocation is not covered
    assert not engine.targets[0].authorized_scope.covers("127.0.0.3")


def test_redirect_to_out_of_scope_host_is_refused(tmp_path):
    """A redirect to a host outside the authorized scope is refused
    before the wire: the enforcement hook covers every redirect hop,
    not just the initial request (audit D-01: the engine client used
    to follow redirects to arbitrary hosts with no scope check)."""
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    target.authorized_scope = Scope.from_addresses(["127.0.0.1"])
    target.request_budget = 5
    seen = []

    async def handler(request):
        seen.append(request.url.host)
        return httpx.Response(
            302, headers={"Location": "http://169.254.99.99/x"})

    client = make_enforced_client(
        lambda: target,
        follow_redirects=True,
        transport=httpx.MockTransport(handler))
    service = Service(target, "tcp", 8080, "http")
    service.client = client

    async def scenario():
        with pytest.raises(ScopeError) as exc:
            await service.get("/")
        return exc.value

    err = asyncio.run(scenario())
    # the initial request reached the wire; the redirect target never did
    assert seen == ["127.0.0.1"]
    assert "169.254.99.99" in str(err)
    assert target.request_count == 1
    # the refusal was recorded on the target's error log
    assert any("outside the authorized engagement scope" in line
               for line in target.error_lines)


# ---------------------------------------------------- adapter choke point


class _ProbeAdapter(ToolAdapter):
    """Executes whatever argv it is handed; parse_results records that
    the subprocess actually ran."""

    tool = ""

    def __init__(self, argv=None):
        super().__init__()
        self.executed = False
        self.argv = argv or [sys.executable, "-c", "print('ran')"]

    async def build_command(self, service):
        return self.argv

    def parse_results(self, service, returncode, stdout):
        self.executed = True
        return []


def _spawn_recorder(monkeypatch):
    """Record every subprocess spawn; never touch the operating system.

    The recorder sits below the containment layers, so the tests
    observe the choke point's actual spawn/no-spawn decision — and the
    environment the process would run in — instead of re-implementing
    the adapter flow.
    """
    spawns = []

    class _FakeProc:
        returncode = 0

        async def communicate(self):
            return b"", b""

        def kill(self):
            pass

    async def _fake_spawn(*argv, **kwargs):
        spawns.append((argv, kwargs))
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)
    return spawns


def _in_scope_http_service(tmp_path):
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    target.authorized_scope = Scope(["127.0.0.1"])
    return Service(target, "tcp", 8080, "http")


def test_adapter_refuses_out_of_scope_command_destinations(
        tmp_path, monkeypatch):
    """The subprocess choke point refuses an argv that points at a host
    outside the bound scope, even though the target itself is in scope.

    This is the reachable refusal the old guard could never express: it
    re-checked the target's own address, which the engine's scope
    authorization had already guaranteed in scope (audit D-03)."""
    spawns = _spawn_recorder(monkeypatch)
    adapter = _ProbeAdapter(argv=["probe", "--endpoint",
                                 "http://169.254.99.99/x"])
    service = _in_scope_http_service(tmp_path)
    with pytest.raises(ScopeError) as excinfo:
        asyncio.run(adapter.run(service))
    assert "169.254.99.99" in str(excinfo.value)
    assert "outside the authorized engagement scope" in str(excinfo.value)
    assert spawns == []
    refusals = [line for line in service.target.error_lines
                if "refused" in line]
    assert refusals, service.target.error_lines
    assert "169.254.99.99" in refusals[0]
    assert adapter.executed is False


def test_adapter_refuses_bare_out_of_scope_addresses(tmp_path, monkeypatch):
    """Bare address forms (host:port, bracketed IPv6) are extracted and
    refused exactly like URL destinations."""
    spawns = _spawn_recorder(monkeypatch)
    adapter = _ProbeAdapter(argv=["probe", "169.254.99.99:9999"])
    service = _in_scope_http_service(tmp_path)
    with pytest.raises(ScopeError):
        asyncio.run(adapter.run(service))
    adapter = _ProbeAdapter(argv=["probe", "[fd00::99]:9999"])
    with pytest.raises(ScopeError):
        asyncio.run(adapter.run(service))
    assert spawns == []
    assert adapter.executed is False


def test_pyrit_out_of_scope_server_url_is_refused(
        tmp_path, monkeypatch):
    """The real option-driven egress vector (audit D-03): the PyRIT
    adapter embeds the operator-configured server_url in its argv, and
    the choke point refuses it when it points outside the scope."""
    spawns = _spawn_recorder(monkeypatch)
    engine = Engine([], config={})
    engine.load_plugins()
    plugin = next(p for p in engine.plugins
                  if p.name == "AI Red-Team Scan (PyRIT)")
    plugin.set_option("server_url", "http://169.254.99.99:9000")
    plugin.set_option("target", "registered-target")
    service = _in_scope_http_service(tmp_path)
    with pytest.raises(ScopeError) as excinfo:
        asyncio.run(plugin.run(service))
    assert "169.254.99.99" in str(excinfo.value)
    assert spawns == []
    refusals = [line for line in service.target.error_lines
                if "refused" in line]
    assert refusals, service.target.error_lines
    assert "169.254.99.99" in refusals[0]


def test_adapter_runs_in_scope_services(
        tmp_path, monkeypatch, fake_containment):
    """A command whose destinations are all inside the bound scope
    (including the target's own service URL) executes normally —
    behind the enforcing egress guard, with every proxy variable
    pointed at it and no NO_PROXY exception."""
    spawns = _spawn_recorder(monkeypatch)
    adapter = _ProbeAdapter(
        argv=["probe", "--endpoint", "http://127.0.0.1:8080/x"])
    service = _in_scope_http_service(tmp_path)
    target = service.target
    asyncio.run(adapter.run(service))
    try:
        assert adapter.executed is True
        assert len(spawns) == 1
        _, kwargs = spawns[0]
        guard = target._egress_guard
        assert guard is not None
        assert kwargs["env"]["HTTP_PROXY"] == guard.url
        assert kwargs["env"]["http_proxy"] == guard.url
        assert kwargs["env"]["NO_PROXY"] == ""
        assert kwargs["env"]["no_proxy"] == ""
        assert not target.error_lines
    finally:
        target.stop_egress_guard()


def test_adapter_without_bound_scope_fails_closed(tmp_path, monkeypatch):
    """Targets constructed outside the engine carry no scope; the choke
    point fails closed and refuses to launch the external process
    (audit D-03: no authorized boundary, no process)."""
    spawns = _spawn_recorder(monkeypatch)
    adapter = _ProbeAdapter()
    target = parse_targets(
        ["127.0.0.1"], results_dir=str(tmp_path / "results"))[0]
    service = Service(target, "tcp", 8080, "http")
    with pytest.raises(ScopeError) as excinfo:
        asyncio.run(adapter.run(service))
    assert "no authorized engagement scope" in str(excinfo.value)
    assert "refusing to launch external tools" in str(excinfo.value)
    assert spawns == []
    assert adapter.executed is False
    assert any("failing closed" in line for line in target.error_lines)
    assert target._egress_guard is None


# ------------------------------------------------------------- CLI paths


def test_cli_reports_missing_scope_file(tmp_path, capsys):
    """An unreadable scope file is a clean error, exit code 1."""
    from airecon.cli import main as cli_main

    rc = cli_main(["127.0.0.1", "--output", str(tmp_path / "out"),
                   "--scope-file", str(tmp_path / "missing.txt")])
    assert rc == 1
    assert "cannot read scope file" in capsys.readouterr().err


def test_cli_reports_scope_error(tmp_path, monkeypatch, capsys):
    """The CLI surfaces an out-of-scope refusal as a clean error, rc 1."""
    import airecon.cli as cli_module
    from airecon.cli import main as cli_main

    class StubEngine:
        def __init__(self, *args, **kwargs):
            pass

        def load_plugins(self, *args, **kwargs):
            return 70

        def selected_plugins(self, *args, **kwargs):
            return [object()]

        async def run(self):
            raise ScopeError(
                "target(s) outside the authorized engagement scope: "
                "10.0.0.99")

    (tmp_path / "scope.txt").write_text("10.0.0.99\n", encoding="utf-8")
    monkeypatch.setattr(cli_module, "Engine", StubEngine)
    rc = cli_main(["10.0.0.99", "--output", str(tmp_path / "out"),
                   "--scope-file", str(tmp_path / "scope.txt")])
    assert rc == 1
    assert "outside the authorized engagement scope" in \
        capsys.readouterr().err
