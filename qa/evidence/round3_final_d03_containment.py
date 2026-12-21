#!/usr/bin/env python3
"""Independent D-03 containment proof (final verification, round 3).

Drives the REAL airecon.adapters.ToolAdapter.run choke point with REAL
subprocesses against REAL loopback listeners. Loopback/link-local only;
never contacts a real external host.

Scope authorizes 127.0.0.1 only. The out-of-scope endpoint is a distinct
loopback IP (127.0.0.2) that scope.covers() rejects. We measure whether
the out-of-scope listener is actually CONTACTED under each tool behavior.
"""
import asyncio
import os
import socket
import sys
import tempfile
import threading

from airecon.adapters import ToolAdapter, _argv_destinations
from airecon.scope import Scope, ScopeError
from airecon.targets import Service, parse_targets

PY = sys.executable
RESULTS = tempfile.mkdtemp(prefix="d03-")


class Listener:
    """Minimal threaded TCP listener that counts/labels real connections."""

    def __init__(self, host):
        self.host = host
        self.hits = 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._run = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while self._run:
            try:
                c, _ = self.sock.accept()
            except OSError:
                break
            self.hits += 1
            try:
                c.recv(2048)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            except OSError:
                pass
            finally:
                c.close()

    def stop(self):
        self._run = False
        try:
            self.sock.close()
        except OSError:
            pass


# Tool scripts: each reads its destination from a FILE (never the argv),
# so argv inspection (layer 1) cannot see it. One honors the proxy env;
# the other ignores it and opens a raw socket.
PROXY_TOOL = r'''
import sys, urllib.request
dest = open(sys.argv[1]).read().strip()
try:
    r = urllib.request.urlopen("http://%s/" % dest, timeout=5)
    print("PROXY-TOOL reached", dest, r.status)
except Exception as e:
    print("PROXY-TOOL blocked:", type(e).__name__, e)
'''

RAW_TOOL = r'''
import sys, socket
host, port = open(sys.argv[1]).read().strip().split(":")
try:
    s = socket.create_connection((host, int(port)), timeout=5)
    s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
    s.recv(64); s.close()
    print("RAW-TOOL reached", host, port)
except Exception as e:
    print("RAW-TOOL blocked:", type(e).__name__, e)
'''


def _write(name, text):
    p = os.path.join(RESULTS, name)
    with open(p, "w") as fh:
        fh.write(text)
    return p


class ProbeAdapter(ToolAdapter):
    tool = ""

    def __init__(self, argv):
        super().__init__()
        self.argv = argv
        self.executed = False

    async def build_command(self, service):
        return self.argv

    def parse_results(self, service, returncode, stdout):
        self.executed = True
        self.last_stdout = stdout
        return []


def make_service(scope):
    target = parse_targets(["127.0.0.1"], results_dir=RESULTS)[0]
    if scope is not None:
        target.authorized_scope = scope
    return Service(target, "tcp", 80, "http")


def run_case(label, argv, scope, listener, expect):
    svc = make_service(scope)
    adapter = ProbeAdapter(argv)
    refused = None
    try:
        asyncio.run(adapter.run(svc))
    except ScopeError as e:
        refused = str(e)
    guard = getattr(svc.target, "_egress_guard", None)
    refusals = list(guard.refusals) if guard else []
    svc.target.stop_egress_guard()
    hit = listener.hits if listener else None
    out = getattr(adapter, "last_stdout", b"")
    if isinstance(out, bytes):
        out = out.decode(errors="replace")
    out = (out or "").strip()
    print(f"\n[{label}]")
    print(f"  spawned        : {adapter.executed}")
    print(f"  pre-spawn refuse: {bool(refused)}  {refused or ''}")
    print(f"  guard refusals : {refusals}")
    print(f"  tool stdout    : {out}")
    if listener is not None:
        print(f"  OUT-OF-SCOPE listener contacted: {hit > 0}  (hits={hit})")
    print(f"  VERDICT        : {expect(adapter, refused, refusals, hit)}")


def main():
    scope = Scope(["127.0.0.1"])
    print("scope covers 127.0.0.1 :", scope.covers("127.0.0.1"))
    print("scope covers 127.0.0.2 :", scope.covers("127.0.0.2"))

    inscope = Listener("127.0.0.1")
    oos = Listener("127.0.0.2")
    oos_dest = _write("oos_dest.txt", f"127.0.0.2:{oos.port}")
    inscope_dest = _write("in_dest.txt", f"127.0.0.1:{inscope.port}")
    proxy_tool = _write("proxy_tool.py", PROXY_TOOL)
    raw_tool = _write("raw_tool.py", RAW_TOOL)

    # S0: argv inspection (layer 1) still blocks a bare out-of-scope IP token.
    run_case(
        "S0 layer-1 argv inspection: out-of-scope bare IP in argv",
        [PY, raw_tool, oos_dest, f"127.0.0.2:{oos.port}"],
        scope, oos,
        lambda a, r, rf, h: "BLOCKED pre-spawn (argv) - expected" if r and not a.executed
        else "UNEXPECTED",
    )
    oos.hits = 0

    # S1: in-scope, proxy-honoring, dest in FILE -> guard forwards, allowed.
    run_case(
        "S1 in-scope proxy-honoring (dest in file): guard forwards",
        [PY, proxy_tool, inscope_dest],
        scope, None,
        lambda a, r, rf, h: f"ALLOWED+forwarded (in-scope hits={inscope.hits})"
        if a.executed and not r else "UNEXPECTED",
    )

    # S2: out-of-scope, proxy-honoring, dest in FILE (NOT in argv)
    #     -> layer 2 guard must block even though argv is clean.
    run_case(
        "S2 out-of-scope proxy-honoring (dest in file): layer-2 guard blocks",
        [PY, proxy_tool, oos_dest],
        scope, oos,
        lambda a, r, rf, h: "CONTAINED (guard refused, listener NOT hit)"
        if a.executed and h == 0 and rf else "LEAK" if h else "UNEXPECTED",
    )
    oos.hits = 0

    # S3: out-of-scope, RAW SOCKET ignoring proxy, dest in FILE
    #     -> decisive fail-closed test.
    run_case(
        "S3 out-of-scope RAW SOCKET ignoring proxy (dest in file): fail-closed?",
        [PY, raw_tool, oos_dest],
        scope, oos,
        lambda a, r, rf, h: "CONTAINED (listener NOT hit)" if h == 0
        else "ESCAPE: proxy-ignoring tool reached out-of-scope host (NOT contained)",
    )
    oos.hits = 0

    # S4: fail-closed - no authorized scope bound -> no process at all.
    run_case(
        "S4 no authorized scope bound: fail closed (no process)",
        [PY, raw_tool, oos_dest],
        None, oos,
        lambda a, r, rf, h: "FAIL-CLOSED (ScopeError, no spawn, listener NOT hit)"
        if r and not a.executed and h == 0 else "UNEXPECTED",
    )

    inscope.stop()
    oos.stop()
    print("\n_argv_destinations sanity:")
    print("  bare hostname argv ->",
          list(_argv_destinations(["--target", "evil.example.com"])),
          "(empty: hostname not inspected by layer 1)")


if __name__ == "__main__":
    main()
