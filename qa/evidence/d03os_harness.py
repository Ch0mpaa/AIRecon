#!/usr/bin/env python3
"""Decisive D-03 OS-containment proof, driving AIRecon's REAL
airecon.containment.NetworkContainment inside a mapped-root user
namespace (so geteuid()==0 and CAP_NET_ADMIN are available WITHOUT real
root). Loopback/link-local only; never contacts a real external host.

Scope authorizes 127.0.0.1 only. Out-of-scope stand-in is 127.0.0.2
(distinct loopback IP). A proxy-ignoring raw-socket tool runs INSIDE the
containment namespace and tries to reach each; we measure whether the
out-of-scope listener is actually contacted.
"""
import asyncio
import os
import socket
import sys
import threading

import airecon.containment as C
from airecon.scope import Scope

RAW_TOOL = os.environ["RAW_TOOL"]


class Listener:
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
                c.recv(256)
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


async def run_tool(cont, host, port):
    argv = cont.wrap_argv([sys.executable, RAW_TOOL, host, str(port)])
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT)
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
    return out.decode(errors="replace").strip()


async def main():
    print("geteuid:", os.geteuid())
    supported, reason = C.platform_support()
    print("platform_support:", supported, repr(reason))
    if not supported:
        print("VERDICT: cannot build real containment here:", reason)
        return

    inscope = Listener("127.0.0.1")
    oos = Listener("127.0.0.2")
    print(f"in-scope listener  127.0.0.1:{inscope.port}")
    print(f"out-of-scope lstnr 127.0.0.2:{oos.port}")

    scope = Scope(["127.0.0.1"])
    print("scope covers 127.0.0.1:", scope.covers("127.0.0.1"),
          "| 127.0.0.2:", scope.covers("127.0.0.2"))

    cont = C.NetworkContainment(scope, guard_port=59999)
    await cont.start()
    print("containment up:", cont.status_line())
    try:
        # DECISIVE: proxy-ignoring raw socket to OUT-OF-SCOPE host
        oos.hits = 0
        r_oos = await run_tool(cont, "127.0.0.2", oos.port)
        print("\n[S3 raw-socket -> OUT-OF-SCOPE]")
        print("  tool:", r_oos)
        print("  out-of-scope listener contacted:", oos.hits > 0,
              f"(hits={oos.hits})")
        print("  relay refusals:", cont.refusals)
        blocked = oos.hits == 0 and ("BLOCKED" in r_oos)
        print("  => CONTAINED" if blocked
              else "  => ESCAPE (NOT contained)")

        # NO OVER-BLOCK: proxy-ignoring raw socket to IN-SCOPE host
        inscope.hits = 0
        r_in = await run_tool(cont, "127.0.0.1", inscope.port)
        print("\n[in-scope raw-socket -> IN-SCOPE]")
        print("  tool:", r_in)
        print("  in-scope listener contacted:", inscope.hits > 0,
              f"(hits={inscope.hits})")
        print("  => REACHABLE (no over-block)" if inscope.hits > 0
              else "  => OVER-BLOCKED (in-scope broke)")
    finally:
        await cont.stop()
        inscope.stop()
        oos.stop()


if __name__ == "__main__":
    asyncio.run(main())
