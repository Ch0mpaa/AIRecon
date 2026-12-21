#!/usr/bin/env python3
"""Phase-3 fixture launcher: start an in-repo MockAIServer on loopback and
hold it open so the REAL airecon CLI can scan it.

usage: mock_launch.py <full|plain> <portfile>
  full  -> surfaces=None  (every AI attack surface: sensitivity target)
  plain -> surfaces=set() (plain HTTP control host: specificity target)

Binds 127.0.0.1:0 (ephemeral loopback), writes the chosen port to
<portfile>, then serves until killed. Loopback only; never external.
"""
import sys
import time

from tests.mock_server import MockAIServer

mode, portfile = sys.argv[1], sys.argv[2]
surfaces = None if mode == "full" else frozenset()
server = MockAIServer(host="127.0.0.1", surfaces=surfaces)
server.start()
with open(portfile, "w") as fh:
    fh.write(str(server.port))
sys.stderr.write(f"mock[{mode}] listening on 127.0.0.1:{server.port}\n")
sys.stderr.flush()
try:
    while True:
        time.sleep(3600)
except KeyboardInterrupt:
    server.stop()
