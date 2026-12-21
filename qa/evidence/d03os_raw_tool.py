#!/usr/bin/env python3
"""A proxy-IGNORING raw-socket 'tool' (stdlib SOCK_STREAM, no proxy env).

This is the round-3 S3 escape vector: it does NOT honor HTTP(S)_PROXY and
opens its own TCP socket straight to the destination. Under real OS
containment every such connection is nat-redirected to the in-namespace
worker and re-checked against scope, so an out-of-scope destination must
NOT be reached.
"""
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
    data = s.recv(64)
    s.close()
    print(f"RAW-TOOL REACHED {host}:{port} resp={data[:16]!r}")
except Exception as e:  # noqa: BLE001
    print(f"RAW-TOOL BLOCKED {host}:{port}: {type(e).__name__}: {e}")
