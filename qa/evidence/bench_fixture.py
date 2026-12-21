#!/usr/bin/env python3
"""Comparative-benchmark fixture: an authorized, isolated loopback target
with KNOWN ground truth, for AIRecon-vs-AutoRecon head-to-head.

Binds three real services on fixed loopback ports (so nmap can enumerate
them and both tools get the same target). Loopback only; never external.

Ground truth (127.0.0.1):
  tcp/2222  ssh   -- SSH banner server (nmap -sV identifies ssh)
  tcp/8080  http  -- plain HTTP control (no AI surfaces; generic findings)
  tcp/8888  http  -- full AI mock (every AI attack surface)
No other open ports.
"""
import socket
import sys
import threading
import time

from tests.mock_server import MockAIServer

SSH_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Debian-benchmark\r\n"


def ssh_server(host, port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)
    while True:
        try:
            c, _ = s.accept()
        except OSError:
            break
        try:
            c.sendall(SSH_BANNER)
            c.settimeout(2.0)
            try:
                c.recv(256)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass


plain = MockAIServer(host="127.0.0.1", port=8080, surfaces=frozenset())
plain.start()
ai = MockAIServer(host="127.0.0.1", port=8888, surfaces=None)
ai.start()
threading.Thread(target=ssh_server, args=("127.0.0.1", 2222), daemon=True).start()

sys.stderr.write("bench fixture up: tcp/2222 ssh, tcp/8080 http(plain), "
                 "tcp/8888 http(ai)\n")
sys.stderr.flush()
print("READY", flush=True)
try:
    while True:
        time.sleep(3600)
except KeyboardInterrupt:
    plain.stop()
    ai.stop()
