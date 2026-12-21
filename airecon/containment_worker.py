"""In-namespace TCP relay worker for OS-level network containment.

Runs INSIDE the containment network namespace (spawned via
``ip netns exec``) and speaks a tiny line protocol with the host-side
relay in :mod:`airecon.containment`:

    CONNECT <dst-ip> <dst-port>\\n   ->   OK\\n / NO\\n

Every TCP connection the contained process opens is redirected here by
the namespace's nftables nat rules. The worker recovers the ORIGINAL
destination via ``SO_ORIGINAL_DST`` (the conntrack entry the redirect
created), asks the host relay whether that destination is inside the
authorized engagement scope, and — only on OK — splices the two
sockets. Anything else fails closed: the connection is dropped.

Stdlib only: this file is executed with the bare interpreter inside
the namespace and must not import airecon.
"""

import socket
import struct
import sys
import threading

SO_ORIGINAL_DST = 80  # linux/ip.h; recovers the pre-redirect destination

REPLY_OK = b"OK\n"
REPLY_NO = b"NO\n"


def _original_dst(sock):
    """The destination address the contained process really wanted."""
    data = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    _family, port_net, addr = struct.unpack("=HH4s", data[:8])
    return socket.inet_ntoa(addr), socket.ntohs(port_net)


def _pump(src, dst):
    """Copy one direction; half-close the peer when this side ends."""
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _read_reply(relay):
    """Read the relay's one-line verdict (b'OK\\n' or b'NO\\n')."""
    buf = b""
    while len(buf) < 4:
        chunk = relay.recv(4 - len(buf))
        if not chunk:
            break
        buf += chunk
        if b"\n" in buf:
            break
    return buf


def _serve(conn, relay_addr):
    dst = None
    relay = None
    try:
        dst = _original_dst(conn)
    except OSError:
        pass
    if dst is None:
        conn.close()
        return
    try:
        relay = socket.create_connection(relay_addr, timeout=10)
        relay.sendall(f"CONNECT {dst[0]} {dst[1]}\n".encode("ascii"))
        if _read_reply(relay) != REPLY_OK:
            conn.close()
            relay.close()
            return
    except OSError:
        conn.close()
        if relay is not None:
            relay.close()
        return
    # Scope-approved: splice both directions until both sides close.
    threads = [
        threading.Thread(target=_pump, args=(conn, relay), daemon=True),
        threading.Thread(target=_pump, args=(relay, conn), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    conn.close()
    relay.close()


def main(argv):
    if len(argv) != 4:
        print("usage: containment_worker.py PORT RELAY_IP RELAY_PORT",
              file=sys.stderr)
        return 2
    worker_port, relay_ip, relay_port = int(argv[1]), argv[2], int(argv[3])
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", worker_port))
    server.listen(128)
    print("READY", flush=True)
    while True:
        conn, _ = server.accept()
        threading.Thread(
            target=_serve, args=(conn, (relay_ip, relay_port)),
            daemon=True).start()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
