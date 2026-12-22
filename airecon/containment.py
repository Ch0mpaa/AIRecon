"""OS-enforced network containment for external tool processes.

The userland :class:`~airecon.egress.EgressGuard` proxy only contains
processes that voluntarily honor proxy environment variables. This
module adds the OS-enforced boundary on top (defense in depth): on
Linux, every external tool is executed inside a dedicated network
namespace whose nftables nat rules redirect ALL locally-generated TCP
— including raw sockets that ignore proxy settings — to an
in-namespace worker. The worker forwards each connection through a
host-side relay that re-checks the authorized engagement scope before
connecting. Anything the relay does not approve fails closed.

Layout per target::

    namespace  airecon-<tag>        (network namespace)
    veth pair  vh-<tag> / vn-<tag>  (host side / namespace side)
    host IP    10.217.x.y+1         (relay binds here)
    ns IP      10.217.x.y+2
    worker     in-namespace, listens on 127.0.0.1:WORKER_PORT
    relay      in-process asyncio server on the host veth IP

nftables policy (inside the namespace)::

    ip daddr != <host_ip> tcp dport != <WORKER_PORT> redirect to :<WORKER_PORT>

so the only permitted path for any TCP destination is the worker. The
host side additionally allows exactly the relay port on the veth and
drops everything else arriving from it, so UDP and raw traffic cannot
escape either.

Known, deliberate limitations (fail closed, never open):

* DNS is not relayed: contained tools cannot resolve hostnames.
* IPv6 has no route inside the namespace: unreachable, not relayed.
* UDP is dropped at the host veth, not relayed.
* The host firewall must permit the relay port on the containment
  veth; if it does not, contained tools fail closed.

Unsupported platforms (non-Linux, non-root, missing ``ip``/``nft``)
report ``platform_support() == (False, reason)``; callers must then
disable external tool execution rather than spawn uncontained.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import shutil
import sys
from pathlib import Path

from .scope import Scope

log = logging.getLogger("airecon.containment")

PREFIX = "airecon-"
WORKER_PORT = 40000  # fixed: the namespace is single-purpose
WORKER_SCRIPT = Path(__file__).with_name("containment_worker.py")
_RELAY_SUBNET = "10.217"  # RFC1918 space dedicated to containment veths
_LIVE: set[NetworkContainment] = set()


class ContainmentError(RuntimeError):
    """Containment could not be established — external execution fails closed."""


def platform_support() -> tuple[bool, str]:
    """(supported, reason-if-not). Callers disable external tools when False."""
    if sys.platform != "linux":
        return False, (
            f"OS-level network containment requires Linux network "
            f"namespaces; {sys.platform!r} provides none")
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, (
            "OS-level network containment requires root "
            "(CAP_NET_ADMIN for network namespaces and nftables)")
    for binary in ("ip", "nft"):
        if shutil.which(binary) is None:
            return False, (
                f"OS-level network containment requires the "
                f"{binary!r} binary, which is not installed")
    return True, ""


def _already_gone(exc: Exception) -> bool:
    """True when a teardown command failed because the resource is absent.

    A veth pair dies together: deleting one end destroys both, so a
    teardown step can race an earlier one (or the startup sweep) and
    find its resource already gone. An absent resource is torn down.
    """
    text = str(exc).lower()
    return ("cannot find" in text
            or "no such file" in text
            or "does not exist" in text
            or "not found" in text)


async def _teardown_step(argv: list[str], what: str) -> None:
    """Run one teardown command, tolerating absence and transient failure.

    Absent resources count as torn down. A step that fails for a real
    reason gets exactly one retry after a pause — teardown runs while
    the host may still be releasing the resources (worker teardown,
    namespace exit), and a busy kernel must not leak them.
    """
    for attempt in (1, 2):
        try:
            await _run(argv)
            return
        except ContainmentError as exc:
            if _already_gone(exc):
                return
            if attempt == 1:
                await asyncio.sleep(1.0)
                continue
            log.warning(
                "containment teardown step failed (%s): %s", what, exc)


async def _run(argv: list[str], *, stdin_bytes: bytes | None = None) -> str:
    """Run one setup command; raise ContainmentError on any failure."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin_bytes is not None
            else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise ContainmentError(
            f"containment command failed: {' '.join(argv)}: {exc}"
        ) from exc
    if stdin_bytes is not None:
        assert proc.stdin is not None
        proc.stdin.write(stdin_bytes)
        await proc.stdin.drain()
        proc.stdin.close()
    out, err = await proc.communicate()
    if proc.returncode != 0:
        raise ContainmentError(
            f"containment command failed: {' '.join(argv)} -> rc="
            f"{proc.returncode}: {err.decode('utf-8', 'replace').strip()}")
    return out.decode("utf-8", "replace")


class NetworkContainment:
    """Per-target OS-level network containment.

    ``connect_only`` tells nmap-style callers that raw packet scans
    cannot traverse the relay and they must use connect-mode flags.
    """

    connect_only = True

    def __init__(self, scope: Scope, guard_port: int):
        self._scope = scope
        self._guard_port = guard_port
        self.tag = ""
        self.namespace = ""
        self.host_if = ""
        self.ns_if = ""
        self.host_table = ""
        self.host_ip = ""
        self.ns_ip = ""
        self.relay_port: int | None = None
        self._relay: asyncio.AbstractServer | None = None
        self._worker: asyncio.subprocess.Process | None = None
        self._sessions: set[asyncio.Task[None]] = set()
        self.refusals: list[str] = []

    # ------------------------------------------------------- lifecycle

    async def start(self) -> NetworkContainment:
        """Build the namespace; raise ContainmentError on ANY failure."""
        await self._pick_addresses()
        await _run(["ip", "netns", "add", self.namespace])
        try:
            await self._wire_namespace()
            await self._start_relay()
            await self._install_host_firewall()
            await self._install_namespace_redirect()
            await self._start_worker()
        except Exception:
            await self.stop()
            raise
        _LIVE.add(self)
        log.info("network containment active: namespace %s (relay %s:%d)",
                 self.namespace, self.host_ip, self.relay_port)
        return self

    async def _pick_addresses(self) -> None:
        """Pick a random unused /30 from the containment subnet."""
        try:
            assigned = await _run(["ip", "-4", "-o", "addr", "show"])
        except ContainmentError:
            assigned = ""
        for _ in range(3):
            tag = secrets.token_hex(4)
            third = int(tag[0:2], 16)
            fourth = int(tag[2:4], 16) & 0xFC
            host_ip = f"{_RELAY_SUBNET}.{third}.{fourth + 1}"
            ns_ip = f"{_RELAY_SUBNET}.{third}.{fourth + 2}"
            if host_ip in assigned or ns_ip in assigned:
                continue
            self.tag = tag
            self.namespace = PREFIX + tag
            self.host_if = "vh-" + tag
            self.ns_if = "vn-" + tag
            self.host_table = PREFIX + tag
            self.host_ip = host_ip
            self.ns_ip = ns_ip
            return
        raise ContainmentError(
            "could not find an unused containment veth address range")

    async def _wire_namespace(self) -> None:
        await _run(["ip", "link", "add", self.host_if,
                    "type", "veth", "peer", "name", self.ns_if])
        await _run(["ip", "link", "set", self.ns_if,
                    "netns", self.namespace])
        await _run(["ip", "addr", "add", self.host_ip + "/30",
                    "dev", self.host_if])
        await _run(["ip", "link", "set", self.host_if, "up"])
        for argv in (
                ["ip", "addr", "add", self.ns_ip + "/30", "dev", self.ns_if],
                ["ip", "link", "set", self.ns_if, "up"],
                ["ip", "link", "set", "lo", "up"],
                ["ip", "route", "add", "default", "dev", self.ns_if],
        ):
            await _run(["ip", "netns", "exec", self.namespace, *argv])

    async def _start_relay(self) -> None:
        self._relay = await asyncio.start_server(
            self._handle_relay_client, self.host_ip, 0)
        assert self._relay.sockets, "relay server has no sockets"
        self.relay_port = self._relay.sockets[0].getsockname()[1]

    async def _install_host_firewall(self) -> None:
        """Allow only the relay port in from the veth; drop the rest."""
        assert self.relay_port is not None
        ruleset = (
            f"table inet {self.host_table} {{\n"
            f"  chain input {{\n"
            f"    type filter hook input priority -10; policy accept;\n"
            f"    iifname \"{self.host_if}\" tcp dport {self.relay_port} accept\n"
            f"    iifname \"{self.host_if}\" drop\n"
            f"  }}\n"
            f"}}\n")
        await _run(["nft", "-f", "-"], stdin_bytes=ruleset.encode("ascii"))

    async def _install_namespace_redirect(self) -> None:
        """Redirect every TCP flow except the worker's own uplink."""
        ruleset = (
            "table ip airecon {\n"
            "  chain out {\n"
            "    type nat hook output priority -100; policy accept;\n"
            f"    ip daddr != {self.host_ip} tcp dport != {WORKER_PORT} "
            f"redirect to :{WORKER_PORT}\n"
            "  }\n"
            "}\n")
        await _run(["ip", "netns", "exec", self.namespace,
                    "nft", "-f", "-"], stdin_bytes=ruleset.encode("ascii"))

    async def _start_worker(self) -> None:
        assert self.relay_port is not None
        try:
            self._worker = await asyncio.create_subprocess_exec(
                "ip", "netns", "exec", self.namespace,
                sys.executable, str(WORKER_SCRIPT),
                str(WORKER_PORT), self.host_ip, str(self.relay_port),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise ContainmentError(
                f"could not start the containment worker: {exc}"
            ) from exc
        assert self._worker.stdout is not None
        try:
            ready = await asyncio.wait_for(
                self._worker.stdout.readline(), timeout=30)
        except asyncio.TimeoutError as exc:
            raise ContainmentError(
                "containment worker did not start inside the namespace"
            ) from exc
        if ready.strip() != b"READY":
            raise ContainmentError(
                f"containment worker reported {ready.strip()!r} instead "
                f"of READY")

    async def stop(self) -> None:
        """Tear down everything, best-effort; never raises."""
        _LIVE.discard(self)
        if self._worker is not None:
            try:
                self._worker.kill()
                await self._worker.wait()
            except (OSError, ProcessLookupError):
                pass
            self._worker = None
        if self._relay is not None:
            self._relay.close()
            try:
                await self._relay.wait_closed()
            except OSError:
                pass
            self._relay = None
        for task in list(self._sessions):
            task.cancel()
        self._sessions.clear()
        # Order matters: the host-side veth goes first. A veth pair dies
        # together — deleting the namespace destroys the in-namespace
        # peer and with it the host link, so deleting the netns first
        # would make every later `ip link del` fail. A resource that is
        # already absent counts as torn down, not as a failure.
        teardown = []
        if self.host_if:
            teardown.append(["ip", "link", "del", self.host_if])
        if self.namespace:
            teardown.append(["ip", "netns", "del", self.namespace])
        if self.host_table:
            teardown.append(["nft", "delete", "table", "inet",
                             self.host_table])
        for argv in teardown:
            await _teardown_step(argv, "stop")

    # ------------------------------------------------------- relay

    def _destination_allowed(self, dst_ip: str, dst_port: int) -> bool:
        if dst_ip == "127.0.0.1" and dst_port == self._guard_port:
            return True  # our own egress guard: defense in depth
        return self._scope.covers(dst_ip)

    async def _handle_relay_client(self, reader, writer) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=30)
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        parts = line.decode("ascii", "replace").split()
        if len(parts) != 3 or parts[0] != "CONNECT":
            self.refusals.append("<malformed relay request>")
            writer.close()
            return
        try:
            dst_ip, dst_port = parts[1], int(parts[2])
        except ValueError:
            self.refusals.append("<malformed relay request>")
            writer.close()
            return
        if not self._destination_allowed(dst_ip, dst_port):
            self.refusals.append(f"{dst_ip}:{dst_port}")
            log.info("containment relay refused out-of-scope "
                     "destination %s:%d", dst_ip, dst_port)
            try:
                writer.write(b"NO\n")
                await writer.drain()
            except OSError:
                pass
            writer.close()
            return
        try:
            writer.write(b"OK\n")
            await writer.drain()
            upstream_reader, upstream_writer = await asyncio.open_connection(
                dst_ip, dst_port)
        except OSError:
            writer.close()
            return
        task = asyncio.create_task(self._splice(
            reader, writer, upstream_reader, upstream_writer))
        self._sessions.add(task)
        task.add_done_callback(self._sessions.discard)

    async def _splice(self, down_read, down_write,
                      up_read, up_write) -> None:
        async def pump(src, dst):
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except (OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    dst.write_eof()
                except (OSError, RuntimeError):
                    pass

        await asyncio.gather(pump(down_read, up_write),
                             pump(up_read, down_write))
        down_write.close()
        up_write.close()

    # ------------------------------------------------------- spawn wrap

    def wrap_argv(self, argv: list[str]) -> list[str]:
        """The argv that executes ``argv`` inside the namespace."""
        return ["ip", "netns", "exec", self.namespace, *argv]

    def status_line(self) -> str:
        return (f"namespace {self.namespace}, relay {self.host_ip}:"
                f"{self.relay_port}; all TCP egress from external tools "
                f"is forced through the scope-checking relay "
                f"(DNS/IPv6/UDP fail closed)")


async def sweep_stale() -> None:
    """Delete leftover containment resources from crashed runs.

    Best-effort: live namespaces (processes still inside) are skipped —
    an active containment must never be torn out from under its engine.
    """
    supported, _ = platform_support()
    if not supported:
        return
    try:
        listing = await _run(["ip", "netns", "list"])
    except ContainmentError:
        return
    for line in listing.splitlines():
        name = line.split()[0] if line.split() else ""
        if not name.startswith(PREFIX):
            continue
        try:
            pids = await _run(["ip", "netns", "pids", name])
        except ContainmentError:
            continue
        if pids.strip():
            log.info("skipping live containment namespace %s", name)
            continue
        # Veth first: the pair dies together, so removing the host link
        # also clears the in-namespace peer before the netns delete.
        veth = "vh-" + name[len(PREFIX):]
        await _teardown_step(["ip", "link", "del", veth], f"sweep {veth}")
        log.info("swept stale containment veth %s", veth)
        await _teardown_step(["ip", "netns", "del", name], f"sweep {name}")
        log.info("swept stale containment namespace %s", name)
    try:
        tables = await _run(["nft", "list", "tables"])
    except ContainmentError:
        return
    for table in tables.split():
        if table.startswith(PREFIX):
            try:
                await _run(["nft", "delete", "table", "inet", table])
                log.info("swept stale containment firewall table %s", table)
            except ContainmentError as exc:
                log.warning("could not sweep stale firewall table %s: %s",
                            table, exc)


async def stop_all() -> None:
    """Emergency teardown of every live containment (test safety net)."""
    for containment in list(_LIVE):
        log.warning("stopping leaked containment %s", containment.namespace)
        await containment.stop()
