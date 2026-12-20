"""Authorized engagement scope (tooling-integration item 4).

Active security evaluations may only run against targets the operator
explicitly authorized. The engagement scope file is that authorization:
one target spec per line — IP, CIDR, IPv4 last-octet range, or hostname
— with ``#`` comments allowed. When no scope file is given, the
invocation itself is the authorization and the default scope is exactly
the target list. Either way the engine binds one :class:`Scope` to
every target and the adapter choke point refuses anything outside it.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

# Same grammar as target parsing (airecon/targets.py): last-octet ranges.
_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,5})-(\d{1,5})$")
# Deterministic exact hostnames only: no wildcards, no DNS resolution.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class ScopeError(RuntimeError):
    """Malformed scope file or a target outside the authorized scope."""


class Scope:
    """A resolved set of authorized target addresses.

    Membership is deterministic: IP literals and CIDRs are matched
    through :mod:`ipaddress` (a bare literal becomes a /32 or /128),
    ranges are stored as closed intervals and checked by ordering, and
    hostnames are compared exactly (case-insensitive). Nothing is ever
    resolved through DNS.
    """

    def __init__(self, specs):
        self.specs = list(specs)  # raw entries, for logging
        self._networks = []
        self._intervals = []      # (lo_ip, hi_ip) closed intervals
        self._hosts = set()
        for spec in self.specs:
            self._add(spec)

    def _add(self, spec):
        spec = spec.strip()
        try:
            # strict=False so bare literals become /32 or /128 networks.
            self._networks.append(ipaddress.ip_network(spec, strict=False))
            return
        except ValueError:
            pass
        m = _RANGE_RE.match(spec)
        if m:
            base, lo, hi = m.groups()
            lo_ip = ipaddress.ip_address(f"{base}{lo}")
            hi_ip = ipaddress.ip_address(f"{base}{hi}")
            if int(lo) <= int(hi):
                self._intervals.append((lo_ip, hi_ip))
            return
        # Full IP-to-IP range: "192.168.1.10-192.168.1.20".
        if "-" in spec:
            left, _, right = spec.partition("-")
            try:
                lo_ip = ipaddress.ip_address(left)
                hi_ip = ipaddress.ip_address(right)
            except ValueError:
                lo_ip = hi_ip = None
            if lo_ip is not None and hi_ip is not None \
                    and lo_ip.version == hi_ip.version:
                # Same address family (guarded above), so numeric order
                # equals address order; int() comparison avoids the
                # mixed-family union the typeshed puts on <=.
                if int(lo_ip) <= int(hi_ip):
                    self._intervals.append((lo_ip, hi_ip))
                return
        if not _HOSTNAME_RE.match(spec):
            raise ScopeError(f"invalid scope entry: {spec!r}")
        # A hyphen that reached this point was not a valid IP range
        # (e.g. "10.0.0.5-10.0.0.3" reversed, or a mixed form); hostnames
        # containing a bare "-" after an IP-like prefix are rejected rather
        # than silently treated as a hostname.
        if "-" in spec and spec[0].isdigit():
            raise ScopeError(f"invalid scope entry: {spec!r}")
        self._hosts.add(spec.lower())

    @classmethod
    def from_addresses(cls, addresses):
        """Default scope covering exactly the given addresses."""
        return cls(addresses)

    def covers(self, address):
        """Return True iff ``address`` is inside the authorized scope."""
        address = address.strip()
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return address.lower() in self._hosts
        if any(ip in net for net in self._networks):
            return True
        return any(lo <= ip <= hi for lo, hi in self._intervals)

    def __len__(self):
        return len(self.specs)


def load_scope_file(path):
    """Load an engagement scope file; raise :class:`ScopeError` on any
    unreadable, empty, or malformed file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise ScopeError(f"cannot read scope file: {e}") from e
    specs = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            specs.append(line)
    if not specs:
        raise ScopeError("scope file is empty")
    return Scope(specs)
